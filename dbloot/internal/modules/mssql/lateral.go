package mssql

import (
	"fmt"
	"strings"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

const maxLinkedServerHops = 3

// LinkedServers maps the linked-server trust graph via sp_linkedservers
// / openquery, "as a trust graph (A → B → C) rather than a flat list,
// since CPTS-style chains can need two or three hops." Reading a
// linked server's own sys.servers over OPENQUERY is itself just
// enumeration (a query, not a state change), so this needs no
// --confirm-exploit gate — the gate exists for actions that change
// something, not for query execution via a trust relationship that
// already permits it.
type LinkedServers struct{}

func (LinkedServers) Name() string { return "mssql.linked_servers" }

func (LinkedServers) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	root := db.Snapshot().Host
	hop1, err := queryLinkedServerNames(rc, "")
	if err != nil {
		rc.Log.Infof("mssql.linked_servers: sys.servers not reachable: %v", err)
		return nil, nil
	}

	for _, a := range hop1 {
		chain := []string{root, a}
		walkLinkedServerChain(rc, db, chain, 1)
	}
	return nil, nil
}

// walkLinkedServerChain records the chain found so far, then — if
// depth allows — tries one more hop via OPENQUERY against the chain's
// current tail. A failure to go further (the far server doesn't allow
// OPENQUERY, isn't SQL Server, or the chain dead-ends) just means this
// branch stops; it's still reported as far as it got.
func walkLinkedServerChain(rc *module.RunContext, db *state.DBState, chain []string, depth int) {
	db.AddFinding(state.Finding{
		Type:     state.TypeMSSQLLinkedServerChain,
		Severity: "high",
		Module:   LinkedServers{}.Name(),
		Details: map[string]string{
			"chain":  strings.Join(chain, " → "),
			"target": chain[len(chain)-1],
		},
	})

	if depth >= maxLinkedServerHops {
		return
	}
	tail := chain[len(chain)-1]
	next, err := queryLinkedServerNames(rc, tail)
	if err != nil {
		rc.Log.Infof("mssql.linked_servers: could not enumerate hop beyond %s: %v", tail, err)
		return
	}
	for _, n := range next {
		if contains(chain, n) {
			continue // avoid an infinite loop on a cyclic link (A -> B -> A)
		}
		walkLinkedServerChain(rc, db, append(append([]string{}, chain...), n), depth+1)
	}
}

// queryLinkedServerNames lists linked servers visible from the local
// instance (via parameter viaServer) when empty, or from a remote hop
// via OPENQUERY when not. The remote server name is metadata read back
// from sys.servers, not operator input, but it's still rejected if it
// contains a quote — defense in depth against a maliciously renamed
// linked server being used to break out of the OPENQUERY string.
func queryLinkedServerNames(rc *module.RunContext, viaServer string) ([]string, error) {
	query := "SELECT name FROM sys.servers WHERE is_linked = 1"
	if viaServer != "" {
		if strings.ContainsAny(viaServer, "'\"") {
			return nil, fmt.Errorf("refusing to build OPENQUERY against server name containing a quote character: %q", viaServer)
		}
		query = fmt.Sprintf("SELECT name FROM OPENQUERY([%s], 'SELECT name FROM sys.servers WHERE is_linked = 1')",
			strings.ReplaceAll(viaServer, "]", "]]"))
	}

	rows, cancel, err := rc.Conn.Query(rc.Ctx, query)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer rows.Close()

	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return names, err
		}
		names = append(names, n)
	}
	return names, rows.Err()
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// ImpersonationChains queries sys.server_permissions for IMPERSONATE
// grants on another login — "privilege escalation via EXECUTE AS."
type ImpersonationChains struct{}

func (ImpersonationChains) Name() string { return "mssql.impersonation_chains" }

func (ImpersonationChains) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	rows, cancel, err := rc.Conn.Query(rc.Ctx, `
		SELECT pr.name AS grantee, pe.name AS impersonatable
		FROM sys.server_permissions sp
		JOIN sys.server_principals pr ON pr.principal_id = sp.grantee_principal_id
		JOIN sys.server_principals pe ON pe.principal_id = sp.major_id
		WHERE sp.permission_name = 'IMPERSONATE' AND sp.class_desc = 'SERVER_LOGIN'`)
	if err != nil {
		rc.Log.Infof("mssql.impersonation_chains: sys.server_permissions not reachable: %v", err)
		return nil, nil
	}
	defer cancel()
	defer rows.Close()

	for rows.Next() {
		var grantee, target string
		if err := rows.Scan(&grantee, &target); err != nil {
			return nil, err
		}
		db.AddFinding(state.Finding{
			Type:     state.TypeMSSQLImpersonationChain,
			Severity: "high",
			Module:   ImpersonationChains{}.Name(),
			Details:  map[string]string{"login": grantee, "target_login": target},
		})
	}
	return nil, rows.Err()
}

// TrustworthyChain finds TRUSTWORTHY ON databases owned by a sysadmin
// login, then checks whether the *current* login is a db_owner on that
// database — the combination the spec calls "an ownership-chaining
// escalation path for any db_owner on that database."
type TrustworthyChain struct{}

func (TrustworthyChain) Name() string { return "mssql.trustworthy_chain" }

func (TrustworthyChain) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	rows, cancel, err := rc.Conn.Query(rc.Ctx, `
		SELECT d.name, sp.name
		FROM sys.databases d
		JOIN sys.server_principals sp ON d.owner_sid = sp.sid
		WHERE d.is_trustworthy_on = 1 AND EXISTS (
			SELECT 1 FROM sys.server_role_members rm
			JOIN sys.server_principals role ON rm.role_principal_id = role.principal_id
			WHERE role.name = 'sysadmin' AND rm.member_principal_id = sp.principal_id
		)`)
	if err != nil {
		rc.Log.Infof("mssql.trustworthy_chain: sys.databases not reachable: %v", err)
		return nil, nil
	}
	defer cancel()
	defer rows.Close()

	type hit struct{ dbName, owner string }
	var hits []hit
	for rows.Next() {
		var h hit
		if err := rows.Scan(&h.dbName, &h.owner); err != nil {
			return nil, err
		}
		hits = append(hits, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for _, h := range hits {
		isOwner, ownerErr := dbOwnerCheck(rc, h.dbName)
		if ownerErr != nil || !isOwner {
			continue // flagged as possible only for a login that can actually walk this chain
		}
		db.AddFinding(state.Finding{
			Type:     state.TypeMSSQLTrustworthyChain,
			Severity: "high",
			Module:   TrustworthyChain{}.Name(),
			Details: map[string]string{
				"database": h.dbName,
				"login":    db.Snapshot().Fingerprint.CurrentUser,
			},
		})
	}
	return nil, nil
}

func dbOwnerCheck(rc *module.RunContext, dbName string) (bool, error) {
	ident := quoteIdentifier(dbName)
	query := fmt.Sprintf(`
		SELECT COUNT(*) FROM %s.sys.database_role_members rm
		JOIN %s.sys.database_principals r ON rm.role_principal_id = r.principal_id
		JOIN %s.sys.database_principals m ON rm.member_principal_id = m.principal_id
		WHERE r.name = 'db_owner' AND m.name = SUSER_SNAME()`, ident, ident, ident)
	var count int
	err := rc.Conn.QueryRowScan(rc.Ctx, []any{&count}, query)
	return count > 0, err
}

// quoteIdentifier brackets a T-SQL identifier, doubling any literal
// ']' it contains. Object identifiers (database/table/column names)
// can't be passed as query parameters the way values can — the
// placeholder mechanism only escapes values, not SQL syntax positions
// — so building the identifier into the query text is unavoidable
// here; this is the one escaping rule that makes doing so safe (the
// same rule T-SQL's own QUOTENAME() applies).
func quoteIdentifier(name string) string {
	return "[" + strings.ReplaceAll(name, "]", "]]") + "]"
}
