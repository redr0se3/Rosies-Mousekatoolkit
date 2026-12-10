package postgres

import (
	"fmt"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// FDWLinkedServers maps postgres_fdw foreign servers — "Postgres's
// answer to MSSQL linked servers; mapped as a trust graph." Reading
// pg_foreign_server is plain catalog enumeration, not a connection
// attempt, so unlike MSSQL's multi-hop OPENQUERY walk this doesn't need
// to actually reach out anywhere to produce a first-hop result.
type FDWLinkedServers struct{}

func (FDWLinkedServers) Name() string { return "postgres.fdw_linked_servers" }

func (FDWLinkedServers) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	rows, cancel, err := rc.Conn.Query(rc.Ctx, `
		SELECT fs.srvname, fdw.fdwname, array_to_string(fs.srvoptions, ', ')
		FROM pg_foreign_server fs
		JOIN pg_foreign_data_wrapper fdw ON fdw.oid = fs.srvfdw`)
	if err != nil {
		rc.Log.Infof("postgres.fdw_linked_servers: pg_foreign_server not reachable or no FDWs configured: %v", err)
		return nil, nil
	}
	defer cancel()
	defer rows.Close()

	root := db.Snapshot().Host
	for rows.Next() {
		var srvname, fdwname, options string
		if err := rows.Scan(&srvname, &fdwname, &options); err != nil {
			return nil, err
		}
		db.AddFinding(state.Finding{
			Type:     state.TypePGLinkedServerChain,
			Severity: "high",
			Module:   FDWLinkedServers{}.Name(),
			Details: map[string]string{
				"chain":  fmt.Sprintf("%s → %s (%s via %s)", root, srvname, options, fdwname),
				"target": srvname,
			},
		})
	}
	return nil, rows.Err()
}

// DblinkTrustBypass flags the specific scenario the spec calls out:
// "reconnecting to 127.0.0.1 as postgres when pg_hba.conf trusts local
// connections." It only fires when both preconditions already hold —
// a confirmed local trust line (PgHBATrust) and the dblink extension
// installed — rather than attempting dblink_connect() itself, which
// would mean actually opening a second session under whatever role the
// trust line grants: a real escalation action, not a flag.
//
// Ordering dependency: must run after PgHBATrust.
type DblinkTrustBypass struct{}

func (DblinkTrustBypass) Name() string { return "postgres.dblink_trust_bypass" }

func (DblinkTrustBypass) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	if !db.HasFinding(state.TypePGHBATrustAuth) {
		return nil, nil
	}
	installed, err := queryExtensionInstalled(rc, "dblink")
	if err != nil || !installed {
		return nil, nil
	}
	return &state.Finding{
		Type:     state.TypePGDblinkTrustBypass,
		Severity: "critical",
		Module:   DblinkTrustBypass{}.Name(),
		Details:  map[string]string{"role": "postgres (or whichever role the trust line matches)"},
	}, nil
}

func queryExtensionInstalled(rc *module.RunContext, name string) (bool, error) {
	var count int
	err := rc.Conn.QueryRowScan(rc.Ctx, []any{&count}, "SELECT COUNT(*) FROM pg_extension WHERE extname = $1", name)
	return count > 0, err
}

// CreateRoleEscalation flags CREATEROLE — "flagged for role-granting
// escalation on server versions where a non-superuser CREATEROLE can
// grant membership it shouldn't." The version-dependent nuance (fixed
// in PostgreSQL 16's role-grant permission model) is left for the
// operator to confirm against the fingerprinted version() string
// rather than hard-coded here, since the exact affected version range
// is a moving target this check shouldn't silently get out of date on.
type CreateRoleEscalation struct{}

func (CreateRoleEscalation) Name() string { return "postgres.createrole_escalation" }

func (CreateRoleEscalation) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	snap := db.Snapshot()
	if !hasGrant(snap.Fingerprint.Grants, "CREATEROLE") {
		return nil, nil
	}
	return &state.Finding{
		Type:     state.TypePGCreateRoleEscalation,
		Severity: "medium",
		Module:   CreateRoleEscalation{}.Name(),
		Details:  map[string]string{"user": snap.User},
	}, nil
}
