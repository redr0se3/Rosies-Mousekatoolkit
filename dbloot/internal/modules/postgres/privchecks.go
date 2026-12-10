package postgres

import (
	"strings"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// Superuser flags superuser status — "the master key: a superuser has
// file read/write and OS-command paths with no further setup."
type Superuser struct{}

func (Superuser) Name() string { return "postgres.superuser" }

func (Superuser) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	snap := db.Snapshot()
	if snap.PrivilegeLevel != "superuser" {
		return nil, nil
	}
	return &state.Finding{
		Type:     state.TypePGSuperuser,
		Severity: "critical",
		Module:   Superuser{}.Name(),
		Details:  map[string]string{"user": snap.User},
	}, nil
}

// defaultRoleCapabilities names what each PostgreSQL 11+ default role
// actually grants, so the finding's rendered sentence says something
// concrete instead of just the role name.
var defaultRoleCapabilities = map[string]string{
	"pg_execute_server_program": "COPY ... FROM/TO PROGRAM (arbitrary OS command execution)",
	"pg_read_server_files":      "COPY ... FROM '<file>' / lo_import (arbitrary server-side file read)",
	"pg_write_server_files":     "COPY ... TO '<file>' / lo_export (arbitrary server-side file write)",
}

// DefaultRoles checks membership in the PostgreSQL 11+ default roles
// "checked even when the login is not superuser" — per the spec,
// "the single most-missed Postgres privesc surface."
type DefaultRoles struct{}

func (DefaultRoles) Name() string { return "postgres.default_roles" }

func (DefaultRoles) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	snap := db.Snapshot()
	if snap.PrivilegeLevel == "superuser" {
		return nil, nil // superuser already implies every capability these grant individually
	}
	for _, role := range defaultRolesOfInterest {
		if !hasGrant(snap.Fingerprint.Grants, role) {
			continue
		}
		db.AddFinding(state.Finding{
			Type:     state.TypePGDefaultRolePrivilege,
			Severity: "high",
			Module:   DefaultRoles{}.Name(),
			Details: map[string]string{
				"user":       snap.User,
				"role":       role,
				"capability": defaultRoleCapabilities[role],
			},
		})
	}
	return nil, nil
}

// PgHBATrust reads pg_hba.conf (when privilege allows — superuser, or
// pg_read_server_files) and checks for a "trust" line covering
// localhost: "a reconnect as any role, no password needed."
type PgHBATrust struct{}

func (PgHBATrust) Name() string { return "postgres.pg_hba_trust" }

func (PgHBATrust) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	snap := db.Snapshot()
	if snap.PrivilegeLevel != "superuser" && !hasGrant(snap.Fingerprint.Grants, "pg_read_server_files") {
		rc.Log.Infof("postgres.pg_hba_trust: insufficient privilege to read server files, skipping")
		return nil, nil
	}

	var hbaPath string
	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&hbaPath}, "SHOW hba_file"); err != nil {
		rc.Log.Infof("postgres.pg_hba_trust: SHOW hba_file not permitted: %v", err)
		return nil, nil
	}

	var content string
	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&content}, "SELECT pg_read_file($1)", hbaPath); err != nil {
		rc.Log.Infof("postgres.pg_hba_trust: could not read %s: %v", hbaPath, err)
		return nil, nil
	}

	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 || fields[len(fields)-1] != "trust" {
			continue
		}
		isLocal := strings.HasPrefix(trimmed, "local") || strings.Contains(trimmed, "127.0.0.1") || strings.Contains(trimmed, "::1")
		if !isLocal {
			continue // a trust line scoped to some other address range isn't the local-reconnect bypass this check is about
		}
		db.AddFinding(state.Finding{
			Type:     state.TypePGHBATrustAuth,
			Severity: "critical",
			Module:   PgHBATrust{}.Name(),
			Details:  map[string]string{"path": hbaPath, "address": "local/127.0.0.1"},
		})
		return nil, nil // one confirmed trust line is enough to report; no need to flag every matching row
	}
	return nil, nil
}
