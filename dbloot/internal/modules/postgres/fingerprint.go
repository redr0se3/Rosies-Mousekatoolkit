// Package postgres implements the PostgreSQL engine module. Queries
// here use lib/pq's $1-style positional placeholders rather than the
// '?' MySQL and MSSQL use — the driver is what decides that syntax,
// not a stylistic choice, and mixing them up is a silent runtime error
// (a literal "?" character) rather than a compile error, which is
// exactly the kind of engine-specific detail the spec's "separate,
// engine-specific modules" design keeps contained to one package.
package postgres

import (
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// defaultRolesOfInterest are the PostgreSQL 11+ built-in roles the spec
// calls "the single most-missed Postgres privesc surface" — each hands
// out one individual superuser capability à la carte.
var defaultRolesOfInterest = []string{
	"pg_execute_server_program",
	"pg_read_server_files",
	"pg_write_server_files",
}

// Fingerprint gathers version(), current_user, and
// current_setting('is_superuser'), plus role attributes from pg_roles
// — rolsuper/rolcreatedb/rolcreaterole and membership in the built-in
// privileged roles above, "checked even when the login is not
// superuser."
type Fingerprint struct{}

func (Fingerprint) Name() string { return "postgres.fingerprint" }

func (Fingerprint) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	var version, currentUser, isSuperuserSetting string
	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&version}, "SELECT version()"); err != nil {
		return nil, err
	}
	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&currentUser}, "SELECT current_user"); err != nil {
		return nil, err
	}
	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&isSuperuserSetting}, "SELECT current_setting('is_superuser')"); err != nil {
		return nil, err
	}

	grants, err := queryRoleGrants(rc, currentUser)
	if err != nil {
		rc.Log.Warnf("postgres.fingerprint: pg_roles/pg_auth_members lookup failed: %v", err)
	}

	level := "normal"
	if isSuperuserSetting == "on" {
		level = "superuser"
	}
	db.SetFingerprint(state.Fingerprint{Version: version, CurrentUser: currentUser, Grants: grants})
	db.SetPrivilegeLevel(level)
	rc.Log.Infof("postgres.fingerprint: user=%s privilege=%s grants=%v", currentUser, level, grants)
	return nil, nil
}

// queryRoleGrants returns the user's own notable attributes
// (rolcreatedb, rolcreaterole — rolsuper is already captured as
// PrivilegeLevel) plus every default/built-in role they're a member
// of, in one slice so the fingerprint's Grants field reads the same
// shape MySQL's SHOW GRANTS and MSSQL's server-role list do.
func queryRoleGrants(rc *module.RunContext, user string) ([]string, error) {
	var grants []string

	var createDB, createRole bool
	err := rc.Conn.QueryRowScan(rc.Ctx, []any{&createDB, &createRole},
		"SELECT rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = $1", user)
	if err != nil {
		return nil, err
	}
	if createDB {
		grants = append(grants, "CREATEDB")
	}
	if createRole {
		grants = append(grants, "CREATEROLE")
	}

	rows, cancel, err := rc.Conn.Query(rc.Ctx, `
		SELECT r.rolname FROM pg_auth_members m
		JOIN pg_roles r ON r.oid = m.roleid
		JOIN pg_roles u ON u.oid = m.member
		WHERE u.rolname = $1`, user)
	if err != nil {
		return grants, err
	}
	defer cancel()
	defer rows.Close()

	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			return grants, err
		}
		grants = append(grants, role)
	}
	return grants, rows.Err()
}

func hasGrant(grants []string, role string) bool {
	for _, g := range grants {
		if g == role {
			return true
		}
	}
	return false
}
