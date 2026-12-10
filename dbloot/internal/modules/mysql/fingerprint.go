// Package mysql implements the MySQL/MariaDB engine module: the spec's
// Fingerprint, privilege/config checks, UDF precondition check, and
// loot sweep, each its own Module per the "adding a check later means
// writing one function" extensibility point.
package mysql

import (
	"fmt"
	"regexp"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// identifiedByPassword strips MariaDB's (and pre-8.0 MySQL's) habit of
// embedding the account's password hash directly in SHOW GRANTS output
// — "IDENTIFIED BY PASSWORD '<hash>'". That hash is already captured
// properly, structured, and queued for cracking by HashDump; leaving
// it duplicated verbatim inside a free-text Grants string is a second,
// easy-to-miss place the same sensitive material sits in findings.json
// for no benefit, so it's scrubbed here before the grant line is ever
// stored.
var identifiedByPassword = regexp.MustCompile(`(?i)\s*IDENTIFIED BY PASSWORD '[^']*'`)

// Fingerprint gathers version(), CURRENT_USER(), and SHOW GRANTS FOR
// CURRENT_USER() — routine identification info, not itself a Finding,
// but what later checks (and the report header) read first.
type Fingerprint struct{}

func (Fingerprint) Name() string { return "mysql.fingerprint" }

func (Fingerprint) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	var version, currentUser string
	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&version}, "SELECT VERSION()"); err != nil {
		return nil, fmt.Errorf("SELECT VERSION(): %w", err)
	}
	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&currentUser}, "SELECT CURRENT_USER()"); err != nil {
		return nil, fmt.Errorf("SELECT CURRENT_USER(): %w", err)
	}

	grants, err := queryGrants(rc, currentUser)
	if err != nil {
		// A grants query can legitimately fail under a restricted
		// account; log and continue with whatever we already have
		// rather than failing the whole fingerprint over it.
		rc.Log.Warnf("mysql.fingerprint: SHOW GRANTS FOR CURRENT_USER() failed: %v", err)
	}

	db.SetFingerprint(state.Fingerprint{
		Version:     version,
		CurrentUser: currentUser,
		Grants:      grants,
	})
	rc.Log.Infof("mysql.fingerprint: version=%s current_user=%s", version, currentUser)
	return nil, nil
}

func queryGrants(rc *module.RunContext, currentUser string) ([]string, error) {
	rows, cancel, err := rc.Conn.Query(rc.Ctx, "SHOW GRANTS FOR CURRENT_USER()")
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer rows.Close()

	var grants []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return grants, err
		}
		grants = append(grants, identifiedByPassword.ReplaceAllString(g, ""))
	}
	return grants, rows.Err()
}
