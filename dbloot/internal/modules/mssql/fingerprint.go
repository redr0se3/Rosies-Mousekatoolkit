// Package mssql implements the MSSQL engine module.
package mssql

import (
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// Fingerprint gathers version, current login, and sysadmin membership.
// PrivilegeLevel drives every later check's gating decision (xp_cmdshell
// is only meaningful to check once we know whether the login is
// sysadmin), so this must run first — see orchestrator.go's ordering
// comment.
type Fingerprint struct{}

func (Fingerprint) Name() string { return "mssql.fingerprint" }

func (Fingerprint) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	var version, login string
	var isSysadmin int

	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&version}, "SELECT @@VERSION"); err != nil {
		return nil, err
	}
	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&login}, "SELECT SYSTEM_USER"); err != nil {
		return nil, err
	}
	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&isSysadmin}, "SELECT ISNULL(IS_SRVROLEMEMBER('sysadmin'), 0)"); err != nil {
		return nil, err
	}

	level := "normal"
	if isSysadmin == 1 {
		level = "sysadmin"
	}
	db.SetFingerprint(state.Fingerprint{Version: version, CurrentUser: login})
	db.SetPrivilegeLevel(level)
	rc.Log.Infof("mssql.fingerprint: login=%s privilege=%s", login, level)
	return nil, nil
}

// isSysadmin is the small helper every gated/scoped MSSQL check below
// uses to decide whether it applies at all.
func isSysadmin(db *state.DBState) bool {
	return db.Snapshot().PrivilegeLevel == "sysadmin"
}
