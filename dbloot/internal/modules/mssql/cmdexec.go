package mssql

import (
	"fmt"
	"strings"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// XPCmdshell checks xp_cmdshell status via sp_configure. Scoped to
// sysadmin logins per the spec (a non-sysadmin login essentially never
// has EXECUTE on xp_cmdshell, so there's nothing this check would find
// for one). If sysadmin but disabled, it is flagged "enable-able" and
// left untouched unless --confirm-exploit (or
// --confirm-exploit=xp_cmdshell) authorizes actually flipping it.
type XPCmdshell struct{}

func (XPCmdshell) Name() string { return "mssql.xp_cmdshell" }

const actionXPCmdshell = "xp_cmdshell"

func (XPCmdshell) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	if !isSysadmin(db) {
		return nil, nil
	}

	enabled, err := configValueInUse(rc, "xp_cmdshell")
	if err != nil {
		return nil, err
	}

	login := db.Snapshot().Fingerprint.CurrentUser

	if enabled == 0 {
		executed, actErr := rc.Gate.Act(actionXPCmdshell, func() error { return enableXPCmdshell(rc) })
		if actErr != nil {
			return nil, fmt.Errorf("enabling xp_cmdshell: %w", actErr)
		}
		if !executed {
			return &state.Finding{
				Type:     state.TypeMSSQLXPCmdshellEnableable,
				Severity: "high",
				Module:   XPCmdshell{}.Name(),
				Details:  map[string]string{"login": login},
			}, nil
		}
		enabled = 1 // enableXPCmdshell succeeded with no error
	}

	details := map[string]string{"login": login}
	executed := false
	if enabled == 1 && rc.Gate.Allowed(actionXPCmdshell) {
		if out, runErr := runXPCmdshell(rc, "whoami"); runErr != nil {
			rc.Log.Warnf("mssql.xp_cmdshell: confirmation command failed: %v", runErr)
		} else {
			details["command_output"] = out
			executed = true
		}
	}

	return &state.Finding{
		Type:     state.TypeMSSQLXPCmdshellEnabled,
		Severity: "critical",
		Module:   XPCmdshell{}.Name(),
		Executed: executed,
		Details:  details,
	}, nil
}

func configValueInUse(rc *module.RunContext, name string) (int, error) {
	var v int
	err := rc.Conn.QueryRowScan(rc.Ctx, []any{&v},
		"SELECT CAST(value_in_use AS INT) FROM sys.configurations WHERE name = ?", name)
	return v, err
}

func enableXPCmdshell(rc *module.RunContext) error {
	stmts := []string{
		"EXEC sp_configure 'show advanced options', 1",
		"RECONFIGURE",
		"EXEC sp_configure 'xp_cmdshell', 1",
		"RECONFIGURE",
	}
	for _, s := range stmts {
		if _, err := rc.Conn.Exec(rc.Ctx, s); err != nil {
			return fmt.Errorf("%s: %w", s, err)
		}
	}
	return nil
}

func runXPCmdshell(rc *module.RunContext, cmd string) (string, error) {
	rows, cancel, err := rc.Conn.Query(rc.Ctx, "EXEC master..xp_cmdshell ?", cmd)
	if err != nil {
		return "", err
	}
	defer cancel()
	defer rows.Close()

	var lines []string
	for rows.Next() {
		var line *string
		if err := rows.Scan(&line); err != nil {
			return "", err
		}
		if line != nil {
			lines = append(lines, *line)
		}
	}
	return strings.Join(lines, "\n"), rows.Err()
}

// ExternalScript checks sp_execute_external_script (Advanced Analytics
// Extensions) — "a separate RCE path via R/Python, easy to miss if a
// tool only checks xp_cmdshell." Flags availability; if authorized via
// --confirm-exploit=sp_execute_external_script, runs one harmless
// Python one-liner to confirm the path actually works end to end rather
// than just reporting a config flag is set.
type ExternalScript struct{}

func (ExternalScript) Name() string { return "mssql.sp_execute_external_script" }

const actionExternalScript = "sp_execute_external_script"

func (ExternalScript) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	enabled, err := configValueInUse(rc, "external scripts enabled")
	if err != nil {
		// Pre-2016 instances, or ones without R/Python Services
		// installed, don't have this config key at all — that's "not
		// available here," not a check failure.
		rc.Log.Infof("mssql.sp_execute_external_script: config key not present (feature likely not installed): %v", err)
		return nil, nil
	}
	if enabled == 0 {
		return nil, nil
	}

	login := db.Snapshot().Fingerprint.CurrentUser
	details := map[string]string{"login": login}
	executed, actErr := rc.Gate.Act(actionExternalScript, func() error {
		out, runErr := runExternalScript(rc)
		if runErr == nil {
			details["script_output"] = out
		}
		return runErr
	})
	if actErr != nil {
		rc.Log.Warnf("mssql.sp_execute_external_script: confirmation run failed: %v", actErr)
	}

	return &state.Finding{
		Type:     state.TypeMSSQLExternalScript,
		Severity: "high",
		Module:   ExternalScript{}.Name(),
		Executed: executed && actErr == nil,
		Details:  details,
	}, nil
}

func runExternalScript(rc *module.RunContext) (string, error) {
	rows, cancel, err := rc.Conn.Query(rc.Ctx,
		`EXEC sp_execute_external_script @language = N'Python', @script = N'OutputDataSet = InputDataSet', @input_data_1 = N'SELECT 1 AS confirmed'`)
	if err != nil {
		return "", err
	}
	defer cancel()
	defer rows.Close()
	var confirmed int
	for rows.Next() {
		if err := rows.Scan(&confirmed); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("confirmed=%d", confirmed), rows.Err()
}
