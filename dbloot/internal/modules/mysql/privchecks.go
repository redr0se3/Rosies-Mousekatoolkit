package mysql

import (
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/modules/shared"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// hasUserPrivilege checks information_schema.USER_PRIVILEGES rather
// than mysql.user — the information_schema view always reflects the
// *connected* account's own privileges regardless of whether that
// account can read the mysql system database, so this check works even
// against a low-privilege login that SUPER/mysql-db-reachable (below)
// will correctly report as unavailable.
func hasUserPrivilege(rc *module.RunContext, privilege string) (bool, error) {
	var count int
	err := rc.Conn.QueryRowScan(rc.Ctx, []any{&count},
		"SELECT COUNT(*) FROM information_schema.USER_PRIVILEGES WHERE PRIVILEGE_TYPE = ?", privilege)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// FilePrivilege checks the FILE privilege, which "controls LOAD_FILE()
// / INTO OUTFILE" per the spec.
type FilePrivilege struct{}

func (FilePrivilege) Name() string { return "mysql.file_privilege" }

func (FilePrivilege) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	ok, err := hasUserPrivilege(rc, "FILE")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	return &state.Finding{
		Type:     state.TypeMySQLFilePrivilege,
		Severity: "medium",
		Module:   FilePrivilege{}.Name(),
		Details:  map[string]string{"user": db.Snapshot().User},
	}, nil
}

// SecureFilePriv checks secure_file_priv explicitly — "since FILE
// privilege alone doesn't mean file read/write will actually work": an
// empty value means unrestricted, a path restricts LOAD_FILE/INTO
// OUTFILE to that directory, and "NULL" disables file I/O entirely
// regardless of FILE privilege.
type SecureFilePriv struct{}

func (SecureFilePriv) Name() string { return "mysql.secure_file_priv" }

func (SecureFilePriv) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	var value *string
	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&value}, "SELECT @@secure_file_priv"); err != nil {
		return nil, err
	}

	var display, effect string
	switch {
	case value == nil:
		display, effect = "NULL", "disables"
	case *value == "":
		display, effect = "(empty — unrestricted)", "does not restrict"
	default:
		display, effect = *value, "restricts"
		// A concrete directory is exactly the write path the
		// DB-writes-webshell cross-check needs — only meaningful if
		// FILE privilege also lets a write actually land there.
		if db.HasFinding(state.TypeMySQLFilePrivilege) {
			shared.CheckWebshellPath(rc, db, *value)
		}
	}

	return &state.Finding{
		Type:     state.TypeMySQLSecureFilePriv,
		Severity: severityForSecureFilePriv(value),
		Module:   SecureFilePriv{}.Name(),
		Details:  map[string]string{"value": display, "effect": effect},
	}, nil
}

func severityForSecureFilePriv(value *string) string {
	if value != nil && *value == "" {
		return "high" // unrestricted + FILE privilege is the whole path
	}
	return "info"
}

// SuperPrivilege checks SUPER and whether the mysql system database is
// reachable — queried separately because SUPER alone doesn't guarantee
// mysql.user is readable under every grant configuration.
type SuperPrivilege struct{}

func (SuperPrivilege) Name() string { return "mysql.super_privilege" }

func (SuperPrivilege) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	hasSuper, err := hasUserPrivilege(rc, "SUPER")
	if err != nil {
		return nil, err
	}

	var mysqlDBReachable bool
	var dummy int
	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&dummy}, "SELECT 1 FROM mysql.user LIMIT 1"); err == nil {
		mysqlDBReachable = true
	}

	if !hasSuper && !mysqlDBReachable {
		return nil, nil
	}

	user := db.Snapshot().User
	var summary string
	switch {
	case hasSuper && mysqlDBReachable:
		summary = "The " + user + " account holds the SUPER privilege, with the mysql system database reachable."
	case hasSuper:
		summary = "The " + user + " account holds the SUPER privilege; the mysql system database was not reachable to confirm further."
	default:
		summary = "The " + user + " account does not hold SUPER, but the mysql system database is directly readable."
	}

	return &state.Finding{
		Type:     state.TypeMySQLSuperPrivilege,
		Severity: "medium",
		Module:   SuperPrivilege{}.Name(),
		Summary:  summary,
		Details: map[string]string{
			"user":               user,
			"super_privilege":    boolWord(hasSuper),
			"mysql_db_reachable": boolWord(mysqlDBReachable),
		},
	}, nil
}

func boolWord(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
