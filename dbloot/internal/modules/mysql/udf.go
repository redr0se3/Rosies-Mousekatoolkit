package mysql

import (
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// UDFPrecondition flags — never exploits — the User-Defined Function
// command-exec path: it exists when FILE privilege is present AND the
// plugin directory is writable. This check is privilege-based only
// (FILE privilege already recorded by FilePrivilege, plus reading
// @@plugin_dir's configured value) rather than an actual filesystem
// write test — determining true OS-level writability of plugin_dir
// would itself require writing a probe file there, which is exactly
// the action the spec says this check must never perform. The operator
// decides whether to go further; this check's job ends at "available."
//
// A real precondition SecureFilePriv already checked and this one must
// not skip: secure_file_priv set to NULL disables LOAD_FILE/INTO
// OUTFILE entirely, FILE privilege or not — the exact scenario
// SecureFilePriv's own doc comment calls out ("FILE privilege alone
// doesn't mean file read/write will actually work"). Flagging the UDF
// path as available while secure_file_priv is NULL would be a false
// positive: there is no SQL-level file write at all to drop a UDF
// shared library with, regardless of plugin_dir's OS permissions.
//
// Ordering dependency: must run after FilePrivilege, since it reads
// that check's finding rather than re-querying the privilege itself —
// see orchestrator.go's module list comment.
type UDFPrecondition struct{}

func (UDFPrecondition) Name() string { return "mysql.udf_precondition" }

func (UDFPrecondition) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	if !db.HasFinding(state.TypeMySQLFilePrivilege) {
		return nil, nil
	}

	var secureFilePriv *string
	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&secureFilePriv}, "SELECT @@secure_file_priv"); err != nil {
		return nil, err
	}
	if secureFilePriv == nil {
		rc.Log.Infof("mysql.udf_precondition: secure_file_priv is NULL — file write is disabled entirely, FILE privilege notwithstanding; UDF path is not actually available")
		return nil, nil
	}

	var pluginDir string
	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&pluginDir}, "SELECT @@plugin_dir"); err != nil {
		return nil, err
	}

	// A non-empty secure_file_priv restricts writes to that one
	// directory; the UDF path is only genuinely available if plugin_dir
	// falls inside it (or secure_file_priv is the empty string, i.e.
	// unrestricted).
	if *secureFilePriv != "" && !withinDir(pluginDir, *secureFilePriv) {
		rc.Log.Infof("mysql.udf_precondition: secure_file_priv (%s) does not cover plugin_dir (%s); UDF path is not actually available via SQL file write", *secureFilePriv, pluginDir)
		return nil, nil
	}

	return &state.Finding{
		Type:     state.TypeMySQLUDFPrecondition,
		Severity: "high",
		Module:   UDFPrecondition{}.Name(),
		Details:  map[string]string{"plugin_dir": pluginDir, "secure_file_priv": *secureFilePriv},
	}, nil
}

func withinDir(path, dir string) bool {
	cleanPath, cleanDir := cleanTrailingSlash(path), cleanTrailingSlash(dir)
	return cleanPath == cleanDir || len(cleanPath) > len(cleanDir) && cleanPath[:len(cleanDir)+1] == cleanDir+"/"
}

func cleanTrailingSlash(s string) string {
	for len(s) > 1 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
