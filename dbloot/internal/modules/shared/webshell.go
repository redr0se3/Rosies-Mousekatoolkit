package shared

import (
	"path/filepath"
	"strings"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// CheckWebshellPath is the spec's "DB-writes-webshell detection": it
// checks a DB file-write capability (MySQL's secure_file_priv
// directory, MSSQL's xp_cmdshell-adjacent write target) against
// whether a web root is reachable from that same filesystem path, and
// records a distinct, high-severity finding when it is — "rather than
// just 'file write: yes' — this combination is what turns into RCE."
//
// This is a plain function rather than its own module.Module: unlike
// BackupDiscovery (which runs independently of any engine), this check
// needs a concrete write path that only the engine-specific module
// knows after it has already run (MySQL's secure_file_priv check,
// MSSQL's xp_cmdshell check). Each of those calls this helper with
// whatever write path it found, instead of the orchestrator trying to
// guess one generically.
func CheckWebshellPath(rc *module.RunContext, db *state.DBState, writePath string) {
	if rc.File == nil || len(rc.File.WebRootPaths) == 0 || writePath == "" {
		return
	}
	cleanWrite := filepath.Clean(writePath)
	for _, webRoot := range rc.File.WebRootPaths {
		cleanRoot := filepath.Clean(webRoot)
		if cleanWrite == cleanRoot || strings.HasPrefix(cleanWrite, cleanRoot+string(filepath.Separator)) {
			db.AddFinding(state.Finding{
				Type:     state.TypeDBWritesWebshell,
				Severity: "critical",
				Module:   "shared.webshell_detection",
				Details: map[string]string{
					"write_path": cleanWrite,
					"web_root":   cleanRoot,
				},
			})
			return
		}
	}
}
