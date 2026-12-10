package shared

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// backupExtensions are the file types the spec calls out — ".bak" for
// MSSQL (commonly backed up to SMB shares), ".sql" dumps, and raw
// MySQL/MSSQL data files.
var backupExtensions = map[string]bool{
	".bak": true,
	".sql": true,
	".mdf": true,
	".ldf": true,
}

// BackupDiscovery enumerates accessible shares/directories for backup
// files. It needs no live DB connection at all — per the spec, "these
// are flagged as high-value even with zero live DB access" — so it
// reads its search roots from the --config file's backup_search_paths
// rather than from rc.Conn, and simply records nothing if none are
// configured (an unconfigured, not a failed, check).
type BackupDiscovery struct{}

func (BackupDiscovery) Name() string { return "shared.backup_discovery" }

func (BackupDiscovery) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	if rc.File == nil || len(rc.File.BackupSearchPaths) == 0 {
		rc.Log.Infof("backup discovery: no backup_search_paths configured, skipping")
		return nil, nil
	}

	for _, root := range rc.File.BackupSearchPaths {
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				// A single unreadable subdirectory (permission denied on
				// a share) shouldn't abort the whole walk — log and skip
				// it, but keep walking the rest of the tree.
				rc.Log.Warnf("backup discovery: skipping %s: %v", path, err)
				return nil
			}
			if d.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(path))
			if !backupExtensions[ext] {
				return nil
			}

			info, statErr := d.Info()
			var size int64
			if statErr == nil {
				size = info.Size()
			}

			db.AddFinding(state.Finding{
				Type:     state.TypeBackupFileExposure,
				Severity: "high",
				Module:   BackupDiscovery{}.Name(),
				Details: map[string]string{
					"filename":    filepath.Base(path),
					"share":       root,
					"full_path":   path,
					"size_bytes":  fmt.Sprintf("%d", size),
					"table_count": "unknown (not parsed)",
				},
			})
			return nil
		})
		if err != nil {
			rc.Log.Warnf("backup discovery: walking %s: %v", root, err)
		}
	}

	return nil, nil
}
