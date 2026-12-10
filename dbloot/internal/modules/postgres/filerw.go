package postgres

import (
	"strings"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// FileRWPrecondition checks the privilege combination the spec names
// for "COPY ... FROM/TO '<file>' and large-object lo_import/lo_export
// capability (superuser, or the pg_read_server_files /
// pg_write_server_files roles)."
type FileRWPrecondition struct{}

func (FileRWPrecondition) Name() string { return "postgres.file_rw_precondition" }

func (FileRWPrecondition) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	snap := db.Snapshot()
	var basis []string
	if snap.PrivilegeLevel == "superuser" {
		basis = append(basis, "superuser")
	}
	if hasGrant(snap.Fingerprint.Grants, "pg_read_server_files") {
		basis = append(basis, "pg_read_server_files")
	}
	if hasGrant(snap.Fingerprint.Grants, "pg_write_server_files") {
		basis = append(basis, "pg_write_server_files")
	}
	if len(basis) == 0 {
		return nil, nil
	}
	return &state.Finding{
		Type:     state.TypePGFileRWPrecondition,
		Severity: "high",
		Module:   FileRWPrecondition{}.Name(),
		Details:  map[string]string{"user": snap.User, "basis": strings.Join(basis, ", ")},
	}, nil
}

// UDFSharedLibPrecondition flags — never builds — the shared-library
// UDF path: "the same shape as the MySQL UDF precondition check." Like
// its MySQL counterpart, this is privilege-based (file-write capability
// already confirmed, plus reading the configured library search path)
// rather than an actual write test — writing a probe .so into the
// library directory to confirm OS-level writability is itself the
// action the spec says this check must never perform.
//
// Ordering dependency: must run after FileRWPrecondition, whose
// finding it reads rather than re-deriving — see orchestrator.go.
type UDFSharedLibPrecondition struct{}

func (UDFSharedLibPrecondition) Name() string { return "postgres.udf_shared_lib_precondition" }

func (UDFSharedLibPrecondition) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	if !db.HasFinding(state.TypePGFileRWPrecondition) {
		return nil, nil
	}

	var libDir string
	if err := rc.Conn.QueryRowScan(rc.Ctx, []any{&libDir}, "SHOW dynamic_library_path"); err != nil {
		return nil, err
	}

	return &state.Finding{
		Type:     state.TypePGUDFSharedLibPrecondition,
		Severity: "high",
		Module:   UDFSharedLibPrecondition{}.Name(),
		Details:  map[string]string{"lib_dir": libDir},
	}, nil
}
