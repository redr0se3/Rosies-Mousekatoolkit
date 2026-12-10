// Package module defines the one interface every check implements. Per
// spec: "both engine modules and the shared loot/backup-discovery
// package implement Check(ctx, *DBState) (Finding, error), same pattern
// as the web recon tool's module interface — adding a new check later
// means writing one function, not touching orchestration."
package module

import (
	"context"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/config"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/credstore"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/dbconn"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/safety"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// Logger is a tiny seam so modules don't print directly; cmd/dbloot
// wires up the real implementation.
type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}

// RunContext bundles everything a check needs besides the DBState
// itself: the live connection (every query already runs under the
// configured timeout — see internal/dbconn), the exploit gate every
// state-changing check must go through, the shared credential store,
// run configuration, and a logger.
type RunContext struct {
	Ctx    context.Context
	Conn   *dbconn.Conn
	Gate   *safety.ExploitGate
	Creds  *credstore.Store
	Config *config.RunConfig
	File   *config.FileConfig // loot keywords, timeouts' source, harvest/backup/web-root paths
	Timing config.TimingConfig
	Log    Logger
}

// Module is the one interface every check implements.
type Module interface {
	// Name identifies the check in DBState.ModuleStatus and in a
	// Finding's Module field.
	Name() string

	// Check runs one check against the target database.
	//
	// A nil *state.Finding with a nil error means the check ran
	// cleanly and found nothing to report (e.g. FILE privilege is
	// absent) — that is success, not "no result yet."
	//
	// A non-nil error means the check itself failed to run (the
	// connection dropped, a probe query was denied for a reason other
	// than "the privilege isn't there," a context deadline was
	// exceeded) — the orchestrator logs this against the check, not
	// against the target database's security posture.
	//
	// Some checks produce more than one related finding in one pass
	// (e.g. the loot sweep, which reports once per matching table); for
	// those, Check records every finding directly on db via
	// db.AddFinding and returns (nil, nil) for the "I already recorded
	// what there was to record" case.
	Check(rc *RunContext, db *state.DBState) (*state.Finding, error)
}
