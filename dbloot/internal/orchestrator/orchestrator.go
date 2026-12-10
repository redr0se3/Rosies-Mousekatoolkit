// Package orchestrator implements the pipeline described in the spec's
// Architecture section: Phase 0 runs before any main database
// connection is attempted; whichever credential that phase (or the
// operator's own flags) produces is then used to open one real
// connection; and every check — engine-specific or shared — runs
// through the same module.Module interface against the one DBState
// that connection belongs to.
package orchestrator

import (
	"context"
	"fmt"
	"os"
	"time"

	"golang.org/x/term"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/config"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/credstore"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/dbconn"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/modules/mysql"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/modules/postgres"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/modules/recon"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/modules/mssql"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/modules/shared"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/output"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/safety"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

type Orchestrator struct {
	cfg  *config.RunConfig
	file *config.FileConfig
	log  module.Logger

	gate  *safety.ExploitGate
	creds *credstore.Store
}

func New(cfg *config.RunConfig, file *config.FileConfig, log module.Logger) *Orchestrator {
	return &Orchestrator{
		cfg:   cfg,
		file:  file,
		log:   log,
		gate:  safety.NewExploitGate(cfg.Confirm, log),
		creds: credstore.NewStore(),
	}
}

// Run executes the full pipeline: Phase 0, credential resolution, the
// main connection, every engine-specific and shared check, and returns
// the findings document.
func (o *Orchestrator) Run(ctx context.Context) (*output.Results, error) {
	db := state.New(string(o.cfg.Engine), o.cfg.Host, o.cfg.Port, o.cfg.User)

	// Phase 0 runs with no live Conn — ConfigHarvest and
	// BackupDiscovery are filesystem-only, and DefaultCredsSpray makes
	// its own disposable probe connections (dbconn.TryConnect) rather
	// than using rc.Conn, precisely so the *main* connection below is
	// only ever opened once with real, resolved credentials.
	phase0RC := &module.RunContext{
		Ctx:    ctx,
		Conn:   nil,
		Gate:   o.gate,
		Creds:  o.creds,
		Config: o.cfg,
		File:   o.file,
		Timing: o.cfg.Timing,
		Log:    o.log,
	}
	phase0Modules := []module.Module{
		recon.ConfigHarvest{},
		recon.DefaultCredsSpray{},
		shared.BackupDiscovery{},
	}
	for _, m := range phase0Modules {
		o.runModule(phase0RC, m, db)
	}

	if err := o.resolveCredentials(db); err != nil {
		return nil, err
	}

	conn, err := dbconn.Open(o.cfg)
	if err != nil {
		return nil, fmt.Errorf("connecting to %s %s:%d: %w", o.cfg.Engine, o.cfg.Host, o.cfg.Port, err)
	}
	defer conn.Close()

	rc := &module.RunContext{
		Ctx:    ctx,
		Conn:   conn,
		Gate:   o.gate,
		Creds:  o.creds,
		Config: o.cfg,
		File:   o.file,
		Timing: o.cfg.Timing,
		Log:    o.log,
	}

	for _, m := range o.engineModules() {
		o.runModule(rc, m, db)
	}

	// Password reuse runs last — it needs whatever Phase 0 and the
	// hash-dump checks fed into the shared credential store, so it has
	// to be the final module, not merely "run in some order."
	o.runModule(rc, shared.PasswordReuseCheck{}, db)

	return &output.Results{
		Engine:     string(o.cfg.Engine),
		ConfirmAll: o.cfg.Confirm.All,
		Targets:    []*state.DBState{db},
	}, nil
}

// engineModules returns the ordered check list for the configured
// engine. Order encodes real dependencies (documented on each module
// that has one) — e.g. MySQL's UDFPrecondition reads FilePrivilege's
// finding, so FilePrivilege must run first — the same "registering a
// module means adding one line in the list it belongs to" extensibility
// point recontool's orchestrator uses.
func (o *Orchestrator) engineModules() []module.Module {
	switch o.cfg.Engine {
	case config.EngineMySQL:
		return []module.Module{
			mysql.Fingerprint{},
			mysql.FilePrivilege{},
			mysql.SecureFilePriv{},
			mysql.SuperPrivilege{},
			mysql.UDFPrecondition{}, // after FilePrivilege
			mysql.LootSweep{},
			mysql.HashDump{},
		}
	case config.EngineMSSQL:
		return []module.Module{
			mssql.Fingerprint{}, // sets PrivilegeLevel every later check reads
			mssql.XPCmdshell{},
			mssql.ExternalScript{},
			mssql.UNCCoercion{}, // after XPCmdshell
			mssql.AgentJobCheck{},
			mssql.LinkedServers{},
			mssql.ImpersonationChains{},
			mssql.TrustworthyChain{},
			mssql.ADCrossover{},
		}
	case config.EnginePostgres:
		return []module.Module{
			postgres.Fingerprint{}, // sets PrivilegeLevel + Grants every later check reads
			postgres.Superuser{},
			postgres.DefaultRoles{},
			postgres.PgHBATrust{},
			postgres.DblinkTrustBypass{}, // after PgHBATrust
			postgres.CopyFromProgram{},
			postgres.UntrustedLanguages{},
			postgres.FileRWPrecondition{},
			postgres.UDFSharedLibPrecondition{}, // after FileRWPrecondition
			postgres.FDWLinkedServers{},
			postgres.CreateRoleEscalation{},
			postgres.LootSweep{},
			postgres.HashDump{},
		}
	default:
		return nil
	}
}

// runModule is the one place that calls m.Check — mirrors
// recontool.Orchestrator.runModuleSync: records elapsed time and
// module status, merges a returned Finding, and treats an error as a
// soft failure (logged against the module, not fatal to the run) so
// one check choking on an unexpected grant configuration doesn't take
// down every check after it.
func (o *Orchestrator) runModule(rc *module.RunContext, m module.Module, db *state.DBState) {
	start := time.Now()
	finding, err := m.Check(rc, db)
	elapsed := time.Since(start).Round(time.Millisecond)

	if err != nil {
		o.log.Warnf("%s failed after %s: %v", m.Name(), elapsed, err)
		db.SetModuleStatus(m.Name(), "error:"+err.Error())
		return
	}
	if finding != nil {
		db.AddFinding(*finding)
	}
	db.SetModuleStatus(m.Name(), "ok")
	o.log.Infof("%s completed in %s", m.Name(), elapsed)
}

// resolveCredentials decides which credential opens the main
// connection, in the spec's implied priority order: an explicit --pass
// flag wins outright (the operator said so); otherwise a Phase 0
// default-credential hit (already set on db) is used as-is; otherwise
// a harvested credential from Phase 0 config scraping; otherwise an
// interactive prompt — "--pass omitted — prompts interactively, or
// reads from the shared credential store if Phase 0 already harvested
// one," per the spec's CLI section (read in that order: the store
// first, since a successful spray already fully resolved this and a
// prompt would be redundant).
func (o *Orchestrator) resolveCredentials(db *state.DBState) error {
	if db.Snapshot().CredentialSource == state.CredentialDefaultSpray {
		// DefaultCredsSpray called db.SetCredential directly, but it
		// probed with a throwaway *copy* of cfg (dbconn.TryConnect) so
		// the real connection still needs the winning pair copied onto
		// cfg itself.
		o.cfg.User, o.cfg.Pass = db.Credentials()
		return nil
	}
	if o.cfg.Pass != "" {
		db.SetCredential(o.cfg.User, o.cfg.Pass, state.CredentialFlag)
		return nil
	}

	for _, c := range o.creds.All() {
		if c.Engine == string(o.cfg.Engine) && c.Password != "" {
			o.log.Infof("using harvested credential for %s (user=%s, source=%s)", c.Engine, c.Username, c.Source)
			o.cfg.User, o.cfg.Pass = c.Username, c.Password
			db.SetCredential(c.Username, c.Password, state.CredentialPhase0Harvest)
			return nil
		}
	}

	pass, err := promptPassword(o.cfg.User, o.cfg.Host)
	if err != nil {
		return fmt.Errorf("reading password: %w", err)
	}
	o.cfg.Pass = pass
	db.SetCredential(o.cfg.User, pass, state.CredentialPrompt)
	return nil
}

func promptPassword(user, host string) (string, error) {
	fmt.Fprintf(os.Stderr, "Password for %s@%s: ", user, host)
	pass, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	return string(pass), nil
}
