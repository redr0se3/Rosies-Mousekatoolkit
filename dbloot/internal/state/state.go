// Package state defines the shared "target state" object the spec's
// Architecture section revolves around: one struct per DB instance,
// mutated in place by the engine-specific module and the shared
// loot/backup-discovery package alike, instead of each check returning
// a disconnected result only the report generator understands.
package state

import (
	"sync"
	"time"
)

// Finding is one reportable observation. Severity and the rendered
// Summary follow the spec's "Report Generation" table: each finding
// Type has a sentence template, filled from Details, so the report is
// assembled from evidence already captured rather than written from
// scratch after the fact.
type Finding struct {
	Type     string            `json:"type"`     // e.g. "default_credentials", "xp_cmdshell_enabled"
	Severity string            `json:"severity"` // "info", "low", "medium", "high", "critical"
	Summary  string            `json:"summary"`  // rendered from the Type's template
	Details  map[string]string `json:"details,omitempty"`

	// Executed distinguishes "flagged as possible" from "actually run"
	// — the core design principle made visible per finding instead of
	// only in a log line. A finding with Executed: false is never a
	// weaker claim about whether the path *exists*, only about whether
	// dbloot acted on it.
	Executed bool `json:"executed"`

	Module    string    `json:"module"` // which check produced this
	Timestamp time.Time `json:"timestamp"`
}

// CredentialSource records how the active credential for a DBState was
// obtained — itself worth reporting, since "initial access via default
// credentials" is a finding in its own right per Phase 0.
type CredentialSource string

const (
	CredentialFlag           CredentialSource = "provided_flag"
	CredentialPrompt         CredentialSource = "interactive_prompt"
	CredentialPhase0Harvest  CredentialSource = "phase0_config_harvest"
	CredentialDefaultSpray   CredentialSource = "default_credential_spray"
	CredentialCrackedHash    CredentialSource = "cracked_hash"
)

// DBState is the one struct per DB instance, passed by pointer into
// every module — the spec's "Target state" section, naming conventions
// kept close to its own wording (engine, connection info, current
// privilege level, findings list, credential source).
type DBState struct {
	mu sync.Mutex

	Engine string `json:"engine"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	User   string `json:"user"`

	// Pass is intentionally excluded from JSON output (`json:"-"`) —
	// findings.json is written to disk and often pasted into a report;
	// a live credential has no business living in either.
	Pass string `json:"-"`

	// PrivilegeLevel is a short, engine-specific label a human report
	// reader understands at a glance ("sysadmin", "superuser",
	// "normal") — the fine-grained privilege/role detail lives in
	// individual Findings, this is just the headline.
	PrivilegeLevel   string           `json:"privilege_level"`
	CredentialSource CredentialSource `json:"credential_source"`

	// Fingerprint is the routine identification info gathered up front
	// (version, current login, grants/roles) — kept as plain state
	// rather than a Finding, same distinction recontool draws between
	// its TechStack field and an actual Finding: this is context every
	// later check and the report header want to read, not itself
	// something to flag.
	Fingerprint Fingerprint `json:"fingerprint"`

	Findings []Finding `json:"findings"`

	// ModuleStatus records what happened per check: "ok",
	// "error:<msg>", "skipped:<reason>" — same convention as
	// recontool's Target.ModuleStatus, same reason (idempotent re-runs,
	// and a report that can say *why* a check didn't produce anything
	// instead of just omitting it silently).
	ModuleStatus map[string]string `json:"module_status"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func New(engine, host string, port int, user string) *DBState {
	return &DBState{
		Engine:       engine,
		Host:         host,
		Port:         port,
		User:         user,
		ModuleStatus: make(map[string]string),
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
}

// Mutate runs fn under the state's lock. Checks can in principle run
// concurrently against the same DBState (a future orchestrator change,
// or a module that fans out sub-checks), so every mutation goes through
// this rather than touching fields directly — the same discipline
// recontool's state.Target uses, for the same reason: a struct this
// shared needs exactly one place that's allowed to write it.
func (d *DBState) Mutate(fn func(*DBState)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	fn(d)
	d.UpdatedAt = time.Now().UTC()
}

func (d *DBState) AddFinding(f Finding) {
	f.Timestamp = time.Now().UTC()
	d.Mutate(func(d *DBState) { d.Findings = append(d.Findings, f) })
}

// Fingerprint is engine-agnostic identification info: MySQL's
// version()/CURRENT_USER()/SHOW GRANTS, MSSQL's version/login/
// IS_SRVROLEMEMBER, and Postgres's version()/current_user/pg_roles all
// land in the same three fields so the report header renders
// identically regardless of engine.
type Fingerprint struct {
	Version     string   `json:"version"`
	CurrentUser string   `json:"current_user"`
	Grants      []string `json:"grants,omitempty"` // SHOW GRANTS rows, server-role memberships, or pg_roles attributes
}

func (d *DBState) SetFingerprint(fp Fingerprint) {
	d.Mutate(func(d *DBState) { d.Fingerprint = fp })
}

func (d *DBState) SetPrivilegeLevel(level string) {
	d.Mutate(func(d *DBState) { d.PrivilegeLevel = level })
}

func (d *DBState) SetCredential(user, pass string, source CredentialSource) {
	d.Mutate(func(d *DBState) {
		d.User = user
		d.Pass = pass
		d.CredentialSource = source
	})
}

func (d *DBState) SetModuleStatus(module, status string) {
	d.Mutate(func(d *DBState) { d.ModuleStatus[module] = status })
}

func (d *DBState) GetModuleStatus(module string) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s, ok := d.ModuleStatus[module]
	return s, ok
}

// Credentials returns the live user/password pair. Deliberately
// separate from Snapshot (which excludes Pass even internally) — this
// exists only for the one legitimate reason to read a live password
// back out: the orchestrator opening the real connection after Phase 0
// has decided what the credential actually is.
func (d *DBState) Credentials() (user, pass string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.User, d.Pass
}

// Snapshot is a plain-data (no mutex) read of DBState for callers that
// want a consistent view without holding the lock across their own
// work (e.g. the report generator) or across a network call (e.g. a
// module deciding what to do based on a privilege level set by an
// earlier check). Deliberately its own type rather than *DBState-by-
// value, for the same "go vet copylocks" reason recontool's
// state.Snapshot documents.
type Snapshot struct {
	Engine           string
	Host             string
	Port             int
	User             string
	Fingerprint      Fingerprint
	PrivilegeLevel   string
	CredentialSource CredentialSource
	Findings         []Finding
	ModuleStatus     map[string]string
}

func (d *DBState) Snapshot() Snapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	status := make(map[string]string, len(d.ModuleStatus))
	for k, v := range d.ModuleStatus {
		status[k] = v
	}
	return Snapshot{
		Engine:           d.Engine,
		Host:             d.Host,
		Port:             d.Port,
		User:             d.User,
		Fingerprint:      d.Fingerprint,
		PrivilegeLevel:   d.PrivilegeLevel,
		CredentialSource: d.CredentialSource,
		Findings:         append([]Finding{}, d.Findings...),
		ModuleStatus:     status,
	}
}

// HasFinding reports whether a finding of the given Type was already
// recorded — modules use this to avoid re-flagging the same
// possibility from two angles (e.g. the UDF precondition check and the
// loot sweep both noticing FILE privilege).
func (d *DBState) HasFinding(findingType string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, f := range d.Findings {
		if f.Type == findingType {
			return true
		}
	}
	return false
}
