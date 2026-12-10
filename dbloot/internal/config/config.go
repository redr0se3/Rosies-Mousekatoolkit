// Package config holds the CLI-level run configuration — the small
// required set of flags the spec puts on the command line (engine, host,
// credentials, the exploit gate) — plus the loader for the optional YAML
// config file that carries tunable defaults (loot keyword list, query
// timeout, local filesystem paths for Phase 0 harvesting and backup
// discovery). Same split as recontool's config/scope.yaml: flags are what
// you must decide per run, the file is what you'd otherwise retype.
package config

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Engine identifies which database module runs. There is deliberately no
// auto-detection — the spec calls this out explicitly: misidentifying the
// engine risks sending a malformed query (or, worse, a query that
// "succeeds" against the wrong engine's dialect in a way that masks a
// real error).
type Engine string

const (
	EngineMySQL    Engine = "mysql"
	EngineMSSQL    Engine = "mssql"
	EnginePostgres Engine = "postgres"
)

func ParseEngine(s string) (Engine, error) {
	switch Engine(strings.ToLower(s)) {
	case EngineMySQL, EngineMSSQL, EnginePostgres:
		return Engine(strings.ToLower(s)), nil
	default:
		return "", fmt.Errorf("invalid --engine %q (want mysql|mssql|postgres)", s)
	}
}

// ConfirmExploit is the parsed form of --confirm-exploit. Bare
// --confirm-exploit (no value) authorizes every exploit-capable check.
// --confirm-exploit=xp_cmdshell scopes authorization to that one action
// name, for finer-grained control during an exam window where you want
// to light up exactly one path and nothing else.
type ConfirmExploit struct {
	// All is true for bare --confirm-exploit with no action name.
	All bool
	// Actions is the set of action names explicitly authorized when All
	// is false. Action names are documented per-module (e.g.
	// "xp_cmdshell", "udf_write", "copy_from_program").
	Actions map[string]bool
}

// Allows reports whether the named action is authorized to execute.
// Nil-safe: a zero-value ConfirmExploit (the default, flag never passed)
// allows nothing — the fail-closed default the whole tool is built
// around.
func (c *ConfirmExploit) Allows(action string) bool {
	if c == nil {
		return false
	}
	if c.All {
		return true
	}
	return c.Actions[action]
}

// RunConfig is the parsed CLI surface described in the spec:
//
//	dbloot --engine mysql|mssql|postgres --host 10.10.X.X [--port PORT]
//	       --user USER [--pass PASS] [--confirm-exploit] [--out findings.json]
//	       [--report report.md] [--config dbloot.yaml]
type RunConfig struct {
	Engine  Engine
	Host    string
	Port    int
	User    string
	Pass    string // may be filled in later: flag -> prompt -> credential store
	Confirm *ConfirmExploit

	OutPath    string
	ReportPath string
	ConfigPath string

	Timing TimingConfig
}

func (c *RunConfig) Validate() error {
	if c.Engine == "" {
		return fmt.Errorf("--engine is required")
	}
	if c.Host == "" {
		return fmt.Errorf("--host is required")
	}
	if c.User == "" {
		return fmt.Errorf("--user is required")
	}
	if c.Port == 0 {
		c.Port = DefaultPort(c.Engine)
	}
	if c.OutPath == "" {
		c.OutPath = "findings.json"
	}
	if c.Confirm == nil {
		c.Confirm = &ConfirmExploit{}
	}
	return nil
}

func DefaultPort(e Engine) int {
	switch e {
	case EngineMySQL:
		return 3306
	case EngineMSSQL:
		return 1433
	case EnginePostgres:
		return 5432
	default:
		return 0
	}
}

// FileConfig is the schema of the optional --config YAML file: defaults
// that would be noise as required flags, matching the spec's "Loot
// keyword list and query timeout are config-file fields, not required
// flags — sane defaults, overridable."
type FileConfig struct {
	LootKeywordList []string `yaml:"loot_keywords"`

	// QueryTimeoutSeconds bounds every query (see the spec's "query
	// timeout guardrails") — a full table-walk loot sweep against a
	// large database skips and logs on timeout rather than hanging and
	// eating exam clock.
	QueryTimeoutSeconds int `yaml:"query_timeout_seconds"`

	// ConnectTimeoutSeconds bounds the initial connection attempt
	// separately from per-query timeouts, so a dead/firewalled host
	// fails fast instead of hanging for the full query timeout before
	// the first query is even sent.
	ConnectTimeoutSeconds int `yaml:"connect_timeout_seconds"`

	// HarvestPaths are local filesystem roots (a mounted share, a web
	// server's document root reached via an existing foothold) that
	// Phase 0's config/connection-string harvester scans for known
	// credential-bearing files. Explicitly opt-in: the spec notes this
	// check "requires a foothold on the host or an adjacent web
	// server" — there is nothing to scan without one.
	HarvestPaths []string `yaml:"harvest_paths"`

	// BackupSearchPaths are local filesystem roots (mounted SMB shares,
	// a pivoted host's disk) scanned for .bak/.sql/.mdf/.ldf backup
	// files, independent of any live DB connection.
	BackupSearchPaths []string `yaml:"backup_search_paths"`

	// WebRootPaths are local filesystem paths considered "reachable
	// from a web root" for the DB-writes-webshell cross-check: if a
	// DB's confirmed file-write path resolves under one of these, the
	// combination is flagged as a distinct, high-severity finding.
	WebRootPaths []string `yaml:"web_root_paths"`

	// DefaultCredentials overrides the built-in default/weak credential
	// list tried in Phase 0, keyed by engine ("mysql", "mssql",
	// "postgres"); each value is a "user:pass" pair ("user:" means
	// blank password).
	DefaultCredentials map[string][]string `yaml:"default_credentials"`

	// ResponderHost is the attacker-controlled host the MSSQL
	// UNC-coercion check (xp_dirtree) points a forced authentication
	// attempt at, for NetNTLM capture via Responder. Left unset, that
	// check only flags the path as available without ever issuing the
	// coercion query — there is nothing to point it at otherwise.
	ResponderHost string `yaml:"responder_host"`
}

// TimingConfig is the resolved (defaulted) form of the timeout fields
// above, handed to every module instead of the raw FileConfig so a
// module never has to re-apply the "0 means default" fallback itself.
type TimingConfig struct {
	QueryTimeoutSeconds   int
	ConnectTimeoutSeconds int
}

const (
	defaultQueryTimeoutSeconds   = 15
	defaultConnectTimeoutSeconds = 10
)

// LoadFileConfig reads the optional --config YAML file. An empty path is
// not an error — every field just takes its built-in default, same as
// recontool's scope file being the one *required* YAML but this one
// being optional because nothing in it gates authorization (the
// confirm-exploit flag does that, and it's a CLI flag on purpose: a
// config file is something an exam box's filesystem could tamper with,
// and exploit authorization must come from the operator's own command
// line, not a file the target environment could influence).
func LoadFileConfig(path string) (*FileConfig, error) {
	fc := &FileConfig{}
	if path == "" {
		return fc, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config file %s: %w", path, err)
	}
	if err := yaml.Unmarshal(data, fc); err != nil {
		return nil, fmt.Errorf("parsing config file %s: %w", path, err)
	}
	return fc, nil
}

// ResolveTiming applies defaults to the timeout fields.
func (fc *FileConfig) ResolveTiming() TimingConfig {
	t := TimingConfig{
		QueryTimeoutSeconds:   fc.QueryTimeoutSeconds,
		ConnectTimeoutSeconds: fc.ConnectTimeoutSeconds,
	}
	if t.QueryTimeoutSeconds <= 0 {
		t.QueryTimeoutSeconds = defaultQueryTimeoutSeconds
	}
	if t.ConnectTimeoutSeconds <= 0 {
		t.ConnectTimeoutSeconds = defaultConnectTimeoutSeconds
	}
	return t
}

// LootKeywords returns the configured keyword list, or the built-in
// default set from the spec if none was configured.
func (fc *FileConfig) LootKeywords() []string {
	if len(fc.LootKeywordList) > 0 {
		return fc.LootKeywordList
	}
	return []string{"pass", "pwd", "secret", "token", "key", "ssn", "email", "admin", "credit", "cvv"}
}

// ParseConfirmExploit parses the --confirm-exploit flag's raw value.
// Go's flag package treats a bare boolean-shaped flag specially; dbloot
// instead declares --confirm-exploit as a string flag defaulting to the
// sentinel "false" so that:
//
//	(absent)                      -> "false"     -> nothing authorized
//	--confirm-exploit             -> "true"      -> All: true
//	--confirm-exploit=xp_cmdshell -> "xp_cmdshell" -> Actions: {xp_cmdshell}
//	--confirm-exploit=a,b         -> "a,b"        -> Actions: {a, b}
func ParseConfirmExploit(raw string) *ConfirmExploit {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "false", "0":
		return &ConfirmExploit{}
	case "true", "1":
		return &ConfirmExploit{All: true}
	}
	actions := map[string]bool{}
	for _, a := range strings.Split(raw, ",") {
		a = strings.TrimSpace(a)
		if a != "" {
			actions[a] = true
		}
	}
	return &ConfirmExploit{Actions: actions}
}
