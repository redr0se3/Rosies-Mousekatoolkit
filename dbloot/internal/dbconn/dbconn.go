// Package dbconn is the one place in the codebase that opens a database
// connection or runs a query against the target — every module routes
// through it, for the same reason recontool's internal/safety.RunTool is
// the one place that shells out to an external tool: one enforcement
// point for a security-relevant guarantee is easy to get right, and
// re-implemented in N modules it's easy to get wrong in one of them.
//
// The guarantee here is the spec's "Query timeout guardrails — every
// query runs under a hard context timeout; a full table-walk loot sweep
// against a large database skips and logs on timeout rather than
// hanging and eating exam clock."
package dbconn

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	_ "github.com/lib/pq"
	_ "github.com/microsoft/go-mssqldb"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/config"
)

// Conn wraps *sql.DB with the configured query timeout baked into every
// call, so a module never has to remember to apply one itself.
type Conn struct {
	DB           *sql.DB
	Engine       config.Engine
	queryTimeout time.Duration
}

// Open builds an engine-appropriate DSN and opens a connection pool.
// Credentials are placed into the DSN through each driver's own
// escaping (mysql.Config.FormatDSN, or url.UserPassword for the
// URL-style DSNs mssql/postgres use) rather than fmt.Sprintf string
// concatenation — a password containing '@', ':', '/' or a space is
// exactly the kind of thing a lab box's "sa/P@ssw0rd!" default
// credential looks like, and a hand-built DSN string breaks on the
// first one of those it meets.
func Open(cfg *config.RunConfig) (*Conn, error) {
	connectTimeout := time.Duration(cfg.Timing.ConnectTimeoutSeconds) * time.Second
	queryTimeout := time.Duration(cfg.Timing.QueryTimeoutSeconds) * time.Second

	var (
		driverName string
		dsn        string
	)
	switch cfg.Engine {
	case config.EngineMySQL:
		driverName = "mysql"
		mc := mysqldriver.NewConfig()
		mc.User = cfg.User
		mc.Passwd = cfg.Pass
		mc.Net = "tcp"
		mc.Addr = fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
		mc.Timeout = connectTimeout
		mc.ParseTime = true
		dsn = mc.FormatDSN()

	case config.EngineMSSQL:
		driverName = "sqlserver"
		u := &url.URL{
			Scheme: "sqlserver",
			User:   url.UserPassword(cfg.User, cfg.Pass),
			Host:   fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
		}
		q := url.Values{}
		q.Set("dial timeout", fmt.Sprintf("%d", cfg.Timing.ConnectTimeoutSeconds))
		u.RawQuery = q.Encode()
		dsn = u.String()

	case config.EnginePostgres:
		driverName = "postgres"
		u := &url.URL{
			Scheme: "postgres",
			User:   url.UserPassword(cfg.User, cfg.Pass),
			Host:   fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
			Path:   "/postgres",
		}
		q := url.Values{}
		q.Set("sslmode", "disable") // CPTS-lab scope per spec; see README's one documented caveat
		q.Set("connect_timeout", fmt.Sprintf("%d", cfg.Timing.ConnectTimeoutSeconds))
		u.RawQuery = q.Encode()
		dsn = u.String()

	default:
		return nil, fmt.Errorf("dbconn: unsupported engine %q", cfg.Engine)
	}

	db, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("opening %s connection: %w", cfg.Engine, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connecting to %s:%d as %s: %w", cfg.Host, cfg.Port, cfg.User, err)
	}

	return &Conn{DB: db, Engine: cfg.Engine, queryTimeout: queryTimeout}, nil
}

func (c *Conn) Close() error { return c.DB.Close() }

// TryConnect is a lightweight probe used by Phase 0's default-credential
// spray: it opens a connection with the given candidate credentials,
// pings, and closes immediately, without keeping a pool open or
// mutating cfg. Phase 0 runs "before any database connection is
// attempted" per the spec's framing of the *main* connection — the
// spray itself necessarily makes connection attempts, but each one is
// thrown away the instant it answers yes/no, which is the distinction
// that keeps "tried sa/blank" from turning into "now holding an open
// pool under sa/blank" if that guess happens to be wrong.
func TryConnect(cfg *config.RunConfig, user, pass string) (bool, error) {
	probe := *cfg
	probe.User = user
	probe.Pass = pass
	conn, err := Open(&probe)
	if err != nil {
		return false, err
	}
	conn.Close()
	return true, nil
}

// QueryRowScan runs a single-row query and scans it, with the query
// timeout applied and released before this function returns — safe to
// call without the caller managing a context or a cancel func, because
// Scan happens synchronously inside this call, not after it.
//
// (This is the subtlety that makes a naive helper here a footgun:
// db.QueryRowContext returns a *sql.Row immediately without executing
// anything — the query only runs when .Scan is called. A helper that
// did `ctx, cancel := context.WithTimeout(...); defer cancel(); return
// db.QueryRowContext(ctx, q)` would cancel the context the instant it
// returns, before the caller ever calls Scan, and every query would
// fail with "context canceled." Doing the Scan here, inside the
// timeout's scope, is what avoids that.)
func (c *Conn) QueryRowScan(ctx context.Context, dest []any, query string, args ...any) error {
	ctx, cancel := context.WithTimeout(ctx, c.queryTimeout)
	defer cancel()
	row := c.DB.QueryRowContext(ctx, query, args...)
	if err := row.Scan(dest...); err != nil {
		return fmt.Errorf("query timed out or failed after %s: %w", c.queryTimeout, err)
	}
	return nil
}

// Query runs a multi-row query under the timeout and returns the open
// *sql.Rows plus the cancel func for that timeout context. The caller
// MUST defer both cancel() and rows.Close() — unlike QueryRowScan,
// iterating rows happens after this call returns, so the timeout
// context has to outlive this function; it is the caller's job to
// release it once iteration is done (or once the timeout fires on its
// own, whichever first — the deferred cancel is a no-op if the
// deadline already elapsed).
func (c *Conn) Query(ctx context.Context, query string, args ...any) (*sql.Rows, context.CancelFunc, error) {
	ctx, cancel := context.WithTimeout(ctx, c.queryTimeout)
	rows, err := c.DB.QueryContext(ctx, query, args...)
	if err != nil {
		cancel()
		return nil, nil, fmt.Errorf("query timed out or failed after %s: %w", c.queryTimeout, err)
	}
	return rows, cancel, nil
}

// OpenPostgresDatabase opens a short-lived connection to a specific
// PostgreSQL database under the same credentials, for the loot sweep's
// "across every database" walk — PostgreSQL has no cross-database
// query the way MySQL/MSSQL address another database with a
// three/four-part name, so reaching a second database means a second
// connection, scoped to just that name. Callers must Close() the
// result; this intentionally does not return a long-lived *Conn, since
// it is meant for one sweep pass and then gone.
func OpenPostgresDatabase(cfg *config.RunConfig, dbname string, connectTimeout time.Duration) (*sql.DB, error) {
	u := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(cfg.User, cfg.Pass),
		Host:   fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
		Path:   "/" + dbname,
	}
	q := url.Values{}
	q.Set("sslmode", "disable")
	q.Set("connect_timeout", fmt.Sprintf("%d", int(connectTimeout.Seconds())))
	u.RawQuery = q.Encode()

	db, err := sql.Open("postgres", u.String())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// WithDedicatedConn pins one physical connection out of the pool for
// the duration of fn, instead of letting each query borrow whichever
// connection is free — needed whenever a sequence of statements shares
// session-local state a pool can't guarantee survives across calls
// (PostgreSQL/MySQL TEMP TABLEs, SQL Server's SET CONTEXT_INFO, or
// anything relying on "the next query reuses what the last one set
// up"). Without this, CREATE TEMPORARY TABLE on one pooled connection
// followed by a SELECT against it on a *different* one fails with
// "relation does not exist" — a bug that's easy to miss in testing
// against a lightly-loaded pool (where you usually get the same
// connection back by luck) and show up only under real concurrency.
func (c *Conn) WithDedicatedConn(ctx context.Context, timeout time.Duration, fn func(ctx context.Context, conn *sql.Conn) error) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := c.DB.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquiring dedicated connection: %w", err)
	}
	defer conn.Close()
	return fn(ctx, conn)
}

// Exec runs a state-changing statement under the timeout. Every call
// site MUST already have passed through safety.ExploitGate.Act before
// reaching here — dbconn itself doesn't know what a query means
// (fingerprinting and exploitation both look like "run a query" from
// here), so the gate has to sit in front of this, not inside it.
func (c *Conn) Exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, c.queryTimeout)
	defer cancel()
	res, err := c.DB.ExecContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("exec timed out or failed after %s: %w", c.queryTimeout, err)
	}
	return res, nil
}
