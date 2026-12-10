# dbloot

A Go CLI for mapping loot and privilege-escalation paths on MySQL,
MSSQL, and PostgreSQL instances reached during CPTS-style engagements.
Implements the design in the "MySQL & MSSQL Loot Mapper — Feature
Spec" doc (extended here to cover PostgreSQL, per that doc's own
"Second principle" of engine-agnostic shared infrastructure).

> **This tool connects to a real database with real credentials, and
> can — only with `--confirm-exploit` — enable `xp_cmdshell`, run
> `COPY ... FROM PROGRAM`, or coerce SMB authentication to an
> attacker-controlled host.** Use it only against systems you are
> explicitly authorized to test. Scoped for exam/lab use, not
> production pentests.

## Core design principle

**Enumerate and report by default; nothing that changes server state
runs without an explicit flag.** Every check connects, probes, runs,
and logs a finding the same way regardless of `--confirm-exploit` — the
finding gets logged either way, with `--confirm-exploit` only
deciding whether the one state-changing step inside a check (enabling
`xp_cmdshell`, running `COPY ... FROM PROGRAM`, coercing a UNC auth
attempt) actually executes. A report-only run and an exploit run
therefore produce the same evidence trail, just with or without an
"executed" line — see `internal/safety.ExploitGate`.

## Build

Pure Go, no `cgo` (same as the organization's `recontool`) — the
database drivers (`go-sql-driver/mysql`, `microsoft/go-mssqldb`,
`lib/pq`) are all pure-Go, so cross-compiling is a `GOARCH` flag, not a
toolchain problem:

```sh
go build -o dbloot ./cmd/dbloot    # host platform
make build-arm64                   # linux/arm64 + darwin/arm64 -> dist/
make build-all                     # + linux/amd64 + darwin/amd64
```

## Run

```sh
dbloot --engine mysql|mssql|postgres --host 10.10.X.X [--port PORT] \
       --user USER [--pass PASS] [--confirm-exploit] \
       [--out findings.json] [--report report.md] [--config dbloot.yaml]
```

- `--engine` (required) — selects which module runs; no
  auto-detection, since misidentifying the engine risks sending a
  malformed query.
- `--confirm-exploit` — off by default; bare flag authorizes every
  exploit-capable check, `--confirm-exploit=xp_cmdshell` (or a
  comma-separated list) scopes authorization to just those actions.
- `--pass` omitted — prompts interactively (no echo), unless Phase 0
  already resolved a credential (a default-credential spray hit, or a
  harvested config-file credential), in which case that one is used
  instead and the prompt is skipped.
- `--config` — optional YAML file for the fields that don't belong as
  required flags: loot keywords, query/connect timeouts, and the local
  filesystem paths that opt in to Phase 0 config harvesting, backup
  discovery, and the webshell cross-check. See `config.example.yaml`.
  **Never used to authorize exploitation** — that's `--confirm-exploit`
  alone, deliberately kept off the filesystem a target environment
  might influence.

## Design

- **Phase 0 runs before any main connection.** `internal/modules/recon`
  (config/connection-string harvesting, default-credential spray) and
  `internal/modules/shared.BackupDiscovery` all run before the
  credential that opens the *real* connection is even decided —
  harvesting and backup discovery are filesystem-only, and the
  default-credential spray makes its own disposable probe connections
  (`dbconn.TryConnect`) rather than reusing a persistent pool. Credential
  resolution order: `--pass` flag > a successful spray hit > a
  harvested credential > an interactive prompt.
- **One module interface, same pattern as `recontool`.**
  `module.Module` — `Name() string` and
  `Check(rc *RunContext, db *state.DBState) (*state.Finding, error)`.
  Adding a check means writing one function and adding one line to
  `orchestrator.engineModules()`'s list for that engine — nothing else
  in the orchestration changes. A `nil` `*Finding` with a `nil` error
  means "ran cleanly, found nothing to report," not "no result yet."
- **One shared `DBState` per instance.** Engine, connection info,
  current privilege level, findings list, credential source — the
  engine-specific module and the shared loot/backup package both read
  and write the same struct, so a report generator or credential
  cross-checker downstream doesn't care which engine a finding came
  from (see `state.Finding`'s flat schema and `output/templates.go`'s
  one sentence-template table across all three engines).
- **One exploit gate.** `safety.ExploitGate.Act` is the only place a
  state-changing action runs; every gated check calls it with the same
  action name whether or not it ends up authorized, which is what keeps
  a report-only run and an exploit run producing an identical evidence
  trail. See `internal/safety`'s tests for the fail-closed-by-default
  property this is built around.
- **One query-timeout enforcement point.** `internal/dbconn.Conn` bakes
  the configured query timeout into every query/exec call — a full
  table-walk loot sweep against a large schema is cancelled and logged,
  not left to hang and eat exam clock. `dbconn.WithDedicatedConn` pins a
  single physical connection for the handful of checks (PostgreSQL's
  `COPY ... FROM PROGRAM` confirmation) that depend on session-local
  state like a `TEMP TABLE` surviving across statements — something
  `database/sql`'s connection pool does not otherwise guarantee.
- **Credentials are a shared store, not a per-check silo.** Any
  password/hash recovered — Phase 0 harvesting, the default spray,
  `mysql.user`/`pg_shadow` hash dumps — lands in
  `internal/credstore.Store`. The spec's "retried against every other
  service already enumerated on the host/domain (SMB, WinRM, SSH)"
  cross-check is implemented as `shared.PasswordReuseCheck` driving
  whatever `OtherServiceProber`s are registered — **dbloot ships none
  itself** (that means bundling SMB/WinRM/SSH clients, a different
  tool's job); the check says so plainly rather than silently doing
  nothing. See `internal/credstore`'s package doc.
- **Fail closed, same as `recontool`.** A malformed engine name, a
  missing required flag, or a connection failure stops the run. A
  single check's error (a probe query denied, a timeout) is a soft
  failure logged against that check — the rest of the run continues.

## Output

`findings.json` is the source of truth
(`internal/output.Results` — one `state.DBState` per target, each
carrying its `Fingerprint`, `PrivilegeLevel`, and `Findings` list,
matching the spec's "structured JSON findings file"). It is written
with `0600` permissions and never contains a live password (`DBState.Pass`
is `json:"-"`) — recovered password *hashes* do appear, queued for
offline cracking, since that's the whole point of the hash-dump checks.
`--report` renders a Markdown view over it, worst-severity-first, "ready
to paste into the exam report with details filled in" — each finding's
`Summary` is assembled from its `Type`'s sentence template in
`internal/output/templates.go`, filled with the specific `Details` that
check captured, rather than written from scratch after the fact.

## Tests

```sh
go test ./...
```

Focused on the pieces that are either pure logic or security-critical:
`internal/safety` (the exploit gate is fail-closed by default, a scoped
action doesn't leak to other actions, the gated function provably does
not run when unauthorized), `internal/config` (confirm-exploit parsing,
required-flag validation), `internal/modules/shared` (loot-pattern
column matching, including the substring-vs-word-boundary trade-off the
spec's keyword list accepts), `internal/modules/recon` (connection-string
extraction from each of the five file formats Phase 0 names), and
`internal/modules/mysql` (the UDF precondition's directory-containment
check, including the "sibling directory with a shared string prefix"
regression it specifically guards against).

The orchestrator and the per-engine SQL logic were additionally
exercised end-to-end against a real local MariaDB instance during
development (not part of `go test ./...`, since it needs a live
server) — Phase 0's default-credential spray, `FILE`/`SUPER` privilege
detection, `secure_file_priv`-aware UDF-precondition gating, the loot
sweep's column matching, and `mysql.user` hash dumping all confirmed
against real server state, not just mocked query results.
