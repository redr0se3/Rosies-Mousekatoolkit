package mysql

import (
	"fmt"
	"strings"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/credstore"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/modules/shared"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// systemSchemas are excluded from the loot sweep — matching
// information_schema's own COLUMN_NAME column against "key" etc. would
// just be noise about MySQL's own catalog, never an application's
// data.
var systemSchemas = []string{"information_schema", "mysql", "performance_schema", "sys"}

// LootSweep walks every database/table/column and pattern-matches
// column names against the shared loot-pattern list, rather than blind
// -dumping every table — per the spec's explicit design choice, and
// per internal/dbconn's query-timeout guarantee: if this query runs
// long against a large schema, it is cancelled and logged rather than
// hanging and eating exam clock.
type LootSweep struct{}

func (LootSweep) Name() string { return "mysql.loot_sweep" }

func (LootSweep) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	placeholders := make([]string, len(systemSchemas))
	args := make([]any, len(systemSchemas))
	for i, s := range systemSchemas {
		placeholders[i] = "?"
		args[i] = s
	}
	query := fmt.Sprintf(
		`SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS
		 WHERE TABLE_SCHEMA NOT IN (%s) ORDER BY TABLE_SCHEMA, TABLE_NAME`,
		strings.Join(placeholders, ","))

	rows, cancel, err := rc.Conn.Query(rc.Ctx, query, args...)
	if err != nil {
		// A timed-out or failed sweep is a soft skip, not a check
		// failure — the spec's guardrail is explicit that this should
		// "skip and log on timeout," not abort the run.
		rc.Log.Warnf("mysql.loot_sweep: query timed out or failed, skipping: %v", err)
		return nil, nil
	}
	defer cancel()
	defer rows.Close()

	keywords := rc.File.LootKeywords()
	var curSchema, curTable string
	var curCols []string
	flush := func() {
		if curTable == "" {
			return
		}
		matched := shared.MatchLootColumns(curCols, keywords)
		if len(matched) == 0 {
			return
		}
		db.AddFinding(state.Finding{
			Type:     state.TypeMySQLLootMatch,
			Severity: "medium",
			Module:   LootSweep{}.Name(),
			Details: map[string]string{
				"database":     curSchema,
				"table":        curTable,
				"columns":      strings.Join(matched, ", "),
				"column_count": fmt.Sprintf("%d", len(matched)),
			},
		})
	}

	for rows.Next() {
		var schema, table, col string
		if err := rows.Scan(&schema, &table, &col); err != nil {
			return nil, err
		}
		if schema != curSchema || table != curTable {
			flush()
			curSchema, curTable, curCols = schema, table, nil
		}
		curCols = append(curCols, col)
	}
	flush()
	return nil, rows.Err()
}

// HashDump dumps mysql.user password hashes when reachable, queuing
// them in the shared credential store for offline cracking rather than
// attempting any cracking itself (out of scope for an enumeration
// tool, and exam-clock-expensive to do inline).
type HashDump struct{}

func (HashDump) Name() string { return "mysql.hash_dump" }

func (HashDump) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	rows, cancel, err := rc.Conn.Query(rc.Ctx, "SELECT user, plugin, authentication_string FROM mysql.user")
	if err != nil {
		rc.Log.Infof("mysql.hash_dump: mysql.user not reachable: %v", err)
		return nil, nil
	}
	defer cancel()
	defer rows.Close()

	count := 0
	for rows.Next() {
		var user, plugin, hash string
		if err := rows.Scan(&user, &plugin, &hash); err != nil {
			return nil, err
		}
		if hash == "" {
			continue // no password set / auth via external plugin
		}
		count++
		rc.Creds.Add(credstore.Credential{
			Engine:   "mysql",
			Username: user,
			Hash:     hash,
			HashType: plugin,
			Source:   "hash_crack",
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, nil
	}
	return &state.Finding{
		Type:     state.TypeMySQLHashDump,
		Severity: "high",
		Module:   HashDump{}.Name(),
		Details:  map[string]string{"count": fmt.Sprintf("%d", count)},
	}, nil
}
