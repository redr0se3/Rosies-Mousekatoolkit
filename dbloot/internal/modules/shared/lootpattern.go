// Package shared holds the loot-pattern-matching, backup-discovery,
// webshell-detection, and password-reuse logic that both engine modules
// (MySQL, MSSQL, PostgreSQL) use — the spec's "Second principle": the
// matching logic lives in one place so a report generator or
// credential cross-checker downstream doesn't care which engine a
// finding came from.
package shared

import "strings"

// MatchLootColumns reports which of columns contain any configured
// keyword as a case-insensitive substring — "pass" matches "password"
// and "user_pwd" alike. Pattern-matching column names rather than blind
// dumping every table is the spec's explicit design choice: it flags
// matching tables for review instead of exfiltrating indiscriminately,
// which matters both for exam-clock cost (a wide loot sweep against
// every table in a large schema is slow) and for staying inside "here's
// what's possible" rather than quietly becoming "here's everything."
func MatchLootColumns(columns []string, keywords []string) []string {
	if len(columns) == 0 || len(keywords) == 0 {
		return nil
	}
	lowerKeywords := make([]string, len(keywords))
	for i, k := range keywords {
		lowerKeywords[i] = strings.ToLower(k)
	}

	var matched []string
	for _, col := range columns {
		lc := strings.ToLower(col)
		for _, kw := range lowerKeywords {
			if kw != "" && strings.Contains(lc, kw) {
				matched = append(matched, col)
				break
			}
		}
	}
	return matched
}
