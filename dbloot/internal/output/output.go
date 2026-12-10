// Package output implements persistence (JSON, the source of truth)
// and rendering (Markdown, a view over it) for a dbloot run. See
// templates.go for the sentence-template half of "Report Generation."
package output

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// Results is the top-level JSON document written to --out. Targets is
// a slice — even though today's CLI surface (--host, one at a time)
// only ever populates one — so the schema doesn't need to change the
// day dbloot (or a wrapper script driving it across a linked-server
// chain it just mapped) runs against more than one instance in a
// single findings file.
type Results struct {
	GeneratedAt time.Time          `json:"generated_at"`
	Engine      string             `json:"engine"`
	ConfirmAll  bool               `json:"confirm_exploit_all"`
	Targets     []*state.DBState   `json:"targets"`
}

// Save writes results as indented JSON — read by humans pasting
// details into an exam report, and by other tooling (a credential
// cross-checker, a second dbloot run against a linked-server hop)
// alike, per the spec's "Output: a structured JSON findings file
// (source of truth)."
func Save(path string, r *Results) error {
	r.GeneratedAt = time.Now().UTC()

	// Findings are rendered (template -> Summary) immediately before
	// writing, not at creation time, so templates.go changes retroactively
	// affect a --resume-style re-render without re-running the checks.
	for _, t := range r.Targets {
		t.Mutate(func(t *state.DBState) {
			for i := range t.Findings {
				t.Findings[i] = Render(t.Findings[i])
			}
		})
	}

	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling findings: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("writing findings to %s: %w", path, err)
	}
	return nil
}
