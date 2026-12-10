package output

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// severityRank orders findings worst-first in the report — a sysadmin
// with xp_cmdshell belongs above a flagged-but-unconfirmed SPN.
var severityRank = map[string]int{
	"critical": 0,
	"high":     1,
	"medium":   2,
	"low":      3,
	"info":     4,
}

// WriteMarkdownReport renders a human-readable view over Results,
// "ready to paste into the exam report with details filled in" per the
// spec. Deliberately a pure function over already-collected data —
// nothing here touches the network or the exploit gate, because by the
// time a report is generated, the run is over.
func WriteMarkdownReport(path string, r *Results) error {
	var b strings.Builder

	fmt.Fprintf(&b, "# Database Loot Mapper Report\n\n")
	fmt.Fprintf(&b, "_Generated: %s — engine: %s_\n\n", r.GeneratedAt.Format("2006-01-02 15:04:05 MST"), r.Engine)

	for _, t := range r.Targets {
		writeTargetSection(&b, t)
	}

	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return fmt.Errorf("writing report to %s: %w", path, err)
	}
	return nil
}

func writeTargetSection(b *strings.Builder, t *state.DBState) {
	snap := t.Snapshot()

	fmt.Fprintf(b, "## %s:%d (%s)\n\n", snap.Host, snap.Port, snap.Engine)
	fmt.Fprintf(b, "- User: `%s` (credential source: %s)\n", snap.User, snap.CredentialSource)
	if snap.Fingerprint.Version != "" {
		fmt.Fprintf(b, "- Version: %s\n", snap.Fingerprint.Version)
	}
	if snap.Fingerprint.CurrentUser != "" {
		fmt.Fprintf(b, "- Current login: %s\n", snap.Fingerprint.CurrentUser)
	}
	if snap.PrivilegeLevel != "" {
		fmt.Fprintf(b, "- Privilege level: **%s**\n", snap.PrivilegeLevel)
	}
	if len(snap.Fingerprint.Grants) > 0 {
		fmt.Fprintf(b, "- Grants/roles: %s\n", strings.Join(snap.Fingerprint.Grants, ", "))
	}
	fmt.Fprintln(b)

	findings := append([]state.Finding{}, snap.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		return severityRank[findings[i].Severity] < severityRank[findings[j].Severity]
	})

	if len(findings) == 0 {
		fmt.Fprintln(b, "_No findings recorded._")
		fmt.Fprintln(b)
	} else {
		executed, flaggedOnly := 0, 0
		for _, f := range findings {
			if f.Executed {
				executed++
			} else {
				flaggedOnly++
			}
		}
		fmt.Fprintf(b, "**%d finding(s)** — %d executed, %d flagged (not executed, run with `--confirm-exploit` to act on them)\n\n",
			len(findings), executed, flaggedOnly)

		fmt.Fprintf(b, "| Severity | Type | Executed | Finding |\n|---|---|---|---|\n")
		for _, f := range findings {
			rendered := Render(f)
			executedMark := "no"
			if rendered.Executed {
				executedMark = "**yes**"
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s |\n",
				strings.ToUpper(rendered.Severity), rendered.Type, executedMark,
				strings.ReplaceAll(rendered.Summary, "|", "\\|"))
		}
		fmt.Fprintln(b)
	}

	if len(snap.ModuleStatus) > 0 {
		fmt.Fprintf(b, "<details><summary>Module status (%d)</summary>\n\n", len(snap.ModuleStatus))
		names := make([]string, 0, len(snap.ModuleStatus))
		for name := range snap.ModuleStatus {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Fprintf(b, "- `%s`: %s\n", name, snap.ModuleStatus[name])
		}
		fmt.Fprintln(b, "\n</details>")
		fmt.Fprintln(b)
	}

	fmt.Fprintln(b, "---")
	fmt.Fprintln(b)
}
