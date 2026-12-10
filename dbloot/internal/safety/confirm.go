// Package safety centralizes the one security requirement the whole
// spec is built around: "enumerate and report by default; nothing that
// changes server state runs without an explicit flag." Every module
// that can act (enable xp_cmdshell, write a UDF, run COPY ... FROM
// PROGRAM) routes that action through ExploitGate.Act instead of
// deciding for itself whether to run it, so the enforcement point is
// one type instead of N call sites each getting their own if-statement
// (and each getting a chance to get it wrong).
package safety

import "github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/config"

// Logger is a tiny seam so this package doesn't import the module
// package (which itself wraps an ExploitGate) — avoids an import cycle
// for what is otherwise a two-method need.
type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
}

// ExploitGate is the single enforcement point for --confirm-exploit.
type ExploitGate struct {
	confirm *config.ConfirmExploit
	log     Logger
}

func NewExploitGate(confirm *config.ConfirmExploit, log Logger) *ExploitGate {
	return &ExploitGate{confirm: confirm, log: log}
}

// Allowed reports whether action is authorized, without running
// anything — used by modules that need to branch on it for reasons
// beyond a single Act call (e.g. choosing which of several equivalent
// exploit paths to attempt).
func (g *ExploitGate) Allowed(action string) bool {
	return g.confirm.Allows(action)
}

// Act runs fn only if action is authorized by --confirm-exploit, and
// always logs which way that decision went. It returns whether fn ran
// (executed) separately from fn's own error, so a caller building a
// Finding can record "flagged, not executed" vs. "executed, succeeded"
// vs. "executed, failed" as three distinct, honest outcomes — never
// silently treating "not authorized" as if the check found nothing.
//
// This is the one place in the codebase that decides whether a
// state-changing action runs. A module calls it with the same action
// name it used to decide whether the *possibility* was worth flagging,
// so a report-only run and an exploit run differ by exactly one
// boolean, never by which code path executed — which is the property
// that makes the findings log a trustworthy evidence trail either way.
func (g *ExploitGate) Act(action string, fn func() error) (executed bool, err error) {
	if !g.confirm.Allows(action) {
		g.log.Infof("%s: possible but NOT executed (pass --confirm-exploit or --confirm-exploit=%s to run it)", action, action)
		return false, nil
	}
	g.log.Warnf("%s: executing (authorized via --confirm-exploit)", action)
	if err := fn(); err != nil {
		return true, err
	}
	return true, nil
}
