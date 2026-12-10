package shared

import (
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// PasswordReuseCheck is the spec's "Password reuse cross-check": any
// password cracked or harvested during the run is retried against
// every other service already enumerated on the host/domain, "rather
// than staying siloed as a DB-only finding." See internal/credstore's
// package doc for why dbloot ships no SMB/WinRM/SSH clients itself —
// this check drives whatever OtherServiceProbers a companion tool
// registered, and says plainly when none are registered rather than
// silently doing nothing.
type PasswordReuseCheck struct{}

func (PasswordReuseCheck) Name() string { return "shared.password_reuse_cross_check" }

func (PasswordReuseCheck) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	creds := rc.Creds.All()
	probers := rc.Creds.Probers()

	if len(probers) == 0 {
		rc.Log.Infof(
			"password reuse cross-check: no OtherServiceProber registered — %d credential(s) collected this run are not DB-siloed in findings.json, but nothing retried them against SMB/WinRM/SSH (that needs a companion tool; see internal/credstore)",
			len(creds))
		return nil, nil
	}

	for _, cred := range creds {
		if cred.Password == "" {
			continue // a hash queued for offline cracking isn't retryable yet
		}
		for _, p := range probers {
			ok, err := p.TryCredential(rc.Ctx, db.Host, cred)
			if err != nil {
				rc.Log.Warnf("password reuse: %s prober failed for %s: %v", p.Name(), cred.Username, err)
				continue
			}
			if ok {
				db.AddFinding(state.Finding{
					Type:     state.TypePasswordReuse,
					Severity: "high",
					Module:   PasswordReuseCheck{}.Name(),
					Details: map[string]string{
						"user":    cred.Username,
						"source":  cred.Source,
						"service": p.Name(),
						"host":    db.Host,
					},
				})
			}
		}
	}
	return nil, nil
}
