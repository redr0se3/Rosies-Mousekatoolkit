package recon

import (
	"strings"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/config"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/credstore"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/dbconn"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// builtinDefaultCredentials is the spec's named starting list — "sa/
// blank, sa/sa, root/root, root/blank, and a short list of common
// CPTS-lab defaults" — tried before any clever enumeration, because a
// lab box left on a vendor default is a five-second win that a
// privilege/config enumeration pass would otherwise spend minutes
// working up to via a longer path.
var builtinDefaultCredentials = map[config.Engine][]string{
	config.EngineMySQL:    {"root:root", "root:", "root:toor", "admin:admin", "mysql:mysql"},
	config.EngineMSSQL:    {"sa:", "sa:sa", "sa:Password1", "sa:P@ssw0rd", "sa:sqlserver"},
	config.EnginePostgres: {"postgres:postgres", "postgres:", "postgres:admin", "postgres:password"},
}

// DefaultCredsSpray tries the default/weak credential list against the
// target BEFORE any other check runs. A hit is logged as its own
// finding type — "initial access via default credentials" — since the
// spec is explicit that this is "a reportable finding on its own, not
// just a means to an end": a report that only used the credential to
// enumerate further, and never said how it was obtained, would bury
// the actual root cause (a default credential left in place) under
// whatever was found with it.
type DefaultCredsSpray struct{}

func (DefaultCredsSpray) Name() string { return "recon.default_credential_spray" }

func (DefaultCredsSpray) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	candidates := builtinDefaultCredentials[rc.Config.Engine]
	if rc.File != nil {
		if override, ok := rc.File.DefaultCredentials[string(rc.Config.Engine)]; ok && len(override) > 0 {
			candidates = override
		}
	}

	for _, pair := range candidates {
		user, pass := splitCredPair(pair)
		ok, err := dbconn.TryConnect(rc.Config, user, pass)
		if err != nil || !ok {
			// A rejected guess is the expected case, not a check
			// failure — keep spraying the rest of the list rather than
			// surfacing every miss as an error.
			continue
		}

		rc.Log.Warnf("default credential spray: %s:%s succeeded against %s:%d", user, pass, rc.Config.Host, rc.Config.Port)
		rc.Creds.Add(credstore.Credential{
			Engine:   string(rc.Config.Engine),
			Username: user,
			Password: pass,
			Source:   string(state.CredentialDefaultSpray),
		})
		db.SetCredential(user, pass, state.CredentialDefaultSpray)

		return &state.Finding{
			Type:     state.TypeDefaultCredentials,
			Severity: "critical",
			Module:   DefaultCredsSpray{}.Name(),
			Details:  map[string]string{"user": user},
		}, nil
	}

	rc.Log.Infof("default credential spray: no match out of %d candidate(s)", len(candidates))
	return nil, nil
}

// splitCredPair splits "user:pass" into its two parts. A trailing bare
// colon ("sa:") or no colon at all ("root") both mean a blank password
// — accepted deliberately, since "root" with no colon in a config list
// is an easy typo to make and silently treating it as a malformed entry
// would drop a candidate from the spray without telling anyone.
func splitCredPair(pair string) (user, pass string) {
	idx := strings.Index(pair, ":")
	if idx < 0 {
		return pair, ""
	}
	return pair[:idx], pair[idx+1:]
}
