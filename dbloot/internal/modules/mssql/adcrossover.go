package mssql

import (
	"fmt"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// ADCrossover flags the SQL Server service account's SPN
// (MSSQLSvc/host:port) as Kerberoastable — "handed off to your AD
// enumeration tool rather than cracked here." dbloot has no LDAP/
// Kerberos client of its own (same reasoning as credstore's
// OtherServiceProber: that's a different protocol, a different tool's
// job); this check's contribution is identifying the exact SPN string
// an AD-side tool (e.g. Rubeus, GetUserSPNs.py) would target.
type ADCrossover struct{}

func (ADCrossover) Name() string { return "mssql.ad_crossover" }

func (ADCrossover) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	account, err := queryServiceAccount(rc)
	if err != nil {
		rc.Log.Infof("mssql.ad_crossover: service account not reachable (requires VIEW SERVER STATE): %v", err)
		return nil, nil
	}
	if isLocalOrBuiltinAccount(account) {
		// NT AUTHORITY\SYSTEM, NT SERVICE\MSSQLSERVER, and similar
		// virtual/local accounts have no AD principal and therefore no
		// SPN worth Kerberoasting — only a real domain service account
		// is a target.
		return nil, nil
	}

	snap := db.Snapshot()
	spn := fmt.Sprintf("MSSQLSvc/%s:%d", snap.Host, snap.Port)

	return &state.Finding{
		Type:     state.TypeMSSQLKerberoastableSPN,
		Severity: "medium",
		Module:   ADCrossover{}.Name(),
		Details:  map[string]string{"account": account, "spn": spn},
	}, nil
}

func isLocalOrBuiltinAccount(account string) bool {
	switch {
	case account == "":
		return true
	case hasAnyPrefix(account, "NT AUTHORITY\\", "NT SERVICE\\", "LocalSystem", "NetworkService", "LocalService"):
		return true
	default:
		return false
	}
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if len(s) >= len(p) && s[:len(p)] == p {
			return true
		}
	}
	return false
}
