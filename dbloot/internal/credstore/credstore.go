// Package credstore implements the spec's "shared credential store":
// any password cracked from mysql.user, SQL Server logins, or
// pg_authid/pg_shadow is collected in one place so it can be retried
// elsewhere, "rather than staying siloed as a DB-only finding."
//
// dbloot itself is a database-focused tool and ships no SMB/WinRM/SSH
// clients — actually dialing those protocols is a different tool's job
// (e.g. recontool's module pattern, extended with its own auth-probe
// modules). What belongs here, and what the spec's cross-check actually
// needs from this package, is the credential store plus an extension
// point: an OtherServiceProber a companion tool registers at startup.
// Nothing in dbloot's own build registers one by default — the
// password-reuse check logs that plainly rather than silently doing
// nothing, which is the "fail closed" instinct applied to an absent
// capability instead of a denied one.
package credstore

import (
	"context"
	"sync"
)

// Credential is one captured secret, plaintext or cracked.
type Credential struct {
	Engine   string // "mysql", "mssql", "postgres"
	Username string
	Password string // "" if only a hash was recovered and not yet cracked
	Hash     string // the raw hash, if captured for offline cracking
	HashType string // e.g. "mysql_sha1", "mssql_2012", "md5", "scram-sha-256"
	Source   string // "phase0_config_harvest", "default_credential_spray", "hash_crack"
}

// OtherServiceProber is the extension point described above: a
// companion module that knows how to try one credential against one
// non-database service (SMB, WinRM, SSH, ...). Registered by whatever
// wires dbloot together — nothing in this package or in cmd/dbloot
// instantiates one on its own, since that would mean bundling network
// clients for protocols this tool's spec never asked it to speak.
type OtherServiceProber interface {
	Name() string // "smb", "winrm", "ssh"
	TryCredential(ctx context.Context, host string, cred Credential) (bool, error)
}

// Store is the registry described by the spec: every cracked/harvested
// credential, plus whatever external probers are registered.
type Store struct {
	mu      sync.Mutex
	creds   []Credential
	probers []OtherServiceProber
}

func NewStore() *Store {
	return &Store{}
}

func (s *Store) Add(c Credential) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.creds = append(s.creds, c)
}

func (s *Store) All() []Credential {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Credential, len(s.creds))
	copy(out, s.creds)
	return out
}

// RegisterProber adds an OtherServiceProber. Call this before the run
// starts (e.g. from a companion tool's main, or a future in-repo
// integration) — the password-reuse check only sees probers present at
// the time it runs.
func (s *Store) RegisterProber(p OtherServiceProber) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.probers = append(s.probers, p)
}

func (s *Store) Probers() []OtherServiceProber {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]OtherServiceProber, len(s.probers))
	copy(out, s.probers)
	return out
}
