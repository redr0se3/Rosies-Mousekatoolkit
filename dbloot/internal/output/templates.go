// Package output implements the JSON findings schema and the
// human-readable report generated from it. This file is the "Report
// Generation" section of the spec made literal: "Each finding type
// carries a sentence template, filled with the specific details found
// — so the report isn't written from scratch after the fact, it's
// assembled from evidence the tool already captured."
//
// A module records a Finding with Details filled in (e.g.
// {"user": "sa"}); Render below looks up that Finding's Type in this
// table and substitutes {placeholder} tokens from Details. A module
// that needs a sentence this table doesn't cover should add a template
// here rather than hand-writing Summary inline — one place to read
// every finding type's wording, same reasoning as centralizing SQL
// templates instead of scattering fmt.Sprintf calls through the
// modules.
package output

import (
	"fmt"
	"strings"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// templates maps each FindingType to its sentence template. Lifted
// directly from the spec's Report Generation table where it names one
// explicitly; the rest follow the same voice.
var templates = map[string]string{
	state.TypeDefaultCredentials: "The {user} account was found to be accessible using default/blank credentials.",
	state.TypeHarvestedCredential: "A plaintext database credential ({user}) was recovered from {file} during Phase 0 config harvesting.",

	state.TypeMySQLFilePrivilege:   "The {user} account holds the FILE privilege, enabling LOAD_FILE()/INTO OUTFILE if secure_file_priv allows it.",
	state.TypeMySQLSecureFilePriv:  "secure_file_priv is set to {value}, which {effect} file read/write via FILE privilege.",
	state.TypeMySQLSuperPrivilege:  "The {user} account holds the SUPER privilege, with the mysql system database reachable.",
	state.TypeMySQLUDFPrecondition: "FILE privilege is present and the plugin directory ({plugin_dir}) is writable: User-Defined Function command-exec path available.",
	state.TypeMySQLLootMatch:       "Table {table} in database {database} has {column_count} column(s) matching the loot keyword list: {columns}.",
	state.TypeMySQLHashDump:        "{count} password hash(es) were dumped from mysql.user, queued for offline cracking.",

	state.TypeMSSQLXPCmdshellEnabled:    "The {login} account was found to have sysadmin privileges, and xp_cmdshell was confirmed enabled, allowing arbitrary OS command execution.",
	state.TypeMSSQLXPCmdshellEnableable: "The {login} account has sysadmin privileges; xp_cmdshell is currently disabled but enable-able via sp_configure.",
	state.TypeMSSQLExternalScript:       "sp_execute_external_script (Advanced Analytics Extensions) is available to {login}, providing a code-execution path via R/Python independent of xp_cmdshell.",
	state.TypeMSSQLUNCCoercion:          "xp_cmdshell was disabled, but xp_dirtree was used to coerce the SQL Server service account ({account}) into authenticating to an attacker-controlled host, captured via Responder.",
	state.TypeMSSQLAgentJobCmdExec:      "{login} holds {role} membership; a CmdExec SQL Server Agent job step can run OS commands as the Agent service account, independent of xp_cmdshell.",
	state.TypeMSSQLLinkedServerChain:    "A linked server trust chain was identified: {chain}, allowing query execution on {target} without direct credentials.",
	state.TypeMSSQLImpersonationChain:   "{login} holds IMPERSONATE permission on {target_login}, allowing privilege escalation via EXECUTE AS.",
	state.TypeMSSQLTrustworthyChain:     "Database {database} has TRUSTWORTHY ON and is owned by a sysadmin login; any db_owner on {database} ({login}) can escalate via ownership chaining.",
	state.TypeMSSQLKerberoastableSPN:    "The SQL Server service account ({account}) has an SPN registered ({spn}), making it Kerberoastable — handed off to AD enumeration tooling.",

	state.TypePGSuperuser:                "The {user} role is a PostgreSQL superuser, with file read/write and OS-command paths available with no further setup.",
	state.TypePGDefaultRolePrivilege:     "The {user} role, though not superuser, holds membership in {role}, granting {capability}.",
	state.TypePGHBATrustAuth:             "pg_hba.conf at {path} contains a trust line for {address}, allowing reconnection as any role with no password.",
	state.TypePGCopyFromProgramRCE:       "The {login} role was confirmed to hold membership in pg_execute_server_program (or superuser), and COPY ... FROM PROGRAM executed arbitrary OS commands as the PostgreSQL service account.",
	state.TypePGUntrustedLanguage:        "Untrusted procedural language {language} is installed; combined with superuser, CREATE FUNCTION ... LANGUAGE {language} is arbitrary code execution.",
	state.TypePGFileRWPrecondition:       "{user} can read/write arbitrary server files via COPY ... FROM/TO '<file>' or lo_import/lo_export ({basis}).",
	state.TypePGUDFSharedLibPrecondition: "A write to the PostgreSQL library directory ({lib_dir}) is possible: a shared-library UDF path is available via lo_export + CREATE FUNCTION ... LANGUAGE c.",
	state.TypePGLinkedServerChain:        "A dblink/postgres_fdw trust chain was identified: {chain}, allowing query execution on {target} without direct credentials.",
	state.TypePGDblinkTrustBypass:        "dblink can reconnect to 127.0.0.1 as {role} because pg_hba.conf trusts local connections — a local trust-auth bypass.",
	state.TypePGCreateRoleEscalation:     "{user} holds CREATEROLE, which on this server version permits granting role membership it should not be able to grant.",
	state.TypePGLootMatch:                "Table {table} in {schema}.{database} has {column_count} column(s) matching the loot keyword list: {columns}.",
	state.TypePGHashDump:                 "{count} password hash(es) ({hash_type}) were dumped from {source}, queued for offline cracking.",

	state.TypeBackupFileExposure: "A database backup file ({filename}) was found accessible via {share}, containing {table_count} tables including credential data.",
	state.TypeDBWritesWebshell:   "DB file-write capability ({write_path}) resolves under reachable web root {web_root} — file write capability + reachable web root, a path to RCE via webshell.",
	state.TypePasswordReuse:      "The password recovered for {user} ({source}) was successfully reused against {service} on {host}.",
}

// Render fills a Finding's template with its Details. A Finding whose
// Type has no registered template, or whose Summary was already set by
// the module that produced it, is returned unchanged — modules are
// free to pre-render Summary directly for a one-off wording rather than
// adding an entry here, Render just never overwrites a Summary that's
// already present.
func Render(f state.Finding) state.Finding {
	if f.Summary != "" {
		return f
	}
	tmpl, ok := templates[f.Type]
	if !ok {
		f.Summary = fmt.Sprintf("%s: %s", f.Type, detailsToString(f.Details))
		return f
	}
	f.Summary = substitute(tmpl, f.Details)
	return f
}

func substitute(tmpl string, details map[string]string) string {
	out := tmpl
	for k, v := range details {
		out = strings.ReplaceAll(out, "{"+k+"}", v)
	}
	return out
}

func detailsToString(details map[string]string) string {
	if len(details) == 0 {
		return "(no further detail captured)"
	}
	parts := make([]string, 0, len(details))
	for k, v := range details {
		parts = append(parts, fmt.Sprintf("%s=%s", k, v))
	}
	return strings.Join(parts, ", ")
}
