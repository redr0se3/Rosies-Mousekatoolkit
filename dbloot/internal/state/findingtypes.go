package state

// FindingType constants, grouped by module. Defined once here rather
// than as inline string literals in each module so a typo becomes a
// compile error instead of a report that silently fails to match its
// template (internal/output/templates.go) or a HasFinding de-dup check.
const (
	// Phase 0 — Pre-DB Recon
	TypeDefaultCredentials  = "default_credentials"
	TypeHarvestedCredential = "harvested_credential"

	// MySQL
	TypeMySQLFilePrivilege   = "mysql_file_privilege"
	TypeMySQLSecureFilePriv  = "mysql_secure_file_priv"
	TypeMySQLSuperPrivilege  = "mysql_super_privilege"
	TypeMySQLUDFPrecondition = "mysql_udf_precondition"
	TypeMySQLLootMatch       = "mysql_loot_match"
	TypeMySQLHashDump        = "mysql_hash_dump"

	// MSSQL
	TypeMSSQLXPCmdshellEnabled    = "mssql_xp_cmdshell_enabled"
	TypeMSSQLXPCmdshellEnableable = "mssql_xp_cmdshell_enableable"
	TypeMSSQLExternalScript       = "mssql_sp_execute_external_script"
	TypeMSSQLUNCCoercion          = "mssql_unc_coercion_available"
	TypeMSSQLAgentJobCmdExec      = "mssql_agent_job_cmdexec"
	TypeMSSQLLinkedServerChain    = "mssql_linked_server_chain"
	TypeMSSQLImpersonationChain   = "mssql_impersonation_chain"
	TypeMSSQLTrustworthyChain     = "mssql_trustworthy_ownership_chain"
	TypeMSSQLKerberoastableSPN    = "mssql_kerberoastable_spn"

	// PostgreSQL
	TypePGSuperuser               = "pg_superuser"
	TypePGDefaultRolePrivilege    = "pg_default_role_privilege"
	TypePGHBATrustAuth            = "pg_hba_trust_auth"
	TypePGCopyFromProgramRCE      = "pg_copy_from_program_rce"
	TypePGUntrustedLanguage       = "pg_untrusted_language"
	TypePGFileRWPrecondition      = "pg_file_rw_precondition"
	TypePGUDFSharedLibPrecondition = "pg_udf_shared_lib_precondition"
	TypePGLinkedServerChain       = "pg_linked_server_chain" // dblink / postgres_fdw trust graph
	TypePGDblinkTrustBypass       = "pg_dblink_trust_bypass"
	TypePGCreateRoleEscalation    = "pg_createrole_escalation"
	TypePGLootMatch               = "pg_loot_match"
	TypePGHashDump                = "pg_hash_dump"

	// Shared
	TypeBackupFileExposure = "backup_file_exposure"
	TypeDBWritesWebshell   = "db_writes_webshell"
	TypePasswordReuse      = "password_reuse"
)
