// Package recon implements the spec's "Phase 0 — Pre-DB Recon": checks
// that run before any database connection is attempted, because they're
// cheap and "often hand you creds outright."
package recon

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/credstore"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/module"
	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/state"
)

// harvestFilenames are the known locations the spec names explicitly.
// Matched by base filename (case-insensitive) rather than extension,
// since several of these share an extension with files that carry no
// credentials at all (.config, .json).
var harvestFilenames = map[string]bool{
	"web.config":        true,
	".env":              true,
	"wp-config.php":     true,
	"appsettings.json":  true,
	"applicationhost.config": true, // IIS connectionStrings section
	"context.xml":       true,      // Apache/Tomcat
}

// ConfigHarvest scans known locations for plaintext DB credentials.
// "Requires a foothold on the host or an adjacent web server" per the
// spec: it only looks where it's told to via --config's harvest_paths
// — there is no network probing here, deliberately, because this check
// assumes local (or share-mounted) filesystem access already exists,
// not that dbloot itself gets you there.
type ConfigHarvest struct{}

func (ConfigHarvest) Name() string { return "recon.config_harvest" }

func (ConfigHarvest) Check(rc *module.RunContext, db *state.DBState) (*state.Finding, error) {
	if rc.File == nil || len(rc.File.HarvestPaths) == 0 {
		rc.Log.Infof("config harvest: no harvest_paths configured, skipping")
		return nil, nil
	}

	found := 0
	for _, root := range rc.File.HarvestPaths {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				rc.Log.Warnf("config harvest: skipping %s: %v", path, err)
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if !harvestFilenames[strings.ToLower(d.Name())] {
				return nil
			}

			data, readErr := os.ReadFile(path)
			if readErr != nil {
				rc.Log.Warnf("config harvest: could not read %s: %v", path, readErr)
				return nil
			}

			for _, cs := range ExtractConnectionStrings(string(data)) {
				found++
				rc.Creds.Add(credstore.Credential{
					Engine:   cs.Engine,
					Username: cs.User,
					Password: cs.Pass,
					Source:   string(state.CredentialPhase0Harvest),
				})
				db.AddFinding(state.Finding{
					Type:     state.TypeHarvestedCredential,
					Severity: "high",
					Module:   ConfigHarvest{}.Name(),
					Details: map[string]string{
						"user":     cs.User,
						"file":     path,
						"host":     cs.Host,
						"database": cs.Database,
					},
				})
			}
			return nil
		})
		if err != nil {
			rc.Log.Warnf("config harvest: walking %s: %v", root, err)
		}
	}
	rc.Log.Infof("config harvest: %d credential(s) recovered", found)
	return nil, nil
}

// ConnString is one parsed-out credential, with enough context
// (host/database) that a report reader can tell at a glance which
// system it unlocks.
type ConnString struct {
	Engine   string
	Host     string
	User     string
	Pass     string
	Database string
}

var (
	// dotEnvVar matches KEY=VALUE lines, tolerating optional quotes and
	// the handful of prefix conventions real .env files use
	// (DB_PASSWORD, DATABASE_PASSWORD, MYSQL_PASSWORD, ...).
	dotEnvVar = regexp.MustCompile(`(?im)^\s*([A-Z0-9_]+)\s*=\s*"?([^"\n]*)"?\s*$`)

	// wpConfigDefine matches PHP's define('KEY', 'VALUE'); as used by
	// wp-config.php for DB_NAME/DB_USER/DB_PASSWORD/DB_HOST.
	wpConfigDefine = regexp.MustCompile(`(?i)define\(\s*['"](DB_(?:NAME|USER|PASSWORD|HOST))['"]\s*,\s*['"]([^'"]*)['"]\s*\)`)

	// adoNetConnString matches the Server=...;Database=...;User
	// Id=...;Password=...; shape shared by web.config's
	// connectionStrings, appsettings.json's ConnectionStrings values,
	// and IIS applicationHost.config — a semicolon-delimited key=value
	// list is a single pattern regardless of which XML/JSON envelope
	// it's embedded in.
	adoNetConnString = regexp.MustCompile(`(?i)(?:Data Source|Server)\s*=\s*([^;'"]+).*?(?:Initial Catalog|Database)\s*=\s*([^;'"]+).*?(?:User Id|Uid|User)\s*=\s*([^;'"]+).*?(?:Password|Pwd)\s*=\s*([^;'"]*)`)

	// tomcatResourceAttr matches Apache/Tomcat context.xml's <Resource
	// .../> attributes: url="jdbc:mysql://host/db" username="u"
	// password="p".
	tomcatResourceURL      = regexp.MustCompile(`url\s*=\s*"jdbc:(\w+)://([^/"]+)/([^"?]+)`)
	tomcatResourceUser     = regexp.MustCompile(`username\s*=\s*"([^"]*)"`)
	tomcatResourcePassword = regexp.MustCompile(`password\s*=\s*"([^"]*)"`)
)

// ExtractConnectionStrings tries every known shape against content and
// returns whatever it found. Exported (and kept pure — no filesystem,
// no network) specifically so it's unit-testable against fixture
// strings without needing real files on disk for every format.
func ExtractConnectionStrings(content string) []ConnString {
	var out []ConnString

	if cs, ok := extractDotEnv(content); ok {
		out = append(out, cs)
	}
	if cs, ok := extractWPConfig(content); ok {
		out = append(out, cs)
	}
	if cs, ok := extractADONet(content); ok {
		out = append(out, cs)
	}
	if cs, ok := extractTomcatResource(content); ok {
		out = append(out, cs)
	}
	return out
}

func extractDotEnv(content string) (ConnString, bool) {
	vals := map[string]string{}
	for _, m := range dotEnvVar.FindAllStringSubmatch(content, -1) {
		key := strings.ToUpper(m[1])
		vals[key] = m[2]
	}
	user := firstNonEmpty(vals, "DB_USER", "DATABASE_USER", "MYSQL_USER", "PGUSER", "POSTGRES_USER")
	pass := firstNonEmpty(vals, "DB_PASSWORD", "DB_PASS", "DATABASE_PASSWORD", "MYSQL_PASSWORD", "PGPASSWORD", "POSTGRES_PASSWORD")
	if user == "" && pass == "" {
		return ConnString{}, false
	}
	return ConnString{
		Engine:   "",
		Host:     firstNonEmpty(vals, "DB_HOST", "DATABASE_HOST", "MYSQL_HOST", "PGHOST"),
		User:     user,
		Pass:     pass,
		Database: firstNonEmpty(vals, "DB_NAME", "DB_DATABASE", "DATABASE_NAME", "MYSQL_DATABASE", "PGDATABASE"),
	}, true
}

func firstNonEmpty(vals map[string]string, keys ...string) string {
	for _, k := range keys {
		if v, ok := vals[k]; ok && v != "" {
			return v
		}
	}
	return ""
}

func extractWPConfig(content string) (ConnString, bool) {
	vals := map[string]string{}
	for _, m := range wpConfigDefine.FindAllStringSubmatch(content, -1) {
		vals[strings.ToUpper(m[1])] = m[2]
	}
	if vals["DB_USER"] == "" && vals["DB_PASSWORD"] == "" {
		return ConnString{}, false
	}
	return ConnString{
		Engine:   "mysql", // wp-config.php is always MySQL/MariaDB
		Host:     vals["DB_HOST"],
		User:     vals["DB_USER"],
		Pass:     vals["DB_PASSWORD"],
		Database: vals["DB_NAME"],
	}, true
}

func extractADONet(content string) (ConnString, bool) {
	m := adoNetConnString.FindStringSubmatch(content)
	if m == nil {
		return ConnString{}, false
	}
	return ConnString{
		Engine:   "mssql", // this shape is the ADO.NET/SQL Server convention the spec's web.config/appsettings.json/IIS entries use
		Host:     strings.TrimSpace(m[1]),
		Database: strings.TrimSpace(m[2]),
		User:     strings.TrimSpace(m[3]),
		Pass:     strings.TrimSpace(m[4]),
	}, true
}

func extractTomcatResource(content string) (ConnString, bool) {
	m := tomcatResourceURL.FindStringSubmatch(content)
	if m == nil {
		return ConnString{}, false
	}
	cs := ConnString{
		Engine:   normalizeJDBCEngine(m[1]),
		Host:     stripPort(m[2]),
		Database: m[3],
	}
	if um := tomcatResourceUser.FindStringSubmatch(content); um != nil {
		cs.User = um[1]
	}
	if pm := tomcatResourcePassword.FindStringSubmatch(content); pm != nil {
		cs.Pass = pm[1]
	}
	if cs.User == "" && cs.Pass == "" {
		return ConnString{}, false
	}
	return cs, true
}

// stripPort trims a trailing ":port" from a JDBC URL's host[:port]
// segment, so Host is directly comparable with the --host value the
// operator passes elsewhere in the tool.
func stripPort(hostPort string) string {
	if idx := strings.LastIndex(hostPort, ":"); idx >= 0 {
		return hostPort[:idx]
	}
	return hostPort
}

func normalizeJDBCEngine(jdbcTag string) string {
	switch strings.ToLower(jdbcTag) {
	case "mysql", "mariadb":
		return "mysql"
	case "postgresql", "postgres":
		return "postgres"
	case "sqlserver":
		return "mssql"
	default:
		return fmt.Sprintf("jdbc:%s", jdbcTag)
	}
}
