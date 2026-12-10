package recon

import "testing"

func TestExtractConnectionStrings_DotEnv(t *testing.T) {
	content := "APP_NAME=demo\nDB_HOST=10.10.14.5\nDB_USER=webapp\nDB_PASSWORD=\"S3cr3t!\"\nDB_NAME=appdb\n"
	got := ExtractConnectionStrings(content)
	if len(got) != 1 {
		t.Fatalf("expected 1 connection string, got %d: %+v", len(got), got)
	}
	cs := got[0]
	if cs.User != "webapp" || cs.Pass != "S3cr3t!" || cs.Host != "10.10.14.5" || cs.Database != "appdb" {
		t.Errorf("unexpected parse: %+v", cs)
	}
}

func TestExtractConnectionStrings_WPConfig(t *testing.T) {
	content := `<?php
define('DB_NAME', 'wordpress');
define('DB_USER', 'wp_admin');
define('DB_PASSWORD', 'hunter2');
define('DB_HOST', 'localhost');
`
	got := ExtractConnectionStrings(content)
	if len(got) != 1 {
		t.Fatalf("expected 1 connection string, got %d: %+v", len(got), got)
	}
	cs := got[0]
	if cs.Engine != "mysql" || cs.User != "wp_admin" || cs.Pass != "hunter2" || cs.Database != "wordpress" || cs.Host != "localhost" {
		t.Errorf("unexpected parse: %+v", cs)
	}
}

func TestExtractConnectionStrings_ADONet(t *testing.T) {
	content := `<connectionStrings>
  <add name="Default" connectionString="Data Source=SQL01;Initial Catalog=AppDB;User Id=svc_app;Password=P@ssw0rd123;" providerName="System.Data.SqlClient" />
</connectionStrings>`
	got := ExtractConnectionStrings(content)
	if len(got) != 1 {
		t.Fatalf("expected 1 connection string, got %d: %+v", len(got), got)
	}
	cs := got[0]
	if cs.Host != "SQL01" || cs.Database != "AppDB" || cs.User != "svc_app" || cs.Pass != "P@ssw0rd123" {
		t.Errorf("unexpected parse: %+v", cs)
	}
}

func TestExtractConnectionStrings_TomcatResource(t *testing.T) {
	content := `<Resource name="jdbc/AppDB" auth="Container" type="javax.sql.DataSource"
  url="jdbc:postgresql://db.internal:5432/appdb" username="appuser" password="hunter2" />`
	got := ExtractConnectionStrings(content)
	if len(got) != 1 {
		t.Fatalf("expected 1 connection string, got %d: %+v", len(got), got)
	}
	cs := got[0]
	if cs.Engine != "postgres" || cs.Host != "db.internal" || cs.Database != "appdb" || cs.User != "appuser" || cs.Pass != "hunter2" {
		t.Errorf("unexpected parse: %+v", cs)
	}
}

func TestExtractConnectionStrings_NoCredentials(t *testing.T) {
	content := "APP_NAME=demo\nDEBUG=true\n"
	got := ExtractConnectionStrings(content)
	if len(got) != 0 {
		t.Errorf("expected no connection strings from a credential-free file, got %+v", got)
	}
}
