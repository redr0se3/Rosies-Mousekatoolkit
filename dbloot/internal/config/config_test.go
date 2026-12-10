package config

import "testing"

func TestParseConfirmExploit(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		wantAll  bool
		wantActs []string
	}{
		{"absent/default", "false", false, nil},
		{"explicit zero", "0", false, nil},
		{"empty string", "", false, nil},
		{"bare true", "true", true, nil},
		{"numeric true", "1", true, nil},
		{"single action", "xp_cmdshell", false, []string{"xp_cmdshell"}},
		{"multiple actions", "xp_cmdshell,copy_from_program", false, []string{"xp_cmdshell", "copy_from_program"}},
		{"actions with stray whitespace", " xp_cmdshell , copy_from_program ", false, []string{"xp_cmdshell", "copy_from_program"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseConfirmExploit(tc.raw)
			if got.All != tc.wantAll {
				t.Errorf("All = %v, want %v", got.All, tc.wantAll)
			}
			for _, a := range tc.wantActs {
				if !got.Actions[a] {
					t.Errorf("expected action %q to be authorized, Actions=%v", a, got.Actions)
				}
			}
		})
	}
}

// The fail-closed default is the one property this whole tool is
// built around — if a zero-value ConfirmExploit ever started allowing
// an action, every exploit gate downstream would silently start
// executing by default. This test exists specifically to catch that
// regression, not just to exercise the happy path.
func TestConfirmExploit_FailClosedByDefault(t *testing.T) {
	var zero ConfirmExploit
	if zero.Allows("xp_cmdshell") {
		t.Fatal("a zero-value ConfirmExploit must not authorize any action")
	}

	var nilPtr *ConfirmExploit
	if nilPtr.Allows("xp_cmdshell") {
		t.Fatal("a nil *ConfirmExploit must not authorize any action (nil-safe fail-closed)")
	}
}

func TestConfirmExploit_ScopedActionDoesNotLeak(t *testing.T) {
	c := ParseConfirmExploit("xp_cmdshell")
	if !c.Allows("xp_cmdshell") {
		t.Error("expected xp_cmdshell to be authorized")
	}
	if c.Allows("copy_from_program") {
		t.Error("expected copy_from_program to remain unauthorized when only xp_cmdshell was scoped")
	}
}

func TestRunConfig_Validate(t *testing.T) {
	cfg := &RunConfig{Engine: EngineMySQL, Host: "10.10.10.5", User: "root"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Port != 3306 {
		t.Errorf("expected default MySQL port 3306, got %d", cfg.Port)
	}
	if cfg.OutPath != "findings.json" {
		t.Errorf("expected default out path, got %q", cfg.OutPath)
	}
	if cfg.Confirm == nil || cfg.Confirm.All {
		t.Error("expected a non-nil, fail-closed default ConfirmExploit when none was set")
	}
}

func TestRunConfig_Validate_MissingRequiredFields(t *testing.T) {
	tests := []struct {
		name string
		cfg  RunConfig
	}{
		{"no engine", RunConfig{Host: "h", User: "u"}},
		{"no host", RunConfig{Engine: EngineMySQL, User: "u"}},
		{"no user", RunConfig{Engine: EngineMySQL, Host: "h"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Error("expected an error for a missing required field")
			}
		})
	}
}

func TestParseEngine(t *testing.T) {
	for _, valid := range []string{"mysql", "MySQL", "mssql", "postgres", "POSTGRES"} {
		if _, err := ParseEngine(valid); err != nil {
			t.Errorf("ParseEngine(%q) unexpected error: %v", valid, err)
		}
	}
	if _, err := ParseEngine("oracle"); err == nil {
		t.Error("expected an error for an unsupported engine (no auto-detection, no silent fallback)")
	}
}
