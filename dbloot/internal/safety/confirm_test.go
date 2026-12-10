package safety

import (
	"errors"
	"testing"

	"github.com/redr0se3/rosies-mousekatoolkit/dbloot/internal/config"
)

type testLogger struct{}

func (testLogger) Infof(string, ...any) {}
func (testLogger) Warnf(string, ...any) {}

func TestExploitGate_Act_NotAuthorized(t *testing.T) {
	gate := NewExploitGate(&config.ConfirmExploit{}, testLogger{})
	ran := false

	executed, err := gate.Act("xp_cmdshell", func() error {
		ran = true
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if executed {
		t.Error("expected executed=false when the action is not authorized")
	}
	if ran {
		t.Fatal("the gated function must NOT run when the action is not authorized — this is the whole point of the gate")
	}
}

func TestExploitGate_Act_AuthorizedAll(t *testing.T) {
	gate := NewExploitGate(&config.ConfirmExploit{All: true}, testLogger{})
	ran := false

	executed, err := gate.Act("xp_cmdshell", func() error {
		ran = true
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !executed || !ran {
		t.Error("expected the gated function to run when --confirm-exploit (bare) authorized all actions")
	}
}

func TestExploitGate_Act_AuthorizedScoped(t *testing.T) {
	gate := NewExploitGate(&config.ConfirmExploit{Actions: map[string]bool{"xp_cmdshell": true}}, testLogger{})

	if executed, _ := gate.Act("xp_cmdshell", func() error { return nil }); !executed {
		t.Error("expected xp_cmdshell to run when explicitly scoped")
	}

	ran := false
	executed, _ := gate.Act("copy_from_program", func() error { ran = true; return nil })
	if executed || ran {
		t.Error("expected copy_from_program to stay blocked when only xp_cmdshell was scoped-authorized")
	}
}

func TestExploitGate_Act_PropagatesError(t *testing.T) {
	gate := NewExploitGate(&config.ConfirmExploit{All: true}, testLogger{})
	wantErr := errors.New("boom")

	executed, err := gate.Act("xp_cmdshell", func() error { return wantErr })
	if !executed {
		t.Error("expected executed=true even though the action's own function failed")
	}
	if !errors.Is(err, wantErr) {
		t.Errorf("expected the underlying error to propagate, got %v", err)
	}
}

func TestExploitGate_Allowed(t *testing.T) {
	gate := NewExploitGate(&config.ConfirmExploit{Actions: map[string]bool{"a": true}}, testLogger{})
	if !gate.Allowed("a") {
		t.Error("expected a to be allowed")
	}
	if gate.Allowed("b") {
		t.Error("expected b to not be allowed")
	}
}
