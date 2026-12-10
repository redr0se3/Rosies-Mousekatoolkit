package shared

import (
	"reflect"
	"testing"
)

func TestMatchLootColumns(t *testing.T) {
	keywords := []string{"pass", "pwd", "secret", "token", "key", "ssn", "email", "admin", "credit", "cvv"}

	tests := []struct {
		name    string
		columns []string
		want    []string
	}{
		{
			name:    "substring match on password-shaped names",
			columns: []string{"id", "username", "password_hash", "user_pwd"},
			want:    []string{"password_hash", "user_pwd"},
		},
		{
			name:    "case insensitive",
			columns: []string{"EMAIL_ADDRESS", "AdminFlag"},
			want:    []string{"EMAIL_ADDRESS", "AdminFlag"},
		},
		{
			name:    "no match",
			columns: []string{"id", "created_at", "widget_count"},
			want:    nil,
		},
		{
			name:    "empty inputs",
			columns: nil,
			want:    nil,
		},
		{
			name:    "credit card adjacent columns",
			columns: []string{"cc_number", "cvv_code", "credit_limit"},
			want:    []string{"cvv_code", "credit_limit"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := MatchLootColumns(tc.columns, keywords)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("MatchLootColumns(%v) = %v, want %v", tc.columns, got, tc.want)
			}
		})
	}
}

// A classic false-positive regression a naive implementation would hit:
// matching "key" as a substring also matches "monkey" or "turkey" — the
// spec's keyword list accepts that trade-off (recall over precision for
// a tool whose job is "flag for review," not "confirm positively"), but
// this test documents the behavior explicitly so a future change to the
// matching strategy (e.g. word-boundary matching) is a deliberate
// decision, not an accidental regression no one noticed.
func TestMatchLootColumns_SubstringNotWordBoundary(t *testing.T) {
	got := MatchLootColumns([]string{"turkey_dinner", "monkey_bars"}, []string{"key"})
	want := []string{"turkey_dinner", "monkey_bars"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v (substring matching is intentional — see comment)", got, want)
	}
}
