package mysql

import "testing"

func TestWithinDir(t *testing.T) {
	tests := []struct {
		name string
		path string
		dir  string
		want bool
	}{
		{"exact match", "/usr/lib/mysql/plugin", "/usr/lib/mysql/plugin", true},
		{"exact match, trailing slash on dir", "/usr/lib/mysql/plugin", "/usr/lib/mysql/plugin/", true},
		{"exact match, trailing slash on path", "/usr/lib/mysql/plugin/", "/usr/lib/mysql/plugin", true},
		{"plugin dir nested under restricted dir", "/var/lib/mysql-files/plugin", "/var/lib/mysql-files", true},
		{"plugin dir NOT under restricted dir", "/usr/lib/mysql/plugin", "/var/lib/mysql-files", false},
		{
			// The regression this test exists to catch: a naive
			// strings.HasPrefix(path, dir) would treat
			// "/var/lib/mysql-files-evil" as "within"
			// "/var/lib/mysql-files" purely because one string is a
			// textual prefix of the other, even though they are
			// sibling directories with no containment relationship at
			// all. withinDir requires the next character after the
			// prefix to be a path separator specifically so this
			// doesn't happen.
			name: "sibling directory with shared prefix is NOT within",
			path: "/var/lib/mysql-files-evil",
			dir:  "/var/lib/mysql-files",
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := withinDir(tc.path, tc.dir); got != tc.want {
				t.Errorf("withinDir(%q, %q) = %v, want %v", tc.path, tc.dir, got, tc.want)
			}
		})
	}
}
