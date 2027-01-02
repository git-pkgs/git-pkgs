package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

// Read as a pattern, [ab] matches the directory a and not itself.
func TestRemoveUpgradeFilesReadsThePathLiterally(t *testing.T) {
	parent := t.TempDir()
	dbPath := filepath.Join(parent, "[ab]", "pkgs.sqlite3")
	leftover := dbPath + ".upgrade-123"
	neighbour := filepath.Join(parent, "a", "pkgs.sqlite3.upgrade-123")
	for _, path := range []string{dbPath, leftover, leftover + "-wal", neighbour} {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0644); err != nil {
			t.Fatal(err)
		}
	}

	removeUpgradeFiles(dbPath)

	for path, want := range map[string]bool{
		dbPath:            true,
		leftover:          false,
		leftover + "-wal": false,
		neighbour:         true,
	} {
		_, err := os.Stat(path)
		if got := err == nil; got != want {
			t.Errorf("%s exists = %v, want %v", path, got, want)
		}
	}
}
