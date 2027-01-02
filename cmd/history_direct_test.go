package cmd_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/git-pkgs/git-pkgs/internal/database"
)

// A version that stops being a direct dependency keeps its number and scope,
// so its entry has no previous value to print.
func TestHistoryOfDirectPackageThatBecomesTransitive(t *testing.T) {
	dir := createTestRepo(t)
	lock := func(root, top string) string {
		return `{"name": "app", "lockfileVersion": 3, "packages": {"": {"name": "app", ` + root + `"dependencies": {"send": "0.16.0"}}, ` + top + `
"node_modules/send": {"version": "0.16.0"}, "node_modules/send/node_modules/ms": {"version": "2.0.0"}}}`
	}
	addFileAndCommit(t, dir, "package-lock.json",
		lock(`"devDependencies": {"ms": "2.0.0"}, `, `"node_modules/ms": {"version": "2.0.0", "dev": true}, `), "Add ms and send")
	addFileAndCommit(t, dir, "package-lock.json", lock("", ""), "Remove ms")
	t.Cleanup(chdir(t, dir))
	run := func(args ...string) string {
		t.Helper()
		stdout, stderr, err := runCmd(t, args...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, stderr)
		}
		return stdout
	}
	run("init", "--no-hooks")
	history := run("history", "ms", "--color=never")
	if !strings.Contains(history, " Added 2.0.0\n") || !strings.Contains(history, " Updated 2.0.0\n") {
		t.Errorf("want one entry for each commit, got:\n%s", history)
	}

	db, err := database.Open(filepath.Join(dir, ".git", "pkgs.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var direct []bool
	rows, err := db.Query(`SELECT direct FROM dependency_snapshots WHERE name = 'ms' ORDER BY commit_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var d bool
		if err := rows.Scan(&d); err != nil {
			t.Fatal(err)
		}
		direct = append(direct, d)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(direct, []bool{true, false}) {
		t.Errorf("ms is stored with direct %v, want true, then false", direct)
	}
}
