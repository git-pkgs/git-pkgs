package cmd_test

import (
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/git-pkgs/git-pkgs/internal/database"
)

func TestUpgradeKeepsDatabaseWhenIndexingFails(t *testing.T) {
	repoDir := createTestRepo(t)
	addFileAndCommit(t, repoDir, "package.json", `{
  "name": "example",
  "dependencies": {"express": "4.18.2"}
}`, "Add express")

	cleanup := chdir(t, repoDir)
	defer cleanup()

	if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	if _, _, err := runCmd(t, "notes", "add", "pkg:npm/express", "-m", "Review before updating"); err != nil {
		t.Fatalf("notes add failed: %v", err)
	}
	const olderVersion = 17
	setTestDatabaseSchemaVersion(t, repoDir, olderVersion, true)

	// The tracked branch no longer resolves, so indexing cannot start.
	renameBranch(t, repoDir, "renamed")

	if _, _, err := runCmd(t, "upgrade"); err == nil {
		t.Fatal("upgrade succeeded although the tracked branch cannot be resolved")
	}

	dbPath := filepath.Join(repoDir, ".git", "pkgs.sqlite3")
	version, notes, snapshots := upgradeTestState(t, dbPath)
	if version != olderVersion {
		t.Errorf("schema version after failed upgrade = %d, want %d", version, olderVersion)
	}
	if notes != 1 {
		t.Errorf("notes after failed upgrade = %d, want 1", notes)
	}
	if snapshots != 1 {
		t.Errorf("snapshots after failed upgrade = %d, want 1", snapshots)
	}
	assertNoUpgradeFiles(t, dbPath)

	// With the checkout fixed, the same command upgrades the database.
	renameBranch(t, repoDir, "main")

	if _, _, err := runCmd(t, "upgrade"); err != nil {
		t.Fatalf("upgrade after restoring the branch failed: %v", err)
	}
	version, _, snapshots = upgradeTestState(t, dbPath)
	if version != database.SchemaVersion {
		t.Errorf("schema version after upgrade = %d, want %d", version, database.SchemaVersion)
	}
	if snapshots != 1 {
		t.Errorf("snapshots after upgrade = %d, want 1", snapshots)
	}
	assertNoUpgradeFiles(t, dbPath)
}

func TestUpgradeReplacesFilesLeftByInterruptedUpgrade(t *testing.T) {
	repoDir := createTestRepo(t)
	addFileAndCommit(t, repoDir, "package.json", `{
  "name": "example",
  "dependencies": {"express": "4.18.2"}
}`, "Add express")

	cleanup := chdir(t, repoDir)
	defer cleanup()

	if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	setTestDatabaseSchemaVersion(t, repoDir, database.SchemaVersion-1, true)

	// An upgrade that was killed part way leaves a half-built database behind.
	dbPath := filepath.Join(repoDir, ".git", "pkgs.sqlite3")
	leftover, err := database.Create(dbPath + ".upgrade")
	if err != nil {
		t.Fatalf("creating leftover database: %v", err)
	}
	if _, err := leftover.Exec("INSERT INTO branches (name) VALUES ('stale')"); err != nil {
		t.Fatalf("writing leftover database: %v", err)
	}
	if err := leftover.Close(); err != nil {
		t.Fatalf("closing leftover database: %v", err)
	}

	if _, _, err := runCmd(t, "upgrade"); err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}

	db, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("opening database: %v", err)
	}
	defer func() { _ = db.Close() }()
	branches, err := db.GetBranches()
	if err != nil {
		t.Fatalf("listing branches: %v", err)
	}
	if len(branches) != 1 || branches[0].Name != "main" {
		t.Errorf("branches after upgrade = %+v, want only main", branches)
	}
	assertNoUpgradeFiles(t, dbPath)
}

func renameBranch(t *testing.T, repoDir, name string) {
	t.Helper()
	gitCmd := exec.Command("git", "branch", "-m", name)
	gitCmd.Dir = repoDir
	if out, err := gitCmd.CombinedOutput(); err != nil {
		t.Fatalf("renaming branch to %s: %v\n%s", name, err, out)
	}
}

// upgradeTestState reads the schema version and the number of notes and
// dependency snapshots straight from the database file.
func upgradeTestState(t *testing.T, dbPath string) (version, notes, snapshots int) {
	t.Helper()
	db, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("opening database: %v", err)
	}
	defer func() { _ = db.Close() }()

	version, err = db.SchemaVersion()
	if err != nil {
		t.Fatalf("reading schema version: %v", err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM notes").Scan(&notes); err != nil {
		t.Fatalf("counting notes: %v", err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM dependency_snapshots").Scan(&snapshots); err != nil {
		t.Fatalf("counting snapshots: %v", err)
	}
	return version, notes, snapshots
}

func assertNoUpgradeFiles(t *testing.T, dbPath string) {
	t.Helper()
	left, err := filepath.Glob(dbPath + ".upgrade*")
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Errorf("upgrade left files behind: %v", left)
	}
}
