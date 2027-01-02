package cmd_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestUpgradeKeepsEveryBranchWhenALaterOneFails(t *testing.T) {
	repoDir := createTestRepo(t)
	addFileAndCommit(t, repoDir, "package.json", `{
  "name": "example",
  "dependencies": {"express": "4.18.2"}
}`, "Add express")
	upgradeTestGit(t, repoDir, "checkout", "-b", "feature")
	addFileAndCommit(t, repoDir, "a.txt", "a", "Add a")
	missing := getGitSHA(t, repoDir, "HEAD")
	addFileAndCommit(t, repoDir, "b.txt", "b", "Add b")
	upgradeTestGit(t, repoDir, "checkout", "main")

	cleanup := chdir(t, repoDir)
	defer cleanup()

	if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	if _, _, err := runCmd(t, "branch", "add", "feature"); err != nil {
		t.Fatalf("branch add failed: %v", err)
	}
	const olderVersion = database.SchemaVersion - 1
	setTestDatabaseSchemaVersion(t, repoDir, olderVersion, true)

	// The branch still resolves, but its history can no longer be read.
	if err := os.Remove(filepath.Join(repoDir, ".git", "objects", missing[:2], missing[2:])); err != nil {
		t.Fatal(err)
	}

	_, _, err := runCmd(t, "upgrade")
	if err == nil || !strings.Contains(err.Error(), `indexing branch "feature"`) {
		t.Fatalf("upgrade error = %v, want it to name the feature branch", err)
	}

	dbPath := filepath.Join(repoDir, ".git", "pkgs.sqlite3")
	if version, _, _ := upgradeTestState(t, dbPath); version != olderVersion {
		t.Errorf("schema version after failed upgrade = %d, want %d", version, olderVersion)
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
	if len(branches) != 2 {
		t.Errorf("branches after failed upgrade = %+v, want main and feature", branches)
	}
	assertNoUpgradeFiles(t, dbPath)
}

func TestUpgradeRemovesFilesOfAnInterruptedUpgrade(t *testing.T) {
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

	// The half-built database of an upgrade that was stopped with Ctrl-C.
	dbPath := filepath.Join(repoDir, ".git", "pkgs.sqlite3")
	leftoverPath := dbPath + ".upgrade-123"
	leftover, err := database.Create(leftoverPath)
	if err != nil {
		t.Fatalf("creating leftover database: %v", err)
	}
	if _, err := leftover.Exec("INSERT INTO branches (name) VALUES ('leftover')"); err != nil {
		t.Fatalf("writing leftover database: %v", err)
	}
	if err := leftover.Close(); err != nil {
		t.Fatalf("closing leftover database: %v", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.WriteFile(leftoverPath+suffix, []byte("leftover"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	if _, _, err := runCmd(t, "upgrade"); err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}

	assertNoUpgradeFiles(t, dbPath)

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
}

// The log of the existing database is removed when the new one takes its
// place, so the upgrade stops while another process still needs that log.
func TestUpgradeStopsWhileTheDatabaseIsInUse(t *testing.T) {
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

	// A reader that started before the schema version was written.
	dbPath := filepath.Join(repoDir, ".git", "pkgs.sqlite3")
	reader, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("opening reader: %v", err)
	}
	defer func() { _ = reader.Close() }()
	tx, err := reader.Begin()
	if err != nil {
		t.Fatalf("starting read: %v", err)
	}
	var branches int
	if err := tx.QueryRow("SELECT COUNT(*) FROM branches").Scan(&branches); err != nil {
		t.Fatalf("reading: %v", err)
	}
	const olderVersion = database.SchemaVersion - 1
	setTestDatabaseSchemaVersion(t, repoDir, olderVersion, true)

	_, _, err = runCmd(t, "upgrade")
	if err == nil || !strings.Contains(err.Error(), "database is in use") {
		t.Fatalf("upgrade error = %v, want it to say the database is in use", err)
	}
	assertNoUpgradeFiles(t, dbPath)

	if err := tx.Rollback(); err != nil {
		t.Fatalf("ending read: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("closing reader: %v", err)
	}
	if version, _, _ := upgradeTestState(t, dbPath); version != olderVersion {
		t.Errorf("schema version after the stopped upgrade = %d, want %d", version, olderVersion)
	}

	if _, _, err := runCmd(t, "upgrade"); err != nil {
		t.Fatalf("upgrade after the reader finished failed: %v", err)
	}
	if version, _, _ := upgradeTestState(t, dbPath); version != database.SchemaVersion {
		t.Errorf("schema version after upgrade = %d, want %d", version, database.SchemaVersion)
	}
	assertNoUpgradeFiles(t, dbPath)
}

func TestUpgradeKeepsNotesAndCaches(t *testing.T) {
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
	const packagePURL = "pkg:npm/express"
	if _, _, err := runCmd(t, "notes", "add", packagePURL, "-m", "Review before updating"); err != nil {
		t.Fatalf("notes add failed: %v", err)
	}
	dbPath := filepath.Join(repoDir, ".git", "pkgs.sqlite3")
	seedUpgradeCaches(t, dbPath, packagePURL)
	const olderVersion = 15
	setTestDatabaseSchemaVersion(t, repoDir, olderVersion, true)

	if _, _, err := runCmd(t, "upgrade"); err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}

	version, _, snapshots := upgradeTestState(t, dbPath)
	if version != database.SchemaVersion || snapshots != 1 {
		t.Errorf("after upgrade: schema version %d with %d snapshots, want %d with 1", version, snapshots, database.SchemaVersion)
	}
	stdout, _, err := runCmd(t, "notes", "list")
	if err != nil {
		t.Fatalf("notes list failed: %v", err)
	}
	if !strings.Contains(stdout, packagePURL) || !strings.Contains(stdout, "Review before updating") {
		t.Errorf("notes after upgrade = %q, want the note on %s", stdout, packagePURL)
	}
	stdout, stderr, err := runCmd(t, "licenses", "--offline")
	if err != nil {
		t.Fatalf("licenses --offline failed: %v\n%s", err, stderr)
	}
	if !strings.Contains(stdout, "MIT") {
		t.Errorf("licenses after upgrade = %q, want the cached MIT", stdout)
	}

	db, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("opening database: %v", err)
	}
	defer func() { _ = db.Close() }()
	versions, err := db.GetCachedVersionList(packagePURL, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 1 {
		t.Errorf("cached versions after upgrade = %+v, want one", versions)
	}
	vulns, err := db.GetVulnerabilitiesForPackage("npm", "express")
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 || vulns[0].ID != "GHSA-test" {
		t.Errorf("cached vulnerabilities after upgrade = %+v, want GHSA-test", vulns)
	}
	assertNoUpgradeFiles(t, dbPath)
}

func seedUpgradeCaches(t *testing.T, dbPath, packagePURL string) {
	t.Helper()
	db, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("opening database: %v", err)
	}
	defer func() { _ = db.Close() }()

	versions := []database.CachedVersion{{PURL: packagePURL + "@4.18.2", PackagePURL: packagePURL, License: "MIT"}}
	for _, err := range []error{
		db.SavePackageEnrichment(packagePURL, "npm", "express", "4.18.2", "MIT", "", "test"),
		db.SaveVersionList(packagePURL, versions),
		db.InsertVulnerability(database.Vulnerability{ID: "GHSA-test", Severity: "high"}),
		db.InsertVulnerabilityPackage(database.VulnerabilityPackage{VulnerabilityID: "GHSA-test", Ecosystem: "npm", PackageName: "express"}),
	} {
		if err != nil {
			t.Fatalf("filling caches: %v", err)
		}
	}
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
