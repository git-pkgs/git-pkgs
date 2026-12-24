package cmd_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/git-pkgs/git-pkgs/internal/database"
)

func TestUpgradeReindexesEveryTrackedBranch(t *testing.T) {
	repoDir := createTestRepo(t)
	addFileAndCommit(t, repoDir, "package.json", `{
  "name": "example",
  "dependencies": {"express": "4.18.2"}
}`, "Add express")

	// "alpha" sorts before "main", so the default branch is not simply the
	// first by name. "gone" is tracked and then deleted from the repository.
	upgradeTestGit(t, repoDir, "checkout", "-b", "alpha")
	addFileAndCommit(t, repoDir, "package.json", `{
  "name": "example",
  "dependencies": {"express": "4.18.2", "lodash": "4.17.21"}
}`, "Add lodash")
	upgradeTestGit(t, repoDir, "checkout", "main")
	upgradeTestGit(t, repoDir, "branch", "gone")

	cleanup := chdir(t, repoDir)
	defer cleanup()

	if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	for _, branch := range []string{"alpha", "gone"} {
		if _, _, err := runCmd(t, "branch", "add", branch); err != nil {
			t.Fatalf("branch add %s failed: %v", branch, err)
		}
	}
	setTestDatabaseSchemaVersion(t, repoDir, database.SchemaVersion-1, true)
	upgradeTestGit(t, repoDir, "branch", "-D", "gone")

	// A directory with the name of a tracked branch must not make the
	// branch name ambiguous to git.
	if err := os.Mkdir(filepath.Join(repoDir, "alpha"), 0755); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, err := runCmd(t, "upgrade")
	if err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	if !strings.Contains(stdout, `Reindexed branch "alpha": 2 commits, 2 with dependency changes`) {
		t.Errorf("upgrade output does not report the reindexed branch:\n%s", stdout)
	}
	if !strings.Contains(stderr, `tracked branch "gone" is no longer in the repository`) {
		t.Errorf("upgrade did not warn about the deleted branch:\n%s", stderr)
	}

	db, err := database.Open(filepath.Join(repoDir, ".git", "pkgs.sqlite3"))
	if err != nil {
		t.Fatalf("opening database: %v", err)
	}
	defer func() { _ = db.Close() }()

	version, err := db.SchemaVersion()
	if err != nil {
		t.Fatalf("reading schema version: %v", err)
	}
	if version != database.SchemaVersion {
		t.Errorf("schema version after upgrade = %d, want %d", version, database.SchemaVersion)
	}

	branches, err := db.GetBranches()
	if err != nil {
		t.Fatalf("listing branches: %v", err)
	}
	commits := map[string]int{}
	for _, branch := range branches {
		commits[branch.Name] = branch.CommitCount
	}
	if len(commits) != 2 || commits["main"] != 1 || commits["alpha"] != 2 {
		t.Errorf("tracked branches after upgrade = %v, want main with 1 commit and alpha with 2", commits)
	}

	defaultBranch, err := db.GetDefaultBranch()
	if err != nil {
		t.Fatalf("getting default branch: %v", err)
	}
	if defaultBranch.Name != "main" {
		t.Errorf("default branch after upgrade = %q, want main", defaultBranch.Name)
	}

	// Each branch is rebuilt at its own tip.
	for branch, want := range map[string]int{"main": 1, "alpha": 2} {
		info, err := db.GetBranch(branch)
		if err != nil {
			t.Fatalf("getting branch %s: %v", branch, err)
		}
		deps, err := db.GetLatestDependencies(info.ID)
		if err != nil {
			t.Fatalf("getting dependencies of %s: %v", branch, err)
		}
		if len(deps) != want {
			t.Errorf("%s has %d dependencies after upgrade, want %d", branch, len(deps), want)
		}
	}
}

func upgradeTestGit(t *testing.T, repoDir string, args ...string) {
	t.Helper()
	gitCmd := exec.Command("git", args...)
	gitCmd.Dir = repoDir
	if out, err := gitCmd.CombinedOutput(); err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}
