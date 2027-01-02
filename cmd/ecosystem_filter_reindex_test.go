package cmd_test

import (
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/git-pkgs/git-pkgs/internal/database"
)

func changeEcosystems(t *testing.T, repoDir string) []string {
	t.Helper()

	db, err := database.Open(filepath.Join(repoDir, ".git", "pkgs.sqlite3"))
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer func() { _ = db.Close() }()

	rows, err := db.Query("SELECT DISTINCT ecosystem FROM dependency_changes")
	if err != nil {
		t.Fatalf("failed to query ecosystems: %v", err)
	}
	defer func() { _ = rows.Close() }()

	var ecosystems []string
	for rows.Next() {
		var ecosystem string
		if err := rows.Scan(&ecosystem); err != nil {
			t.Fatal(err)
		}
		ecosystems = append(ecosystems, ecosystem)
	}
	sort.Strings(ecosystems)
	return ecosystems
}

func addWorkflowCommits(t *testing.T, repoDir string) {
	t.Helper()

	for _, version := range []string{"v3", "v4"} {
		workflow := "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@" + version + "\n"
		addFileAndCommit(t, repoDir, ".github/workflows/ci.yml", workflow, "Use checkout "+version)
	}
}

func TestUpgradeAppliesTheIgnoredEcosystems(t *testing.T) {
	repoDir := createTestRepo(t)
	addFileAndCommit(t, repoDir, "package.json", `{"name": "example", "dependencies": {"express": "4.18.2"}}`, "Add express")
	addWorkflowCommits(t, repoDir)
	setGitConfig(t, repoDir, "pkgs.ignoredEcosystems", "github-actions")

	cleanup := chdir(t, repoDir)
	defer cleanup()

	if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	setTestDatabaseSchemaVersion(t, repoDir, database.SchemaVersion-1, true)
	if _, _, err := runCmd(t, "upgrade"); err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}

	if got := changeEcosystems(t, repoDir); !reflect.DeepEqual(got, []string{"npm"}) {
		t.Errorf("ecosystems after upgrade = %v, want [npm]", got)
	}
}

func TestBranchAddAppliesTheIgnoredEcosystems(t *testing.T) {
	repoDir := createTestRepo(t)
	addFileAndCommit(t, repoDir, "package.json", `{"name": "example", "dependencies": {"express": "4.18.2"}}`, "Add express")
	upgradeTestGit(t, repoDir, "checkout", "-b", "feature")
	addWorkflowCommits(t, repoDir)
	upgradeTestGit(t, repoDir, "checkout", "main")
	setGitConfig(t, repoDir, "pkgs.ignoredEcosystems", "github-actions")

	cleanup := chdir(t, repoDir)
	defer cleanup()

	if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	if _, _, err := runCmd(t, "branch", "add", "feature"); err != nil {
		t.Fatalf("branch add failed: %v", err)
	}

	if got := changeEcosystems(t, repoDir); !reflect.DeepEqual(got, []string{"npm"}) {
		t.Errorf("ecosystems after branch add = %v, want [npm]", got)
	}
}
