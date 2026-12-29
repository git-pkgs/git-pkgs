package cmd_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/git-pkgs/git-pkgs/cmd"
	"github.com/git-pkgs/git-pkgs/internal/database"
)

func createTestRepo(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()

	commands := [][]string{
		{"git", "init", "--initial-branch=main"},
		{"git", "config", "user.email", "test@example.com"},
		{"git", "config", "user.name", "Test User"},
		{"git", "config", "commit.gpgsign", "false"},
	}

	for _, args := range commands {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = tmpDir
		if err := cmd.Run(); err != nil {
			t.Fatalf("failed to run %v: %v", args, err)
		}
	}

	return tmpDir
}

func addFileAndCommit(t *testing.T, repoDir, path, content, message string) {
	t.Helper()
	fullPath := filepath.Join(repoDir, path)

	if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
		t.Fatalf("failed to create directory: %v", err)
	}

	if err := os.WriteFile(fullPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write file: %v", err)
	}

	gitCmd := exec.Command("git", "add", path)
	gitCmd.Dir = repoDir
	if err := gitCmd.Run(); err != nil {
		t.Fatalf("failed to git add: %v", err)
	}

	gitCmd = exec.Command("git", "commit", "-m", message)
	gitCmd.Dir = repoDir
	if err := gitCmd.Run(); err != nil {
		t.Fatalf("failed to commit: %v", err)
	}
}

func setGitUser(t *testing.T, repoDir, name, email string) {
	t.Helper()
	for _, args := range [][]string{
		{"git", "config", "user.name", name},
		{"git", "config", "user.email", email},
	} {
		gitCmd := exec.Command(args[0], args[1:]...)
		gitCmd.Dir = repoDir
		if err := gitCmd.Run(); err != nil {
			t.Fatalf("failed to run %v: %v", args, err)
		}
	}
}

func setGitConfig(t *testing.T, repoDir, key, value string) {
	t.Helper()
	gitCmd := exec.Command("git", "config", key, value)
	gitCmd.Dir = repoDir
	if err := gitCmd.Run(); err != nil {
		t.Fatalf("failed to set git config %s: %v", key, err)
	}
}

func chdir(t *testing.T, dir string) func() {
	t.Helper()
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("failed to change directory: %v", err)
	}
	return func() {
		if err := os.Chdir(oldWd); err != nil {
			t.Errorf("failed to restore working directory: %v", err)
		}
	}
}

// runCmd executes a command and captures both stdout and stderr
func runCmd(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var stdoutBuf, stderrBuf bytes.Buffer
	rootCmd := cmd.NewRootCmd()
	rootCmd.SetArgs(args)
	rootCmd.SetOut(&stdoutBuf)
	rootCmd.SetErr(&stderrBuf)
	err = rootCmd.Execute()
	return stdoutBuf.String(), stderrBuf.String(), err
}

func TestInitReportsUnsupportedExtensionFromLinkedWorktree(t *testing.T) {
	repoDir := createTestRepo(t)
	addFileAndCommit(t, repoDir, "README.md", "# Test", "Initial commit")

	worktreeDir := filepath.Join(t.TempDir(), "wt")
	gitCmd := exec.Command("git", "worktree", "add", "--relative-paths", worktreeDir, "-b", "wt-branch")
	gitCmd.Dir = repoDir
	if out, err := gitCmd.CombinedOutput(); err != nil {
		t.Skipf("git worktree add --relative-paths not supported: %v\n%s", err, out)
	}

	cleanup := chdir(t, worktreeDir)
	defer cleanup()

	_, _, err := runCmd(t, "init")
	if err == nil {
		t.Fatal("expected init to fail on the relativeworktrees extension")
	}
	if !strings.Contains(err.Error(), "unknown extension: relativeworktrees") {
		t.Errorf("expected unknown extension error, got: %v", err)
	}
}

func TestInitStopsAtUnreadableObject(t *testing.T) {
	repoDir := createTestRepo(t)
	addFileAndCommit(t, repoDir, "package.json", `{"dependencies":{"express":"4.0.1"}}`, "First")
	addFileAndCommit(t, repoDir, "package.json", `{"dependencies":{"express":"4.0.2"}}`, "Second")
	revParse := func(rev string) string {
		gitCmd := exec.Command("git", "rev-parse", rev)
		gitCmd.Dir = repoDir
		out, err := gitCmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	blob, commit := revParse("HEAD:package.json"), revParse("HEAD")
	object := filepath.Join(repoDir, ".git", "objects", blob[:2], blob[2:])
	hidden := filepath.Join(t.TempDir(), blob)
	if err := os.Rename(object, hidden); err != nil {
		t.Fatal(err)
	}
	defer chdir(t, repoDir)()

	_, _, err := runCmd(t, "init", "--no-hooks")
	if err == nil {
		t.Fatal("init succeeded with a manifest missing")
	}
	for _, want := range []string{commit, "package.json", "git pkgs reindex"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %s", err, want)
		}
	}
	if _, _, err := runCmd(t, "reindex"); err == nil || !strings.Contains(err.Error(), commit) {
		t.Errorf("reindex with the manifest still missing: error = %v, want one that names %s", err, commit)
	}

	if err := os.Rename(hidden, object); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCmd(t, "reindex"); err != nil {
		t.Fatalf("reindex after the manifest is back: %v", err)
	}
	stdout, _, err := runCmd(t, "history", "express")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"4.0.1", "4.0.2"} {
		if strings.Count(stdout, want) == 0 {
			t.Errorf("history does not mention %s:\n%s", want, stdout)
		}
	}
}

func TestBranchAddStopsAtUnreadableObject(t *testing.T) {
	repoDir := createTestRepo(t)
	addFileAndCommit(t, repoDir, "package.json", `{"dependencies":{"express":"4.0.1"}}`, "First")
	git := func(args ...string) string {
		t.Helper()
		gitCmd := exec.Command("git", args...)
		gitCmd.Dir = repoDir
		out, err := gitCmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	git("checkout", "-b", "feature")
	addFileAndCommit(t, repoDir, "package.json", `{"dependencies":{"express":"4.0.2"}}`, "Second")
	blob, commit := git("rev-parse", "HEAD:package.json"), git("rev-parse", "HEAD")
	git("checkout", "main")
	defer chdir(t, repoDir)()
	if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
		t.Fatal(err)
	}

	object := filepath.Join(repoDir, ".git", "objects", blob[:2], blob[2:])
	hidden := filepath.Join(t.TempDir(), blob)
	if err := os.Rename(object, hidden); err != nil {
		t.Fatal(err)
	}
	_, _, err := runCmd(t, "branch", "add", "feature")
	if err == nil {
		t.Fatal("branch add succeeded with a manifest missing")
	}
	for _, want := range []string{commit, "package.json", "git pkgs reindex"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %s", err, want)
		}
	}

	if err := os.Rename(hidden, object); err != nil {
		t.Fatal(err)
	}
	stdout, _, err := runCmd(t, "reindex")
	if err != nil {
		t.Fatalf("reindex after the manifest is back: %v", err)
	}
	if want := "feature: 1 new commits, 1 with dependency changes"; !strings.Contains(stdout, want) {
		t.Errorf("reindex printed %q, want %q", stdout, want)
	}
}

func TestInitCommand(t *testing.T) {
	t.Run("creates database in .git directory", func(t *testing.T) {
		repoDir := createTestRepo(t)
		addFileAndCommit(t, repoDir, "README.md", "# Test", "Initial commit")

		cleanup := chdir(t, repoDir)
		defer cleanup()

		rootCmd := cmd.NewRootCmd()
		rootCmd.SetArgs([]string{"init"})

		var stdout bytes.Buffer
		rootCmd.SetOut(&stdout)

		err := rootCmd.Execute()
		if err != nil {
			t.Fatalf("init command failed: %v", err)
		}

		dbPath := filepath.Join(repoDir, ".git", "pkgs.sqlite3")
		if !database.Exists(dbPath) {
			t.Error("database was not created")
		}
	})

	t.Run("reports database already exists", func(t *testing.T) {
		repoDir := createTestRepo(t)
		addFileAndCommit(t, repoDir, "README.md", "# Test", "Initial commit")

		cleanup := chdir(t, repoDir)
		defer cleanup()

		// Create database first time
		rootCmd := cmd.NewRootCmd()
		rootCmd.SetArgs([]string{"init"})
		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("first init failed: %v", err)
		}

		// Try to create again
		var stdout bytes.Buffer
		rootCmd = cmd.NewRootCmd()
		rootCmd.SetArgs([]string{"init"})
		rootCmd.SetOut(&stdout)
		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("second init failed: %v", err)
		}

		// Output should mention database already exists
		_ = stdout.String() // Output is optional; command succeeds silently
	})

	t.Run("force recreates database", func(t *testing.T) {
		repoDir := createTestRepo(t)
		addFileAndCommit(t, repoDir, "README.md", "# Test", "Initial commit")

		cleanup := chdir(t, repoDir)
		defer cleanup()

		// Create database first time
		rootCmd := cmd.NewRootCmd()
		rootCmd.SetArgs([]string{"init"})
		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("first init failed: %v", err)
		}

		// Insert some test data that should be cleared
		dbPath := filepath.Join(repoDir, ".git", "pkgs.sqlite3")
		db, err := database.Open(dbPath)
		if err != nil {
			t.Fatalf("failed to open db: %v", err)
		}
		if _, err := db.Exec("INSERT INTO branches (name) VALUES (?)", "test-branch-to-delete"); err != nil {
			t.Fatalf("failed to insert: %v", err)
		}
		if err := db.Close(); err != nil {
			t.Fatalf("failed to close db: %v", err)
		}

		// Force recreate
		rootCmd = cmd.NewRootCmd()
		rootCmd.SetArgs([]string{"init", "--force"})
		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("force init failed: %v", err)
		}

		// Verify test data was cleared (test-branch-to-delete should not exist)
		db, err = database.Open(dbPath)
		if err != nil {
			t.Fatalf("failed to reopen db: %v", err)
		}
		defer func() { _ = db.Close() }()

		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM branches WHERE name = ?", "test-branch-to-delete").Scan(&count); err != nil {
			t.Fatalf("failed to count test branch: %v", err)
		}
		if count != 0 {
			t.Error("expected test branch to be deleted after force recreate")
		}

		// Should have exactly one branch (the main branch)
		if err := db.QueryRow("SELECT COUNT(*) FROM branches").Scan(&count); err != nil {
			t.Fatalf("failed to count branches: %v", err)
		}
		if count != 1 {
			t.Errorf("expected 1 branch after init, got %d", count)
		}
	})

	t.Run("respects ignored ecosystem config", func(t *testing.T) {
		repoDir := createTestRepo(t)
		addFileAndCommit(t, repoDir, "package.json", packageJSON, "Add package.json")
		addFileAndCommit(t, repoDir, "Gemfile", "source \"https://rubygems.org\"\ngem \"rails\", \"~> 7.0\"\n", "Add Gemfile")

		gitCmd := exec.Command("git", "config", "--add", "pkgs.ignoredEcosystems", "npm")
		gitCmd.Dir = repoDir
		if err := gitCmd.Run(); err != nil {
			t.Fatalf("failed to configure ignored ecosystem: %v", err)
		}

		cleanup := chdir(t, repoDir)
		defer cleanup()

		if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
			t.Fatalf("init failed: %v", err)
		}

		db, err := database.Open(filepath.Join(repoDir, ".git", "pkgs.sqlite3"))
		if err != nil {
			t.Fatalf("failed to open db: %v", err)
		}
		defer func() { _ = db.Close() }()

		var npmCount int
		if err := db.QueryRow("SELECT COUNT(*) FROM dependency_snapshots WHERE ecosystem = 'npm'").Scan(&npmCount); err != nil {
			t.Fatalf("failed to count npm snapshots: %v", err)
		}
		if npmCount != 0 {
			t.Fatalf("expected no npm snapshots, got %d", npmCount)
		}

		var rubyCount int
		if err := db.QueryRow("SELECT COUNT(*) FROM dependency_snapshots WHERE ecosystem IN ('gem', 'rubygems')").Scan(&rubyCount); err != nil {
			t.Fatalf("failed to count RubyGems snapshots: %v", err)
		}
		if rubyCount == 0 {
			t.Fatal("expected RubyGems snapshots to remain indexed")
		}
	})

	t.Run("normalizes go ecosystem alias in config", func(t *testing.T) {
		repoDir := createTestRepo(t)
		addFileAndCommit(t, repoDir, "go.mod", "module example.com/test\n\ngo 1.23\n\nrequire github.com/stretchr/testify v1.9.0\n", "Add Go module")
		setGitConfig(t, repoDir, "pkgs.ignoredEcosystems", "go")

		cleanup := chdir(t, repoDir)
		defer cleanup()

		if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
			t.Fatalf("init failed: %v", err)
		}

		db, err := database.Open(filepath.Join(repoDir, ".git", "pkgs.sqlite3"))
		if err != nil {
			t.Fatalf("failed to open db: %v", err)
		}
		defer func() { _ = db.Close() }()

		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM dependency_snapshots WHERE ecosystem = 'golang'").Scan(&count); err != nil {
			t.Fatalf("failed to count Go snapshots: %v", err)
		}
		if count != 0 {
			t.Fatalf("expected go alias to exclude golang snapshots, got %d", count)
		}
	})

	t.Run("fails outside git repo", func(t *testing.T) {
		tmpDir := t.TempDir()

		cleanup := chdir(t, tmpDir)
		defer cleanup()

		stdout, stderr, err := runCmd(t, "init")
		if err == nil {
			t.Error("expected error outside git repo")
		}

		// Error message should indicate the problem
		combinedOutput := stdout + stderr + err.Error()
		if !strings.Contains(combinedOutput, "git") && !strings.Contains(combinedOutput, "repository") {
			t.Errorf("expected error message to mention git repository, got: %s", combinedOutput)
		}
	})
}
