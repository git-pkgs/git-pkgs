package indexer

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/git-pkgs/git-pkgs/internal/database"
)

func TestRunIndexesShallowBoundary(t *testing.T) {
	commitManifest := func(t *testing.T, dir, version, message string) {
		t.Helper()
		content := `{"name":"example","dependencies":{"express":"` + version + `"}}`
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		testGit(t, dir, "add", "package.json")
		testGit(t, dir, "commit", "-m", message)
	}

	for _, tc := range []struct {
		name     string
		mergeTip bool
		hideRoot bool
	}{
		{name: "ordinary commit"},
		{name: "merge commit", mergeTip: true},
		{name: "ordinary commit without log.showRoot", hideRoot: true},
		{name: "merge commit without log.showRoot", mergeTip: true, hideRoot: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin := t.TempDir()
			testGit(t, origin, "init", "--initial-branch=main")
			testGit(t, origin, "config", "user.email", "test@example.com")
			testGit(t, origin, "config", "user.name", "Test User")
			testGit(t, origin, "config", "commit.gpgsign", "false")
			commitManifest(t, origin, "4.0.1", "Add express")
			commitManifest(t, origin, "4.0.2", "Update express")
			if tc.mergeTip {
				testGit(t, origin, "checkout", "-b", "feature")
				testGit(t, origin, "commit", "--allow-empty", "-m", "Feature")
				testGit(t, origin, "checkout", "main")
				testGit(t, origin, "merge", "--no-ff", "-m", "Merge feature", "feature")
			}

			dir := t.TempDir()
			testGit(t, dir, "init", "--initial-branch=work")
			if tc.hideRoot {
				testGit(t, dir, "config", "log.showRoot", "false")
			}
			testGit(t, dir, "fetch", "--depth=1", origin, "main")
			testGit(t, dir, "checkout", "-b", "main", "FETCH_HEAD")

			idx := setupTestIndexer(t, dir)
			idx.opts.Branch = "main"
			idx.opts.Quiet = true
			result, err := idx.Run()
			if err != nil {
				t.Fatal(err)
			}
			if result.CommitsAnalyzed != 1 || result.CommitsWithChanges != 1 {
				t.Errorf("analyzed %d commits, %d with changes, want 1 and 1", result.CommitsAnalyzed, result.CommitsWithChanges)
			}
			assertLatestVersion(t, idx.db, "4.0.2")

			// The next shallow fetch leaves another boundary with no path back
			// to the indexed one.
			commitManifest(t, origin, "4.0.3", "Update express again")
			commitManifest(t, origin, "4.0.4", "Update express once more")
			testGit(t, dir, "fetch", "--depth=1", origin, "main")
			testGit(t, dir, "reset", "--hard", "FETCH_HEAD")
			next := New(idx.repo, idx.db, Options{Branch: "main", Quiet: true, Incremental: true})
			if _, err := next.Run(); err != nil {
				t.Fatal(err)
			}
			assertLatestVersion(t, idx.db, "4.0.4")
		})
	}
}

func TestRunShallowBoundaryEmptiesManifest(t *testing.T) {
	origin := t.TempDir()
	testGit(t, origin, "init", "--initial-branch=main")
	testGit(t, origin, "config", "user.email", "test@example.com")
	testGit(t, origin, "config", "user.name", "Test User")
	testGit(t, origin, "config", "commit.gpgsign", "false")
	commit := func(content, message string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(origin, "package.json"), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		testGit(t, origin, "add", "package.json")
		testGit(t, origin, "commit", "-m", message)
	}
	commit(`{"name":"example","dependencies":{"express":"4.0.1"}}`, "Add express")

	dir := t.TempDir()
	testGit(t, dir, "init", "--initial-branch=work")
	testGit(t, dir, "fetch", "--depth=1", origin, "main")
	testGit(t, dir, "checkout", "-b", "main", "FETCH_HEAD")
	idx := setupTestIndexer(t, dir)
	idx.opts.Branch = "main"
	idx.opts.Quiet = true
	if _, err := idx.Run(); err != nil {
		t.Fatal(err)
	}
	assertLatestVersion(t, idx.db, "4.0.1")

	commit(`{"name":"example"}`, "Remove express")
	commit(`{"name":"example","private":true}`, "Make private")
	testGit(t, dir, "fetch", "--depth=1", origin, "main")
	testGit(t, dir, "reset", "--hard", "FETCH_HEAD")
	next := New(idx.repo, idx.db, Options{Branch: "main", Quiet: true, Incremental: true})
	if _, err := next.Run(); err != nil {
		t.Fatal(err)
	}

	assertNoLatestDependencies(t, idx.db)
}

func TestIndexerShallowBoundaryDeletesManifest(t *testing.T) {
	origin := t.TempDir()
	testGit(t, origin, "init", "--initial-branch=main")
	testGit(t, origin, "config", "user.email", "test@example.com")
	testGit(t, origin, "config", "user.name", "Test User")
	testGit(t, origin, "config", "commit.gpgsign", "false")
	if err := os.WriteFile(filepath.Join(origin, "package.json"), []byte(`{"name":"example","dependencies":{"express":"4.0.1"}}`), 0644); err != nil {
		t.Fatal(err)
	}
	testGit(t, origin, "add", "package.json")
	testGit(t, origin, "commit", "-m", "Add express")

	dir := t.TempDir()
	testGit(t, dir, "init", "--initial-branch=work")
	testGit(t, dir, "fetch", "--depth=1", origin, "main")
	testGit(t, dir, "checkout", "-b", "main", "FETCH_HEAD")
	idx := setupTestIndexer(t, dir)
	idx.opts.Branch = "main"
	idx.opts.Quiet = true
	if _, err := idx.Run(); err != nil {
		t.Fatal(err)
	}
	assertLatestVersion(t, idx.db, "4.0.1")

	if err := os.Remove(filepath.Join(origin, "package.json")); err != nil {
		t.Fatal(err)
	}
	testGit(t, origin, "rm", "package.json")
	testGit(t, origin, "commit", "-m", "Delete manifest")
	if err := os.WriteFile(filepath.Join(origin, "README.md"), []byte("hello\n"), 0644); err != nil {
		t.Fatal(err)
	}
	testGit(t, origin, "add", "README.md")
	testGit(t, origin, "commit", "-m", "Add README")

	testGit(t, dir, "fetch", "--depth=1", origin, "main")
	testGit(t, dir, "reset", "--hard", "FETCH_HEAD")
	next := New(idx.repo, idx.db, Options{Branch: "main", Quiet: true, Incremental: true})
	if _, err := next.Run(); err != nil {
		t.Fatal(err)
	}

	assertNoLatestDependencies(t, idx.db)
}

func assertNoLatestDependencies(t *testing.T, db *database.DB) {
	t.Helper()
	branch, err := db.GetBranch("main")
	if err != nil {
		t.Fatal(err)
	}
	deps, err := db.GetLatestDependencies(branch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(deps) != 0 {
		t.Errorf("latest dependencies = %+v, want none", deps)
	}
}

func assertLatestVersion(t *testing.T, db *database.DB, want string) {
	t.Helper()
	branch, err := db.GetBranch("main")
	if err != nil {
		t.Fatal(err)
	}
	deps, err := db.GetLatestDependencies(branch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(deps) != 1 || deps[0].Name != "express" || deps[0].Requirement != want {
		t.Errorf("latest dependencies = %+v, want only express %s", deps, want)
	}
}

func TestRunIndexesShallowDepthTwoMerge(t *testing.T) {
	origin := t.TempDir()
	testGit(t, origin, "init", "--initial-branch=main")
	testGit(t, origin, "config", "user.email", "test@example.com")
	testGit(t, origin, "config", "user.name", "Test User")
	testGit(t, origin, "config", "commit.gpgsign", "false")

	writeManifest := func(rel, content, msg string) {
		t.Helper()
		full := filepath.Join(origin, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		testGit(t, origin, "add", rel)
		testGit(t, origin, "commit", "-m", msg)
	}

	writeManifest("package.json", `{"name":"root","dependencies":{"express":"4.0.1"}}`, "Add express")
	testGit(t, origin, "checkout", "-b", "side")
	writeManifest("side.txt", "side\n", "Side change")

	testGit(t, origin, "checkout", "main")
	writeManifest("sub/package.json", `{"name":"sub","dependencies":{"lodash":"4.17.21"}}`, "Add lodash")
	testGit(t, origin, "merge", "--no-ff", "-m", "Merge side", "side")

	dir := t.TempDir()
	testGit(t, dir, "init", "--initial-branch=work")
	testGit(t, dir, "fetch", "--depth=2", origin, "main")
	testGit(t, dir, "checkout", "-b", "main", "FETCH_HEAD")

	idx := setupTestIndexer(t, dir)
	idx.opts.Branch = "main"
	idx.opts.Quiet = true
	if _, err := idx.Run(); err != nil {
		t.Fatal(err)
	}

	branch, err := idx.db.GetBranch("main")
	if err != nil {
		t.Fatal(err)
	}
	deps, err := idx.db.GetLatestDependencies(branch.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string, len(deps))
	for _, d := range deps {
		got[d.Name] = d.Requirement
	}
	if len(got) != 2 || got["express"] != "4.0.1" || got["lodash"] != "4.17.21" {
		t.Fatalf("latest dependencies = %+v, want express 4.0.1 and lodash 4.17.21", deps)
	}

}

func TestRunShallowBoundaryEmptySnapshotWithoutRef(t *testing.T) {
	origin := t.TempDir()
	testGit(t, origin, "init", "--initial-branch=main")
	testGit(t, origin, "config", "user.email", "test@example.com")
	testGit(t, origin, "config", "user.name", "Test User")
	testGit(t, origin, "config", "commit.gpgsign", "false")

	if err := os.WriteFile(filepath.Join(origin, "package.json"), []byte(`{"name":"example","dependencies":{"express":"4.0.1"}}`), 0644); err != nil {
		t.Fatal(err)
	}
	testGit(t, origin, "add", "package.json")
	testGit(t, origin, "commit", "-m", "Add express")

	dir := t.TempDir()
	testGit(t, dir, "init", "--initial-branch=work")
	testGit(t, dir, "fetch", "--depth=1", origin, "main")
	testGit(t, dir, "checkout", "-b", "main", "FETCH_HEAD")
	idx := setupTestIndexer(t, dir)
	idx.opts.Branch = "main"
	idx.opts.Quiet = true
	if _, err := idx.Run(); err != nil {
		t.Fatal(err)
	}
	assertLatestVersion(t, idx.db, "4.0.1")

	// Intermediate commit not in the next fetch, then a boundary with zero
	// dependencies, then a tip that adds a new dependency.
	if err := os.WriteFile(filepath.Join(origin, "README.md"), []byte("v1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	testGit(t, origin, "add", "README.md")
	testGit(t, origin, "commit", "-m", "Add README")

	if err := os.Remove(filepath.Join(origin, "package.json")); err != nil {
		t.Fatal(err)
	}
	testGit(t, origin, "rm", "package.json")
	testGit(t, origin, "commit", "-m", "Delete manifest")
	revCmd := exec.Command("git", "rev-parse", "HEAD")
	revCmd.Dir = origin
	revOut, err := revCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	boundarySHA := strings.TrimSpace(string(revOut))

	if err := os.WriteFile(filepath.Join(origin, "package.json"), []byte(`{"name":"example","dependencies":{"lodash":"4.17.21"}}`), 0644); err != nil {
		t.Fatal(err)
	}
	testGit(t, origin, "add", "package.json")
	testGit(t, origin, "commit", "-m", "Add lodash")

	testGit(t, dir, "fetch", "--depth=2", origin, "main")
	testGit(t, dir, "reset", "--hard", "FETCH_HEAD")
	next := New(idx.repo, idx.db, Options{Branch: "main", Quiet: true, Incremental: true})
	if _, err := next.Run(); err != nil {
		t.Fatal(err)
	}

	branch, err := idx.db.GetBranch("main")
	if err != nil {
		t.Fatal(err)
	}

	atBoundary, err := idx.db.GetDependenciesAtRef(boundarySHA, branch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(atBoundary) != 0 {
		t.Errorf("dependencies at empty shallow boundary = %+v, want none", atBoundary)
	}
	latest, err := idx.db.GetLatestDependencies(branch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(latest) != 1 || latest[0].Name != "lodash" || latest[0].Requirement != "4.17.21" {
		t.Errorf("latest dependencies = %+v, want only lodash 4.17.21", latest)
	}
}
