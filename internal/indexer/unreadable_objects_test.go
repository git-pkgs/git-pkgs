package indexer_test

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/git-pkgs/git-pkgs/internal/database"
	gitpkg "github.com/git-pkgs/git-pkgs/internal/git"
	"github.com/git-pkgs/git-pkgs/internal/indexer"
)

// hideObject moves a loose object out of the object store, so the commit that
// needs it is still listed but cannot be read. The returned function puts it back.
func hideObject(t *testing.T, repoDir, rev string) (restore func()) {
	t.Helper()
	sha := gitOutput(t, repoDir, "rev-parse", rev)
	path := filepath.Join(repoDir, ".git", "objects", sha[:2], sha[2:])
	hidden := filepath.Join(t.TempDir(), sha)
	if err := os.Rename(path, hidden); err != nil {
		t.Fatalf("hiding %s: %v", rev, err)
	}
	return func() {
		t.Helper()
		if err := os.Rename(hidden, path); err != nil {
			t.Fatalf("restoring %s: %v", rev, err)
		}
	}
}

// corruptObject replaces the content of a loose object, which still exists.
func corruptObject(t *testing.T, repoDir, rev string) {
	t.Helper()
	sha := gitOutput(t, repoDir, "rev-parse", rev)
	path := filepath.Join(repoDir, ".git", "objects", sha[:2], sha[2:])
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not a Git object"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func createDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.Create(filepath.Join(t.TempDir(), "pkgs.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestRunReportsUnreadableObjects(t *testing.T) {
	hide := func(t *testing.T, repoDir, rev string) { hideObject(t, repoDir, rev) }
	corruptListedCommit := func(t *testing.T, repoDir, rev string) {
		// Git lists a commit from the commit-graph without reading it.
		gitRun(t, repoDir, "commit-graph", "write", "--reachable")
		corruptObject(t, repoDir, rev)
	}
	for _, tc := range []struct {
		name       string
		breakIt    func(t *testing.T, repoDir, rev string)
		object     string
		commit     string
		path       string
		checkpoint string
	}{
		{"blob of the last commit", hide, "main:package.json", "main", "package.json", "main~1"},
		{"blob of a commit in the middle", hide, "main~1:package.json", "main~1", "package.json", "main~2"},
		{"tree of the last commit", hide, "main^{tree}", "main", "", "main~1"},
		{"tree of a commit in the middle", hide, "main~1^{tree}", "main~1", "", "main~2"},
		{"corrupt blob", corruptObject, "main~1:package.json", "main~1", "package.json", "main~2"},
		{"corrupt commit", corruptListedCommit, "main~1", "main~1", "", "main~2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repoDir := createTestRepo(t)
			for i := 1; i <= 4; i++ {
				addFileAndCommit(t, repoDir, "package.json", manifestWith(fmt.Sprintf("4.0.%d", i)), fmt.Sprintf("main %d", i))
			}
			commit, checkpoint := gitOutput(t, repoDir, "rev-parse", tc.commit), gitOutput(t, repoDir, "rev-parse", tc.checkpoint)
			tc.breakIt(t, repoDir, tc.object)

			db := createDB(t)
			err := runIndexer(t, repoDir, db, false)
			var unreadable *indexer.UnreadableCommitError
			if !errors.As(err, &unreadable) {
				t.Fatalf("error = %v, want an UnreadableCommitError", err)
			}
			if unreadable.SHA != commit || !strings.Contains(err.Error(), commit) {
				t.Errorf("error %q (SHA %s) does not name commit %s", err, unreadable.SHA, commit)
			}
			if !strings.Contains(err.Error(), tc.path) {
				t.Errorf("error %q does not name %s", err, tc.path)
			}
			if got := lastAnalyzed(t, db); got != checkpoint {
				t.Errorf("checkpoint is %s, want %s (%s)", got, checkpoint, tc.checkpoint)
			}
		})
	}
}

func runIndexer(t *testing.T, repoDir string, db *database.DB, incremental bool) error {
	t.Helper()
	repo, err := gitpkg.OpenRepository(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = indexer.New(repo, db, indexer.Options{Branch: "main", Quiet: true, Incremental: incremental}).Run()
	return err
}

func lastAnalyzed(t *testing.T, db *database.DB) string {
	t.Helper()
	branch, err := db.GetBranch("main")
	if err != nil {
		t.Fatal(err)
	}
	return branch.LastAnalyzedSHA
}

// storedChanges lists what the index says happened, ordered by commit message.
func storedChanges(t *testing.T, db *database.DB) string {
	t.Helper()
	rows, err := db.Query(`
		SELECT c.message, dc.name, dc.change_type, dc.requirement
		FROM dependency_changes dc
		JOIN commits c ON c.id = dc.commit_id
		ORDER BY c.message, dc.name, dc.requirement`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out strings.Builder
	for rows.Next() {
		var message, name, kind, requirement string
		if err := rows.Scan(&message, &name, &kind, &requirement); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&out, "%s: %s %s %s\n", strings.TrimSpace(message), kind, name, requirement)
	}
	return out.String()
}

func lastSnapshot(t *testing.T, db *database.DB) []string {
	t.Helper()
	branch, err := db.GetBranch("main")
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := db.GetLastSnapshot(branch.ID)
	if err != nil {
		t.Fatal(err)
	}
	return slices.Sorted(maps.Keys(snapshot))
}

func manifestWith(version string) string {
	return fmt.Sprintf(`{"name":"demo","dependencies":{"express":%q}}`, version)
}

func TestRunRecoversAfterUnreadableObject(t *testing.T) {
	linear := func(t *testing.T, repoDir string) {
		for i := 1; i <= 4; i++ {
			addFileAndCommit(t, repoDir, "package.json", manifestWith(fmt.Sprintf("4.0.%d", i)), fmt.Sprintf("main %d", i))
		}
	}
	// The dates put "side 1" between two commits of main, so it is indexed
	// before the checkpoint although the checkpoint does not contain it.
	interleaved := func(t *testing.T, repoDir string) {
		at := func(minute int) {
			t.Setenv("GIT_COMMITTER_DATE", fmt.Sprintf("2026-01-01T10:%02d:00Z", minute))
		}
		at(1)
		addFileAndCommit(t, repoDir, "package.json", manifestWith("4.0.1"), "main 1")
		gitRun(t, repoDir, "checkout", "-b", "side")
		at(2)
		addFileAndCommit(t, repoDir, "web/package.json", manifestWith("4.1.1"), "side 1")
		at(4)
		addFileAndCommit(t, repoDir, "web/package.json", manifestWith("4.1.2"), "side 2")
		gitRun(t, repoDir, "checkout", "main")
		at(3)
		addFileAndCommit(t, repoDir, "package.json", manifestWith("4.0.2"), "main 2")
		at(5)
		addFileAndCommit(t, repoDir, "package.json", manifestWith("4.0.3"), "main 3")
		at(6)
		gitRun(t, repoDir, "merge", "--no-edit", "side")
	}
	parallel := func(t *testing.T, repoDir string) {
		addFileAndCommit(t, repoDir, "package.json", manifestWith("4.0.1"), "main 1")
		gitRun(t, repoDir, "checkout", "-b", "side")
		addFileAndCommit(t, repoDir, "web/package.json", manifestWith("4.1.1"), "side 1")
		addFileAndCommit(t, repoDir, "web/package.json", manifestWith("4.1.2"), "side 2")
		gitRun(t, repoDir, "checkout", "main")
		addFileAndCommit(t, repoDir, "package.json", manifestWith("4.0.2"), "main 2")
		addFileAndCommit(t, repoDir, "package.json", manifestWith("4.0.3"), "main 3")
		gitRun(t, repoDir, "merge", "--no-edit", "side")
		addFileAndCommit(t, repoDir, "package.json", manifestWith("4.0.4"), "main 4")
	}
	for _, tc := range []struct {
		name   string
		build  func(*testing.T, string)
		hidden string
	}{
		{"first commit", linear, "main~3:package.json"},
		{"middle commit", linear, "main~1:package.json"},
		{"last commit", linear, "main:package.json"},
		{"beside a parallel branch", parallel, "main~2:package.json"},
		{"inside a parallel branch", parallel, "side:web/package.json"},
		{"after a commit of a parallel branch", interleaved, "side:web/package.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repoDir := createTestRepo(t)
			tc.build(t, repoDir)

			whole := createDB(t)
			if err := runIndexer(t, repoDir, whole, false); err != nil {
				t.Fatal(err)
			}

			db := createDB(t)
			restore := hideObject(t, repoDir, tc.hidden)
			if err := runIndexer(t, repoDir, db, false); err == nil {
				t.Fatal("Run succeeded with an object missing")
			}
			if err := runIndexer(t, repoDir, db, true); err == nil {
				t.Fatal("the retry succeeded with the object still missing")
			}
			if got := lastAnalyzed(t, db); got == gitOutput(t, repoDir, "rev-parse", "main") {
				t.Error("the checkpoint is at the tip, past the commit that failed")
			}
			restore()
			if err := runIndexer(t, repoDir, db, true); err != nil {
				t.Fatal(err)
			}
			if got, want := lastAnalyzed(t, db), gitOutput(t, repoDir, "rev-parse", "main"); got != want {
				t.Errorf("checkpoint after the retry is %s, want the tip %s", got, want)
			}
			if got, want := storedChanges(t, db), storedChanges(t, whole); got != want {
				t.Errorf("history after the retry:\n%s\nwant:\n%s", got, want)
			}
			if got, want := lastSnapshot(t, db), lastSnapshot(t, whole); !slices.Equal(got, want) {
				t.Errorf("snapshot after the retry is %v, want %v", got, want)
			}
		})
	}
}

// The oldest commit of a shallow clone is passed over, its parent is absent on purpose.
func TestRunIndexesShallowClone(t *testing.T) {
	repoDir := createTestRepo(t)
	for i := 1; i <= 4; i++ {
		addFileAndCommit(t, repoDir, "package.json", manifestWith(fmt.Sprintf("4.0.%d", i)), fmt.Sprintf("main %d", i))
	}
	for depth, want := range map[int]string{1: "", 2: "main 4: modified express 4.0.4\n"} {
		clone := filepath.Join(t.TempDir(), "clone")
		gitRun(t, repoDir, "clone", fmt.Sprintf("--depth=%d", depth), "file://"+repoDir, clone)
		db := createDB(t)
		if err := runIndexer(t, clone, db, false); err != nil {
			t.Fatal(err)
		}
		if got := storedChanges(t, db); got != want {
			t.Errorf("depth %d: got %q, want %q", depth, got, want)
		}
		if got, want := lastAnalyzed(t, db), gitOutput(t, repoDir, "rev-parse", "main"); got != want {
			t.Errorf("depth %d: checkpoint is %q, want the tip %s", depth, got, want)
		}
	}
}

func TestRunKeepsSinceAfterUnreadableObject(t *testing.T) {
	repoDir := createTestRepo(t)
	for i := 1; i <= 3; i++ {
		addFileAndCommit(t, repoDir, "package.json", manifestWith(fmt.Sprintf("4.0.%d", i)), fmt.Sprintf("main %d", i))
	}
	restore := hideObject(t, repoDir, "main~1:package.json")
	repo, err := gitpkg.OpenRepository(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	db := createDB(t)
	if _, err := indexer.New(repo, db, indexer.Options{Branch: "main", Since: "main~2", Quiet: true}).Run(); err == nil {
		t.Fatal("Run succeeded with an object missing")
	}
	restore()
	if err := runIndexer(t, repoDir, db, true); err != nil {
		t.Fatal(err)
	}
	if got := storedChanges(t, db); !strings.Contains(got, "main 2") || strings.Contains(got, "main 1") {
		t.Errorf("history after the retry:\n%s\nwant it to start after main 1", got)
	}
}
