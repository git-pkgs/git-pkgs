package indexer_test

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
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
	return runIndexerInBatches(t, repoDir, db, incremental, 0)
}

func runIndexerInBatches(t *testing.T, repoDir string, db *database.DB, incremental bool, batchSize int) error {
	t.Helper()
	repo, err := gitpkg.OpenRepository(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = indexer.New(repo, db, indexer.Options{Branch: "main", Quiet: true, Incremental: incremental, BatchSize: batchSize}).Run()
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

// repeatedRows lists the manifests and snapshot rows that are stored more than
// once. GetLastSnapshot returns a map, which hides them.
func repeatedRows(t *testing.T, db *database.DB) []string {
	t.Helper()
	rows, err := db.Query(`
		SELECT 'manifest ' || path, COUNT(*) FROM manifests GROUP BY path HAVING COUNT(*) > 1
		UNION ALL
		SELECT 'snapshot ' || TRIM(c.message, char(10)) || ': ' || m.path || ' ' || ds.name || ' ' || ds.requirement, COUNT(*)
		FROM dependency_snapshots ds
		JOIN commits c ON c.id = ds.commit_id
		JOIN manifests m ON m.id = ds.manifest_id
		GROUP BY ds.commit_id, m.path, ds.name, ds.requirement HAVING COUNT(*) > 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var row string
		var count int
		if err := rows.Scan(&row, &count); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s (%d times)", row, count))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func manifestWith(version string) string {
	return fmt.Sprintf(`{"name":"demo","dependencies":{"express":%q}}`, version)
}

// A step commits content to path on a branch. The minute is the committer date,
// which decides where git rev-list puts the commits of parallel branches.
type step struct {
	minute  int
	branch  string
	path    string
	version string // or "merge" with the branch side
}

func buildHistory(t *testing.T, repoDir string, steps []step) {
	t.Helper()
	for i, s := range steps {
		t.Setenv("GIT_COMMITTER_DATE", fmt.Sprintf("2026-01-01T10:%02d:00Z", s.minute))
		if i > 0 {
			gitRun(t, repoDir, "checkout", "-B", s.branch, map[bool]string{true: s.branch, false: "main"}[branchExists(repoDir, s.branch)])
		}
		if s.version == "merge" {
			gitRun(t, repoDir, "merge", "--no-edit", "-X", "ours", "side")
			continue
		}
		addFileAndCommit(t, repoDir, s.path, manifestWith(s.version), fmt.Sprintf("%s %s %s", s.branch, s.path, s.version))
	}
	gitRun(t, repoDir, "checkout", "main")
}

func branchExists(repoDir, branch string) bool {
	return exec.Command("git", "-C", repoDir, "rev-parse", "--verify", "--quiet", "refs/heads/"+branch).Run() == nil
}

// Whatever stops the first run, the runs after it end with the index of a run
// that was not disturbed.
func TestRunRecoversAfterUnreadableObject(t *testing.T) {
	const root, web = "package.json", "web/package.json"
	linear := []step{{1, "main", root, "4.0.1"}, {2, "main", root, "4.0.2"}, {3, "main", web, "4.1.1"}, {4, "main", root, "4.0.4"}}
	oneAfterTheOther := []step{
		{1, "main", root, "4.0.1"}, {2, "side", web, "4.1.1"}, {3, "side", web, "4.1.2"},
		{4, "main", root, "4.0.2"}, {5, "main", root, "4.0.3"}, {6, "main", "", "merge"}, {7, "main", root, "4.0.4"},
	}
	interleaved := []step{
		{1, "main", root, "4.0.1"}, {2, "side", root, "4.0.2"}, {3, "main", root, "4.0.3"},
		{4, "side", web, "4.1.1"}, {5, "main", "", "merge"}, {6, "main", web, "4.1.2"},
	}
	childBeforeParent := []step{
		{1, "main", root, "4.0.1"}, {9, "main", root, "4.0.2"}, {3, "side", root, "4.0.3"},
		{5, "main", web, "4.1.1"}, {6, "main", "", "merge"}, {7, "main", web, "4.1.2"},
	}
	childBeforeRoot := []step{
		{9, "main", root, "4.0.1"}, {3, "side", root, "4.0.3"},
		{5, "main", web, "4.1.1"}, {6, "main", "", "merge"}, {7, "main", web, "4.1.2"},
	}
	for _, tc := range []struct {
		name       string
		steps      []step
		hidden     string
		checkpoint string // after the failed runs
	}{
		{"first commit", linear, "main~3:" + root, ""},
		{"middle commit", linear, "main~1:" + web, "main~2"},
		{"last commit", linear, "main:" + root, "main~1"},
		{"beside a parallel branch", oneAfterTheOther, "main~2:" + root, "side"},
		{"inside a parallel branch", oneAfterTheOther, "side:" + web, "side~1"},
		{"after a merge", oneAfterTheOther, "main:" + root, "main~1"},
		{"both branches change a file", interleaved, "side:" + web, "side~1"},
		{"after both branches changed a file", interleaved, "main:" + web, "main~1"},
		{"clocks that disagree", childBeforeParent, "main~2:" + web, "main~4"},
		{"a root dated after its child", childBeforeRoot, "main~2:" + web, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repoDir := createTestRepo(t)
			buildHistory(t, repoDir, tc.steps)
			t.Logf("order:\n%s", gitOutput(t, repoDir, "log", "--reverse", "--format=%h %p %s", "main"))
			tip := gitOutput(t, repoDir, "rev-parse", "main")
			checkpoint := tc.checkpoint
			if checkpoint != "" {
				checkpoint = gitOutput(t, repoDir, "rev-parse", checkpoint)
			}

			whole := createDB(t)
			if err := runIndexer(t, repoDir, whole, false); err != nil {
				t.Fatal(err)
			}

			for _, batchSize := range []int{1, 2, 3, database.DefaultBatchSize} {
				db := createDB(t)
				restore := hideObject(t, repoDir, tc.hidden)
				for _, incremental := range []bool{false, true} {
					if err := runIndexerInBatches(t, repoDir, db, incremental, batchSize); err == nil {
						t.Fatalf("batch size %d: Run (incremental %v) succeeded with an object missing", batchSize, incremental)
					}
					if got := lastAnalyzed(t, db); got != checkpoint {
						t.Errorf("batch size %d: checkpoint is %q, want %q (%s)", batchSize, got, checkpoint, tc.checkpoint)
					}
					if got := repeatedRows(t, db); len(got) > 0 {
						t.Errorf("batch size %d: stored more than once after a failed run (incremental %v): %q", batchSize, incremental, got)
					}
				}
				restore()
				if err := runIndexerInBatches(t, repoDir, db, true, batchSize); err != nil {
					t.Fatal(err)
				}
				if got := lastAnalyzed(t, db); got != tip {
					t.Errorf("batch size %d: checkpoint after the retry is %s, want the tip %s", batchSize, got, tip)
				}
				if got, want := storedChanges(t, db), storedChanges(t, whole); got != want {
					t.Errorf("batch size %d: history after the retry:\n%s\nwant:\n%s", batchSize, got, want)
				}
				if got, want := lastSnapshot(t, db), lastSnapshot(t, whole); !slices.Equal(got, want) {
					t.Errorf("batch size %d: snapshot after the retry is %v, want %v", batchSize, got, want)
				}
				if got := repeatedRows(t, db); len(got) > 0 {
					t.Errorf("batch size %d: stored more than once after the retry: %q", batchSize, got)
				}
			}
		})
	}
}

// The oldest commit of a shallow clone is indexed as a root commit because its parent is absent on purpose.
func TestRunIndexesShallowClone(t *testing.T) {
	repoDir := createTestRepo(t)
	for i := 1; i <= 4; i++ {
		addFileAndCommit(t, repoDir, "package.json", manifestWith(fmt.Sprintf("4.0.%d", i)), fmt.Sprintf("main %d", i))
	}
	for depth, want := range map[int]string{
		1: "main 4: added express 4.0.4\n",
		2: "main 3: added express 4.0.3\nmain 4: modified express 4.0.4\n",
	} {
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

func TestCheckpointAdvancesBetweenUnreadableObjects(t *testing.T) {
	repoDir := createTestRepo(t)
	for _, version := range []string{"4.0.1", "4.0.2", "4.0.3", "4.0.4"} {
		addFileAndCommit(t, repoDir, "package.json", manifestWith(version), "Use "+version)
	}
	db := createDB(t)
	restore := hideObject(t, repoDir, "main~2:package.json")
	hideObject(t, repoDir, "main:package.json")

	if err := runIndexer(t, repoDir, db, false); err == nil {
		t.Fatal("Run succeeded with two objects missing")
	}
	if got, want := lastAnalyzed(t, db), gitOutput(t, repoDir, "rev-parse", "main~3"); got != want {
		t.Errorf("checkpoint is %s, want main~3 (%s)", got, want)
	}
	restore()
	if err := runIndexer(t, repoDir, db, true); err == nil {
		t.Fatal("Run succeeded with an object missing")
	}
	if got, want := lastAnalyzed(t, db), gitOutput(t, repoDir, "rev-parse", "main~1"); got != want {
		t.Errorf("checkpoint is %s, want main~1 (%s)", got, want)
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
