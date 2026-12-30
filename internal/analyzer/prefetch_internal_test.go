package analyzer

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/go-git/go-git/v5/plumbing"
)

// AnalyzeCommit compares the trees itself when a commit isn't in the cache, so
// this checks the cache and not the result of the analysis.
func TestPrefetchDiffsReadsPathsThatGitQuotes(t *testing.T) {
	repoDir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, output)
		}
		return string(output)
	}
	write := func(path, content string) {
		t.Helper()
		file := filepath.Join(repoDir, path)
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		git("add", "-A")
	}
	commit := func(message string) {
		t.Helper()
		git("-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-m", message)
	}

	const plain, accented, renamed = "web/package.json", "données/package.json", "дані/package.json"
	quoted := `a "b"/package.json`
	if runtime.GOOS == "windows" {
		quoted = "a ß/package.json" // Windows allows no quotes in names.
	}
	git("init", "--initial-branch=main")
	write(quoted, "1")
	write(plain, "2")
	write(accented, "3")
	commit("add")
	commit("nothing")
	write(plain, "4")
	write(accented, "5")
	commit("modify")
	git("mv", "données", "дані")
	git("rm", quoted)
	commit("rename and delete")

	want := []cachedDiff{
		{added: []string{quoted, accented, plain}},
		{},
		{modified: []string{accented, plain}},
		{added: []string{renamed}, deleted: []string{quoted, accented}},
	}
	var hashes []plumbing.Hash
	for _, sha := range strings.Fields(git("rev-list", "--reverse", "HEAD")) {
		hashes = append(hashes, plumbing.NewHash(sha))
	}

	// The first commit has no parent, so a run from there uses the fallback.
	for start := range 2 {
		a := New()
		a.SetRepoPath(repoDir)
		a.PrefetchDiffs(hashes[start:], 1)
		if got := len(a.diffCache); got != len(hashes)-start {
			t.Errorf("from commit %d: %d commits are cached, want %d", start+1, got, len(hashes)-start)
		}
		for i := start; i < len(hashes); i++ {
			got := a.diffCache[hashes[i].String()]
			if got == nil || !reflect.DeepEqual(*got, want[i]) {
				t.Errorf("from commit %d: diff of commit %d is %q, want %q", start+1, i+1, got, want[i])
			}
		}
	}
}
