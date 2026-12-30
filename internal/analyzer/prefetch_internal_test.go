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
	git, write, commit, repoDir := prefetchRepo(t)

	const plain, accented, renamed = "web/package.json", "données/package.json", "дані/package.json"
	quoted := `a "b"/package.json`
	if runtime.GOOS == "windows" {
		quoted = "a ß/package.json" // Windows allows no quotes in names.
	}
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
	checkPrefetch(t, repoDir, strings.Fields(git("rev-list", "--reverse", "HEAD")), want)
}

func TestPrefetchDiffsIgnoresGitSettings(t *testing.T) {
	const manifest = `{"name": "x", "version": "1.0.0", "dependencies": {"a": "1.0.0", "b": "1.0.0"}}`
	for _, setting := range []string{"", "diff.renames=copies", "diff.renames=false", "log.showSignature=true"} {
		t.Run(setting, func(t *testing.T) {
			git, write, commit, repoDir := prefetchRepo(t)
			write("README.md", "not a manifest")
			write("old/package.json", "{}")
			write("web/package.json", manifest)
			commit("add")
			write("app/package.json", manifest)
			write("web/package.json", manifest+"\n")
			commit("copy and modify")
			git("mv", "app", "lib")
			git("rm", "old/package.json")
			commit("rename and delete")

			// Git prints what the verifier says about a signature, here the
			// error of git itself, so the test doesn't need gpg.
			git("config", "gpg.program", "git")
			signed := strings.Replace(git("cat-file", "commit", "HEAD"), "\n\n",
				"\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n -----END PGP SIGNATURE-----\n\n", 1)
			object := filepath.Join(t.TempDir(), "commit")
			if err := os.WriteFile(object, []byte(signed), 0644); err != nil {
				t.Fatal(err)
			}
			hashes := strings.Fields(git("rev-list", "--reverse", "HEAD"))
			hashes[2] = strings.TrimSpace(git("hash-object", "-t", "commit", "-w", object))

			if name, value, ok := strings.Cut(setting, "="); ok {
				git("config", name, value)
			}
			checkPrefetch(t, repoDir, hashes, []cachedDiff{
				{added: []string{"old/package.json", "web/package.json"}},
				{added: []string{"app/package.json"}, modified: []string{"web/package.json"}},
				{added: []string{"lib/package.json"}, deleted: []string{"app/package.json", "old/package.json"}},
			})
		})
	}
}

func prefetchRepo(t *testing.T) (git func(args ...string) string, write func(path, content string), commit func(message string), repoDir string) {
	t.Helper()
	repoDir = t.TempDir()
	git = func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, output)
		}
		return string(output)
	}
	write = func(path, content string) {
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
	commit = func(message string) {
		t.Helper()
		git("-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-m", message)
	}
	git("init", "--initial-branch=main")
	return git, write, commit, repoDir
}

// checkPrefetch compares the cached diff of every commit, and does it twice: the
// first commit has no parent, so a run from there uses the fallback.
func checkPrefetch(t *testing.T, repoDir string, shas []string, want []cachedDiff) {
	t.Helper()
	var hashes []plumbing.Hash
	for _, sha := range shas {
		hashes = append(hashes, plumbing.NewHash(sha))
	}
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
