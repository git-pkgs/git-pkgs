package analyzer_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/git-pkgs/git-pkgs/internal/analyzer"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
)

func gitOutput(t *testing.T, repoDir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = repoDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func removeObject(t *testing.T, repoDir, rev string) {
	t.Helper()
	sha := gitOutput(t, repoDir, "rev-parse", rev)
	if err := os.Remove(filepath.Join(repoDir, ".git", "objects", sha[:2], sha[2:])); err != nil {
		t.Fatal(err)
	}
}

func headCommit(t *testing.T, repoDir string) *object.Commit {
	t.Helper()
	c, err := openRepo(t, repoDir).CommitObject(plumbing.NewHash(gitOutput(t, repoDir, "rev-parse", "HEAD")))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestUnreadableManifestIsAnError(t *testing.T) {
	const (
		one   = `{"name":"demo","dependencies":{"express":"4.0.1"}}`
		two   = `{"name":"demo","dependencies":{"express":"4.0.2"}}`
		gomod = "module example.com/demo\n\ngo 1.22\n\nrequire example.com/dep v1.0.0\n"
		gosum = "example.com/dep v1.0.0 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n"
	)
	analyze := func(a *analyzer.Analyzer, c *object.Commit) error {
		_, err := a.AnalyzeCommit(c, nil)
		return err
	}
	list := func(a *analyzer.Analyzer, c *object.Commit) error {
		_, err := a.DependenciesAtCommit(c)
		return err
	}
	for _, tc := range []struct {
		name          string
		before, after map[string]string
		missing       string
		prefetch      bool
		run           func(*analyzer.Analyzer, *object.Commit) error
		path          string
	}{
		{"added", map[string]string{"README": "x"}, map[string]string{"web/package.json": one}, "HEAD:web/package.json", false, analyze, "web/package.json"},
		{"modified", map[string]string{"package.json": one}, map[string]string{"package.json": two}, "HEAD:package.json", false, analyze, "package.json"},
		{"version before the change", map[string]string{"package.json": one}, map[string]string{"package.json": two}, "HEAD~1:package.json", false, analyze, "package.json"},
		{"deleted", map[string]string{"package.json": one, "README": "x"}, map[string]string{"package.json": ""}, "HEAD~1:package.json", false, analyze, "package.json"},
		{"checksums beside an added manifest", map[string]string{"README": "x"}, map[string]string{"go.mod": gomod, "go.sum": gosum}, "HEAD:go.sum", false, analyze, "go.sum"},
		{"checksums beside a modified manifest", map[string]string{"go.mod": "module example.com/demo\n", "go.sum": gosum}, map[string]string{"go.mod": gomod}, "HEAD:go.sum", false, analyze, "go.sum"},
		{"directory", map[string]string{"web/package.json": one}, map[string]string{"web/package.json": two}, "HEAD:web", true, analyze, "web/package.json"},
		{"listing checksums", map[string]string{"README": "x"}, map[string]string{"go.mod": gomod, "go.sum": gosum}, "HEAD:go.sum", false, list, "go.sum"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repoDir := createTestRepo(t)
			for _, files := range []map[string]string{tc.before, tc.after} {
				for path, content := range files {
					if content == "" {
						gitOutput(t, repoDir, "rm", "-q", path)
						continue
					}
					addFile(t, repoDir, path, content)
				}
				commit(t, repoDir, "change")
			}

			a := analyzer.New()
			a.SetRepoPath(repoDir)
			if err := tc.run(a, headCommit(t, repoDir)); err != nil {
				t.Fatalf("with every object present: %v", err)
			}

			a = analyzer.New()
			a.SetRepoPath(repoDir)
			head := headCommit(t, repoDir)
			if tc.prefetch {
				a.PrefetchDiffs([]plumbing.Hash{head.Hash}, 1)
			}
			removeObject(t, repoDir, tc.missing)
			err := tc.run(a, head)
			if err == nil {
				t.Fatalf("no error with %s missing", tc.missing)
			}
			if !strings.Contains(err.Error(), "reading "+tc.path+":") {
				t.Errorf("error %q does not name %s", err, tc.path)
			}
		})
	}
}

func TestSubmoduleNamedLikeAManifestIsSkipped(t *testing.T) {
	repoDir := createTestRepo(t)
	addFile(t, repoDir, "README", "x")
	sha := commit(t, repoDir, "first")
	gitOutput(t, repoDir, "update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("a", len(sha))+",package.json")
	commit(t, repoDir, "add a submodule")
	result, err := analyzer.New().AnalyzeCommit(headCommit(t, repoDir), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result != nil && len(result.Changes) > 0 {
		t.Errorf("unexpected changes: %+v", result.Changes)
	}
}
