package analyzer

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/go-git/go-git/v5"
)

// These paths are skipped, not reported: the tree has no readable file there.
func TestParseManifestInTreeSkips(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{"express":"4.0.1"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	run("init", "-q")
	run("add", ".")
	run("-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "one")
	repo, err := git.PlainOpen(dir)
	if err != nil {
		t.Fatal(err)
	}
	head, err := repo.Head()
	if err != nil {
		t.Fatal(err)
	}
	commit, err := repo.CommitObject(head.Hash())
	if err != nil {
		t.Fatal(err)
	}
	tree, err := commit.Tree()
	if err != nil {
		t.Fatal(err)
	}

	a := New()
	if result, err := a.parseManifestInTree(tree, "package.json"); err != nil || result == nil {
		t.Fatalf("package.json: result = %v, error = %v, want a result", result, err)
	}
	for _, path := range []string{
		"go.mod",
		"web/package.json",
		"with\ttab/package.json",
		"web/.git/package.json",
	} {
		if result, err := a.parseManifestInTree(tree, path); err != nil || result != nil {
			t.Errorf("%q: result = %v, error = %v, want neither", path, result, err)
		}
	}
}
