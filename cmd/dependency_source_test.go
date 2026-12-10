package cmd_test

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func TestDependencySourceHistory(t *testing.T) {
	dir := createTestRepo(t)

	// Keep the original path in JSON and strip the nonprinting character in text.
	const beforePath = "./one\u0085.ts"
	const afterPath = "./two\u0085.ts"
	imports := func(path, url string) string {
		return fmt.Sprintf(`{"imports":{"ui":%q,"api":%q,"same":"./unchanged.ts"}}`, path, url)
	}
	addFileAndCommit(t, dir, "deno.json", imports(beforePath, "https://example.org/v1.ts"), "Add imports")
	addFileAndCommit(t, dir, "deno.json", imports(afterPath, "https://example.org/v2.ts"), "Move imports")
	defer chdir(t, dir)()
	type row struct {
		Name     string
		Change   string `json:"change_type"`
		Source   struct{ Kind, Value string }
		Previous struct{ Kind, Value string } `json:"previous_source"`
	}
	read := func(args ...string) map[string]row {
		t.Helper()
		stdout, _, err := runCmd(t, args...)
		if err != nil {
			t.Fatal(err)
		}
		var rows []row
		if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
			t.Fatal(err)
		}
		out := make(map[string]row)
		for _, r := range rows {
			out[r.Name] = r
		}
		return out
	}
	checkChanges := func() {
		t.Helper()
		rows := read("show", "HEAD", "--format", "json")
		if len(rows) != 2 {
			t.Fatalf("want only the two source changes, got %+v", rows)
		}
		for name, want := range map[string]struct{ kind, before, after string }{
			"ui":  {"path", beforePath, afterPath},
			"api": {"url", "https://example.org/v1.ts", "https://example.org/v2.ts"},
		} {
			r := rows[name]
			if r.Change != "modified" || r.Previous.Kind != want.kind || r.Source.Kind != want.kind || r.Previous.Value != want.before || r.Source.Value != want.after {
				t.Errorf("%s: got %+v", name, r)
			}
		}
	}
	checkChanges() // direct analysis, before an index exists
	if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
		t.Fatal(err)
	}
	checkChanges() // persisted history
	stdout, _, err := runCmd(t, "show")
	if err != nil || !strings.Contains(stdout, "path ./one.ts -> path ./two.ts") {
		t.Errorf("show: %q, %v", stdout, err)
	}
	stdout, _, err = runCmd(t, "history", "ui")
	if err != nil || !strings.Contains(stdout, "path ./one.ts -> path ./two.ts") {
		t.Errorf("history: %q, %v", stdout, err)
	}
	for ref, want := range map[string]string{"HEAD^": beforePath, "HEAD": afterPath} {
		if got := read("list", "--commit", ref, "--format", "json")["ui"].Source.Value; got != want {
			t.Errorf("%s: got %q, want %q", ref, got, want)
		}
	}
}

func TestGitSubmoduleBranchSource(t *testing.T) {
	dir := createTestRepo(t)
	write := func(branch string) {
		addFileAndCommit(t, dir, ".gitmodules", "[submodule \"shared\"]\n\tpath = shared\n\turl = ../shared.git\n\tbranch = "+branch+"\n", branch)
	}
	write("main")
	write("stable")
	defer chdir(t, dir)()
	if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
		t.Fatal(err)
	}
	out, _, err := runCmd(t, "show", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Name     string
		Change   string `json:"change_type"`
		Source   struct{ Kind, Value, Branch string }
		Previous struct{ Kind, Value, Branch string } `json:"previous_source"`
	}
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Name != "shared" || rows[0].Change != "modified" || rows[0].Source.Value != "../shared.git" || rows[0].Previous.Value != "../shared.git" || rows[0].Source.Branch != "stable" || rows[0].Previous.Branch != "main" {
		t.Fatalf("unexpected changes: %s", out)
	}
}

func TestUnchangedDependencyDeclaredInTwoScopes(t *testing.T) {
	dir := createTestRepo(t)
	manifest := `[package]
name = "tool"
version = "0.1.0"

[dependencies]
shared = { git = "https://example.org/shared.git", version = "1" }

[build-dependencies]
shared = { git = "https://example.org/shared.git", version = "1" }
`
	addFileAndCommit(t, dir, "Cargo.toml", manifest, "Declare in two scopes")
	addFileAndCommit(t, dir, "Cargo.toml", manifest+"\n# No dependency change\n", "Comment")
	defer chdir(t, dir)()
	out, _, err := runCmd(t, "show", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "[]" {
		t.Fatalf("spurious modification: %s", out)
	}
}

func TestDependencySourceUsesPriorDeclarationInSameScope(t *testing.T) {
	dir := createTestRepo(t)
	const library = `[package]
name = "shared"
version = "1.0.0"
edition = "2021"
`
	newSource := func() string {
		dep := createTestRepo(t)
		addFileAndCommit(t, dep, "Cargo.toml", library, "Add dependency manifest")
		addFileAndCommit(t, dep, "src/lib.rs", "", "Add library target")
		path := "/" + strings.TrimPrefix(filepath.ToSlash(dep), "/")
		return (&url.URL{Scheme: "file", Path: path}).String()
	}
	previous, current := newSource(), newSource()
	addFileAndCommit(t, dir, "src/lib.rs", "", "Add root library target")
	const header = `[package]
name = "tool"
version = "0.1.0"
edition = "2021"
`
	const declaration = `[%s]
shared = { git = "%s", version = "1" }
`
	before := header + fmt.Sprintf(declaration, "dependencies", previous) + fmt.Sprintf(declaration, "build-dependencies", previous)
	after := header + fmt.Sprintf(declaration, "build-dependencies", current)
	addFileAndCommit(t, dir, "Cargo.toml", before, "Declare one source in both scopes")
	addFileAndCommit(t, dir, "Cargo.toml", after, "Change the build source and remove runtime")
	defer chdir(t, dir)()

	for _, mode := range []string{"direct", "indexed"} {
		if mode == "indexed" {
			if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
				t.Fatal(err)
			}
		}
		out, _, err := runCmd(t, "show", "--format", "json")
		if err != nil {
			t.Fatal(err)
		}
		var rows []struct {
			Change        string `json:"change_type"`
			Scope         string `json:"dependency_type"`
			PreviousScope string `json:"previous_dependency_type"`
			Source        struct{ Value string }
			Previous      struct{ Value string } `json:"previous_source"`
		}
		if err := json.Unmarshal([]byte(out), &rows); err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].Change != "modified" || rows[0].Scope != "build" ||
			rows[0].PreviousScope != "" || rows[0].Previous.Value != previous || rows[0].Source.Value != current {
			t.Errorf("%s: expected the build source to change within its scope, got %s", mode, out)
		}
	}
}
