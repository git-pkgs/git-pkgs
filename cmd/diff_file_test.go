package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/git-pkgs/git-pkgs/internal/depsource"
)

func TestSortedUniqueLicenses(t *testing.T) {
	got := sortedUniqueLicenses([]string{
		" MIT ",
		"MIT License",
		"Apache 2.0",
		"Apache-2.0",
		"Custom License",
		" Custom License ",
		"",
		"   ",
	})
	want := []string{"Apache-2.0", "Custom License", "MIT"}
	if !slices.Equal(got, want) {
		t.Fatalf("sortedUniqueLicenses() = %q, want %q", got, want)
	}
}

func TestFormatDeclaredLicensesSanitizesControlCharacters(t *testing.T) {
	got := formatDeclaredLicenses([]string{"MIT\x1b[31m", "Custom\x00License"})
	want := "MIT[31m, CustomLicense"
	if got != want {
		t.Fatalf("formatDeclaredLicenses() = %q, want %q", got, want)
	}
}

func TestParseFileUsesDependencyEcosystem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deno.json")
	content := `{"imports": {"chalk": "npm:chalk@5.3.0", "path": "jsr:@std/path@^1.0.0"}}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	parsed, err := parseFile(path, "")
	if err != nil {
		t.Fatalf("parseFile: %v", err)
	}
	got := make(map[string]string)
	for _, dep := range parsed.Dependencies {
		got[dep.Name] = dep.Ecosystem
	}
	want := map[string]string{"chalk": "npm", "@std/path": "deno"}
	if len(got) != len(want) || got["chalk"] != want["chalk"] || got["@std/path"] != want["@std/path"] {
		t.Fatalf("ecosystems = %v, want %v", got, want)
	}
}

func TestDiffFileReportsSourceOnlyChange(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	writeManifest := func(importPath string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "deno.json")
		content := `{"imports":{"shared":"` + importPath + `","unchanged":"../same.ts"}}`
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	from, to := writeManifest("../old.ts"), writeManifest("../new.ts")
	run := func(format string) string {
		t.Helper()
		cmd := NewRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"diff-file", "--format", format, from, to})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}

	text := run("text")
	if !strings.Contains(text, "~ shared [path ../old.ts -> path ../new.ts] (deno.json)") ||
		strings.Contains(text, "unchanged") {
		t.Errorf("unexpected text diff: %q", text)
	}

	var result DiffResult
	if err := json.Unmarshal([]byte(run("json")), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Modified) != 1 || len(result.Added) != 0 || len(result.Removed) != 0 {
		t.Fatalf("unexpected JSON diff: %+v", result)
	}
	entry := result.Modified[0]
	if entry.Name != "shared" || entry.FromRequirement != "" || entry.ToRequirement != "" ||
		entry.FromSource != (depsource.Source{Kind: "path", Target: "../old.ts"}) ||
		entry.ToSource != (depsource.Source{Kind: "path", Target: "../new.ts"}) {
		t.Errorf("unexpected modified entry: %+v", entry)
	}
}

func TestParseFileAndLockfilePreservePathForIdentification(t *testing.T) {
	dir := t.TempDir()
	wfDir := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wfPath := filepath.Join(wfDir, "ci.yml")
	content := "name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
	if err := os.WriteFile(wfPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// parseFile without --filename should recognize .github/workflows/ci.yml via its path.
	parsed, err := parseFile(wfPath, "")
	if err != nil {
		t.Fatalf("parseFile(%q) failed: %v", wfPath, err)
	}
	if len(parsed.Dependencies) == 0 {
		t.Fatalf("expected dependencies from %q, got none", wfPath)
	}

	// parseLockfile should also pass the path to manifests.Identify (not just filepath.Base).
	// A bare "ci.yml" is unrecognized, whereas ".github/workflows/ci.yml" is recognized as
	// github-actions (and then rejected only because it is a manifest, not a lockfile, or parsed).
	_, _, err = parseLockfile(wfPath)
	if err != nil && strings.Contains(err.Error(), "unrecognized lockfile") {
		t.Fatalf("parseLockfile(%q) failed to identify path-dependent file: %v", wfPath, err)
	}
}

func TestParseFileAndLockfileSbtDotScopeUsesBasename(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "project-test")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		scope string
	}{
		{"dependencies-compile.dot", "runtime"},
		{"dependencies-runtime.dot", "runtime"},
		{"dependencies-test.dot", "test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			content := `digraph dependencies { "org.example:library:1.0"; }`
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			parsed, err := parseFile(path, "")
			if err != nil {
				t.Fatalf("parseFile: %v", err)
			}
			if len(parsed.Dependencies) != 1 || parsed.Dependencies[0].DependencyType != tc.scope {
				t.Errorf("parseFile dependencies = %+v, want one %s dependency", parsed.Dependencies, tc.scope)
			}
			deps, unresolved, err := parseLockfile(path)
			if err != nil {
				t.Fatalf("parseLockfile: %v", err)
			}
			if len(deps) != 1 || deps[0].DependencyType != tc.scope || len(unresolved) != 0 {
				t.Errorf("parseLockfile dependencies = %+v, unresolved = %+v, want one %s dependency", deps, unresolved, tc.scope)
			}
		})
	}
}
