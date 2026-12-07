package cmd

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/git-pkgs/git-pkgs/internal/database"
	"github.com/git-pkgs/sbom"
	gitgo "github.com/go-git/go-git/v5"
)

func TestMinimalPURLPreservesScope(t *testing.T) {
	got := minimalPURL("pkg:npm/%40scope/example@1.2.3?repository_url=https%3A%2F%2Fexample.org#lib")
	if got != "pkg:npm/%40scope/example" {
		t.Fatalf("minimal PURL = %q, want scoped package identity", got)
	}
	if minimalPURL("") != "" {
		t.Fatal("minimal PURL must not invent an identity for an empty value")
	}
}

func TestMinimalPURLExports(t *testing.T) {
	repoDir := t.TempDir()
	repo, err := gitgo.PlainInit(repoDir, false)
	if err != nil {
		t.Fatal(err)
	}
	commitSBOMFile(t, repo, repoDir, "package-lock.json", `{
  "name":"project",
  "lockfileVersion":3,
  "packages":{
    "node_modules/example":{"version":"1.2.3"},
    "node_modules/other/node_modules/example":{"version":"2.0.0"}
  }
}`, "add lockfile with two versions of example")
	t.Chdir(repoDir)
	if _, err := runPURLExport(t, "init", "--no-hooks"); err != nil {
		t.Fatal(err)
	}

	for _, mode := range []string{"full", "minimal"} {
		t.Run(mode, func(t *testing.T) {
			output, err := runPURLExport(t, "list", "--format=json", "--purl="+mode)
			if err != nil {
				t.Fatal(err)
			}
			var deps []database.Dependency
			if err := json.Unmarshal(output, &deps); err != nil {
				t.Fatal(err)
			}
			if len(deps) != 2 {
				t.Fatalf("list returned %d dependencies, want 2", len(deps))
			}
			for _, dep := range deps {
				want := "pkg:npm/example"
				if mode == "full" {
					want += "@" + dep.Requirement
				}
				if dep.PURL != want {
					t.Errorf("list PURL = %q, want %q", dep.PURL, want)
				}
			}
		})
	}

	for _, tc := range []struct{ sbomType, format string }{
		{"cyclonedx", "json"}, {"cyclonedx", "xml"}, {"spdx", "json"},
	} {
		t.Run(tc.sbomType+"/"+tc.format, func(t *testing.T) {
			output, err := runPURLExport(t, "sbom", "--skip-enrichment",
				"--type="+tc.sbomType, "--format="+tc.format, "--purl=minimal")
			if err != nil {
				t.Fatal(err)
			}
			doc, err := sbom.Parse(output)
			if err != nil {
				t.Fatal(err)
			}
			var versions []string
			var ids []string
			for _, pkg := range doc.Packages {
				if pkg.Name != "example" {
					continue
				}
				if pkg.PURL() != "pkg:npm/example" {
					t.Errorf("SBOM PURL = %q, want pkg:npm/example", pkg.PURL())
				}
				versions = append(versions, pkg.Version)
				ids = append(ids, pkg.ID)
			}
			slices.Sort(versions)
			if !slices.Equal(versions, []string{"1.2.3", "2.0.0"}) {
				t.Fatalf("SBOM versions = %v, want both installed versions", versions)
			}
			if ids[0] == "" || ids[1] == "" || ids[0] == ids[1] {
				t.Errorf("SBOM IDs = %v, want distinct identities", ids)
			}
		})
	}
}

func runPURLExport(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	var out, stderr bytes.Buffer
	command := NewRootCmd()
	command.SetOut(&out)
	command.SetErr(&stderr)
	command.SetArgs(args)
	err := command.Execute()
	return out.Bytes(), err
}
