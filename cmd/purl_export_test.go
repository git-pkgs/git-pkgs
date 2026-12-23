package cmd_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/git-pkgs/git-pkgs/internal/database"
	"github.com/git-pkgs/sbom"
)

func TestMinimalPURLExports(t *testing.T) {
	repoDir := createTestRepo(t)
	addFileAndCommit(t, repoDir, "package-lock.json", `{
  "name":"project",
  "lockfileVersion":3,
  "packages":{
    "node_modules/example":{"version":"1.2.3"},
    "node_modules/other/node_modules/example":{"version":"2.0.0"}
  }
}`, "add lockfile with two versions of example")
	t.Chdir(repoDir)
	if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
		t.Fatal(err)
	}

	for _, mode := range []string{"full", "minimal"} {
		t.Run(mode, func(t *testing.T) {
			output, _, err := runCmd(t, "list", "--format=json", "--purl="+mode)
			if err != nil {
				t.Fatal(err)
			}
			var deps []database.Dependency
			if err := json.Unmarshal([]byte(output), &deps); err != nil {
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
			output, _, err := runCmd(t, "sbom", "--skip-enrichment",
				"--type="+tc.sbomType, "--format="+tc.format, "--purl=minimal")
			if err != nil {
				t.Fatal(err)
			}
			doc, err := sbom.Parse([]byte(output))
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
