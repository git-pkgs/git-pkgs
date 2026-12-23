package cmd_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/git-pkgs/enrichment"
	"github.com/git-pkgs/git-pkgs/cmd"
	"github.com/git-pkgs/git-pkgs/internal/database"
	"github.com/git-pkgs/sbom"
	_ "modernc.org/sqlite"
)

func TestNewerSchemaRequiresNewerBinary(t *testing.T) {
	repoDir := createTestRepo(t)
	addFileAndCommit(t, repoDir, "package.json", `{"name":"example","license":"MIT"}`, "Initial commit")

	cleanup := chdir(t, repoDir)
	defer cleanup()

	if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	newerVersion := database.SchemaVersion + 1
	dbPath := filepath.Join(repoDir, ".git", "pkgs.sqlite3")
	setTestDatabaseSchemaVersion(t, dbPath, newerVersion)
	addFileAndCommit(t, repoDir, "package.json", `{"name":"example","license":"Apache-2.0"}`, "Change license")

	_, _, err := runCmd(t, "reindex")
	assertNewerSchemaError(t, err, newerVersion)

	_, _, err = runCmd(t, "upgrade")
	assertNewerSchemaError(t, err, newerVersion)

	if got := readTestDatabaseSchemaVersion(t, dbPath); got != newerVersion {
		t.Fatalf("schema version after rejected upgrade = %d, want %d", got, newerVersion)
	}
}

func setTestDatabaseSchemaVersion(t *testing.T, dbPath string, version int) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("opening database: %v", err)
	}
	defer func() { _ = db.Close() }()

	if version < 19 {
		statements := []string{
			"PRAGMA user_version = 0",
			"ALTER TABLE dependency_changes DROP COLUMN source",
			"ALTER TABLE dependency_changes DROP COLUMN previous_source",
			"ALTER TABLE dependency_snapshots DROP COLUMN source",
		}
		if version < 17 {
			statements = append(statements,
				"ALTER TABLE packages DROP COLUMN repository_parent",
				"ALTER TABLE packages DROP COLUMN repository_parent_synced_at",
			)
		}
		if version < 16 {
			statements = append(statements, "DROP TABLE manifest_licenses")
		}
		for _, statement := range statements {
			if _, err := db.Exec(statement); err != nil {
				t.Fatalf("%s: %v", statement, err)
			}
		}
	}
	if _, err := db.Exec("UPDATE schema_info SET version = ?", version); err != nil {
		t.Fatalf("setting schema version: %v", err)
	}
}

func readTestDatabaseSchemaVersion(t *testing.T, dbPath string) int {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("opening database: %v", err)
	}
	defer func() { _ = db.Close() }()

	var version int
	if err := db.QueryRow("SELECT version FROM schema_info LIMIT 1").Scan(&version); err != nil {
		t.Fatalf("reading schema version: %v", err)
	}
	return version
}

func assertNewerSchemaError(t *testing.T, err error, version int) {
	t.Helper()
	if err == nil {
		t.Fatal("expected command to reject a newer schema")
	}
	for _, want := range []string{
		"schema version " + strconv.Itoa(version),
		"newer than supported version",
		"install a newer git-pkgs binary",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "git pkgs upgrade") {
		t.Errorf("newer schema error incorrectly recommends the upgrade command: %v", err)
	}
}

func TestSBOMRestoresManifestLicensesOnUpgrade(t *testing.T) {
	repoDir := createTestRepo(t)
	addFileAndCommit(t, repoDir, "package.json", `{"name":"example","license":"MIT"}`, "Initial commit")

	cleanup := chdir(t, repoDir)
	defer cleanup()

	if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	setTestDatabaseSchemaVersion(t, filepath.Join(repoDir, ".git", "pkgs.sqlite3"), 15)

	stdout, _, err := runCmd(t, "sbom", "--skip-enrichment")
	if err != nil {
		t.Fatalf("sbom failed on previous schema: %v", err)
	}
	var doc struct {
		Metadata struct {
			Component struct {
				Licenses []struct {
					Expression string `json:"expression"`
				} `json:"licenses"`
			} `json:"component"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("parsing sbom output: %v", err)
	}
	licenses := doc.Metadata.Component.Licenses
	if len(licenses) != 1 || licenses[0].Expression != "MIT" {
		t.Fatalf("SBOM root licenses = %+v, want MIT", licenses)
	}
}

// forkEnrichmentClient reports @plotly/d3 as a fork of the d3/d3 repository.
type forkEnrichmentClient struct{}

func (forkEnrichmentClient) BulkLookup(_ context.Context, purls []string) (map[string]*enrichment.PackageInfo, error) {
	result := make(map[string]*enrichment.PackageInfo)
	for _, purlStr := range purls {
		if purlStr == "pkg:npm/%40plotly/d3" {
			result[purlStr] = &enrichment.PackageInfo{
				Ecosystem: "npm", Name: "@plotly/d3", License: "BSD-3-Clause", Source: "ecosystems",
				RepositoryParent: &enrichment.RepositoryParent{
					FullName: "d3/d3", Evidence: enrichment.AncestryDeclaredFork,
					HostName: "GitHub", HostKind: "github", HostURL: "https://github.com",
				},
			}
		}
	}
	return result, nil
}

func (forkEnrichmentClient) GetVersions(context.Context, string) ([]enrichment.VersionInfo, error) {
	return nil, nil
}

func (forkEnrichmentClient) GetVersion(context.Context, string) (*enrichment.VersionInfo, error) {
	return nil, nil
}

func TestSBOMIncludesAncestryAfterUpgrade(t *testing.T) {
	repoDir := createTestRepo(t)
	addFileAndCommit(t, repoDir, "package.json", `{"name":"example","version":"1.0.0","dependencies":{"@plotly/d3":"3.8.2"}}`, "Add manifest")
	addFileAndCommit(t, repoDir, "package-lock.json", `{
  "name": "example",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "example", "version": "1.0.0", "dependencies": {"@plotly/d3": "3.8.2"}},
    "node_modules/@plotly/d3": {"version": "3.8.2"}
  }
}`, "Add lockfile")

	cleanup := chdir(t, repoDir)
	defer cleanup()

	if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	setTestDatabaseSchemaVersion(t, filepath.Join(repoDir, ".git", "pkgs.sqlite3"), 16)

	original := cmd.NewEnrichmentClient
	cmd.NewEnrichmentClient = func(...enrichment.Option) (enrichment.Client, error) {
		return forkEnrichmentClient{}, nil
	}
	defer func() { cmd.NewEnrichmentClient = original }()

	for _, format := range []string{"json", "xml"} {
		stdout, stderr, err := runCmd(t, "sbom", "--format", format)
		if err != nil {
			t.Fatalf("sbom --format %s failed on schema 16: %v\n%s", format, err, stderr)
		}
		if strings.Contains(stderr, "git pkgs upgrade") {
			t.Errorf("stderr = %q, unexpected upgrade hint", stderr)
		}
		doc, err := sbom.Parse([]byte(stdout))
		if err != nil {
			t.Fatalf("parsing %s sbom output: %v", format, err)
		}
		if len(doc.Packages) != 1 {
			t.Fatalf("%s packages = %+v, want 1", format, doc.Packages)
		}
		d3 := doc.Packages[0]
		if d3.LicenseDeclared != "BSD-3-Clause" || len(d3.Ancestors) == 0 {
			t.Errorf("%s @plotly/d3 license = %q, ancestors = %+v; want BSD-3-Clause and ancestry",
				format, d3.LicenseDeclared, d3.Ancestors)
		}
	}
}

func TestSBOMRebuildsDependencySources(t *testing.T) {
	for _, version := range []int{17, 18} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			dir := createTestRepo(t)
			addFileAndCommit(t, dir, "deno.json", `{"imports":{"ui":"./one.ts"}}`, "Add import")
			addFileAndCommit(t, dir, "deno.json", `{"imports":{"ui":"./two.ts"}}`, "Move import")
			defer chdir(t, dir)()
			if _, _, err := runCmd(t, "init", "--no-hooks"); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, ".git", "pkgs.sqlite3")
			setTestDatabaseSchemaVersion(t, path, version)

			if _, _, err := runCmd(t, "sbom", "--skip-enrichment", "--commit", "HEAD~1"); err != nil {
				t.Fatal(err)
			}
			if got := readTestDatabaseSchemaVersion(t, path); got != database.SchemaVersion {
				t.Fatalf("schema version after sbom = %d, want %d", got, database.SchemaVersion)
			}
			stdout, _, err := runCmd(t, "show", "HEAD", "--format", "json")
			if err != nil {
				t.Fatal(err)
			}
			var changes []struct {
				Source   struct{ Value string }
				Previous struct{ Value string } `json:"previous_source"`
			}
			if err := json.Unmarshal([]byte(stdout), &changes); err != nil {
				t.Fatal(err)
			}
			if len(changes) != 1 || changes[0].Previous.Value != "./one.ts" || changes[0].Source.Value != "./two.ts" {
				t.Fatalf("missing source change after upgrade: %s", stdout)
			}
		})
	}
}
