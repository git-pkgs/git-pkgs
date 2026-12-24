package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/git-pkgs/enrichment"
	"github.com/git-pkgs/git-pkgs/internal/database"
	"github.com/git-pkgs/sbom"
)

// wantRepositoryURLs are the source repositories that ancestryEnrichmentClient
// reports for the packages of setupAncestrySBOMRepo.
var wantRepositoryURLs = map[string]string{
	"@plotly/d3": "https://github.com/plotly/d3",
	"lodash":     "https://github.com/lodash/lodash",
	"left-pad":   "",
}

func assertSBOMRepositoryURLs(t *testing.T, document *sbom.SBOM, output string) {
	t.Helper()
	for name, want := range wantRepositoryURLs {
		var got []string
		for _, ref := range sbomPackageByName(t, document, name).ExternalRefs {
			if ref.Type == "vcs" {
				got = append(got, ref.Locator)
			}
		}
		if (want == "" && got != nil) || (want != "" && !slices.Equal(got, []string{want})) {
			t.Errorf("%s vcs references = %q, want %q\n%s", name, got, want, output)
		}
	}
}

func TestSBOMIncludesRepositoryURLs(t *testing.T) {
	for _, format := range []string{"json", "xml"} {
		t.Run(format, func(t *testing.T) {
			setupAncestrySBOMRepo(t)
			document, output := runAncestrySBOM(t, &ancestryEnrichmentClient{t: t}, "--format", format)
			assertSBOMRepositoryURLs(t, document, output)

			// left-pad is unknown to enrichment, so it is never cached.
			cachedClient := &ancestryEnrichmentClient{t: t, forbidden: []string{plotlyD3PURL, lodashPURL}}
			document, output = runAncestrySBOM(t, cachedClient, "--format", format, "--purl", "minimal")
			assertSBOMRepositoryURLs(t, document, output)
		})
	}
}

// clearCachedRepositoryURLs leaves the lookups the way versions that did not
// store the repository URL cached them.
func clearCachedRepositoryURLs(t *testing.T, repoDir string) {
	t.Helper()
	db, err := database.Open(filepath.Join(repoDir, ".git", "pkgs.sqlite3"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	if _, err := db.Exec("UPDATE packages SET repository_url = NULL"); err != nil {
		t.Fatalf("clear repository URLs: %v", err)
	}
	_ = db.Close()
}

func TestSBOMFetchesRepositoryURLsMissingFromCache(t *testing.T) {
	repoDir := setupAncestrySBOMRepo(t)
	runAncestrySBOM(t, &ancestryEnrichmentClient{t: t})
	clearCachedRepositoryURLs(t, repoDir)

	document, output := runAncestrySBOM(t, &ancestryEnrichmentClient{t: t})
	assertSBOMRepositoryURLs(t, document, output)
}

type failingLookupClient struct {
	ancestryEnrichmentClient
}

func (*failingLookupClient) BulkLookup(context.Context, []string) (map[string]*enrichment.PackageInfo, error) {
	return nil, errors.New("lookup failed")
}

func TestSBOMKeepsCachedRepositoryURLsWhenLookupFails(t *testing.T) {
	setupAncestrySBOMRepo(t)
	runAncestrySBOM(t, &ancestryEnrichmentClient{t: t})

	// left-pad is never cached, so this run looks it up again.
	stdout, stderr, err := runAncestrySBOMCommand(t, &failingLookupClient{}, "sbom")
	if err != nil {
		t.Fatalf("git pkgs sbom: %v\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "lookup failed") {
		t.Errorf("stderr = %q, want the lookup error", stderr)
	}
	document, err := sbom.Parse([]byte(stdout))
	if err != nil {
		t.Fatalf("parse SBOM: %v\n%s", err, stdout)
	}
	assertSBOMRepositoryURLs(t, document, stdout)
}

func TestGetSBOMPackageDataKeepsCacheWhenRepositoryLookupFails(t *testing.T) {
	repoDir := setupAncestrySBOMRepo(t)
	runAncestrySBOM(t, &ancestryEnrichmentClient{t: t})
	clearCachedRepositoryURLs(t, repoDir)

	db, err := database.Open(filepath.Join(repoDir, ".git", "pkgs.sqlite3"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer func() { _ = db.Close() }()

	original := NewEnrichmentClient
	NewEnrichmentClient = func(...enrichment.Option) (enrichment.Client, error) { return &failingLookupClient{}, nil }
	defer func() { NewEnrichmentClient = original }()

	packages, _, err := getSBOMPackageData(db, []string{plotlyD3PURL}, nil)
	if err == nil {
		t.Error("expected the lookup error")
	}
	if d3 := packages[plotlyD3PURL]; d3.license == "" || d3.parent == nil {
		t.Errorf("@plotly/d3 = %+v, want its cached license and parent", d3)
	}
}

func TestSBOMOmitsRepositoryURLs(t *testing.T) {
	setupAncestrySBOMRepo(t)
	for name, test := range map[string]struct {
		client *ancestryEnrichmentClient
		args   []string
	}{
		"spdx":            {client: &ancestryEnrichmentClient{t: t}, args: []string{"--type", "spdx"}},
		"skip enrichment": {args: []string{"--skip-enrichment"}},
	} {
		t.Run(name, func(t *testing.T) {
			var output string
			if test.client == nil {
				_, output = runAncestrySBOM(t, nil, test.args...)
			} else {
				_, output = runAncestrySBOM(t, test.client, test.args...)
			}
			if strings.Contains(output, "https://github.com/lodash/lodash") {
				t.Errorf("unexpected repository URL:\n%s", output)
			}
		})
	}
}

func runListEnrich(t *testing.T, client *ancestryEnrichmentClient, args ...string) map[string]map[string]any {
	t.Helper()
	stdout, stderr, err := runAncestrySBOMCommand(t, client, append([]string{"list", "--format", "json", "--enrich"}, args...)...)
	if err != nil {
		t.Fatalf("git pkgs list --enrich %v: %v\n%s", args, err, stderr)
	}
	var dependencies []map[string]any
	if err := json.Unmarshal([]byte(stdout), &dependencies); err != nil {
		t.Fatalf("parse list output: %v\n%s", err, stdout)
	}
	byName := make(map[string]map[string]any)
	for _, dependency := range dependencies {
		if dependency["manifest_kind"] == "lockfile" {
			byName[dependency["name"].(string)] = dependency
		}
	}
	return byName
}

func TestListEnrichAddsRepositoryURLs(t *testing.T) {
	setupAncestrySBOMRepo(t)
	fetched := runListEnrich(t, &ancestryEnrichmentClient{t: t})
	cachedClient := &ancestryEnrichmentClient{t: t, forbidden: []string{plotlyD3PURL, lodashPURL}}
	cached := runListEnrich(t, cachedClient, "--purl", "minimal")

	for name, want := range wantRepositoryURLs {
		for source, dependencies := range map[string]map[string]map[string]any{"fetched": fetched, "cached": cached} {
			dependency := dependencies[name]
			if dependency == nil {
				t.Errorf("%s: %s missing from the list output", source, name)
				continue
			}
			got, ok := dependency["repository"]
			if ok != (want != "") || (ok && got != want) {
				t.Errorf("%s: %s repository = %v, want %q", source, name, got, want)
			}
		}
	}
	if got := fetched["lodash"]["purl"]; got != lodashPURL+"@4.17.21" {
		t.Errorf("lodash purl = %v, want the full PURL", got)
	}
	if got := cached["lodash"]["purl"]; got != lodashPURL {
		t.Errorf("lodash purl = %v with --purl=minimal, want %s", got, lodashPURL)
	}
}

func TestListWithoutEnrichStaysOffline(t *testing.T) {
	setupAncestrySBOMRepo(t)
	stdout, stderr, err := runAncestrySBOMCommand(t, nil, "list", "--format", "json")
	if err != nil {
		t.Fatalf("git pkgs list: %v\n%s", err, stderr)
	}
	if strings.Contains(stdout, `"repository"`) {
		t.Errorf("unexpected repository without --enrich:\n%s", stdout)
	}
}

func TestListEnrichRequiresJSON(t *testing.T) {
	_, _, err := runAncestrySBOMCommand(t, nil, "list", "--enrich")
	if err == nil || err.Error() != "--enrich requires --format=json" {
		t.Errorf("error = %v, want --enrich requires --format=json", err)
	}
}
