package cmd

import (
	"slices"
	"testing"

	"github.com/git-pkgs/git-pkgs/internal/database"
	"github.com/git-pkgs/git-pkgs/internal/depsource"
)

func TestGroupHistoryEntriesBySourceChange(t *testing.T) {
	before := depsource.Source{Kind: "path", Target: "./before"}
	after := depsource.Source{Kind: "path", Target: "./after"}
	other := depsource.Source{Kind: "path", Target: "./other"}
	manifest := database.HistoryEntry{
		SHA: "abc123", Name: "shared", ChangeType: changeTypeModified,
		PreviousSource: before, Source: after,
		ManifestKind: manifestKindManifest, Requirement: "^1.0.0",
	}
	lockfile := manifest
	lockfile.ManifestKind = manifestKindLockfile
	lockfile.Requirement = "1.2.0"
	differentOrigin := manifest
	differentOrigin.PreviousSource = other
	differentTarget := manifest
	differentTarget.Source = other

	groups := groupHistoryEntries([]database.HistoryEntry{manifest, differentOrigin, differentTarget, lockfile})
	if len(groups) != 3 {
		t.Fatalf("got %d history groups, want 3", len(groups))
	}
	for i, want := range []database.HistoryEntry{manifest, differentOrigin, differentTarget} {
		if groups[i].PreviousSource != want.PreviousSource || groups[i].Source != want.Source {
			t.Errorf("group %d: got %v -> %v, want %v -> %v", i, groups[i].PreviousSource, groups[i].Source, want.PreviousSource, want.Source)
		}
	}
	if groups[0].ManifestRequirement != manifest.Requirement || groups[0].LockfileRequirement != lockfile.Requirement {
		t.Errorf("equivalent manifest and lockfile requirements were not grouped: %+v", groups[0])
	}
}

func TestGroupHistoryEntriesWithoutSourceChange(t *testing.T) {
	source := depsource.Source{Kind: "path", Target: "./shared"}
	manifest := database.HistoryEntry{
		SHA: "abc123", Name: "shared", ChangeType: changeTypeModified,
		PreviousSource: source, Source: source,
		ManifestKind: manifestKindManifest, Requirement: "^2.0.0",
	}
	lockfile := database.HistoryEntry{
		SHA: "abc123", Name: "shared", ChangeType: changeTypeModified,
		ManifestKind: manifestKindLockfile, Requirement: "2.1.0",
	}
	groups := groupHistoryEntries([]database.HistoryEntry{lockfile, manifest})
	if len(groups) != 1 || formatRequirement(groups[0]) != "^2.0.0 (2.1.0)" {
		t.Errorf("version update should combine the constraint and resolved version: %+v", groups)
	}
}

func TestGroupHistoryEntriesKeepsTheVersionBumpOfAnotherCopy(t *testing.T) {
	transitive := database.HistoryEntry{
		SHA: "abc123", Name: "prettier", ChangeType: changeTypeModified,
		ManifestKind: manifestKindLockfile, Requirement: "3.6.2",
	}
	bump := database.HistoryEntry{
		SHA: "abc123", Name: "prettier", ChangeType: changeTypeModified,
		ManifestKind: manifestKindManifest, Requirement: "3.8.1", PreviousRequirement: "3.6.2",
	}
	for _, entries := range [][]database.HistoryEntry{{transitive, bump}, {bump, transitive}} {
		groups := groupHistoryEntries(entries)
		if len(groups) != 2 {
			t.Fatalf("got %d history groups, want 2", len(groups))
		}
		for i, g := range groups {
			if formatRequirement(g) != entries[i].Requirement || g.PreviousRequirement != entries[i].PreviousRequirement {
				t.Errorf("entry %d is printed as %q -> %q", i, g.PreviousRequirement, formatRequirement(g))
			}
		}
	}
}

func TestGroupHistoryEntriesKeepsEachVersionOfALockfile(t *testing.T) {
	entry := func(kind, requirement string) database.HistoryEntry {
		return database.HistoryEntry{
			SHA: "abc123", Name: "ms", ChangeType: changeTypeModified,
			ManifestKind: kind, Requirement: requirement,
		}
	}
	older, newer := entry(manifestKindLockfile, "2.0.0"), entry(manifestKindLockfile, "2.1.3")
	constraint := entry(manifestKindManifest, "^2.0.0")
	for _, tt := range []struct {
		entries []database.HistoryEntry
		want    []string
	}{
		{[]database.HistoryEntry{older, newer}, []string{"2.0.0", "2.1.3"}},
		{[]database.HistoryEntry{newer, older}, []string{"2.1.3", "2.0.0"}},
		{[]database.HistoryEntry{newer, older, newer, older}, []string{"2.1.3", "2.0.0"}},
		{[]database.HistoryEntry{constraint, older, newer}, []string{"^2.0.0 (2.0.0)", "2.1.3"}},
		{[]database.HistoryEntry{newer, older, constraint}, []string{"^2.0.0 (2.1.3)", "2.0.0"}},
	} {
		var got []string
		for _, g := range groupHistoryEntries(tt.entries) {
			got = append(got, formatRequirement(g))
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("printed as %q, want %q", got, tt.want)
		}
	}
}
