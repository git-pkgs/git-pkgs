package database_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/git-pkgs/git-pkgs/internal/database"
)

func TestCopyLocalDataFromOlderSchema(t *testing.T) {
	dir := t.TempDir()
	previousPath := filepath.Join(dir, "previous.sqlite3")
	previous, err := database.Create(previousPath)
	if err != nil {
		t.Fatal(err)
	}
	const packagePURL = "pkg:npm/express"
	if err := previous.InsertNote(database.Note{PURL: packagePURL, Namespace: "review", Message: "Check first", Metadata: map[string]string{"owner": "web"}}); err != nil {
		t.Fatal(err)
	}
	if err := previous.SaveVersionList(packagePURL, []database.CachedVersion{{
		PURL:        packagePURL + "@4.18.2",
		PackagePURL: packagePURL,
		License:     "MIT",
	}}); err != nil {
		t.Fatal(err)
	}
	// A schema without the version_lists table and some of the columns, and
	// with a column that is gone from the current one.
	for _, statement := range []string{
		"DROP TABLE version_lists",
		"ALTER TABLE versions DROP COLUMN integrity_checked_at",
		"ALTER TABLE notes DROP COLUMN origin",
		"ALTER TABLE notes ADD COLUMN removed_since TEXT",
	} {
		if _, err := previous.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if err := previous.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := database.Create(filepath.Join(dir, "current.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.CopyLocalData(previousPath); err != nil {
		t.Fatalf("CopyLocalData: %v", err)
	}

	note, err := db.GetNote(packagePURL, "review")
	if err != nil {
		t.Fatal(err)
	}
	if note == nil || note.Message != "Check first" || note.Metadata["owner"] != "web" || note.Origin != "git-pkgs" {
		t.Errorf("note = %+v, want the copied one with the default origin", note)
	}
	versions, err := db.GetCachedVersions(packagePURL, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 1 || versions[0].License != "MIT" {
		t.Errorf("versions = %+v, want the cached 4.18.2", versions)
	}
	// Nothing says the list is complete, so it has to be fetched again.
	list, err := db.GetCachedVersionList(packagePURL, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Errorf("version list = %+v, want none", list)
	}
}
