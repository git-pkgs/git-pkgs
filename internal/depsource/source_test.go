package depsource_test

import (
	"testing"

	"github.com/git-pkgs/git-pkgs/internal/depsource"
	"github.com/git-pkgs/manifests"
)

func TestSQLRoundTrip(t *testing.T) {
	s := depsource.From(manifests.Source{
		Kind: manifests.SourceGit, Value: "https://example.org/project.git", Branch: "stable",
		Tag: "v1", Ref: "abc", Rel: "packages/tool",
	})
	value, err := s.Value()
	if err != nil {
		t.Fatal(err)
	}
	var got depsource.Source
	if err := got.Scan(value); err != nil || got != s {
		t.Fatalf("round trip: got %+v, %v", got, err)
	}
	if err := got.Scan(nil); err != nil || got != (depsource.Source{}) {
		t.Fatalf("NULL: got %+v, %v", got, err)
	}
	if v, err := got.Value(); err != nil || v != nil {
		t.Fatalf("empty declaration: got %v, %v", v, err)
	}
}
