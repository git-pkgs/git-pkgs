package cmd

import "testing"

func TestMinimalPURLPreservesScope(t *testing.T) {
	got := minimalPURL("pkg:npm/%40scope/example@1.2.3?repository_url=https%3A%2F%2Fexample.org#lib")
	if got != "pkg:npm/%40scope/example" {
		t.Fatalf("minimal PURL = %q, want scoped package identity", got)
	}
	if minimalPURL("") != "" {
		t.Fatal("minimal PURL must not invent an identity for an empty value")
	}
}
