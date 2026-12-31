package analyzer

import (
	"testing"

	"github.com/git-pkgs/manifests"
)

func TestUniqueDependenciesKeepsTheFirstOfTheWidestScope(t *testing.T) {
	order := []manifests.Scope{
		manifests.Runtime, "", manifests.Optional, manifests.Build, manifests.Test, manifests.Development,
	}
	for i, wider := range order {
		for _, narrower := range order[i+1:] {
			for _, scopes := range [][]manifests.Scope{{wider, narrower, wider}, {narrower, wider, wider}} {
				var deps []manifests.Dependency
				for j, scope := range scopes {
					deps = append(deps, manifests.Dependency{Name: "a", Version: "1", Scope: scope, Integrity: string(rune('0' + j))})
				}
				deps = append(deps, manifests.Dependency{Name: "a", Version: "2"}, manifests.Dependency{Name: "b", Version: "1"})
				want := "0"
				if scopes[0] != wider {
					want = "1"
				}
				got := uniqueDependencies(deps)
				if len(got) != 3 || got[0].Scope != wider || got[0].Integrity != want || got[1].Version != "2" || got[2].Name != "b" {
					t.Errorf("%q: got %+v", scopes, got)
				}
			}
		}
	}
}

func TestVersionsInTwoEcosystemsStaySeparate(t *testing.T) {
	deno := manifests.Dependency{Name: "a", Version: "1", Scope: manifests.Runtime, Ecosystem: "deno"}
	npm := manifests.Dependency{Name: "a", Version: "1", Scope: manifests.Development}
	both := []manifests.Dependency{deno, npm}
	if got := uniqueDependencies(both); len(got) != 2 {
		t.Errorf("want one entry for each ecosystem, got %+v", got)
	}
	if got := changedDeclaration(both, npm); got != nil {
		t.Errorf("the npm package did not change, but it is compared with %+v", got)
	}
}

func TestVersionIsDirectIfAnyCopyIs(t *testing.T) {
	for _, direct := range [][]bool{{true, false}, {false, true}, {false, false}} {
		for _, scopes := range [][]manifests.Scope{
			{manifests.Development, manifests.Runtime}, {manifests.Runtime, manifests.Development},
		} {
			got := uniqueDependencies([]manifests.Dependency{
				{Name: "a", Version: "1", Scope: scopes[0], Direct: direct[0]},
				{Name: "a", Version: "1", Scope: scopes[1], Direct: direct[1]},
			})
			want := direct[0] || direct[1]
			if len(got) != 1 || got[0].Scope != manifests.Runtime || got[0].Direct != want {
				t.Errorf("copies %v with direct %v: got %+v", scopes, direct, got)
			}
		}
	}
}
