package analyzer_test

import (
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/git-pkgs/git-pkgs/internal/analyzer"
)

// lockWithCopies returns a lock file with ms 2.1.3 at the top and one copy of
// ms 2.0.0 below each package, in the given scopes ("" is a runtime copy).
// "direct" and "direct dev" put ms 2.0.0 at the top instead.
func lockWithCopies(flags ...string) string {
	top := `"": {"name": "app"}, "node_modules/ms": {"version": "2.1.3"}`
	switch {
	case slices.Contains(flags, "direct"):
		top = `"": {"name": "app", "dependencies": {"ms": "2.0.0"}}, "node_modules/ms": {"version": "2.0.0"}`
	case slices.Contains(flags, "direct dev"):
		top = `"": {"name": "app", "devDependencies": {"ms": "2.0.0"}}, "node_modules/ms": {"version": "2.0.0", "dev": true}`
	}
	var b strings.Builder
	b.WriteString(`{"name": "app", "lockfileVersion": 3, "packages": {` + top)
	for i, flag := range flags {
		if strings.HasPrefix(flag, "direct") {
			continue
		}
		if flag != "" {
			flag = fmt.Sprintf(`, %q: true`, flag)
		}
		fmt.Fprintf(&b, `, "node_modules/p%d": {"version": "1.0.0"%s}, "node_modules/p%d/node_modules/ms": {"version": "2.0.0"%s}`, i, flag, i, flag)
	}
	return b.String() + "}}"
}

func TestVersionInstalledTwiceHasOneEntryWithTheWidestScope(t *testing.T) {
	for _, tc := range []struct {
		copies []string
		want   string
	}{
		{[]string{"dev", ""}, "runtime"},
		{[]string{"", "dev"}, "runtime"},
		{[]string{"dev", "optional"}, "optional"},
		{[]string{"optional", "dev"}, "optional"},
		{[]string{"optional", "", "dev"}, "runtime"},
		{[]string{"dev", "dev"}, "development"},
		{[]string{"", ""}, "runtime"},
	} {
		t.Run(strings.Join(tc.copies, ",")+" copies", func(t *testing.T) {
			lock := lockWithCopies(tc.copies...)
			repoDir := createTestRepo(t)
			addFile(t, repoDir, "package-lock.json", lock)
			shas := []string{commit(t, repoDir, "Add lock file")}
			addFile(t, repoDir, "package-lock.json", `{"lockfileVersion": 3, "packages": {"": {"name": "app"}}}`)
			shas = append(shas, commit(t, repoDir, "Remove all packages"))
			addFile(t, repoDir, "package-lock.json", lock)
			shas = append(shas, commit(t, repoDir, "Add them again"))
			cmd := exec.Command("git", "rm", "-q", "package-lock.json")
			cmd.Dir = repoDir
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git rm: %v\n%s", err, out)
			}
			shas = append(shas, commit(t, repoDir, "Delete the lock file"))

			repo := openRepo(t, repoDir)
			a := analyzer.New()
			check := func(where string, changes []analyzer.Change) {
				t.Helper()
				var got []string
				for _, c := range changes {
					if c.Name == "ms" && c.Requirement == "2.0.0" {
						got = append(got, c.DependencyType)
					}
				}
				if len(got) != 1 || got[0] != tc.want {
					t.Errorf("%s: ms 2.0.0 has scopes %q, want one entry with %q", where, got, tc.want)
				}
			}

			var snapshot analyzer.Snapshot
			for i, sha := range shas {
				c, err := repo.CommitObject(*getCommit(t, sha))
				if err != nil {
					t.Fatal(err)
				}
				result, err := a.AnalyzeCommit(c, snapshot)
				if err != nil {
					t.Fatal(err)
				}
				snapshot = result.Snapshot
				check(fmt.Sprintf("changes of commit %d", i+1), result.Changes)
				want := tc.want
				if i%2 == 1 {
					want = ""
				}
				key := analyzer.SnapshotKey{ManifestPath: "package-lock.json", Name: "ms", Requirement: "2.0.0"}
				if got := snapshot[key].DependencyType; got != want {
					t.Errorf("commit %d stores scope %q, want %q", i+1, got, want)
				}
			}

			c, err := repo.CommitObject(*getCommit(t, shas[2]))
			if err != nil {
				t.Fatal(err)
			}
			atCommit, err := analyzer.New().DependenciesAtCommit(c)
			if err != nil {
				t.Fatal(err)
			}
			check("commit read on demand", atCommit)
			addFile(t, repoDir, "package-lock.json", lock)
			inWorkingDir, err := analyzer.New().DependenciesInWorkingDir(repoDir, false)
			if err != nil {
				t.Fatal(err)
			}
			check("working tree", inWorkingDir)
		})
	}
}

// Copies of a version are one entry, so adding or removing one is a change
// only when the widest scope is another one afterwards, or when the version
// was direct and is transitive now, or the other way round.
func TestAnotherCopyOfAVersionIsAChangeOnlyWithAnotherWidestScope(t *testing.T) {
	for _, tc := range []struct {
		name          string
		before, after []string
		want          string // previous scope -> scope
	}{
		{"runtime copy added", []string{"dev"}, []string{"dev", ""}, "development -> runtime"},
		{"runtime copy removed", []string{"dev", ""}, []string{"dev"}, "runtime -> development"},
		{"runtime copy removed, other order", []string{"", "dev"}, []string{"dev"}, "runtime -> development"},
		{"runtime copy removed, two left", []string{"dev", "", "optional"}, []string{"dev", "optional"}, "runtime -> optional"},
		{"one of two runtime copies removed", []string{"", "dev", ""}, []string{"", "dev"}, ""},
		{"development copy added", []string{""}, []string{"", "dev"}, ""},
		{"development copy removed", []string{"", "dev"}, []string{""}, ""},
		{"other order", []string{"dev", ""}, []string{"", "dev"}, ""},
		{"direct to transitive", []string{"direct dev", ""}, []string{""}, " -> runtime"},
		{"direct to transitive, same scope", []string{"direct", ""}, []string{""}, " -> runtime"},
		{"transitive to direct", []string{""}, []string{"", "direct dev"}, " -> runtime"},
		{"still direct", []string{"direct dev", ""}, []string{"direct", "", "dev"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repoDir := createTestRepo(t)
			addFile(t, repoDir, "package-lock.json", lockWithCopies(tc.before...))
			first := commit(t, repoDir, "Before")
			addFile(t, repoDir, "package-lock.json", lockWithCopies(tc.after...))
			second := commit(t, repoDir, "After")

			repo := openRepo(t, repoDir)
			a := analyzer.New()
			var snapshot analyzer.Snapshot
			var changes []analyzer.Change
			for _, sha := range []string{first, second} {
				c, err := repo.CommitObject(*getCommit(t, sha))
				if err != nil {
					t.Fatal(err)
				}
				result, err := a.AnalyzeCommit(c, snapshot)
				if err != nil {
					t.Fatal(err)
				}
				snapshot, changes = result.Snapshot, result.Changes
			}
			got := ""
			for _, c := range changes {
				if c.Name == "ms" && c.Requirement == "2.0.0" {
					got += c.PreviousDependencyType + " -> " + c.DependencyType
				}
			}
			if got != tc.want {
				t.Errorf("change of ms is %q, want %q", got, tc.want)
			}
			direct := slices.ContainsFunc(tc.after, func(flag string) bool { return strings.HasPrefix(flag, "direct") })
			key := analyzer.SnapshotKey{ManifestPath: "package-lock.json", Name: "ms", Requirement: "2.0.0"}
			if entry, ok := snapshot[key]; !ok || entry.Direct != direct {
				t.Errorf("ms is stored as %+v, want direct %v", entry, direct)
			}
		})
	}
}
