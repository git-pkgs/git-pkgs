package cmd

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/git-pkgs/git-pkgs/internal/analyzer"
	"github.com/git-pkgs/git-pkgs/internal/database"
	"github.com/git-pkgs/git-pkgs/internal/depsource"
	"github.com/git-pkgs/git-pkgs/internal/git"
	"github.com/spf13/cobra"
)

func addDiffCmd(parent *cobra.Command) {
	diffCmd := &cobra.Command{
		Use:   "diff [from..to]",
		Short: "Compare dependencies between commits or working tree",
		Long: `Compare dependencies between two commits, refs, or the working tree.
With no arguments, compares HEAD against the working tree (like git diff).
Supports range syntax (main..feature) or explicit --from/--to flags.`,
		Args: cobra.MaximumNArgs(1),
		RunE: runDiff,
	}

	diffCmd.Flags().String("from", "", "Starting commit (default: HEAD)")
	diffCmd.Flags().String("to", "", "Ending commit (default: working tree)")
	diffCmd.Flags().StringP("ecosystem", "e", "", "Filter by ecosystem")
	diffCmd.Flags().StringP("type", "t", "", "Filter by dependency type (runtime, development, etc.)")
	diffCmd.Flags().String("kind", "", "Filter by manifest kind: manifest, lockfile")
	diffCmd.Flags().StringP("format", "f", "text", "Output format: text, json")
	diffCmd.Flags().String("by", diffByManifest, "Match dependencies by: manifest, ecosystem")
	diffCmd.Flags().Bool("stat", false, "Show aggregate dependency change counts")
	diffCmd.Flags().Bool("summary", false, "Show aggregate dependency change counts")
	parent.AddCommand(diffCmd)
}

const (
	diffByManifest  = "manifest"
	diffByEcosystem = "ecosystem"
)

type DiffResult struct {
	Added          []DiffEntry             `json:"added,omitempty"`
	Modified       []DiffEntry             `json:"modified,omitempty"`
	Removed        []DiffEntry             `json:"removed,omitempty"`
	LicenseChanges []DeclaredLicenseChange `json:"license_changes,omitempty"`
}

type DiffEntry struct {
	Name            string           `json:"name"`
	Ecosystem       string           `json:"ecosystem,omitempty"`
	ManifestPath    string           `json:"manifest_path"`
	ManifestKind    string           `json:"manifest_kind,omitempty"`
	DependencyType  string           `json:"dependency_type,omitempty"`
	FromRequirement string           `json:"from_requirement,omitempty"`
	ToRequirement   string           `json:"to_requirement,omitempty"`
	FromSource      depsource.Source `json:"from_source,omitzero"`
	ToSource        depsource.Source `json:"to_source,omitzero"`
}

type DeclaredLicenseChange struct {
	ManifestPath string   `json:"manifest_path"`
	FromLicenses []string `json:"from_licenses"`
	ToLicenses   []string `json:"to_licenses"`
}

type DiffStat struct {
	Added        int `json:"added"`
	Removed      int `json:"removed"`
	Updated      int `json:"updated"`
	MajorUpdates int `json:"major_updates"`
	MinorUpdates int `json:"minor_updates"`
	PatchUpdates int `json:"patch_updates"`
	OtherUpdates int `json:"other_updates"`
}

func runDiff(cmd *cobra.Command, args []string) error {
	fromRef, _ := cmd.Flags().GetString("from")
	toRef, _ := cmd.Flags().GetString("to")
	ecosystem, _ := cmd.Flags().GetString("ecosystem")
	depType, _ := cmd.Flags().GetString("type")
	kind, _ := cmd.Flags().GetString("kind")
	kind = strings.ToLower(kind)
	format, err := getFormatFlag(cmd, formatText, formatJSON)
	if err != nil {
		return err
	}
	by, _ := cmd.Flags().GetString("by")
	stat, _ := cmd.Flags().GetBool("stat")
	summary, _ := cmd.Flags().GetBool("summary")
	includeSubmodules, _ := cmd.Flags().GetBool("include-submodules")

	if by != diffByManifest && by != diffByEcosystem {
		return fmt.Errorf("--by must be one of: %s, %s", diffByManifest, diffByEcosystem)
	}
	if kind != "" && kind != manifestKindManifest && kind != manifestKindLockfile {
		return fmt.Errorf("--kind must be one of: %s, %s", manifestKindManifest, manifestKindLockfile)
	}

	// Parse range syntax if provided
	if len(args) > 0 {
		parts := strings.Split(args[0], "..")
		if len(parts) == 2 {
			fromRef = parts[0]
			toRef = parts[1]
		} else {
			fromRef = args[0]
		}
	}

	// Set defaults
	if fromRef == "" {
		fromRef = refHEAD
	}
	// toRef "" means working tree

	repo, err := git.OpenRepository(".")
	if err != nil {
		return fmt.Errorf("not in a git repository: %w", err)
	}

	var result *DiffResult

	// When comparing to working tree, use direct parsing since there's
	// no database state for uncommitted changes
	if toRef == "" {
		result, err = diffWithWorkingTree(repo, fromRef, includeSubmodules, by, kind)
	} else {
		result, err = diffBetweenCommits(repo, fromRef, toRef, by, kind)
	}
	if err != nil {
		return err
	}

	// Apply filters
	if ecosystem != "" || depType != "" {
		result = filterDiffResult(result, ecosystem, depType)
	}

	if stat || summary {
		outputDiffStat(cmd, buildDiffStat(result))
		return nil
	}

	// Output
	switch format {
	case formatJSON:
		return outputDiffJSON(cmd, result)
	default:
		if len(result.Added) == 0 && len(result.Modified) == 0 && len(result.Removed) == 0 {
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No dependency changes.")
			return nil
		}
		return outputDiffText(cmd, result)
	}
}

// diffBetweenCommits compares dependencies between two commits using on-demand indexing.
func diffBetweenCommits(repo *git.Repository, fromRef, toRef, by, kind string) (*DiffResult, error) {
	fromDeps, err := repo.GetDependencies(fromRef, "")
	if err != nil {
		return nil, fmt.Errorf("getting deps at %s: %w", fromRef, err)
	}

	toDeps, err := repo.GetDependencies(toRef, "")
	if err != nil {
		return nil, fmt.Errorf("getting deps at %s: %w", toRef, err)
	}

	return computeDiffBy(filterDepsByKind(fromDeps, kind), filterDepsByKind(toDeps, kind), by), nil
}

// diffWithWorkingTree compares dependencies between a commit and the working tree.
func diffWithWorkingTree(repo *git.Repository, fromRef string, includeSubmodules bool, by, kind string) (*DiffResult, error) {
	fromDeps, err := repo.GetDependencies(fromRef, "")
	if err != nil {
		return nil, fmt.Errorf("getting deps at %s: %w", fromRef, err)
	}

	// Parse working tree directly
	ecosystemFilter, err := repo.EcosystemFilter()
	if err != nil {
		return nil, fmt.Errorf("loading ecosystem config: %w", err)
	}
	a := analyzer.New()
	a.SetEcosystemFilter(ecosystemFilter)
	toChanges, err := a.DependenciesInWorkingDir(repo.WorkDir(), includeSubmodules)
	if err != nil {
		return nil, fmt.Errorf("reading working tree: %w", err)
	}
	toDeps := changesToDeps(toChanges)

	return computeDiffBy(filterDepsByKind(fromDeps, kind), filterDepsByKind(toDeps, kind), by), nil
}

// filterDepsByKind drops dependencies whose ManifestKind doesn't match kind.
// Filtering before computeDiffBy (rather than on the result) means --by
// ecosystem never merges manifest and lockfile rows into the same bucket,
// so a lockfile-only version bump can't be masked by a manifest row.
func filterDepsByKind(deps []database.Dependency, kind string) []database.Dependency {
	if kind == "" {
		return deps
	}
	out := make([]database.Dependency, 0, len(deps))
	for _, d := range deps {
		if d.ManifestKind == kind {
			out = append(out, d)
		}
	}
	return out
}

func changesToDeps(changes []analyzer.Change) []database.Dependency {
	var deps []database.Dependency
	for _, c := range changes {
		deps = append(deps, database.Dependency{
			Name:           c.Name,
			Ecosystem:      c.Ecosystem,
			PURL:           c.PURL,
			Source:         c.Source,
			Requirement:    c.Requirement,
			ManifestPath:   c.ManifestPath,
			ManifestKind:   c.Kind,
			DependencyType: c.DependencyType,
		})
	}
	return deps
}

func computeDiff(fromDeps, toDeps []database.Dependency) *DiffResult {
	return computeDiffBy(fromDeps, toDeps, diffByManifest)
}

func computeDiffBy(fromDeps, toDeps []database.Dependency, by string) *DiffResult {
	result := &DiffResult{}

	// Build multi-maps keyed by the selected matching mode, since lockfiles
	// can contain the same package at multiple versions (e.g. npm hoisting).
	fromMulti := make(map[diffDepKey][]database.Dependency)
	for _, d := range fromDeps {
		key := diffDepKeyFor(d, by)
		fromMulti[key] = append(fromMulti[key], d)
	}

	toMulti := make(map[diffDepKey][]database.Dependency)
	for _, d := range toDeps {
		key := diffDepKeyFor(d, by)
		toMulti[key] = append(toMulti[key], d)
	}

	for key, toList := range toMulti {
		diffDependencyGroup(result, fromMulti[key], toList)
	}
	for key, fromList := range fromMulti {
		if _, exists := toMulti[key]; !exists {
			diffDependencyGroup(result, fromList, nil)
		}
	}

	// Sort results for deterministic output
	sortDiffEntries(result.Added)
	sortDiffEntries(result.Modified)
	sortDiffEntries(result.Removed)

	return result
}

// diffDependencyGroup cancels matching declarations, then pairs the remaining
// old and new declarations in sorted order before reporting surplus entries.
func diffDependencyGroup(result *DiffResult, fromList, toList []database.Dependency) {
	slices.SortFunc(fromList, compareDiffDependencies)
	slices.SortFunc(toList, compareDiffDependencies)

	var removed, added []database.Dependency
	for len(fromList) > 0 && len(toList) > 0 {
		switch order := compareDiffDeclarations(fromList[0], toList[0]); {
		case order < 0:
			removed = append(removed, fromList[0])
			fromList = fromList[1:]
		case order > 0:
			added = append(added, toList[0])
			toList = toList[1:]
		default:
			fromList = fromList[1:]
			toList = toList[1:]
		}
	}
	removed = append(removed, fromList...)
	added = append(added, toList...)

	paired := min(len(removed), len(added))
	for i := range paired {
		result.Modified = append(result.Modified, newDiffEntry(added[i], removed[i], added[i]))
	}
	for _, d := range added[paired:] {
		result.Added = append(result.Added, newDiffEntry(d, database.Dependency{}, d))
	}
	for _, d := range removed[paired:] {
		result.Removed = append(result.Removed, newDiffEntry(d, d, database.Dependency{}))
	}
}

func newDiffEntry(metadata, from, to database.Dependency) DiffEntry {
	return DiffEntry{
		Name:            metadata.Name,
		Ecosystem:       metadata.Ecosystem,
		ManifestPath:    metadata.ManifestPath,
		ManifestKind:    metadata.ManifestKind,
		DependencyType:  metadata.DependencyType,
		FromRequirement: from.Requirement,
		ToRequirement:   to.Requirement,
		FromSource:      from.Source,
		ToSource:        to.Source,
	}
}

func compareDiffDeclarations(a, b database.Dependency) int {
	return cmp.Or(cmp.Compare(a.Requirement, b.Requirement), compareDiffSources(a.Source, b.Source))
}

func compareDiffDependencies(a, b database.Dependency) int {
	return cmp.Or(
		compareDiffDeclarations(a, b),
		cmp.Compare(a.ManifestPath, b.ManifestPath),
		cmp.Compare(a.Ecosystem, b.Ecosystem),
		cmp.Compare(a.ManifestKind, b.ManifestKind),
		cmp.Compare(a.DependencyType, b.DependencyType),
	)
}

func compareDiffSources(a, b depsource.Source) int {
	return cmp.Or(
		cmp.Compare(a.Kind, b.Kind),
		cmp.Compare(a.Target, b.Target),
		cmp.Compare(a.Branch, b.Branch),
		cmp.Compare(a.Tag, b.Tag),
		cmp.Compare(a.Ref, b.Ref),
		cmp.Compare(a.Rel, b.Rel),
	)
}

type diffDepKey struct {
	ManifestPath string
	Ecosystem    string
	Name         string
}

func diffDepKeyFor(d database.Dependency, by string) diffDepKey {
	if by == diffByEcosystem {
		return diffDepKey{Ecosystem: d.Ecosystem, Name: d.Name}
	}
	return diffDepKey{ManifestPath: d.ManifestPath, Name: d.Name}
}

func sortDiffEntries(entries []DiffEntry) {
	slices.SortFunc(entries, func(a, b DiffEntry) int {
		return cmp.Or(
			cmp.Compare(a.ManifestPath, b.ManifestPath),
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.FromRequirement, b.FromRequirement),
			cmp.Compare(a.ToRequirement, b.ToRequirement),
			compareDiffSources(a.FromSource, b.FromSource),
			compareDiffSources(a.ToSource, b.ToSource),
			cmp.Compare(a.Ecosystem, b.Ecosystem),
			cmp.Compare(a.ManifestKind, b.ManifestKind),
			cmp.Compare(a.DependencyType, b.DependencyType),
		)
	})
}

func filterDiffResult(result *DiffResult, ecosystem, depType string) *DiffResult {
	keep := func(e DiffEntry) bool {
		if ecosystem != "" && !strings.EqualFold(e.Ecosystem, ecosystem) {
			return false
		}
		if depType != "" && !strings.EqualFold(e.DependencyType, depType) {
			return false
		}
		return true
	}

	filtered := &DiffResult{}
	for _, e := range result.Added {
		if keep(e) {
			filtered.Added = append(filtered.Added, e)
		}
	}
	for _, e := range result.Modified {
		if keep(e) {
			filtered.Modified = append(filtered.Modified, e)
		}
	}
	for _, e := range result.Removed {
		if keep(e) {
			filtered.Removed = append(filtered.Removed, e)
		}
	}
	return filtered
}

func outputDiffJSON(cmd *cobra.Command, result *DiffResult) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

func buildDiffStat(result *DiffResult) DiffStat {
	stat := DiffStat{
		Added:   len(result.Added),
		Removed: len(result.Removed),
		Updated: len(result.Modified),
	}

	for _, entry := range result.Modified {
		switch classifyUpdate(entry.FromRequirement, entry.ToRequirement) {
		case updateMajor:
			stat.MajorUpdates++
		case updateMinor:
			stat.MinorUpdates++
		case updatePatch:
			stat.PatchUpdates++
		default:
			stat.OtherUpdates++
		}
	}

	return stat
}

func outputDiffStat(cmd *cobra.Command, stat DiffStat) {
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s, %s, %s",
		formatCount(stat.Added, "added"),
		formatCount(stat.Removed, "removed"),
		formatCount(stat.Updated, "updated"))

	parts := diffUpdateStatParts(stat)
	if len(parts) > 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), " (%s)", strings.Join(parts, ", "))
	}
	_, _ = fmt.Fprintln(cmd.OutOrStdout())
}

func diffUpdateStatParts(stat DiffStat) []string {
	parts := make([]string, 0, 4) //nolint:mnd
	if stat.MajorUpdates > 0 {
		parts = append(parts, formatCount(stat.MajorUpdates, updateMajor))
	}
	if stat.MinorUpdates > 0 {
		parts = append(parts, formatCount(stat.MinorUpdates, updateMinor))
	}
	if stat.PatchUpdates > 0 {
		parts = append(parts, formatCount(stat.PatchUpdates, updatePatch))
	}
	if stat.OtherUpdates > 0 {
		parts = append(parts, formatCount(stat.OtherUpdates, "other"))
	}
	return parts
}

func formatCount(count int, label string) string {
	return fmt.Sprintf("%d %s", count, label)
}

func outputDiffText(cmd *cobra.Command, result *DiffResult) error {
	if len(result.Added) > 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), Bold("Added:"))
		for _, e := range result.Added {
			line := fmt.Sprintf("  %s %s", Green("+"), Green(e.Name))
			if e.ToRequirement != "" {
				line += " " + e.ToRequirement
			} else if e.ToSource != (depsource.Source{}) {
				line += " " + Sanitize(e.ToSource.String())
			}
			if e.DependencyType != "" && e.DependencyType != depTypeRuntime {
				line += fmt.Sprintf(" [%s]", e.DependencyType)
			}
			line += fmt.Sprintf(" %s", Dim("("+e.ManifestPath+")"))
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), line)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout())
	}

	if len(result.Modified) > 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), Bold("Modified:"))
		for _, e := range result.Modified {
			change := fmt.Sprintf("%s -> %s", Dim(e.FromRequirement), e.ToRequirement)
			if e.FromSource != e.ToSource {
				sourceChange := fmt.Sprintf("%s -> %s", Dim(Sanitize(e.FromSource.String())), Sanitize(e.ToSource.String()))
				if e.FromRequirement == e.ToRequirement {
					change = sourceChange
				} else {
					change += " [" + sourceChange + "]"
				}
			}
			line := fmt.Sprintf("  %s %s %s", Yellow("~"), Yellow(e.Name), change)
			if e.DependencyType != "" && e.DependencyType != depTypeRuntime {
				line += fmt.Sprintf(" [%s]", e.DependencyType)
			}
			line += fmt.Sprintf(" %s", Dim("("+e.ManifestPath+")"))
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), line)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout())
	}

	if len(result.Removed) > 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), Bold("Removed:"))
		for _, e := range result.Removed {
			line := fmt.Sprintf("  %s %s", Red("-"), Red(e.Name))
			if e.FromRequirement != "" {
				line += " " + e.FromRequirement
			} else if e.FromSource != (depsource.Source{}) {
				line += " " + Sanitize(e.FromSource.String())
			}
			if e.DependencyType != "" && e.DependencyType != depTypeRuntime {
				line += fmt.Sprintf(" [%s]", e.DependencyType)
			}
			line += fmt.Sprintf(" %s", Dim("("+e.ManifestPath+")"))
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), line)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout())
	}

	if len(result.LicenseChanges) > 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), Bold("Declared licenses:"))
		for _, change := range result.LicenseChanges {
			line := fmt.Sprintf("  %s %s -> %s", Yellow("~"),
				formatDeclaredLicenses(change.FromLicenses),
				formatDeclaredLicenses(change.ToLicenses))
			line += fmt.Sprintf(" %s", Dim("("+change.ManifestPath+")"))
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), line)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout())
	}

	return nil
}

func formatDeclaredLicenses(licenses []string) string {
	if len(licenses) == 0 {
		return "(none)"
	}
	sanitized := make([]string, len(licenses))
	for i, license := range licenses {
		sanitized[i] = Sanitize(license)
	}
	return strings.Join(sanitized, ", ")
}
