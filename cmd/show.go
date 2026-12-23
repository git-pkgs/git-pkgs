package cmd

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/git-pkgs/git-pkgs/internal/analyzer"
	"github.com/git-pkgs/git-pkgs/internal/database"
	"github.com/git-pkgs/git-pkgs/internal/git"
	"github.com/spf13/cobra"
)

func addShowCmd(parent *cobra.Command) {
	showCmd := &cobra.Command{
		Use:   "show [commit]",
		Short: "Show dependency changes in a commit",
		Long: `Show all dependency changes introduced in a specific commit.
Defaults to HEAD if no commit is specified.`,
		Args: cobra.MaximumNArgs(1),
		RunE: runShow,
	}

	showCmd.Flags().StringP("ecosystem", "e", "", "Filter by ecosystem")
	showCmd.Flags().StringP("format", "f", "text", "Output format: text, json")
	parent.AddCommand(showCmd)
}

func runShow(cmd *cobra.Command, args []string) error {
	commitRef := refHEAD
	if len(args) > 0 {
		commitRef = args[0]
	}

	ecosystem, _ := cmd.Flags().GetString("ecosystem")
	format, err := getFormatFlag(cmd, formatText, formatJSON)
	if err != nil {
		return err
	}

	repo, err := git.OpenRepository(".")
	if err != nil {
		return fmt.Errorf("not in a git repository: %w", err)
	}

	changes, err := getChangesForCommit(repo, commitRef)
	if err != nil {
		return err
	}

	ecosystemFilter, err := repo.EcosystemFilter()
	if err != nil {
		return fmt.Errorf("loading ecosystem config: %w", err)
	}
	changes = filterChangesByEcosystemConfig(changes, ecosystemFilter.Allows)

	// Apply ecosystem filter
	if ecosystem != "" {
		var filtered []database.Change
		for _, c := range changes {
			if strings.EqualFold(c.Ecosystem, ecosystem) {
				filtered = append(filtered, c)
			}
		}
		changes = filtered
	}

	// Output
	switch format {
	case formatJSON:
		return outputShowJSON(cmd, changes)
	default:
		if len(changes) == 0 {
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No dependency changes in this commit.")
			return nil
		}
		return outputShowText(cmd, changes)
	}
}

func filterChangesByEcosystemConfig(changes []database.Change, allows func(string) bool) []database.Change {
	if len(changes) == 0 {
		return changes
	}
	filtered := make([]database.Change, 0, len(changes))
	for _, c := range changes {
		if allows(c.ManifestEcosystem) {
			filtered = append(filtered, c)
		}
	}
	return filtered
}

// getChangesForCommit returns the dependency changes introduced in a specific commit.
// It first checks the database, falling back to direct analysis if needed.
func getChangesForCommit(repo *git.Repository, commitRef string) ([]database.Change, error) {
	hash, err := repo.ResolveRevision(commitRef)
	if err != nil {
		return nil, fmt.Errorf("resolving %q: %w", commitRef, err)
	}
	sha := hash.String()

	// Try database first
	dbPath := repo.DatabasePath()
	if database.Exists(dbPath) {
		db, err := openDatabaseForRepository(repo)
		if err == nil {
			defer func() { _ = db.Close() }()
			changes, err := db.GetChangesForCommit(sha)
			if err == nil && len(changes) > 0 {
				return changes, nil
			}
		}
	}

	// Fall back to direct analysis
	commit, err := repo.CommitObject(*hash)
	if err != nil {
		return nil, fmt.Errorf("getting commit: %w", err)
	}

	a := analyzer.New()
	result, err := a.AnalyzeCommit(commit, nil)
	if err != nil {
		return nil, fmt.Errorf("analyzing commit: %w", err)
	}

	if result == nil {
		return nil, nil
	}

	var changes []database.Change
	for _, c := range result.Changes {
		changes = append(changes, database.Change{
			Name:                   c.Name,
			Ecosystem:              c.Ecosystem,
			PURL:                   c.PURL,
			Source:                 c.Source,
			ChangeType:             c.ChangeType,
			Requirement:            c.Requirement,
			PreviousRequirement:    c.PreviousRequirement,
			PreviousSource:         c.PreviousSource,
			DependencyType:         c.DependencyType,
			PreviousDependencyType: c.PreviousDependencyType,
			ManifestPath:           c.ManifestPath,
			ManifestEcosystem:      c.ManifestEcosystem,
		})
	}

	return changes, nil
}

func outputShowJSON(cmd *cobra.Command, changes []database.Change) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(nonNilSlice(changes))
}

func outputShowText(cmd *cobra.Command, changes []database.Change) error {
	// Group by manifest
	byManifest := make(map[string][]database.Change)
	var manifestOrder []string

	for _, c := range changes {
		if _, exists := byManifest[c.ManifestPath]; !exists {
			manifestOrder = append(manifestOrder, c.ManifestPath)
		}
		byManifest[c.ManifestPath] = append(byManifest[c.ManifestPath], c)
	}

	for _, manifestPath := range manifestOrder {
		manifestChanges := byManifest[manifestPath]
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s:\n", Bold(manifestPath))

		for _, c := range manifestChanges {
			var prefix, line string
			switch c.ChangeType {
			case changeTypeAdded:
				prefix = Green("+")
				line = fmt.Sprintf("  %s %s", prefix, Green(c.Name))
			case changeTypeRemoved:
				prefix = Red("-")
				line = fmt.Sprintf("  %s %s", prefix, Red(c.Name))
			case changeTypeModified:
				prefix = Yellow("~")
				line = fmt.Sprintf("  %s %s", prefix, Yellow(c.Name))
			default:
				line = fmt.Sprintf("    %s", c.Name)
			}

			switch {
			case c.ChangeType == changeTypeModified && c.PreviousRequirement != "":
				line += fmt.Sprintf(" %s -> %s", Dim(c.PreviousRequirement), c.Requirement)
			case c.ChangeType == changeTypeModified && c.PreviousDependencyType != "":
				line += fmt.Sprintf(" %s (%s -> %s)", c.Requirement, Dim(c.PreviousDependencyType), c.DependencyType)
			case c.Requirement != "":
				line += fmt.Sprintf(" %s", c.Requirement)
			}

			if c.ChangeType == changeTypeModified && c.PreviousRequirement == "" && c.Source != c.PreviousSource {
				line += Sanitize(fmt.Sprintf(" [%s -> %s]", c.PreviousSource, c.Source))
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), line)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout())
	}

	return nil
}
