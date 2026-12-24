package cmd

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/git-pkgs/git-pkgs/internal/database"
	"github.com/git-pkgs/git-pkgs/internal/git"
	"github.com/spf13/cobra"
)

func addListCmd(parent *cobra.Command) {
	listCmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List dependencies at a commit",
		Long: `List all dependencies at a specific commit.
Defaults to HEAD if no commit is specified.`,
		RunE: runList,
	}

	listCmd.Flags().String("commit", "", "Commit SHA to show dependencies at (default: HEAD)")
	listCmd.Flags().StringP("branch", "b", "", "Branch to query (default: current branch)")
	listCmd.Flags().StringP("ecosystem", "e", "", "Filter by ecosystem")
	listCmd.Flags().StringP("manifest", "m", "", "Filter by manifest path")
	listCmd.Flags().StringP("type", "t", "", "Filter by dependency type (runtime, development, etc.)")
	listCmd.Flags().StringP("format", "f", "text", "Output format: text, json")
	listCmd.Flags().Bool("enrich", false, "Add source repository URLs from ecosyste.ms (requires --format=json)")
	addPURLFormatFlag(listCmd)
	parent.AddCommand(listCmd)
}

func runList(cmd *cobra.Command, args []string) error {
	commitRef, _ := cmd.Flags().GetString("commit")
	branchName, _ := cmd.Flags().GetString("branch")
	ecosystem, _ := cmd.Flags().GetString("ecosystem")
	manifest, _ := cmd.Flags().GetString("manifest")
	depType, _ := cmd.Flags().GetString("type")
	format, err := getFormatFlag(cmd, formatText, formatJSON)
	if err != nil {
		return err
	}
	minimalPURLs, err := useMinimalPURLs(cmd)
	if err != nil {
		return err
	}
	if minimalPURLs && format != formatJSON {
		return fmt.Errorf("--purl=minimal requires --format=json")
	}
	enrich, _ := cmd.Flags().GetBool("enrich")
	if enrich && format != formatJSON {
		return fmt.Errorf("--enrich requires --format=json")
	}

	repo, err := git.OpenRepository(".")
	if err != nil {
		return fmt.Errorf("not in a git repository: %w", err)
	}

	deps, db, err := repo.GetDependenciesWithDB(commitRef, branchName)
	if db != nil {
		defer func() { _ = db.Close() }()
	}
	if err != nil {
		return fmt.Errorf("listing dependencies: %w", err)
	}

	// Apply filters
	deps = filterDependencies(deps, ecosystem, manifest, depType)

	// Output
	switch format {
	case formatJSON:
		var repositories []string
		if enrich {
			// Look up the full PURLs, before they are shortened below.
			var cacheable bool
			repositories, cacheable, err = dependencyRepositories(db, deps)
			if err != nil {
				return fmt.Errorf("looking up source repositories: %w", err)
			}
			if !cacheable {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(),
					"Warning: database schema predates the source repository cache; run 'git pkgs upgrade' to include source repositories")
			}
		}
		if minimalPURLs {
			for i := range deps {
				deps[i].PURL = minimalPURL(deps[i].PURL)
			}
		}
		if enrich {
			enriched := make([]enrichedDependency, len(deps))
			for i, dep := range deps {
				enriched[i] = enrichedDependency{Dependency: dep, Repository: repositories[i]}
			}
			return outputListJSON(cmd, enriched)
		}
		return outputListJSON(cmd, deps)
	default:
		outputListText(cmd, deps)
		return nil
	}
}

// enrichedDependency is a dependency with the metadata that --enrich adds.
type enrichedDependency struct {
	database.Dependency
	Repository string `json:"repository,omitempty"`
}

// dependencyRepositories returns the source repository URL of each dependency,
// in the same order. The URL is empty when the package has no known repository.
// When the database schema cannot cache repositories, it returns no URLs and
// reports false.
func dependencyRepositories(db *database.DB, deps []database.Dependency) ([]string, bool, error) {
	purls, purlToDep := packagePURLsForDependencies(deps)
	repositories := make([]string, len(deps))
	if len(purls) == 0 {
		return repositories, true, nil
	}
	packages, cacheable, err := getSBOMPackageData(db, purls, purlToDep)
	if err != nil {
		return nil, false, err
	}
	for i, dep := range deps {
		repositories[i] = packages[licensePackagePURLForDependency(dep)].repository
	}
	return repositories, cacheable, nil
}

func filterDependencies(deps []database.Dependency, ecosystem, manifest, depType string) []database.Dependency {
	if ecosystem == "" && manifest == "" && depType == "" {
		return deps
	}

	var filtered []database.Dependency
	for _, d := range deps {
		if ecosystem != "" && !strings.EqualFold(d.Ecosystem, ecosystem) {
			continue
		}
		if manifest != "" && !strings.Contains(d.ManifestPath, manifest) {
			continue
		}
		if depType != "" && !strings.EqualFold(d.DependencyType, depType) {
			continue
		}
		filtered = append(filtered, d)
	}
	return filtered
}

func outputListJSON[T any](cmd *cobra.Command, deps []T) error {
	if deps == nil {
		deps = []T{}
	}
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(deps)
}

func outputListText(cmd *cobra.Command, deps []database.Dependency) {
	// Group by manifest
	byManifest := make(map[string][]database.Dependency)
	var manifestOrder []string

	for _, d := range deps {
		if _, exists := byManifest[d.ManifestPath]; !exists {
			manifestOrder = append(manifestOrder, d.ManifestPath)
		}
		byManifest[d.ManifestPath] = append(byManifest[d.ManifestPath], d)
	}

	for _, manifestPath := range manifestOrder {
		manifestDeps := byManifest[manifestPath]
		ecosystem := ""
		if len(manifestDeps) > 0 {
			ecosystem = manifestDeps[0].ManifestEcosystem
		}

		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s (%s):\n", manifestPath, ecosystem)

		for _, d := range manifestDeps {
			line := fmt.Sprintf("  %s", d.Name)
			if d.Requirement != "" {
				line += fmt.Sprintf(" %s", d.Requirement)
			}
			if d.DependencyType != "" && d.DependencyType != depTypeRuntime {
				line += fmt.Sprintf(" [%s]", d.DependencyType)
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), line)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout())
	}
}
