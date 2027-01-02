package cmd

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/git-pkgs/git-pkgs/internal/database"
	"github.com/git-pkgs/git-pkgs/internal/depsource"
	"github.com/git-pkgs/git-pkgs/internal/git"
	"github.com/spf13/cobra"
)

func addHistoryCmd(parent *cobra.Command) {
	historyCmd := &cobra.Command{
		Use:   "history [package]",
		Short: "Show history of dependency changes",
		Long: `Show the history of changes to a specific package, or all packages if none specified.
Changes are shown in chronological order.`,
		Args: cobra.MaximumNArgs(1),
		RunE: runHistory,
	}

	historyCmd.Flags().StringP("ecosystem", "e", "", "Filter by ecosystem")
	historyCmd.Flags().String("author", "", "Filter by author name or email")
	historyCmd.Flags().String("since", "", "Only changes after this date (YYYY-MM-DD)")
	historyCmd.Flags().String("until", "", "Only changes before this date (YYYY-MM-DD)")
	historyCmd.Flags().StringP("format", "f", "text", "Output format: text, json")
	historyCmd.Flags().Bool("exclude-bots", false, "Exclude changes by bot authors")
	parent.AddCommand(historyCmd)
}

func runHistory(cmd *cobra.Command, args []string) error {
	ecosystemFlag, _ := cmd.Flags().GetString("ecosystem")

	var packageName, ecosystem string
	if len(args) > 0 {
		var err error
		ecosystem, packageName, _, err = ParsePackageArg(args[0], ecosystemFlag)
		if err != nil {
			return err
		}
	} else {
		ecosystem = ecosystemFlag
	}
	author, _ := cmd.Flags().GetString("author")
	since, _ := cmd.Flags().GetString("since")
	until, _ := cmd.Flags().GetString("until")
	format, err := getFormatFlag(cmd, formatText, formatJSON)
	if err != nil {
		return err
	}
	excludeBots, _ := cmd.Flags().GetBool("exclude-bots")

	repo, err := git.OpenRepository(".")
	if err != nil {
		return fmt.Errorf("not in a git repository: %w", err)
	}

	dbPath := repo.DatabasePath()
	if !database.Exists(dbPath) {
		return fmt.Errorf("database not found. Run 'git pkgs init' first")
	}

	db, err := database.Open(dbPath)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer func() { _ = db.Close() }()

	branchInfo, err := db.GetDefaultBranch()
	if err != nil {
		return fmt.Errorf("getting branch: %w", err)
	}
	ecosystemFilter, err := repo.EcosystemFilter()
	if err != nil {
		return fmt.Errorf("loading ecosystem config: %w", err)
	}

	entries, err := db.GetPackageHistory(database.HistoryOptions{
		EcosystemFilterOptions: databaseEcosystemFilterOptions(ecosystemFilter),
		BranchID:               branchInfo.ID,
		PackageName:            packageName,
		Ecosystem:              ecosystem,
		Author:                 author,
		Since:                  since,
		Until:                  until,
		ExcludeBots:            excludeBots,
	})
	if err != nil {
		return fmt.Errorf("getting history: %w", err)
	}

	switch format {
	case formatJSON:
		return outputHistoryJSON(cmd, entries)
	default:
		if len(entries) == 0 {
			if packageName != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "No history found for %q.\n", packageName)
			} else {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No dependency changes found.")
			}
			return nil
		}
		outputHistoryText(cmd, entries, packageName)
		return nil
	}
}

func outputHistoryJSON(cmd *cobra.Command, entries []database.HistoryEntry) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(nonNilSlice(entries))
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// groupedEntry combines manifest and lockfile entries for the same change
type groupedEntry struct {
	database.HistoryEntry
	ManifestRequirement string // constraint from manifest file
	LockfileRequirement string // resolved version from lockfile
}

func (g *groupedEntry) requirementSlot(manifestKind string) *string {
	if manifestKind == manifestKindLockfile {
		return &g.LockfileRequirement
	}
	return &g.ManifestRequirement
}

func groupHistoryEntries(entries []database.HistoryEntry) []groupedEntry {
	type groupKey struct {
		SHA            string
		Name           string
		ChangeType     string
		NewVersion     bool
		PreviousSource depsource.Source
		Source         depsource.Source
	}
	var result []groupedEntry
	groups := make(map[groupKey][]int) // indexes into result

	for _, e := range entries {
		// Another version of the package can change its scope in the same commit.
		key := groupKey{SHA: e.SHA, Name: e.Name, ChangeType: e.ChangeType, NewVersion: e.PreviousRequirement != ""}
		// A version bump can change a lockfile revision without changing the manifest source.
		if e.ChangeType == changeTypeModified && e.PreviousRequirement == "" && e.Source != e.PreviousSource {
			key.PreviousSource = e.PreviousSource
			key.Source = e.Source
		}
		// Two versions of a package can change in the same lockfile, so a slot takes only one requirement.
		i := slices.IndexFunc(groups[key], func(group int) bool {
			slot := *result[group].requirementSlot(e.ManifestKind)
			return slot == "" || slot == e.Requirement
		})
		if i >= 0 {
			*result[groups[key][i]].requirementSlot(e.ManifestKind) = e.Requirement
			continue
		}
		g := groupedEntry{HistoryEntry: e}
		*g.requirementSlot(e.ManifestKind) = e.Requirement
		groups[key] = append(groups[key], len(result))
		result = append(result, g)
	}
	return result
}

func formatRequirement(g groupedEntry) string {
	if g.ManifestRequirement != "" && g.LockfileRequirement != "" {
		// Show both if different: constraint (resolved)
		if g.ManifestRequirement != g.LockfileRequirement {
			return fmt.Sprintf("%s (%s)", g.ManifestRequirement, g.LockfileRequirement)
		}
		return g.LockfileRequirement
	}
	if g.LockfileRequirement != "" {
		return g.LockfileRequirement
	}
	return g.ManifestRequirement
}

func formatPreviousRequirement(g groupedEntry) string {
	// For updates, we only have the previous from whichever manifest reported it
	return g.PreviousRequirement
}

func outputHistoryText(cmd *cobra.Command, entries []database.HistoryEntry, packageName string) {
	if packageName != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "History for %s:\n\n", Bold(packageName))
	}

	grouped := groupHistoryEntries(entries)

	// Check if we have multiple distinct packages
	distinctPackages := make(map[string]bool)
	for _, g := range grouped {
		distinctPackages[g.Name] = true
	}
	showPackageName := packageName == "" || len(distinctPackages) > 1

	for _, g := range grouped {
		// Date and change type
		date := g.CommittedAt[:10]
		req := formatRequirement(g)

		var line string
		switch g.ChangeType {
		case changeTypeAdded:
			line = fmt.Sprintf("%s %s", date, Green("Added"))
			if req != "" {
				line += fmt.Sprintf(" %s", req)
			}
		case changeTypeModified:
			line = fmt.Sprintf("%s %s", date, Yellow("Updated"))
			prev := formatPreviousRequirement(g)
			if prev != "" {
				line += fmt.Sprintf(" %s -> %s", Dim(prev), req)
			} else if req != "" {
				line += fmt.Sprintf(" %s", req)
			}
		case changeTypeRemoved:
			line = fmt.Sprintf("%s %s", date, Red("Removed"))
			if req != "" {
				line += fmt.Sprintf(" %s", req)
			}
		default:
			line = fmt.Sprintf("%s %s", date, capitalize(g.ChangeType))
		}

		if g.ChangeType == changeTypeModified && g.PreviousRequirement == "" && g.Source != g.PreviousSource {
			line += Sanitize(fmt.Sprintf(" [%s -> %s]", g.PreviousSource, g.Source))
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), line)

		// Show package name if showing all packages or multiple match
		if showPackageName {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Package: %s %s\n", Bold(g.Name), Dim("("+g.Ecosystem+")"))
		}

		// First line of commit message
		message := g.Message
		if idx := strings.Index(message, "\n"); idx > 0 {
			message = message[:idx]
		}
		message = strings.TrimSpace(message)

		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Commit: %s %s\n", Yellow(shortSHA(g.SHA)), Sanitize(message))
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Author: %s %s\n", Sanitize(g.AuthorName), Dim("<"+Sanitize(g.AuthorEmail)+">"))
		_, _ = fmt.Fprintln(cmd.OutOrStdout())
	}
}
