package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/git-pkgs/git-pkgs/internal/database"
	"github.com/git-pkgs/git-pkgs/internal/git"
	"github.com/git-pkgs/git-pkgs/internal/indexer"
	"github.com/spf13/cobra"
)

func addUpgradeCmd(parent *cobra.Command) {
	upgradeCmd := &cobra.Command{
		Use:   "upgrade",
		Short: "Upgrade database to latest schema version",
		Long: `Upgrade the git-pkgs database to the latest schema version.
This rebuilds the database from the Git history if the schema has changed.
Notes and cached package data are carried over.
Every tracked branch is reindexed, and the default branch stays the default.
The existing database is replaced only once the rebuild has finished,
so an upgrade that fails leaves it as it was.`,
		RunE: runUpgrade,
	}

	parent.AddCommand(upgradeCmd)
}

func runUpgrade(cmd *cobra.Command, args []string) error {
	quiet, _ := cmd.Flags().GetBool("quiet")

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

	currentVersion, err := db.SchemaVersion()
	if err != nil {
		_ = db.Close()
		return fmt.Errorf("reading schema version: %w", err)
	}

	if currentVersion == database.SchemaVersion {
		_ = db.Close()
		if !quiet {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Database is already at schema version %d. No upgrade needed.\n", currentVersion)
		}
		return nil
	}
	if currentVersion > database.SchemaVersion {
		_ = db.Close()
		return database.CheckSchemaVersion(currentVersion)
	}

	if !quiet {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Upgrading database from schema v%d to v%d...\n", currentVersion, database.SchemaVersion)
	}

	// Get the tracked branches before closing. The default branch is the one
	// with the lowest id, so reindexing in id order keeps it the default.
	branches, err := db.GetBranches()
	if err != nil {
		_ = db.Close()
		return fmt.Errorf("getting branch info: %w", err)
	}
	if len(branches) == 0 {
		_ = db.Close()
		return fmt.Errorf("getting branch info: no tracked branch")
	}
	sort.Slice(branches, func(i, j int) bool { return branches[i].ID < branches[j].ID })

	// Replace removes the WAL, so flush it first.
	if err := db.Checkpoint(); err != nil {
		_ = db.Close()
		return err
	}
	if err := db.Close(); err != nil {
		return fmt.Errorf("closing database: %w", err)
	}

	// Nothing cleans up after an interrupted upgrade, so remove what it left.
	removeUpgradeFiles(dbPath)

	// Rebuild in a separate file; the rename replaces the original only after the rebuild succeeds.
	upgradePath, err := newUpgradePath(dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = database.Remove(upgradePath) }()

	result, err := buildUpgradedDatabase(cmd, repo, upgradePath, dbPath, branches, quiet)
	if err != nil {
		return err
	}
	if err := database.Replace(dbPath, upgradePath); err != nil {
		return err
	}

	if !quiet {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\nUpgrade complete! Analyzed %d commits, found %d with dependency changes (%d total changes)\n",
			result.CommitsAnalyzed, result.CommitsWithChanges, result.TotalChanges)
	}

	return nil
}

// removeUpgradeFiles removes the upgrade files beside the database at dbPath.
// The path can contain characters that filepath.Glob would read as a pattern.
func removeUpgradeFiles(dbPath string) {
	dir, prefix := filepath.Dir(dbPath), filepath.Base(dbPath)+".upgrade-"
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			_ = database.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}

// newUpgradePath reserves an unused file name beside the database at dbPath.
func newUpgradePath(dbPath string) (string, error) {
	file, err := os.CreateTemp(filepath.Dir(dbPath), filepath.Base(dbPath)+".upgrade-*")
	if err != nil {
		return "", fmt.Errorf("creating upgrade database: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("creating upgrade database: %w", err)
	}
	return file.Name(), nil
}

// buildUpgradedDatabase indexes branches into a new database at path, copies the
// notes and caches of the one at previousPath, and closes it.
func buildUpgradedDatabase(cmd *cobra.Command, repo *git.Repository, path, previousPath string, branches []database.BranchInfo, quiet bool) (*indexer.Result, error) {
	db, err := database.Create(path)
	if err != nil {
		return nil, fmt.Errorf("creating database: %w", err)
	}

	result, err := reindexBranches(cmd, repo, db, branches, quiet)
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	if err := db.CopyLocalData(previousPath); err != nil {
		_ = db.Close()
		return nil, err
	}

	if err := db.Checkpoint(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := db.Close(); err != nil {
		return nil, fmt.Errorf("closing database: %w", err)
	}
	return result, nil
}

// reindexBranches indexes branches into db in order and returns the result of the first, the default branch.
func reindexBranches(cmd *cobra.Command, repo *git.Repository, db *database.DB, branches []database.BranchInfo, quiet bool) (*indexer.Result, error) {
	ecosystemFilter, err := repo.EcosystemFilter()
	if err != nil {
		return nil, fmt.Errorf("loading ecosystem config: %w", err)
	}

	var result *indexer.Result
	for i, branch := range branches {
		// A branch deleted from the repository since it was tracked has
		// nothing left to index. The default branch must be there.
		if i > 0 {
			if _, err := repo.ResolveRevision(branch.Name); err != nil {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: tracked branch %q is no longer in the repository and was not reindexed\n", branch.Name)
				continue
			}
		}

		idx := indexer.New(repo, db, indexer.Options{
			Branch:          branch.Name,
			Output:          cmd.OutOrStdout(),
			Quiet:           quiet,
			EcosystemFilter: ecosystemFilter,
		})

		branchResult, err := idx.Run()
		if err != nil {
			if i == 0 {
				return nil, fmt.Errorf("indexing: %w", err)
			}
			return nil, fmt.Errorf("indexing branch %q: %w", branch.Name, err)
		}
		if i == 0 {
			result = branchResult
		} else if !quiet {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Reindexed branch %q: %d commits, %d with dependency changes\n",
				branch.Name, branchResult.CommitsAnalyzed, branchResult.CommitsWithChanges)
		}
	}
	return result, nil
}
