package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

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
This rebuilds the database from scratch if the schema has changed.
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

	// Replacing the database removes its write-ahead log, so everything in
	// the log has to be in the database file first. If another process has
	// the database open, stop here with the database untouched.
	if err := db.Checkpoint(); err != nil {
		_ = db.Close()
		return err
	}
	if err := db.Close(); err != nil {
		return fmt.Errorf("closing database: %w", err)
	}

	// Rebuild beside the existing database and put the result in its place
	// only when indexing has succeeded, so a failed or interrupted upgrade
	// leaves the original schema and data usable. The file name belongs to
	// this run alone: two upgrades started at the same time each build and
	// remove their own files.
	upgradePath, err := newUpgradePath(dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = database.Remove(upgradePath) }()

	result, err := buildUpgradedDatabase(cmd, repo, upgradePath, branches, quiet)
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

// newUpgradePath reserves a file name beside the database at dbPath that no
// other upgrade is using.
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

// buildUpgradedDatabase creates a database with the current schema at path
// and indexes branches into it. The database is closed when it returns, with
// all of its data in the one file.
func buildUpgradedDatabase(cmd *cobra.Command, repo *git.Repository, path string, branches []database.BranchInfo, quiet bool) (*indexer.Result, error) {
	db, err := database.Create(path)
	if err != nil {
		return nil, fmt.Errorf("creating database: %w", err)
	}

	result, err := reindexBranches(cmd, repo, db, branches, quiet)
	if err != nil {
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
			Branch: branch.Name,
			Output: cmd.OutOrStdout(),
			Quiet:  quiet,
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
