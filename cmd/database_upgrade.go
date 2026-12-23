package cmd

import (
	"fmt"
	"io"
	"sort"

	"github.com/git-pkgs/git-pkgs/internal/database"
	"github.com/git-pkgs/git-pkgs/internal/git"
	"github.com/git-pkgs/git-pkgs/internal/indexer"
)

func openDatabaseForRepository(repo *git.Repository) (*database.DB, error) {
	db, _, err := openRepositoryDatabase(repo, io.Discard, true)
	return db, err
}

func removeRepositoryDatabaseBranch(repo *git.Repository, branchName string, warn io.Writer) error {
	pending, err := database.RemoveTrackedBranch(repo.DatabasePath(), branchName)
	if err != nil || !pending {
		return err
	}
	db, err := openDatabaseForRepository(repo)
	if err != nil {
		_, _ = fmt.Fprintf(warn, "warning: removed branch %q, but the remaining index still needs a rebuild: %v\n", branchName, err)
		return nil
	}
	return db.Close()
}

func describeUpgradeResult(result database.UpgradeResult, subject string) string {
	switch {
	case result.Rebuilt && result.FromSchemaVersion == result.ToSchemaVersion:
		return fmt.Sprintf("Rebuilt %s index.", subject)
	case result.Rebuilt:
		return fmt.Sprintf("Upgraded %s from schema version %d to %d and rebuilt its index.",
			subject, result.FromSchemaVersion, result.ToSchemaVersion)
	case result.Upgraded():
		return fmt.Sprintf("Upgraded %s from schema version %d to %d.",
			subject, result.FromSchemaVersion, result.ToSchemaVersion)
	}
	return ""
}

func prepareRepositoryDatabase(repo *git.Repository) error {
	if !database.Exists(repo.DatabasePath()) {
		return nil
	}
	db, err := openDatabaseForRepository(repo)
	if err != nil {
		return err
	}
	return db.Close()
}

func getDependenciesWithDB(
	repo *git.Repository,
	commitRef, branchName string,
) ([]database.Dependency, *database.DB, error) {
	if err := prepareRepositoryDatabase(repo); err != nil {
		return nil, nil, err
	}
	return repo.GetDependenciesWithDB(commitRef, branchName)
}

func getDependencies(repo *git.Repository, commitRef, branchName string) ([]database.Dependency, error) {
	if err := prepareRepositoryDatabase(repo); err != nil {
		return nil, err
	}
	return repo.GetDependencies(commitRef, branchName)
}

func openRepositoryDatabase(
	repo *git.Repository,
	output io.Writer,
	quiet bool,
) (*database.DB, database.UpgradeResult, error) {
	return database.OpenWithRebuild(repo.DatabasePath(), func(previous, replacement *database.DB) error {
		branches, err := previous.GetBranches()
		if err != nil {
			return fmt.Errorf("reading tracked branches: %w", err)
		}
		ecosystemFilter, err := repo.EcosystemFilter()
		if err != nil {
			return fmt.Errorf("loading ecosystem config: %w", err)
		}

		announced := false
		sort.Slice(branches, func(i, j int) bool {
			return branches[i].ID < branches[j].ID
		})
		for _, branch := range branches {
			// On-demand snapshots have no tracked tip. The next query recreates them.
			if branch.LastAnalyzedSHA == "" {
				if _, err := replacement.GetOrCreateBranch(branch.Name); err != nil {
					return err
				}
				continue
			}
			if !announced {
				if !quiet {
					_, _ = fmt.Fprintln(output, "Database index is out of date. Rebuilding it now...")
				} else if upgradeNotice != nil {
					_, _ = fmt.Fprintln(upgradeNotice, "Rebuilding database index...")
				}
				announced = true
			}
			revision, err := rebuildRevision(repo, branch)
			if err != nil {
				return err
			}
			idx := indexer.New(repo, replacement, indexer.Options{
				Branch:            branch.Name,
				Revision:          revision,
				Output:            output,
				Quiet:             quiet,
				FailOnCommitError: true,
				EcosystemFilter:   ecosystemFilter,
			})
			if _, err := idx.Run(); err != nil {
				return fmt.Errorf("reindexing branch %q: %w", branch.Name, err)
			}
		}
		return nil
	})
}

func rebuildRevision(repo *git.Repository, branch database.BranchInfo) (string, error) {
	if rebuildCommitExists(repo, branch.Name) {
		return branch.Name, nil
	}
	if branch.LastAnalyzedSHA != "" && rebuildCommitExists(repo, branch.LastAnalyzedSHA) {
		return branch.LastAnalyzedSHA, nil
	}
	return "", fmt.Errorf("tracked branch %q cannot be resolved", branch.Name)
}

func rebuildCommitExists(repo *git.Repository, revision string) bool {
	hash, err := repo.ResolveRevision(revision)
	if err != nil {
		return false
	}
	_, err = repo.CommitObject(*hash)
	return err == nil
}
