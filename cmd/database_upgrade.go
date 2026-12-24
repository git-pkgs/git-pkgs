package cmd

import (
	"errors"
	"fmt"
	"io"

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

var errHistoryUnavailable = errors.New("incomplete Git history")

func getDependenciesWithDB(repo *git.Repository, commitRef, branchName string) ([]database.Dependency, *database.DB, error) {
	if !database.Exists(repo.DatabasePath()) {
		return repo.GetDependenciesWithDB(commitRef, branchName)
	}
	return repo.GetDependenciesWithOpener(commitRef, branchName, func() (*database.DB, error) {
		db, err := openDatabaseForRepository(repo)
		if !errors.Is(err, errHistoryUnavailable) {
			return db, err
		}
		if upgradeNotice != nil {
			_, _ = fmt.Fprintf(upgradeNotice, "warning: %v. Using a temporary cache for this revision.\n", err)
		}
		return database.OpenSnapshotCache(repo.DatabasePath())
	})
}

func getDependencies(repo *git.Repository, commitRef, branchName string) ([]database.Dependency, error) {
	deps, db, err := getDependenciesWithDB(repo, commitRef, branchName)
	if db != nil {
		_ = db.Close()
	}
	return deps, err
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
		for _, branch := range branches {
			// Other open connections may still refer to these IDs.
			if _, err := replacement.Exec("INSERT INTO branches (id, name) VALUES (?, ?)", branch.ID, branch.Name); err != nil {
				return err
			}
			if branch.LastAnalyzedSHA == "" {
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
				Incremental:       true,
				Output:            output,
				Quiet:             quiet,
				FailOnCommitError: true,
				EcosystemFilter:   ecosystemFilter,
			})
			if _, err := idx.Run(); err != nil {
				return fmt.Errorf("reindexing branch %q: %w", branch.Name, err)
			}
		}
		return checkShallowHistory(repo, previous, replacement)
	})
}

func checkShallowHistory(repo *git.Repository, previous, replacement *database.DB) error {
	shallow, err := repo.ShallowCommits()
	if err != nil || len(shallow) == 0 {
		return err
	}
	missing, err := replacement.MissingHistory(previous)
	if err != nil {
		return err
	}
	if missing {
		return fmt.Errorf("%w: fetch the missing history before upgrading this shallow checkout", errHistoryUnavailable)
	}
	return nil
}

func rebuildRevision(repo *git.Repository, branch database.BranchInfo) (string, error) {
	if rebuildCommitExists(repo, branch.Name) {
		return branch.Name, nil
	}
	if branch.LastAnalyzedSHA != "" && rebuildCommitExists(repo, branch.LastAnalyzedSHA) {
		return branch.LastAnalyzedSHA, nil
	}
	return "", fmt.Errorf("%w: tracked branch %q cannot be resolved", errHistoryUnavailable, branch.Name)
}

func rebuildCommitExists(repo *git.Repository, revision string) bool {
	hash, err := repo.ResolveRevision(revision)
	if err != nil {
		return false
	}
	_, err = repo.CommitObject(*hash)
	return err == nil
}
