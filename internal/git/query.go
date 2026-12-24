package git

import (
	"fmt"

	"github.com/git-pkgs/git-pkgs/internal/analyzer"
	"github.com/git-pkgs/git-pkgs/internal/config"
	"github.com/git-pkgs/git-pkgs/internal/database"
)

// firstSchemaWithSource is the first schema that stores dependency sources.
const firstSchemaWithSource = 19

// GetDependencies returns dependencies at the specified commit, indexing on demand if needed.
// The database is closed before returning.
func (r *Repository) GetDependencies(commitRef, branchName string) ([]database.Dependency, error) {
	deps, db, err := r.GetDependenciesWithDB(commitRef, branchName)
	if db != nil {
		_ = db.Close()
	}
	return deps, err
}

// GetDependenciesWithDB returns dependencies at the specified commit along with an open
// database handle. The caller is responsible for closing the database.
// This is useful for commands that need to cache enrichment data.
func (r *Repository) GetDependenciesWithDB(commitRef, branchName string) ([]database.Dependency, *database.DB, error) {
	if commitRef == "" {
		commitRef = "HEAD"
	}

	// Resolve the commit
	hash, err := r.ResolveRevision(commitRef)
	if err != nil {
		return nil, nil, fmt.Errorf("resolving %q: %w", commitRef, err)
	}
	sha := hash.String()
	filter, err := r.EcosystemFilter()
	if err != nil {
		return nil, nil, fmt.Errorf("loading ecosystem config: %w", err)
	}

	// Open or create database
	dbPath := r.DatabasePath()
	db, existed, err := database.OpenOrCreate(dbPath)
	if err != nil {
		return nil, nil, fmt.Errorf("opening database: %w", err)
	}

	if existed {
		version, err := db.SchemaVersion()
		if err != nil {
			_ = db.Close()
			return nil, nil, fmt.Errorf("reading schema version: %w", err)
		}
		if version < firstSchemaWithSource {
			deps, err := r.dependenciesFromGit(sha)
			if err != nil {
				_ = db.Close()
				return nil, nil, err
			}
			return deps, db, nil
		}
	}

	// Determine branch name
	if branchName == "" {
		if existed {
			// Try to use existing default branch
			if branchInfo, err := db.GetDefaultBranch(); err == nil {
				branchName = branchInfo.Name
			}
		}
		if branchName == "" {
			// Fall back to current git branch
			branchName, err = r.CurrentBranch()
			if err != nil {
				branchName = "main" // Last resort default
			}
		}
	}

	// Get or create the branch
	branchInfo, err := db.GetOrCreateBranch(branchName)
	if err != nil {
		_ = db.Close()
		return nil, nil, fmt.Errorf("getting branch: %w", err)
	}

	// Check if we have a snapshot for this commit
	hasSnapshot, err := db.HasSnapshotForCommit(sha)
	if err != nil {
		_ = db.Close()
		return nil, nil, fmt.Errorf("checking snapshot: %w", err)
	}

	if !hasSnapshot {
		// Index this commit on demand
		if err := r.IndexCommitSnapshot(db, branchInfo.ID, sha); err != nil {
			_ = db.Close()
			return nil, nil, fmt.Errorf("indexing commit: %w", err)
		}
	}

	// Get dependencies from the database
	deps, err := db.GetDependenciesAtCommit(sha)
	if err != nil {
		_ = db.Close()
		return nil, nil, fmt.Errorf("getting dependencies: %w", err)
	}

	deps = FilterDependenciesByEcosystemConfig(deps, filter)
	return deps, db, nil
}

// GetBranchDependencies returns the dependencies indexed on a branch at sha, or
// at its latest snapshot if sha is empty. It never indexes new commits.
func (r *Repository) GetBranchDependencies(db *database.DB, branch *database.BranchInfo, sha string) ([]database.Dependency, error) {
	version, err := db.SchemaVersion()
	if err != nil {
		return nil, fmt.Errorf("reading schema version: %w", err)
	}
	if version >= firstSchemaWithSource {
		if sha == "" {
			return db.GetLatestDependencies(branch.ID)
		}
		return db.GetDependenciesAtRef(sha, branch.ID)
	}

	if sha == "" {
		sha, err = db.LatestSnapshotSHA(branch.ID)
		if err != nil || sha == "" {
			return nil, err
		}
	} else {
		onBranch, err := db.BranchHasCommit(branch.ID, sha)
		if err != nil || !onBranch {
			return nil, err
		}
	}

	deps, err := r.dependenciesFromGit(sha)
	if err != nil {
		return nil, fmt.Errorf(
			"reading commit %s on branch %q from Git because database schema version %d has no dependency sources; run 'git pkgs upgrade' to rebuild the database: %w",
			sha, branch.Name, version, err,
		)
	}
	return deps, nil
}

// Pre-19 snapshots lack source data. Keep the original database for enrichment.
func (r *Repository) dependenciesFromGit(sha string) ([]database.Dependency, error) {
	db, err := database.Open(":memory:")
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	if err := db.CreateSchema(); err != nil {
		return nil, err
	}
	branch, err := db.GetOrCreateBranch("HEAD")
	if err != nil {
		return nil, err
	}
	if err := r.IndexCommitSnapshot(db, branch.ID, sha); err != nil {
		return nil, fmt.Errorf("indexing commit: %w", err)
	}
	return db.GetDependenciesAtCommit(sha)
}

// IndexCommitSnapshot analyzes a single commit and stores its snapshot.
func (r *Repository) IndexCommitSnapshot(db *database.DB, branchID int64, sha string) error {
	hash, err := r.ResolveRevision(sha)
	if err != nil {
		return fmt.Errorf("resolving %q: %w", sha, err)
	}

	commit, err := r.CommitObject(*hash)
	if err != nil {
		return fmt.Errorf("getting commit: %w", err)
	}

	// Load mailmap if not already loaded
	if r.mailmap == nil {
		if err := r.LoadMailmap(); err != nil {
			return fmt.Errorf("loading mailmap: %w", err)
		}
	}

	filter, err := r.EcosystemFilter()
	if err != nil {
		return fmt.Errorf("loading ecosystem config: %w", err)
	}

	a := analyzer.New()
	a.SetEcosystemFilter(filter)
	changes, err := a.DependenciesAtCommit(commit)
	if err != nil {
		return fmt.Errorf("analyzing commit: %w", err)
	}

	// Convert to snapshot info
	snapshots := make([]database.SnapshotInfo, 0, len(changes))
	for _, c := range changes {
		snapshots = append(snapshots, database.SnapshotInfo{
			ManifestPath:      c.ManifestPath,
			Kind:              c.Kind,
			Name:              c.Name,
			Ecosystem:         c.Ecosystem,
			ManifestEcosystem: c.ManifestEcosystem,
			PURL:              c.PURL,
			Source:            c.Source,
			Requirement:       c.Requirement,
			DependencyType:    c.DependencyType,
			Integrity:         c.Integrity,
			Direct:            c.Direct,
		})
	}

	// Resolve author identity via .mailmap
	authorName, authorEmail := r.ResolveAuthor(commit.Author.Name, commit.Author.Email)

	commitInfo := database.CommitInfo{
		SHA:         sha,
		Message:     commit.Message,
		AuthorName:  authorName,
		AuthorEmail: authorEmail,
		CommittedAt: commit.Committer.When,
	}

	return db.StoreSnapshot(branchID, commitInfo, snapshots)
}

func FilterDependenciesByEcosystemConfig(deps []database.Dependency, filter config.EcosystemFilter) []database.Dependency {
	if filter.Empty() || len(deps) == 0 {
		return deps
	}
	filtered := make([]database.Dependency, 0, len(deps))
	for _, dep := range deps {
		if filter.Allows(dep.ManifestEcosystem) {
			filtered = append(filtered, dep)
		}
	}
	return filtered
}
