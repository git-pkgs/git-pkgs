package database

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/git-pkgs/git-pkgs/internal/depsource"
)

// SQL query filter fragments
const (
	filterEcosystem       = " AND dc.ecosystem = ?"
	filterCommittedAfter  = " AND c.committed_at >= ?"
	filterCommittedBefore = " AND c.committed_at <= ?"
)

var knownBotAuthorNeedles = []string{"[bot]", "dependabot", "renovate", "greenkeeper"}

// EcosystemFilterOptions narrows query results to ecosystems enabled for a
// repository. An ignored ecosystem takes precedence over an allowed one.
type EcosystemFilterOptions struct {
	AllowedEcosystems []string
	IgnoredEcosystems []string
}

func appendEcosystemConfigFilter(query string, args []any, column string, opts EcosystemFilterOptions) (string, []any) {
	if len(opts.AllowedEcosystems) > 0 {
		query += " AND (" + column + " IS NULL OR " + column + " = '' OR " + column + " IN (" + placeholders(len(opts.AllowedEcosystems)) + "))"
		for _, ecosystem := range opts.AllowedEcosystems {
			args = append(args, ecosystem)
		}
	}
	if len(opts.IgnoredEcosystems) > 0 {
		query += " AND (" + column + " IS NULL OR " + column + " = '' OR " + column + " NOT IN (" + placeholders(len(opts.IgnoredEcosystems)) + "))"
		for _, ecosystem := range opts.IgnoredEcosystems {
			args = append(args, ecosystem)
		}
	}
	return query, args
}

func placeholders(count int) string {
	return strings.TrimSuffix(strings.Repeat("?,", count), ",")
}

func ecosystemAllowed(ecosystem string, opts EcosystemFilterOptions) bool {
	if ecosystem == "" {
		return true
	}
	for _, ignored := range opts.IgnoredEcosystems {
		if ecosystem == ignored {
			return false
		}
	}
	if len(opts.AllowedEcosystems) == 0 {
		return true
	}
	for _, allowed := range opts.AllowedEcosystems {
		if ecosystem == allowed {
			return true
		}
	}
	return false
}

// Change type values
const (
	changeAdded    = "added"
	changeModified = "modified"
	changeRemoved  = "removed"
)

type BranchInfo struct {
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	LastAnalyzedSHA string `json:"last_analyzed_sha"`
	LastSHA         string `json:"last_sha,omitempty"` // Alias for LastAnalyzedSHA
	CommitCount     int    `json:"commit_count"`
}

func (db *DB) GetBranch(name string) (*BranchInfo, error) {
	var info BranchInfo
	var lastSHA sql.NullString

	err := db.QueryRow(
		"SELECT id, name, last_analyzed_sha FROM branches WHERE name = ?",
		name,
	).Scan(&info.ID, &info.Name, &lastSHA)
	if err != nil {
		return nil, err
	}

	if lastSHA.Valid {
		info.LastAnalyzedSHA = lastSHA.String
	}

	return &info, nil
}

func (db *DB) GetDefaultBranch() (*BranchInfo, error) {
	var info BranchInfo
	var lastSHA sql.NullString

	err := db.QueryRow(
		"SELECT id, name, last_analyzed_sha FROM branches ORDER BY id LIMIT 1",
	).Scan(&info.ID, &info.Name, &lastSHA)
	if err != nil {
		return nil, err
	}

	if lastSHA.Valid {
		info.LastAnalyzedSHA = lastSHA.String
		info.LastSHA = lastSHA.String
	}

	return &info, nil
}

// GetOrCreateBranch returns the branch with the given name, creating it if it doesn't exist.
func (db *DB) GetOrCreateBranch(name string) (*BranchInfo, error) {
	info, err := db.GetBranch(name)
	if err == nil {
		return info, nil
	}
	if err != sql.ErrNoRows {
		return nil, err
	}

	// Branch doesn't exist, create it
	now := time.Now()
	result, err := db.Exec(
		"INSERT INTO branches (name, created_at, updated_at) VALUES (?, ?, ?)",
		name, now, now,
	)
	if err != nil {
		return nil, fmt.Errorf("creating branch: %w", err)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return nil, err
	}

	return &BranchInfo{ID: id, Name: name}, nil
}

// HasSnapshotForCommit checks if we have snapshot data stored for a specific commit.
func (db *DB) HasSnapshotForCommit(sha string) (bool, error) {
	var count int
	err := db.QueryRow(`
		SELECT COUNT(*) FROM dependency_snapshots ds
		JOIN commits c ON c.id = ds.commit_id
		WHERE c.sha = ?
	`, sha).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (db *DB) GetBranches() ([]BranchInfo, error) {
	rows, err := db.Query(`
		SELECT b.id, b.name, b.last_analyzed_sha, COUNT(bc.id) as commit_count
		FROM branches b
		LEFT JOIN branch_commits bc ON bc.branch_id = b.id
		GROUP BY b.id, b.name, b.last_analyzed_sha
		ORDER BY b.name
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var branches []BranchInfo
	for rows.Next() {
		var info BranchInfo
		var lastSHA sql.NullString

		if err := rows.Scan(&info.ID, &info.Name, &lastSHA, &info.CommitCount); err != nil {
			return nil, err
		}

		if lastSHA.Valid {
			info.LastAnalyzedSHA = lastSHA.String
			info.LastSHA = lastSHA.String
		}

		branches = append(branches, info)
	}

	return branches, rows.Err()
}

func (db *DB) RemoveBranch(name string) error {
	// Get branch ID
	var branchID int64
	err := db.QueryRow("SELECT id FROM branches WHERE name = ?", name).Scan(&branchID)
	if err == sql.ErrNoRows {
		return fmt.Errorf("branch %q not found", name)
	}
	if err != nil {
		return err
	}

	// Delete branch_commits entries (this doesn't delete the commits themselves,
	// as they may be shared with other branches)
	_, err = db.Exec("DELETE FROM branch_commits WHERE branch_id = ?", branchID)
	if err != nil {
		return fmt.Errorf("deleting branch commits: %w", err)
	}

	// Delete the branch record
	_, err = db.Exec("DELETE FROM branches WHERE id = ?", branchID)
	if err != nil {
		return fmt.Errorf("deleting branch: %w", err)
	}

	return nil
}

func (db *DB) GetLastSnapshot(branchID int64) (map[string]SnapshotInfo, error) {
	// Get the most recent commit with snapshots for this branch
	var commitID int64
	err := db.QueryRow(`
		SELECT ds.commit_id
		FROM dependency_snapshots ds
		JOIN branch_commits bc ON bc.commit_id = ds.commit_id
		WHERE bc.branch_id = ?
		ORDER BY bc.position DESC
		LIMIT 1
	`, branchID).Scan(&commitID)
	if err == sql.ErrNoRows {
		return make(map[string]SnapshotInfo), nil
	}
	if err != nil {
		return nil, err
	}

	rows, err := db.Query(`
		SELECT m.path, m.ecosystem, ds.name, ds.ecosystem, ds.purl, ds.requirement, ds.dependency_type, ds.integrity, ds.source, ds.direct
		FROM dependency_snapshots ds
		JOIN manifests m ON m.id = ds.manifest_id
		WHERE ds.commit_id = ?
	`, commitID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	result := make(map[string]SnapshotInfo)
	for rows.Next() {
		var path, name string
		var info SnapshotInfo
		var manifestEcosystem, ecosystem, purl, requirement, depType, integrity sql.NullString

		if err := rows.Scan(&path, &manifestEcosystem, &name, &ecosystem, &purl, &requirement, &depType, &integrity, &info.Source, &info.Direct); err != nil {
			return nil, err
		}

		info.ManifestPath = path
		info.Name = name
		if manifestEcosystem.Valid {
			info.ManifestEcosystem = manifestEcosystem.String
		}
		if ecosystem.Valid {
			info.Ecosystem = ecosystem.String
		}
		if purl.Valid {
			info.PURL = purl.String
		}
		if requirement.Valid {
			info.Requirement = requirement.String
		}
		if depType.Valid {
			info.DependencyType = depType.String
		}
		if integrity.Valid {
			info.Integrity = integrity.String
		}

		key := path + ":" + name + ":" + info.Requirement
		result[key] = info
	}

	return result, rows.Err()
}

func (db *DB) GetMaxPosition(branchID int64) (int, error) {
	var position sql.NullInt64
	err := db.QueryRow(
		"SELECT MAX(position) FROM branch_commits WHERE branch_id = ?",
		branchID,
	).Scan(&position)
	if err != nil {
		return 0, err
	}
	if position.Valid {
		return int(position.Int64), nil
	}
	return 0, nil
}

type Dependency struct {
	Name              string           `json:"name"`
	Ecosystem         string           `json:"ecosystem"`
	PURL              string           `json:"purl"`
	Source            depsource.Source `json:"source,omitzero"`
	Requirement       string           `json:"requirement"`
	DependencyType    string           `json:"dependency_type"`
	Integrity         string           `json:"integrity,omitempty"`
	ManifestPath      string           `json:"manifest_path"`
	ManifestKind      string           `json:"manifest_kind"`
	ManifestEcosystem string           `json:"-"`
	Direct            bool             `json:"-"`
}

// ManifestLicense is the declared license state of a package manifest at a
// point in repository history.
type ManifestLicense struct {
	CommitSHA    string   `json:"-"` // Commit that supplied this manifest's license state.
	ManifestPath string   `json:"manifest_path"`
	Ecosystem    string   `json:"ecosystem"`
	Kind         string   `json:"kind"`
	Licenses     []string `json:"licenses"`
	LicenseFile  string   `json:"license_file,omitempty"`
}

// HasManifestLicenses reports whether the database has the manifest_licenses
// table. Databases created before schema version 16 do not.
func (db *DB) HasManifestLicenses() (bool, error) {
	var count int
	err := db.QueryRow(
		"SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'manifest_licenses'",
	).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// GetManifestLicensesAtRef returns the latest license state for every active
// package manifest at ref on the given branch. License events are stored only
// when a manifest changes, so the query selects each manifest's most recent
// event at or before the target commit.
func (db *DB) GetManifestLicensesAtRef(ref string, branchID int64) ([]ManifestLicense, error) {
	rows, err := db.Query(`
		WITH target_position AS (
			SELECT bc.position
			FROM branch_commits bc
			JOIN commits c ON c.id = bc.commit_id
			WHERE c.sha = ? AND bc.branch_id = ?
		), ranked AS (
			SELECT c.sha, m.path, m.ecosystem, m.kind, ml.licenses, ml.license_file, ml.removed,
				ROW_NUMBER() OVER (
					PARTITION BY m.path
					ORDER BY bc.position DESC
				) AS row_num
			FROM manifest_licenses ml
			JOIN commits c ON c.id = ml.commit_id
			JOIN manifests m ON m.id = ml.manifest_id
			JOIN branch_commits bc ON bc.commit_id = ml.commit_id
			CROSS JOIN target_position tp
			WHERE bc.branch_id = ? AND bc.position <= tp.position
		)
		SELECT sha, path, ecosystem, kind, licenses, license_file
		FROM ranked
		WHERE row_num = 1 AND removed = 0
		ORDER BY path
	`, ref, branchID, branchID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var result []ManifestLicense
	for rows.Next() {
		var license ManifestLicense
		var ecosystem, kind sql.NullString
		var licensesJSON string
		if err := rows.Scan(
			&license.CommitSHA,
			&license.ManifestPath,
			&ecosystem,
			&kind,
			&licensesJSON,
			&license.LicenseFile,
		); err != nil {
			return nil, err
		}
		if ecosystem.Valid {
			license.Ecosystem = ecosystem.String
		}
		if kind.Valid {
			license.Kind = kind.String
		}
		if err := json.Unmarshal([]byte(licensesJSON), &license.Licenses); err != nil {
			return nil, fmt.Errorf("decoding licenses for %s: %w", license.ManifestPath, err)
		}
		if license.Licenses == nil {
			license.Licenses = []string{}
		}
		result = append(result, license)
	}
	return result, rows.Err()
}

// GetDependenciesAtCommit returns only the snapshot stored for this commit.
func (db *DB) GetDependenciesAtCommit(sha string) ([]Dependency, error) {
	var commitID int64
	err := db.QueryRow(`SELECT id FROM commits WHERE sha = ?`, sha).Scan(&commitID)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return db.getDependenciesForCommitID(commitID)
}

func (db *DB) GetDependenciesAtRef(ref string, branchID int64) ([]Dependency, error) {
	// Find the commit ID for this ref on this branch
	var commitID int64
	err := db.QueryRow(`
		SELECT c.id
		FROM commits c
		JOIN branch_commits bc ON bc.commit_id = c.id
		WHERE c.sha = ? AND bc.branch_id = ?
	`, ref, branchID).Scan(&commitID)
	if err == sql.ErrNoRows {
		// Ref not found, try to find closest snapshot
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	// Get the snapshot for this commit, or the most recent one before it
	var snapshotCommitID int64
	err = db.QueryRow(`
		SELECT ds.commit_id
		FROM dependency_snapshots ds
		JOIN branch_commits bc ON bc.commit_id = ds.commit_id
		JOIN branch_commits target_bc ON target_bc.commit_id = ?
		WHERE bc.branch_id = ? AND bc.position <= target_bc.position
		GROUP BY ds.commit_id
		ORDER BY bc.position DESC
		LIMIT 1
	`, commitID, branchID).Scan(&snapshotCommitID)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return db.getDependenciesForCommitID(snapshotCommitID)
}

// LatestSnapshotSHA returns the commit of the most recent snapshot on the
// branch, or an empty string if the branch has none.
func (db *DB) LatestSnapshotSHA(branchID int64) (string, error) {
	var sha string
	err := db.QueryRow(`
		SELECT c.sha
		FROM dependency_snapshots ds
		JOIN branch_commits bc ON bc.commit_id = ds.commit_id
		JOIN commits c ON c.id = ds.commit_id
		WHERE bc.branch_id = ?
		ORDER BY bc.position DESC
		LIMIT 1
	`, branchID).Scan(&sha)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return sha, err
}

// BranchHasCommit reports whether the commit is indexed on the branch.
func (db *DB) BranchHasCommit(branchID int64, sha string) (bool, error) {
	var exists bool
	err := db.QueryRow(`
		SELECT EXISTS (
			SELECT 1
			FROM branch_commits bc
			JOIN commits c ON c.id = bc.commit_id
			WHERE bc.branch_id = ? AND c.sha = ?
		)
	`, branchID, sha).Scan(&exists)
	return exists, err
}

func (db *DB) GetLatestDependencies(branchID int64) ([]Dependency, error) {
	sha, err := db.LatestSnapshotSHA(branchID)
	if err != nil || sha == "" {
		return nil, err
	}
	return db.GetDependenciesAtCommit(sha)
}

func (db *DB) getDependenciesForCommitID(commitID int64) ([]Dependency, error) {
	rows, err := db.Query(`
		SELECT ds.name, ds.ecosystem, ds.purl, ds.requirement, ds.dependency_type, ds.integrity, ds.source, ds.direct, m.path, m.kind, m.ecosystem
		FROM dependency_snapshots ds
		JOIN manifests m ON m.id = ds.manifest_id
		WHERE ds.commit_id = ? AND ds.name != '_EMPTY_MARKER_'
		ORDER BY m.path, ds.name
	`, commitID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var deps []Dependency
	for rows.Next() {
		var d Dependency
		var ecosystem, purl, requirement, depType, integrity, kind, manifestEcosystem sql.NullString

		if err := rows.Scan(&d.Name, &ecosystem, &purl, &requirement, &depType, &integrity, &d.Source, &d.Direct, &d.ManifestPath, &kind, &manifestEcosystem); err != nil {
			return nil, err
		}
		d.ManifestEcosystem = manifestEcosystem.String

		if ecosystem.Valid {
			d.Ecosystem = ecosystem.String
		}
		if purl.Valid {
			d.PURL = purl.String
		}
		if requirement.Valid {
			d.Requirement = requirement.String
		}
		if depType.Valid {
			d.DependencyType = depType.String
		}
		if integrity.Valid {
			d.Integrity = integrity.String
		}
		if kind.Valid {
			d.ManifestKind = kind.String
		}

		deps = append(deps, d)
	}

	return deps, rows.Err()
}

type Change struct {
	Name                   string           `json:"name"`
	Ecosystem              string           `json:"ecosystem"`
	PURL                   string           `json:"purl"`
	Source                 depsource.Source `json:"source,omitzero"`
	ChangeType             string           `json:"change_type"`
	Requirement            string           `json:"requirement"`
	PreviousRequirement    string           `json:"previous_requirement,omitempty"`
	PreviousSource         depsource.Source `json:"previous_source,omitzero"`
	DependencyType         string           `json:"dependency_type"`
	PreviousDependencyType string           `json:"previous_dependency_type,omitempty"`
	ManifestPath           string           `json:"manifest_path"`
	ManifestEcosystem      string           `json:"-"`
}

type CommitWithChanges struct {
	SHA         string   `json:"sha"`
	Message     string   `json:"message"`
	AuthorName  string   `json:"author_name"`
	AuthorEmail string   `json:"author_email"`
	CommittedAt string   `json:"committed_at"`
	Changes     []Change `json:"changes"`
}

type LogOptions struct {
	EcosystemFilterOptions
	BranchID    int64
	Ecosystem   string
	Author      string
	Since       string
	Until       string
	Limit       int
	ExcludeBots bool
}

func appendExcludeBotsFilter(query string, args []any) (string, []any) {
	query += " AND NOT ("
	for i, needle := range knownBotAuthorNeedles {
		if i > 0 {
			query += " OR "
		}
		query += "LOWER(COALESCE(c.author_name, '')) LIKE ? OR LOWER(COALESCE(c.author_email, '')) LIKE ?"
		pattern := "%" + strings.ToLower(needle) + "%"
		args = append(args, pattern, pattern)
	}
	query += ")"
	return query, args
}

func (db *DB) GetCommitsWithChanges(opts LogOptions) ([]CommitWithChanges, error) {
	query := `
		SELECT DISTINCT c.sha, c.message, c.author_name, c.author_email, c.committed_at
		FROM commits c
		JOIN branch_commits bc ON bc.commit_id = c.id
		JOIN dependency_changes dc ON dc.commit_id = c.id
		JOIN manifests m ON m.id = dc.manifest_id
		WHERE bc.branch_id = ?
	`
	args := []any{opts.BranchID}

	if opts.Ecosystem != "" {
		query += filterEcosystem
		args = append(args, opts.Ecosystem)
	}
	query, args = appendEcosystemConfigFilter(query, args, "m.ecosystem", opts.EcosystemFilterOptions)
	if opts.Author != "" {
		query += " AND (c.author_name LIKE ? OR c.author_email LIKE ?)"
		pattern := "%" + opts.Author + "%"
		args = append(args, pattern, pattern)
	}
	if opts.ExcludeBots {
		query, args = appendExcludeBotsFilter(query, args)
	}
	if opts.Since != "" {
		query += filterCommittedAfter
		args = append(args, opts.Since)
	}
	if opts.Until != "" {
		query += filterCommittedBefore
		args = append(args, opts.Until)
	}

	query += " ORDER BY bc.position DESC"

	if opts.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, opts.Limit)
	}

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var commits []CommitWithChanges
	for rows.Next() {
		var c CommitWithChanges
		var message, authorName, authorEmail sql.NullString

		if err := rows.Scan(&c.SHA, &message, &authorName, &authorEmail, &c.CommittedAt); err != nil {
			return nil, err
		}

		if message.Valid {
			c.Message = message.String
		}
		if authorName.Valid {
			c.AuthorName = authorName.String
		}
		if authorEmail.Valid {
			c.AuthorEmail = authorEmail.String
		}

		commits = append(commits, c)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Eager load all changes in one query
	shas := make([]string, len(commits))
	for i, c := range commits {
		shas[i] = c.SHA
	}

	allChanges, err := db.GetChangesForCommits(shas)
	if err != nil {
		return nil, err
	}

	// Assign changes to commits, applying all ecosystem filters.
	for i := range commits {
		changes := allChanges[commits[i].SHA]

		if opts.Ecosystem != "" || len(opts.AllowedEcosystems) > 0 || len(opts.IgnoredEcosystems) > 0 {
			var filtered []Change
			for _, ch := range changes {
				if (opts.Ecosystem == "" || ch.Ecosystem == opts.Ecosystem) && ecosystemAllowed(ch.ManifestEcosystem, opts.EcosystemFilterOptions) {
					filtered = append(filtered, ch)
				}
			}
			changes = filtered
		}

		commits[i].Changes = changes
	}

	return commits, nil
}

type HistoryEntry struct {
	SHA                 string           `json:"sha"`
	Message             string           `json:"message"`
	AuthorName          string           `json:"author_name"`
	AuthorEmail         string           `json:"author_email"`
	CommittedAt         string           `json:"committed_at"`
	Name                string           `json:"name"`
	Ecosystem           string           `json:"ecosystem"`
	ChangeType          string           `json:"change_type"`
	Requirement         string           `json:"requirement"`
	PreviousRequirement string           `json:"previous_requirement,omitempty"`
	Source              depsource.Source `json:"source,omitzero"`
	PreviousSource      depsource.Source `json:"previous_source,omitzero"`
	ManifestPath        string           `json:"manifest_path"`
	ManifestKind        string           `json:"manifest_kind"`
}

type HistoryOptions struct {
	EcosystemFilterOptions
	BranchID    int64
	PackageName string
	Ecosystem   string
	Author      string
	Since       string
	Until       string
	ExcludeBots bool
}

type BlameEntry struct {
	Name         string `json:"name"`
	Ecosystem    string `json:"ecosystem"`
	Requirement  string `json:"requirement"`
	ManifestPath string `json:"manifest_path"`
	SHA          string `json:"sha"`
	AuthorName   string `json:"author_name"`
	AuthorEmail  string `json:"author_email"`
	CommittedAt  string `json:"committed_at"`
}

type BlameOptions struct {
	EcosystemFilterOptions
	BranchID    int64
	Ecosystem   string
	ExcludeBots bool
}

type WhyResult struct {
	Name         string `json:"name"`
	Ecosystem    string `json:"ecosystem"`
	ManifestPath string `json:"manifest_path"`
	SHA          string `json:"sha"`
	Message      string `json:"message"`
	AuthorName   string `json:"author_name"`
	AuthorEmail  string `json:"author_email"`
	CommittedAt  string `json:"committed_at"`
}

type SearchResult struct {
	Name         string `json:"name"`
	Ecosystem    string `json:"ecosystem"`
	Requirement  string `json:"requirement"`
	FirstSeen    string `json:"first_seen"`
	LastChanged  string `json:"last_changed"`
	AddedIn      string `json:"added_in"`
	ManifestKind string `json:"manifest_kind"`
}

type Stats struct {
	Branch             string         `json:"branch"`
	CommitsAnalyzed    int            `json:"commits_analyzed"`
	CommitsWithChanges int            `json:"commits_with_changes"`
	CurrentDeps        int            `json:"current_deps"`
	DepsByEcosystem    map[string]int `json:"deps_by_ecosystem"`
	TotalChanges       int            `json:"total_changes"`
	ChangesByType      map[string]int `json:"changes_by_type"`
	TopChanged         []NameCount    `json:"top_changed"`
	TopAuthors         []NameCount    `json:"top_authors"`
}

type NameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type AuthorStats struct {
	Name    string         `json:"name"`
	Email   string         `json:"email"`
	Commits int            `json:"commits"`
	Changes int            `json:"changes"`
	ByType  map[string]int `json:"by_type"`
}

type StatsOptions struct {
	EcosystemFilterOptions
	BranchID    int64
	Ecosystem   string
	Since       string
	Until       string
	Limit       int
	ExcludeBots bool
}

type StaleEntry struct {
	Name         string `json:"name"`
	Ecosystem    string `json:"ecosystem"`
	Requirement  string `json:"requirement"`
	ManifestPath string `json:"manifest_path"`
	LastChanged  string `json:"last_changed"`
	DaysSince    int    `json:"days_since"`
}

type StaleOptions struct {
	EcosystemFilterOptions
	BranchID  int64
	Ecosystem string
	Days      int
}

type EcosystemCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type DatabaseInfo struct {
	Path            string           `json:"path"`
	SizeBytes       int64            `json:"size_bytes"`
	SchemaVersion   int              `json:"schema_version"`
	BranchName      string           `json:"branch_name"`
	LastAnalyzedSHA string           `json:"last_analyzed_sha"`
	RowCounts       map[string]int   `json:"row_counts"`
	Ecosystems      []EcosystemCount `json:"ecosystems"`
}

func (db *DB) GetDatabaseInfo(opts EcosystemFilterOptions) (*DatabaseInfo, error) {
	info := &DatabaseInfo{
		Path:      db.path,
		RowCounts: make(map[string]int),
	}

	// Schema version
	version, err := db.SchemaVersion()
	if err != nil {
		return nil, err
	}
	info.SchemaVersion = version

	// Get branch info
	branchInfo, err := db.GetDefaultBranch()
	if err == nil {
		info.BranchName = branchInfo.Name
		info.LastAnalyzedSHA = branchInfo.LastAnalyzedSHA
	}

	// Row counts for main tables.
	tables := []string{
		"branches",
		"commits",
		"branch_commits",
		"manifests",
		"manifest_licenses",
		"dependency_changes",
		"dependency_snapshots",
		"packages",
		"versions",
		"vulnerabilities",
		"vulnerability_packages",
		"notes",
	}
	for _, table := range tables {
		var count int
		err := db.QueryRow(fmt.Sprintf("SELECT COUNT(*) FROM %s", table)).Scan(&count)
		if err != nil {
			continue
		}
		info.RowCounts[table] = count
	}

	// Ecosystems with counts from snapshots (current state)
	query := `
		SELECT ds.ecosystem, COUNT(*) FROM dependency_snapshots ds
		JOIN manifests m ON m.id = ds.manifest_id
		WHERE ds.ecosystem IS NOT NULL AND ds.ecosystem != ''
	`
	query, args := appendEcosystemConfigFilter(query, nil, "m.ecosystem", opts)
	rows, err := db.Query(query+" GROUP BY ds.ecosystem ORDER BY ds.ecosystem", args...)
	if err == nil {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var eco string
			var count int
			if rows.Scan(&eco, &count) == nil && eco != "" {
				info.Ecosystems = append(info.Ecosystems, EcosystemCount{Name: eco, Count: count})
			}
		}
	}

	return info, nil
}

func (db *DB) GetStaleDependencies(opts StaleOptions) ([]StaleEntry, error) {
	query := `
		WITH current_deps AS (
			SELECT DISTINCT ds.name, ds.ecosystem, ds.requirement, m.path, m.kind, m.ecosystem AS manifest_ecosystem
			FROM dependency_snapshots ds
			JOIN manifests m ON m.id = ds.manifest_id
			JOIN branch_commits bc ON bc.commit_id = ds.commit_id
			WHERE bc.branch_id = ?
			AND bc.position = (SELECT MAX(position) FROM branch_commits WHERE branch_id = ?)
			AND (m.kind = 'lockfile' OR (m.kind = 'manifest' AND m.ecosystem = 'golang'))
		),
		last_changed AS (
			SELECT dc.name, m.path, MAX(c.committed_at) as last_changed
			FROM dependency_changes dc
			JOIN commits c ON c.id = dc.commit_id
			JOIN branch_commits bc ON bc.commit_id = c.id
			JOIN manifests m ON m.id = dc.manifest_id
			WHERE bc.branch_id = ?
			GROUP BY dc.name, m.path
		)
		SELECT cd.name, cd.ecosystem, cd.requirement, cd.path,
		       COALESCE(lc.last_changed, '') as last_changed,
		       CAST(julianday('now') - julianday(substr(COALESCE(lc.last_changed, '2000-01-01'), 1, 19)) AS INTEGER) as days_since
		FROM current_deps cd
		LEFT JOIN last_changed lc ON lc.name = cd.name AND lc.path = cd.path
	`
	args := []any{opts.BranchID, opts.BranchID, opts.BranchID}

	if opts.Ecosystem != "" {
		query += " WHERE cd.ecosystem = ?"
		args = append(args, opts.Ecosystem)
	}
	whereStarted := opts.Ecosystem != ""
	if len(opts.AllowedEcosystems) > 0 || len(opts.IgnoredEcosystems) > 0 {
		if !whereStarted {
			query += " WHERE 1=1"
		}
		query, args = appendEcosystemConfigFilter(query, args, "cd.manifest_ecosystem", opts.EcosystemFilterOptions)
		whereStarted = true
	}

	if opts.Days > 0 {
		if whereStarted {
			query += " AND"
		} else {
			query += " WHERE"
		}
		query += " CAST(julianday('now') - julianday(substr(COALESCE(lc.last_changed, '2000-01-01'), 1, 19)) AS INTEGER) >= ?"
		args = append(args, opts.Days)
	}

	query += " ORDER BY days_since DESC, cd.name"

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var entries []StaleEntry
	for rows.Next() {
		var e StaleEntry
		var eco, req, lastChanged sql.NullString
		var daysSince sql.NullInt64

		if err := rows.Scan(&e.Name, &eco, &req, &e.ManifestPath, &lastChanged, &daysSince); err != nil {
			return nil, err
		}

		if eco.Valid {
			e.Ecosystem = eco.String
		}
		if req.Valid {
			e.Requirement = req.String
		}
		if lastChanged.Valid {
			e.LastChanged = lastChanged.String
		}
		if daysSince.Valid {
			e.DaysSince = int(daysSince.Int64)
		}

		entries = append(entries, e)
	}

	return entries, rows.Err()
}

func (db *DB) GetStats(opts StatsOptions) (*Stats, error) {
	stats := &Stats{
		DepsByEcosystem: make(map[string]int),
		ChangesByType:   make(map[string]int),
	}

	// Get branch name and latest commit_id in one query
	var branchName sql.NullString
	var latestCommitID sql.NullInt64
	err := db.QueryRow(`
		SELECT b.name, bc.commit_id
		FROM branches b
		LEFT JOIN branch_commits bc ON bc.branch_id = b.id
		WHERE b.id = ?
		ORDER BY bc.position DESC
		LIMIT 1
	`, opts.BranchID).Scan(&branchName, &latestCommitID)
	if err != nil {
		return nil, err
	}
	if branchName.Valid {
		stats.Branch = branchName.String
	}

	// Commits analyzed
	err = db.QueryRow(`
		SELECT COUNT(*) FROM branch_commits WHERE branch_id = ?
	`, opts.BranchID).Scan(&stats.CommitsAnalyzed)
	if err != nil {
		return nil, err
	}

	// Commits with changes
	query := `
		SELECT COUNT(DISTINCT c.id)
		FROM commits c
		JOIN branch_commits bc ON bc.commit_id = c.id
		JOIN dependency_changes dc ON dc.commit_id = c.id
		JOIN manifests m ON m.id = dc.manifest_id
		WHERE bc.branch_id = ?
	`
	args := []any{opts.BranchID}
	if opts.Ecosystem != "" {
		query += filterEcosystem
		args = append(args, opts.Ecosystem)
	}
	query, args = appendEcosystemConfigFilter(query, args, "m.ecosystem", opts.EcosystemFilterOptions)
	if opts.ExcludeBots {
		query, args = appendExcludeBotsFilter(query, args)
	}
	if opts.Since != "" {
		query += filterCommittedAfter
		args = append(args, opts.Since)
	}
	if opts.Until != "" {
		query += filterCommittedBefore
		args = append(args, opts.Until)
	}
	err = db.QueryRow(query, args...).Scan(&stats.CommitsWithChanges)
	if err != nil {
		return nil, err
	}

	// Current deps count and by ecosystem - find the latest snapshot commit
	// (which may differ from the latest commit if recent commits had no dep changes)
	var snapshotCommitID sql.NullInt64
	if latestCommitID.Valid {
		_ = db.QueryRow(`
			SELECT ds.commit_id
			FROM dependency_snapshots ds
			JOIN branch_commits bc ON bc.commit_id = ds.commit_id
			WHERE bc.branch_id = ?
			ORDER BY bc.position DESC
			LIMIT 1
		`, opts.BranchID).Scan(&snapshotCommitID)
	}
	if snapshotCommitID.Valid {
		query = "SELECT COUNT(*) FROM dependency_snapshots ds JOIN manifests m ON m.id = ds.manifest_id WHERE ds.commit_id = ?"
		args = []any{snapshotCommitID.Int64}
		query, args = appendEcosystemConfigFilter(query, args, "m.ecosystem", opts.EcosystemFilterOptions)
		err = db.QueryRow(query, args...).Scan(&stats.CurrentDeps)
		if err != nil {
			return nil, err
		}

		// Deps by ecosystem
		query = "SELECT ds.ecosystem, COUNT(*) FROM dependency_snapshots ds JOIN manifests m ON m.id = ds.manifest_id WHERE ds.commit_id = ?"
		args = []any{snapshotCommitID.Int64}
		query, args = appendEcosystemConfigFilter(query, args, "m.ecosystem", opts.EcosystemFilterOptions)
		query += " GROUP BY ds.ecosystem"
		rows, err := db.Query(query, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var eco sql.NullString
			var count int
			if err := rows.Scan(&eco, &count); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if eco.Valid && eco.String != "" {
				stats.DepsByEcosystem[eco.String] = count
			}
		}
		_ = rows.Close()
	}

	// Total changes and changes by type
	query = `
		SELECT dc.change_type, COUNT(*)
		FROM dependency_changes dc
		JOIN commits c ON c.id = dc.commit_id
		JOIN branch_commits bc ON bc.commit_id = c.id
		JOIN manifests m ON m.id = dc.manifest_id
		WHERE bc.branch_id = ?
	`
	args = []any{opts.BranchID}
	if opts.Ecosystem != "" {
		query += filterEcosystem
		args = append(args, opts.Ecosystem)
	}
	query, args = appendEcosystemConfigFilter(query, args, "m.ecosystem", opts.EcosystemFilterOptions)
	if opts.ExcludeBots {
		query, args = appendExcludeBotsFilter(query, args)
	}
	if opts.Since != "" {
		query += filterCommittedAfter
		args = append(args, opts.Since)
	}
	if opts.Until != "" {
		query += filterCommittedBefore
		args = append(args, opts.Until)
	}
	query += " GROUP BY dc.change_type"

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var changeType string
		var count int
		if err := rows.Scan(&changeType, &count); err != nil {
			_ = rows.Close()
			return nil, err
		}
		stats.ChangesByType[changeType] = count
		stats.TotalChanges += count
	}
	_ = rows.Close()

	// Top changed dependencies
	limit := opts.Limit
	if limit == 0 {
		limit = 10
	}

	query = `
		SELECT dc.name, COUNT(*) as cnt
		FROM dependency_changes dc
		JOIN commits c ON c.id = dc.commit_id
		JOIN branch_commits bc ON bc.commit_id = c.id
		JOIN manifests m ON m.id = dc.manifest_id
		WHERE bc.branch_id = ?
	`
	args = []any{opts.BranchID}
	if opts.Ecosystem != "" {
		query += filterEcosystem
		args = append(args, opts.Ecosystem)
	}
	query, args = appendEcosystemConfigFilter(query, args, "m.ecosystem", opts.EcosystemFilterOptions)
	if opts.ExcludeBots {
		query, args = appendExcludeBotsFilter(query, args)
	}
	if opts.Since != "" {
		query += filterCommittedAfter
		args = append(args, opts.Since)
	}
	if opts.Until != "" {
		query += filterCommittedBefore
		args = append(args, opts.Until)
	}
	query += " GROUP BY dc.name ORDER BY cnt DESC LIMIT ?"
	args = append(args, limit)

	rows, err = db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var nc NameCount
		if err := rows.Scan(&nc.Name, &nc.Count); err != nil {
			_ = rows.Close()
			return nil, err
		}
		stats.TopChanged = append(stats.TopChanged, nc)
	}
	_ = rows.Close()

	// Top authors
	query = `
		SELECT c.author_name, COUNT(DISTINCT dc.id) as cnt
		FROM dependency_changes dc
		JOIN commits c ON c.id = dc.commit_id
		JOIN branch_commits bc ON bc.commit_id = c.id
		JOIN manifests m ON m.id = dc.manifest_id
		WHERE bc.branch_id = ?
	`
	args = []any{opts.BranchID}
	if opts.Ecosystem != "" {
		query += filterEcosystem
		args = append(args, opts.Ecosystem)
	}
	query, args = appendEcosystemConfigFilter(query, args, "m.ecosystem", opts.EcosystemFilterOptions)
	if opts.ExcludeBots {
		query, args = appendExcludeBotsFilter(query, args)
	}
	if opts.Since != "" {
		query += filterCommittedAfter
		args = append(args, opts.Since)
	}
	if opts.Until != "" {
		query += filterCommittedBefore
		args = append(args, opts.Until)
	}
	query += " GROUP BY c.author_name ORDER BY cnt DESC LIMIT ?"
	args = append(args, limit)

	rows, err = db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var nc NameCount
		var name sql.NullString
		if err := rows.Scan(&name, &nc.Count); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if name.Valid {
			nc.Name = name.String
		}
		stats.TopAuthors = append(stats.TopAuthors, nc)
	}
	_ = rows.Close()

	return stats, nil
}

func (db *DB) GetAuthorStats(opts StatsOptions) ([]AuthorStats, error) {
	query := `
		SELECT c.author_name, c.author_email,
		       COUNT(DISTINCT c.id) as commits,
		       COUNT(dc.id) as changes,
		       SUM(CASE WHEN dc.change_type = 'added' THEN 1 ELSE 0 END) as added,
		       SUM(CASE WHEN dc.change_type = 'modified' THEN 1 ELSE 0 END) as modified,
		       SUM(CASE WHEN dc.change_type = 'removed' THEN 1 ELSE 0 END) as removed
		FROM commits c
		JOIN branch_commits bc ON bc.commit_id = c.id
		JOIN dependency_changes dc ON dc.commit_id = c.id
		JOIN manifests m ON m.id = dc.manifest_id
	`
	args := []any{opts.BranchID}
	query += " WHERE bc.branch_id = ?"

	if opts.Ecosystem != "" {
		query += filterEcosystem
		args = append(args, opts.Ecosystem)
	}
	query, args = appendEcosystemConfigFilter(query, args, "m.ecosystem", opts.EcosystemFilterOptions)
	if opts.ExcludeBots {
		query, args = appendExcludeBotsFilter(query, args)
	}
	if opts.Since != "" {
		query += filterCommittedAfter
		args = append(args, opts.Since)
	}
	if opts.Until != "" {
		query += filterCommittedBefore
		args = append(args, opts.Until)
	}

	query += " GROUP BY c.author_name, c.author_email ORDER BY changes DESC"
	if opts.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, opts.Limit)
	}

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var results []AuthorStats
	for rows.Next() {
		var as AuthorStats
		var name, email sql.NullString
		var added, modified, removed int
		if err := rows.Scan(&name, &email, &as.Commits, &as.Changes, &added, &modified, &removed); err != nil {
			return nil, err
		}
		if name.Valid {
			as.Name = name.String
		}
		if email.Valid {
			as.Email = email.String
		}
		as.ByType = map[string]int{
			changeAdded:    added,
			changeModified: modified,
			changeRemoved:  removed,
		}
		results = append(results, as)
	}

	return results, rows.Err()
}

func (db *DB) SearchDependencies(branchID int64, pattern, ecosystem string, directOnly bool, opts EcosystemFilterOptions) ([]SearchResult, error) {
	// Get current dependencies matching pattern, with first seen and last changed dates
	query := `
		WITH current_deps AS (
			SELECT DISTINCT ds.name, ds.ecosystem, ds.requirement, m.kind
			FROM dependency_snapshots ds
			JOIN manifests m ON m.id = ds.manifest_id
			JOIN branch_commits bc ON bc.commit_id = ds.commit_id
			WHERE bc.branch_id = ?
			AND bc.position = (
				SELECT MAX(bc2.position)
				FROM branch_commits bc2
				JOIN dependency_snapshots ds2 ON ds2.commit_id = bc2.commit_id
				WHERE bc2.branch_id = ?
			)
			AND ds.name LIKE ?
	`
	args := []any{branchID, branchID, "%" + pattern + "%"}

	if ecosystem != "" {
		query += " AND ds.ecosystem = ?"
		args = append(args, ecosystem)
	}

	if directOnly {
		query += " AND m.kind = 'manifest'"
	}
	query, args = appendEcosystemConfigFilter(query, args, "m.ecosystem", opts)

	query += `
		),
		-- Note: c.sha alongside MIN(c.committed_at) relies on SQLite's bare-column-in-aggregate guarantee
		first_added AS (
			SELECT dc.name, dc.ecosystem, MIN(c.committed_at) as first_seen, c.sha as added_in
			FROM dependency_changes dc
			JOIN commits c ON c.id = dc.commit_id
			JOIN branch_commits bc ON bc.commit_id = c.id
			LEFT JOIN manifests m ON m.id = dc.manifest_id
			WHERE bc.branch_id = ? AND dc.change_type = 'added'`
	args = append(args, branchID)
	query, args = appendEcosystemConfigFilter(query, args, "m.ecosystem", opts)
	query += `
			GROUP BY dc.name, dc.ecosystem
		),
		last_changed AS (
			SELECT dc.name, dc.ecosystem, MAX(c.committed_at) as last_changed
			FROM dependency_changes dc
			JOIN commits c ON c.id = dc.commit_id
			JOIN branch_commits bc ON bc.commit_id = c.id
			LEFT JOIN manifests m ON m.id = dc.manifest_id
			WHERE bc.branch_id = ?`
	args = append(args, branchID)
	query, args = appendEcosystemConfigFilter(query, args, "m.ecosystem", opts)
	query += `
			GROUP BY dc.name, dc.ecosystem
		)
		SELECT cd.name, cd.ecosystem, cd.requirement, cd.kind,
		       COALESCE(fa.first_seen, ''), COALESCE(lc.last_changed, ''), COALESCE(fa.added_in, '')
		FROM current_deps cd
		LEFT JOIN first_added fa ON fa.name = cd.name AND fa.ecosystem = cd.ecosystem
		LEFT JOIN last_changed lc ON lc.name = cd.name AND lc.ecosystem = cd.ecosystem
		ORDER BY cd.name
	`

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var results []SearchResult
	for rows.Next() {
		var r SearchResult
		var eco, req, kind sql.NullString

		if err := rows.Scan(&r.Name, &eco, &req, &kind, &r.FirstSeen, &r.LastChanged, &r.AddedIn); err != nil {
			return nil, err
		}

		if eco.Valid {
			r.Ecosystem = eco.String
		}
		if req.Valid {
			r.Requirement = req.String
		}
		if kind.Valid {
			r.ManifestKind = kind.String
		}

		results = append(results, r)
	}

	return results, rows.Err()
}

type WhyOptions struct {
	EcosystemFilterOptions
	BranchID    int64
	PackageName string
	Ecosystem   string
}

func (db *DB) GetWhy(opts WhyOptions) (*WhyResult, error) {
	query := `
		SELECT dc.name, dc.ecosystem, m.path, c.sha, c.message, c.author_name, c.author_email, c.committed_at
		FROM dependency_changes dc
		JOIN commits c ON c.id = dc.commit_id
		JOIN branch_commits bc ON bc.commit_id = c.id
		JOIN manifests m ON m.id = dc.manifest_id
		WHERE bc.branch_id = ? AND dc.change_type = 'added' AND dc.name = ?
	`
	args := []any{opts.BranchID, opts.PackageName}

	if opts.Ecosystem != "" {
		query += filterEcosystem
		args = append(args, opts.Ecosystem)
	}
	query, args = appendEcosystemConfigFilter(query, args, "m.ecosystem", opts.EcosystemFilterOptions)

	query += " ORDER BY bc.position ASC LIMIT 1"

	var r WhyResult
	var eco, message, authorName, authorEmail sql.NullString

	err := db.QueryRow(query, args...).Scan(
		&r.Name, &eco, &r.ManifestPath, &r.SHA,
		&message, &authorName, &authorEmail, &r.CommittedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	if eco.Valid {
		r.Ecosystem = eco.String
	}
	if message.Valid {
		r.Message = message.String
	}
	if authorName.Valid {
		r.AuthorName = authorName.String
	}
	if authorEmail.Valid {
		r.AuthorEmail = authorEmail.String
	}

	return &r, nil
}

func (db *DB) GetBlame(opts BlameOptions) ([]BlameEntry, error) {
	// For each current dependency, find the commit that added it
	// Uses correlated subquery instead of JOIN for branch_commits lookup
	// to force SQLite to use the (branch_id, position) index properly
	query := `
		WITH current_deps AS (
			SELECT DISTINCT ds.name, ds.ecosystem, ds.requirement, m.path as manifest_path, m.ecosystem AS manifest_ecosystem
			FROM dependency_snapshots ds
			JOIN manifests m ON m.id = ds.manifest_id
			JOIN branch_commits bc ON bc.commit_id = ds.commit_id
			WHERE bc.branch_id = ?
			AND bc.position = (
				SELECT MAX(bc2.position)
				FROM branch_commits bc2
				JOIN dependency_snapshots ds2 ON ds2.commit_id = bc2.commit_id
				WHERE bc2.branch_id = ?
			)
		),
		first_added AS (
			SELECT dc.name, m.path as manifest_path, MIN(bc.position) as first_pos
			FROM dependency_changes dc
			JOIN commits c ON c.id = dc.commit_id
			JOIN branch_commits bc ON bc.commit_id = c.id
			JOIN manifests m ON m.id = dc.manifest_id
			WHERE bc.branch_id = ? AND dc.change_type = 'added'
			GROUP BY dc.name, m.path
		)
		SELECT cd.name, cd.ecosystem, cd.requirement, cd.manifest_path,
		       c.sha, c.author_name, c.author_email, c.committed_at
		FROM current_deps cd
		JOIN first_added fa ON fa.name = cd.name AND fa.manifest_path = cd.manifest_path
		JOIN commits c ON c.id = (
			SELECT bc.commit_id FROM branch_commits bc
			WHERE bc.branch_id = ? AND bc.position = fa.first_pos
		)
	`
	args := []any{opts.BranchID, opts.BranchID, opts.BranchID, opts.BranchID}

	query += " WHERE 1=1"
	if opts.Ecosystem != "" {
		query += " AND cd.ecosystem = ?"
		args = append(args, opts.Ecosystem)
	}
	query, args = appendEcosystemConfigFilter(query, args, "cd.manifest_ecosystem", opts.EcosystemFilterOptions)
	if opts.ExcludeBots {
		query, args = appendExcludeBotsFilter(query, args)
	}

	query += " ORDER BY cd.manifest_path, cd.name"

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var entries []BlameEntry
	for rows.Next() {
		var e BlameEntry
		var ecosystem, requirement, authorName, authorEmail sql.NullString

		if err := rows.Scan(&e.Name, &ecosystem, &requirement, &e.ManifestPath,
			&e.SHA, &authorName, &authorEmail, &e.CommittedAt); err != nil {
			return nil, err
		}

		if ecosystem.Valid {
			e.Ecosystem = ecosystem.String
		}
		if requirement.Valid {
			e.Requirement = requirement.String
		}
		if authorName.Valid {
			e.AuthorName = authorName.String
		}
		if authorEmail.Valid {
			e.AuthorEmail = authorEmail.String
		}

		entries = append(entries, e)
	}

	return entries, rows.Err()
}

func (db *DB) GetPackageHistory(opts HistoryOptions) ([]HistoryEntry, error) {
	query := `
		SELECT c.sha, c.message, c.author_name, c.author_email, c.committed_at,
		       dc.name, dc.ecosystem, dc.change_type, dc.requirement, dc.previous_requirement, dc.source, dc.previous_source, m.path, m.kind
		FROM dependency_changes dc
		JOIN commits c ON c.id = dc.commit_id
		JOIN branch_commits bc ON bc.commit_id = c.id
		JOIN manifests m ON m.id = dc.manifest_id
		WHERE bc.branch_id = ?
	`
	args := []any{opts.BranchID}

	if opts.PackageName != "" {
		query += " AND dc.name = ?"
		args = append(args, opts.PackageName)
	}
	if opts.Ecosystem != "" {
		query += filterEcosystem
		args = append(args, opts.Ecosystem)
	}
	query, args = appendEcosystemConfigFilter(query, args, "m.ecosystem", opts.EcosystemFilterOptions)
	if opts.Author != "" {
		query += " AND (c.author_name LIKE ? OR c.author_email LIKE ?)"
		pattern := "%" + opts.Author + "%"
		args = append(args, pattern, pattern)
	}
	if opts.ExcludeBots {
		query, args = appendExcludeBotsFilter(query, args)
	}
	if opts.Since != "" {
		query += filterCommittedAfter
		args = append(args, opts.Since)
	}
	if opts.Until != "" {
		query += filterCommittedBefore
		args = append(args, opts.Until)
	}

	query += " ORDER BY bc.position ASC, dc.name"

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var entries []HistoryEntry
	for rows.Next() {
		var e HistoryEntry
		var message, authorName, authorEmail, ecosystem, requirement, prevReq, manifestKind sql.NullString

		if err := rows.Scan(&e.SHA, &message, &authorName, &authorEmail, &e.CommittedAt,
			&e.Name, &ecosystem, &e.ChangeType, &requirement, &prevReq, &e.Source, &e.PreviousSource, &e.ManifestPath, &manifestKind); err != nil {
			return nil, err
		}

		if message.Valid {
			e.Message = message.String
		}
		if authorName.Valid {
			e.AuthorName = authorName.String
		}
		if authorEmail.Valid {
			e.AuthorEmail = authorEmail.String
		}
		if ecosystem.Valid {
			e.Ecosystem = ecosystem.String
		}
		if requirement.Valid {
			e.Requirement = requirement.String
		}
		if prevReq.Valid {
			e.PreviousRequirement = prevReq.String
		}
		if manifestKind.Valid {
			e.ManifestKind = manifestKind.String
		}

		entries = append(entries, e)
	}

	return entries, rows.Err()
}

func (db *DB) GetChangesForCommit(sha string) ([]Change, error) {
	rows, err := db.Query(`
		SELECT dc.name, dc.ecosystem, dc.purl, dc.change_type, dc.requirement, dc.previous_requirement, dc.source, dc.previous_source, dc.dependency_type, dc.previous_dependency_type, m.path, m.ecosystem
		FROM dependency_changes dc
		JOIN commits c ON c.id = dc.commit_id
		JOIN manifests m ON m.id = dc.manifest_id
		WHERE c.sha = ?
		ORDER BY m.path, dc.name
	`, sha)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var changes []Change
	for rows.Next() {
		var c Change
		var ecosystem, purl, requirement, prevReq, depType, prevDepType, manifestEcosystem sql.NullString

		if err := rows.Scan(&c.Name, &ecosystem, &purl, &c.ChangeType, &requirement, &prevReq, &c.Source, &c.PreviousSource, &depType, &prevDepType, &c.ManifestPath, &manifestEcosystem); err != nil {
			return nil, err
		}
		c.ManifestEcosystem = manifestEcosystem.String

		if ecosystem.Valid {
			c.Ecosystem = ecosystem.String
		}
		if purl.Valid {
			c.PURL = purl.String
		}
		if requirement.Valid {
			c.Requirement = requirement.String
		}
		if prevReq.Valid {
			c.PreviousRequirement = prevReq.String
		}
		if depType.Valid {
			c.DependencyType = depType.String
		}
		if prevDepType.Valid {
			c.PreviousDependencyType = prevDepType.String
		}

		changes = append(changes, c)
	}

	return changes, rows.Err()
}

// GetChangesForCommits fetches changes for multiple commits in one query (eager loading).
func (db *DB) GetChangesForCommits(shas []string) (map[string][]Change, error) {
	if len(shas) == 0 {
		return make(map[string][]Change), nil
	}

	placeholders := make([]string, len(shas))
	args := make([]any, len(shas))
	for i, sha := range shas {
		placeholders[i] = "?"
		args[i] = sha
	}

	query := fmt.Sprintf(`
		SELECT c.sha, dc.name, dc.ecosystem, dc.purl, dc.change_type, dc.requirement, dc.previous_requirement, dc.source, dc.previous_source, dc.dependency_type, dc.previous_dependency_type, m.path, m.ecosystem
		FROM dependency_changes dc
		JOIN commits c ON c.id = dc.commit_id
		JOIN manifests m ON m.id = dc.manifest_id
		WHERE c.sha IN (%s)
		ORDER BY c.sha, m.path, dc.name
	`, strings.Join(placeholders, ","))

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	result := make(map[string][]Change)
	for rows.Next() {
		var sha string
		var ch Change
		var ecosystem, purl, requirement, prevReq, depType, prevDepType, manifestEcosystem sql.NullString

		if err := rows.Scan(&sha, &ch.Name, &ecosystem, &purl, &ch.ChangeType, &requirement, &prevReq, &ch.Source, &ch.PreviousSource, &depType, &prevDepType, &ch.ManifestPath, &manifestEcosystem); err != nil {
			return nil, err
		}
		ch.ManifestEcosystem = manifestEcosystem.String

		if ecosystem.Valid {
			ch.Ecosystem = ecosystem.String
		}
		if purl.Valid {
			ch.PURL = purl.String
		}
		if requirement.Valid {
			ch.Requirement = requirement.String
		}
		if prevReq.Valid {
			ch.PreviousRequirement = prevReq.String
		}
		if depType.Valid {
			ch.DependencyType = depType.String
		}
		if prevDepType.Valid {
			ch.PreviousDependencyType = prevDepType.String
		}

		result[sha] = append(result[sha], ch)
	}

	return result, rows.Err()
}

// Vulnerability represents a stored vulnerability record.
type Vulnerability struct {
	ID          string   `json:"id"`
	Aliases     []string `json:"aliases,omitempty"`
	Severity    string   `json:"severity"`
	CVSSScore   float64  `json:"cvss_score"`
	CVSSVector  string   `json:"cvss_vector,omitempty"`
	References  []string `json:"references,omitempty"`
	Summary     string   `json:"summary"`
	Details     string   `json:"details,omitempty"`
	PublishedAt string   `json:"published_at"`
	WithdrawnAt string   `json:"withdrawn_at,omitempty"`
	ModifiedAt  string   `json:"modified_at"`
	FetchedAt   string   `json:"fetched_at"`
}

// VulnerabilityPackage represents a package affected by a vulnerability.
type VulnerabilityPackage struct {
	VulnerabilityID  string `json:"vulnerability_id"`
	Ecosystem        string `json:"ecosystem"`
	PackageName      string `json:"package_name"`
	AffectedVersions string `json:"affected_versions"` // vers range string
	FixedVersions    string `json:"fixed_versions"`    // comma-separated list
}

// GetVulnerabilitiesForPackage returns all vulnerabilities affecting a specific package.
func (db *DB) GetVulnerabilitiesForPackage(ecosystem, packageName string) ([]Vulnerability, error) {
	rows, err := db.Query(`
		SELECT v.id, v.aliases, v.severity, v.cvss_score, v.cvss_vector, v.refs,
		       v.summary, v.details, v.published_at, v.withdrawn_at, v.modified_at, v.fetched_at
		FROM vulnerabilities v
		JOIN vulnerability_packages vp ON vp.vulnerability_id = v.id
		WHERE vp.ecosystem = ? AND vp.package_name = ?
		ORDER BY v.cvss_score DESC, v.id
	`, ecosystem, packageName)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var vulns []Vulnerability
	for rows.Next() {
		var v Vulnerability
		var aliases, refs sql.NullString
		var severity, cvssVector, summary, details sql.NullString
		var publishedAt, withdrawnAt, modifiedAt sql.NullString
		var cvssScore sql.NullFloat64

		if err := rows.Scan(&v.ID, &aliases, &severity, &cvssScore, &cvssVector, &refs,
			&summary, &details, &publishedAt, &withdrawnAt, &modifiedAt, &v.FetchedAt); err != nil {
			return nil, err
		}

		if aliases.Valid && aliases.String != "" {
			v.Aliases = splitCommaList(aliases.String)
		}
		if refs.Valid && refs.String != "" {
			v.References = splitCommaList(refs.String)
		}
		if severity.Valid {
			v.Severity = severity.String
		}
		if cvssScore.Valid {
			v.CVSSScore = cvssScore.Float64
		}
		if cvssVector.Valid {
			v.CVSSVector = cvssVector.String
		}
		if summary.Valid {
			v.Summary = summary.String
		}
		if details.Valid {
			v.Details = details.String
		}
		if publishedAt.Valid {
			v.PublishedAt = publishedAt.String
		}
		if withdrawnAt.Valid {
			v.WithdrawnAt = withdrawnAt.String
		}
		if modifiedAt.Valid {
			v.ModifiedAt = modifiedAt.String
		}

		vulns = append(vulns, v)
	}

	return vulns, rows.Err()
}

// GetVulnerabilityPackageInfo returns the affected package info for a vulnerability.
func (db *DB) GetVulnerabilityPackageInfo(vulnID, ecosystem, packageName string) (*VulnerabilityPackage, error) {
	var vp VulnerabilityPackage
	var affectedVersions, fixedVersions sql.NullString

	err := db.QueryRow(`
		SELECT vulnerability_id, ecosystem, package_name, affected_versions, fixed_versions
		FROM vulnerability_packages
		WHERE vulnerability_id = ? AND ecosystem = ? AND package_name = ?
	`, vulnID, ecosystem, packageName).Scan(&vp.VulnerabilityID, &vp.Ecosystem, &vp.PackageName,
		&affectedVersions, &fixedVersions)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	if affectedVersions.Valid {
		vp.AffectedVersions = affectedVersions.String
	}
	if fixedVersions.Valid {
		vp.FixedVersions = fixedVersions.String
	}

	return &vp, nil
}

// GetVulnsSyncedAt returns when vulnerabilities were last synced for a package.
// Returns the zero time if never synced.
func (db *DB) GetVulnsSyncedAt(purlStr string) (time.Time, error) {
	var syncedAt sql.NullString
	err := db.QueryRow(`
		SELECT vulns_synced_at FROM packages
		WHERE purl = ?
		LIMIT 1
	`, purlStr).Scan(&syncedAt)
	if err == sql.ErrNoRows || !syncedAt.Valid {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	t, _ := time.Parse(time.RFC3339, syncedAt.String)
	return t, nil
}

// SetVulnsSyncedAt records that vulnerabilities were synced for a package.
// Creates a basic package record if one doesn't exist.
func (db *DB) SetVulnsSyncedAt(purlStr, ecosystem, name string) error {
	now := time.Now().Format(time.RFC3339)
	_, err := db.Exec(`
		INSERT INTO packages (purl, ecosystem, name, vulns_synced_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(purl) DO UPDATE SET
			vulns_synced_at = excluded.vulns_synced_at,
			updated_at = excluded.updated_at
	`, purlStr, ecosystem, name, now, now, now)
	return err
}

// InsertVulnerability inserts or updates a vulnerability record.
func (db *DB) InsertVulnerability(v Vulnerability) error {
	aliases := joinCommaList(v.Aliases)
	refs := joinCommaList(v.References)

	_, err := db.Exec(`
		INSERT INTO vulnerabilities (id, aliases, severity, cvss_score, cvss_vector, refs,
			summary, details, published_at, withdrawn_at, modified_at, fetched_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			aliases = excluded.aliases,
			severity = excluded.severity,
			cvss_score = excluded.cvss_score,
			cvss_vector = excluded.cvss_vector,
			refs = excluded.refs,
			summary = excluded.summary,
			details = excluded.details,
			published_at = excluded.published_at,
			withdrawn_at = excluded.withdrawn_at,
			modified_at = excluded.modified_at,
			fetched_at = excluded.fetched_at
	`, v.ID, aliases, v.Severity, v.CVSSScore, v.CVSSVector, refs,
		v.Summary, v.Details, v.PublishedAt, v.WithdrawnAt, v.ModifiedAt, v.FetchedAt)
	return err
}

// InsertVulnerabilityPackage inserts or updates a vulnerability-package mapping.
func (db *DB) InsertVulnerabilityPackage(vp VulnerabilityPackage) error {
	_, err := db.Exec(`
		INSERT INTO vulnerability_packages (vulnerability_id, ecosystem, package_name, affected_versions, fixed_versions)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(vulnerability_id, ecosystem, package_name) DO UPDATE SET
			affected_versions = excluded.affected_versions,
			fixed_versions = excluded.fixed_versions
	`, vp.VulnerabilityID, vp.Ecosystem, vp.PackageName, vp.AffectedVersions, vp.FixedVersions)
	return err
}

// DeleteVulnerabilitiesForPackage removes all vulnerability mappings for a package.
// This is used before re-syncing to handle withdrawn vulnerabilities.
func (db *DB) DeleteVulnerabilitiesForPackage(ecosystem, packageName string) error {
	_, err := db.Exec(`
		DELETE FROM vulnerability_packages
		WHERE ecosystem = ? AND package_name = ?
	`, ecosystem, packageName)
	return err
}

func splitCommaList(s string) []string {
	if s == "" {
		return nil
	}
	parts := make([]string, 0)
	for _, p := range splitString(s, ",") {
		p = trimSpace(p)
		if p != "" {
			parts = append(parts, p)
		}
	}
	return parts
}

func joinCommaList(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	result := parts[0]
	for i := 1; i < len(parts); i++ {
		result += "," + parts[i]
	}
	return result
}

func splitString(s, sep string) []string {
	var result []string
	start := 0
	for i := 0; i <= len(s)-len(sep); i++ {
		if s[i:i+len(sep)] == sep {
			result = append(result, s[start:i])
			start = i + len(sep)
			i += len(sep) - 1
		}
	}
	result = append(result, s[start:])
	return result
}

func trimSpace(s string) string {
	start := 0
	end := len(s)
	for start < end && (s[start] == ' ' || s[start] == '\t' || s[start] == '\n') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\n') {
		end--
	}
	return s[start:end]
}

// CachedPackage represents cached enrichment data for a package.
type CachedPackage struct {
	PURL          string    `json:"purl"`
	Ecosystem     string    `json:"ecosystem"`
	Name          string    `json:"name"`
	LatestVersion string    `json:"latest_version"`
	License       string    `json:"license"`
	EnrichedAt    time.Time `json:"enriched_at"`
}

// CachedPackageFunding represents cached funding data for a package.
type CachedPackageFunding struct {
	PURL         string    `json:"purl"`
	FundingLinks []string  `json:"funding_links"`
	SyncedAt     time.Time `json:"synced_at"`
}

// CachedMaintainers represents cached package maintainer data.
type CachedMaintainers struct {
	PURL     string    `json:"purl"`
	Data     string    `json:"data"`
	SyncedAt time.Time `json:"synced_at"`
}

// CachedPackageHealth represents cached package maintenance health data.
type CachedPackageHealth struct {
	PURL                   string    `json:"purl"`
	MaintainerCount        int       `json:"maintainer_count"`
	Downloads              int       `json:"downloads"`
	DownloadsPeriod        string    `json:"downloads_period"`
	DependentPackagesCount int       `json:"dependent_packages_count"`
	DependentReposCount    int       `json:"dependent_repos_count"`
	SyncedAt               time.Time `json:"synced_at"`
}

// CachedVersion represents cached version data for a package.
type CachedVersion struct {
	PURL               string         `json:"purl"`
	PackagePURL        string         `json:"package_purl"`
	License            string         `json:"license"`
	PublishedAt        time.Time      `json:"published_at"`
	Integrity          string         `json:"integrity,omitempty"`
	IntegrityCheckedAt time.Time      `json:"integrity_checked_at,omitempty"`
	Status             string         `json:"status,omitempty"`
	StatusCheckedAt    time.Time      `json:"status_checked_at,omitempty"`
	Metadata           map[string]any `json:"metadata,omitempty"`
}

// GetCachedPackages returns cached package data for the given PURLs that aren't stale.
func (db *DB) GetCachedPackages(purls []string, staleDuration time.Duration) (map[string]*CachedPackage, error) {
	staleThreshold := time.Now().Add(-staleDuration)
	return db.getCachedPackages(purls, &staleThreshold)
}

// GetCachedPackagesIncludingStale returns cached package data regardless of age.
func (db *DB) GetCachedPackagesIncludingStale(purls []string) (map[string]*CachedPackage, error) {
	return db.getCachedPackages(purls, nil)
}

func (db *DB) getCachedPackages(purls []string, staleThreshold *time.Time) (map[string]*CachedPackage, error) {
	if len(purls) == 0 {
		return make(map[string]*CachedPackage), nil
	}

	result := make(map[string]*CachedPackage)

	// Process in batches to avoid SQLite parameter limits
	const batchSize = 500
	for i := 0; i < len(purls); i += batchSize {
		end := i + batchSize
		if end > len(purls) {
			end = len(purls)
		}
		batch := purls[i:end]

		placeholders := make([]string, len(batch))
		args := make([]interface{}, 0, len(batch)+1)
		freshnessFilter := ""
		for j, purl := range batch {
			placeholders[j] = "?"
			args = append(args, purl)
		}
		if staleThreshold != nil {
			freshnessFilter = " AND enriched_at >= ?"
			args = append(args, staleThreshold.Format(time.RFC3339))
		}

		query := `SELECT purl, ecosystem, name, latest_version, license, enriched_at
			FROM packages
			WHERE enriched_at IS NOT NULL AND purl IN (` + strings.Join(placeholders, ",") + `)` + freshnessFilter

		rows, err := db.Query(query, args...)
		if err != nil {
			return nil, err
		}

		for rows.Next() {
			var cp CachedPackage
			var latestVersion, license sql.NullString
			var enrichedAt string
			if err := rows.Scan(&cp.PURL, &cp.Ecosystem, &cp.Name, &latestVersion, &license, &enrichedAt); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if latestVersion.Valid {
				cp.LatestVersion = latestVersion.String
			}
			if license.Valid {
				cp.License = license.String
			}
			cp.EnrichedAt, _ = time.Parse(time.RFC3339, enrichedAt)
			result[cp.PURL] = &cp
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}

	return result, nil
}

// GetCachedPackageFunding returns cached package funding data that isn't stale.
func (db *DB) GetCachedPackageFunding(purls []string, staleDuration time.Duration) (map[string]*CachedPackageFunding, error) {
	if len(purls) == 0 {
		return make(map[string]*CachedPackageFunding), nil
	}

	staleThreshold := time.Now().Add(-staleDuration)
	result := make(map[string]*CachedPackageFunding)

	const batchSize = 500
	for i := 0; i < len(purls); i += batchSize {
		end := i + batchSize
		if end > len(purls) {
			end = len(purls)
		}
		batch := purls[i:end]

		placeholders := make([]string, len(batch))
		args := make([]interface{}, len(batch)+1)
		args[0] = staleThreshold.Format(time.RFC3339)
		for j, purl := range batch {
			placeholders[j] = "?"
			args[j+1] = purl
		}

		query := `SELECT purl, funding_links, funding_synced_at
			FROM packages
			WHERE funding_synced_at >= ? AND purl IN (` + strings.Join(placeholders, ",") + `)`

		rows, err := db.Query(query, args...)
		if err != nil {
			return nil, err
		}

		for rows.Next() {
			var cached CachedPackageFunding
			var fundingLinks sql.NullString
			var syncedAt string
			if err := rows.Scan(&cached.PURL, &fundingLinks, &syncedAt); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if fundingLinks.Valid && fundingLinks.String != "" {
				_ = json.Unmarshal([]byte(fundingLinks.String), &cached.FundingLinks)
			} else {
				cached.FundingLinks = []string{}
			}
			cached.SyncedAt, _ = time.Parse(time.RFC3339, syncedAt)
			result[cached.PURL] = &cached
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}

	return result, nil
}

// GetCachedMaintainers returns cached maintainer data for the given PURLs that isn't stale.
func (db *DB) GetCachedMaintainers(purls []string, staleDuration time.Duration) (map[string]*CachedMaintainers, error) {
	if len(purls) == 0 {
		return make(map[string]*CachedMaintainers), nil
	}

	staleThreshold := time.Now().Add(-staleDuration)
	result := make(map[string]*CachedMaintainers)

	const batchSize = 500
	for i := 0; i < len(purls); i += batchSize {
		end := i + batchSize
		if end > len(purls) {
			end = len(purls)
		}
		batch := purls[i:end]

		placeholders := make([]string, len(batch))
		args := make([]interface{}, len(batch)+1)
		args[0] = staleThreshold.Format(time.RFC3339)
		for j, purl := range batch {
			placeholders[j] = "?"
			args[j+1] = purl
		}

		query := `SELECT purl, maintainers, maintainers_synced_at
			FROM packages
			WHERE maintainers_synced_at >= ? AND purl IN (` + strings.Join(placeholders, ",") + `)`

		rows, err := db.Query(query, args...)
		if err != nil {
			return nil, err
		}

		for rows.Next() {
			var cached CachedMaintainers
			var maintainers sql.NullString
			var syncedAt string
			if err := rows.Scan(&cached.PURL, &maintainers, &syncedAt); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if maintainers.Valid {
				cached.Data = maintainers.String
			}
			cached.SyncedAt, _ = time.Parse(time.RFC3339, syncedAt)
			result[cached.PURL] = &cached
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}

	return result, nil
}

// GetCachedPackageHealth returns cached package health data that isn't stale.
func (db *DB) GetCachedPackageHealth(purls []string, staleDuration time.Duration) (map[string]*CachedPackageHealth, error) {
	if len(purls) == 0 {
		return make(map[string]*CachedPackageHealth), nil
	}

	staleThreshold := time.Now().Add(-staleDuration)
	result := make(map[string]*CachedPackageHealth)

	const batchSize = 500
	for i := 0; i < len(purls); i += batchSize {
		end := i + batchSize
		if end > len(purls) {
			end = len(purls)
		}
		batch := purls[i:end]

		placeholders := make([]string, len(batch))
		args := make([]interface{}, len(batch)+1)
		args[0] = staleThreshold.Format(time.RFC3339)
		for j, purl := range batch {
			placeholders[j] = "?"
			args[j+1] = purl
		}

		query := `SELECT purl, maintainers, downloads, downloads_period, dependent_packages_count, dependent_repos_count, health_synced_at
			FROM packages
			WHERE health_synced_at >= ? AND purl IN (` + strings.Join(placeholders, ",") + `)`

		rows, err := db.Query(query, args...)
		if err != nil {
			return nil, err
		}

		for rows.Next() {
			var maintainers sql.NullString
			var cached CachedPackageHealth
			var downloads, dependentPackages, dependentRepos sql.NullInt64
			var downloadsPeriod sql.NullString
			var syncedAt string
			if err := rows.Scan(
				&cached.PURL,
				&maintainers,
				&downloads,
				&downloadsPeriod,
				&dependentPackages,
				&dependentRepos,
				&syncedAt,
			); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if maintainers.Valid && maintainers.String != "" {
				var parsed []json.RawMessage
				if err := json.Unmarshal([]byte(maintainers.String), &parsed); err == nil {
					cached.MaintainerCount = len(parsed)
				}
			}
			if downloads.Valid {
				cached.Downloads = int(downloads.Int64)
			}
			if downloadsPeriod.Valid {
				cached.DownloadsPeriod = downloadsPeriod.String
			}
			if dependentPackages.Valid {
				cached.DependentPackagesCount = int(dependentPackages.Int64)
			}
			if dependentRepos.Valid {
				cached.DependentReposCount = int(dependentRepos.Int64)
			}
			cached.SyncedAt, _ = time.Parse(time.RFC3339, syncedAt)
			result[cached.PURL] = &cached
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}

	return result, nil
}

// SavePackageEnrichment saves or updates enrichment data for a package.
func (db *DB) SavePackageEnrichment(purl, ecosystem, name, latestVersion, license, registryURL, source string) error {
	now := time.Now().Format(time.RFC3339)
	_, err := db.Exec(`
		INSERT INTO packages (purl, ecosystem, name, latest_version, license, registry_url, source, enriched_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(purl) DO UPDATE SET
			latest_version = excluded.latest_version,
			license = excluded.license,
			registry_url = excluded.registry_url,
			source = excluded.source,
			enriched_at = excluded.enriched_at,
			updated_at = excluded.updated_at`,
		purl, ecosystem, name, latestVersion, license, registryURL, source, now, now, now)
	return err
}

// PackageEnrichmentData holds data for batch saving.
type PackageEnrichmentData struct {
	PURL          string
	Ecosystem     string
	Name          string
	LatestVersion string
	License       string
	RegistryURL   string
	Source        string
}

// SavePackageEnrichmentBatch saves multiple packages in a single transaction.
func (db *DB) SavePackageEnrichmentBatch(packages []PackageEnrichmentData) error {
	if len(packages) == 0 {
		return nil
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}

	now := time.Now().Format(time.RFC3339)
	stmt, err := tx.Prepare(`
		INSERT INTO packages (purl, ecosystem, name, latest_version, license, registry_url, source, enriched_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(purl) DO UPDATE SET
			latest_version = excluded.latest_version,
			license = excluded.license,
			registry_url = excluded.registry_url,
			source = excluded.source,
			enriched_at = excluded.enriched_at,
			updated_at = excluded.updated_at`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}

	for _, p := range packages {
		_, err = stmt.Exec(p.PURL, p.Ecosystem, p.Name, p.LatestVersion, p.License, p.RegistryURL, p.Source, now, now, now)
		if err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			return err
		}
	}

	_ = stmt.Close()
	return tx.Commit()
}

// PackageFundingData holds package funding data for batch saving.
type PackageFundingData struct {
	PURL         string
	Ecosystem    string
	Name         string
	FundingLinks []string
}

// SavePackageFundingBatch saves package funding data in a single transaction.
func (db *DB) SavePackageFundingBatch(packages []PackageFundingData) error {
	if len(packages) == 0 {
		return nil
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}

	now := time.Now().Format(time.RFC3339)
	stmt, err := tx.Prepare(`
		INSERT INTO packages (purl, ecosystem, name, funding_links, funding_synced_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(purl) DO UPDATE SET
			funding_links = excluded.funding_links,
			funding_synced_at = excluded.funding_synced_at,
			updated_at = excluded.updated_at`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}

	for _, p := range packages {
		raw, err := json.Marshal(p.FundingLinks)
		if err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			return err
		}
		_, err = stmt.Exec(p.PURL, p.Ecosystem, p.Name, string(raw), now, now, now)
		if err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			return err
		}
	}

	_ = stmt.Close()
	return tx.Commit()
}

// RepositoryParent is the declared upstream repository of a package's source
// repository.
type RepositoryParent struct {
	FullName string `json:"full_name"`
	Evidence string `json:"evidence"`
	HostName string `json:"host_name,omitempty"`
	HostKind string `json:"host_kind,omitempty"`
	HostURL  string `json:"host_url,omitempty"`
}

// CachedRepositoryParent is a cached lookup of a package's source repository
// and its parent. RepositoryURL is empty when the package has no known
// repository, and not valid when the lookup was cached before repository URLs
// were stored. Parent is nil when the package has no declared parent.
type CachedRepositoryParent struct {
	PURL          string
	RepositoryURL sql.NullString
	Parent        *RepositoryParent
	SyncedAt      time.Time
}

// PackageRepositoryParentData holds a package's source repository and its
// parent for batch saving. RepositoryURL is empty when the package has no
// known repository, and Parent is nil when it has no declared parent.
type PackageRepositoryParentData struct {
	PURL          string
	Ecosystem     string
	Name          string
	RepositoryURL string
	Parent        *RepositoryParent
}

// HasRepositoryParentCache reports whether the packages table can cache
// repository parents. Databases created before schema version 17 cannot.
func (db *DB) HasRepositoryParentCache() (bool, error) {
	var count int
	err := db.QueryRow(
		"SELECT COUNT(*) FROM pragma_table_info('packages') WHERE name = 'repository_parent_synced_at'",
	).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// GetCachedRepositoryParents returns cached repository parent lookups for the
// given PURLs that aren't stale.
func (db *DB) GetCachedRepositoryParents(purls []string, staleDuration time.Duration) (map[string]*CachedRepositoryParent, error) {
	result := make(map[string]*CachedRepositoryParent)
	if len(purls) == 0 {
		return result, nil
	}

	staleThreshold := time.Now().Add(-staleDuration)

	const batchSize = 500
	for i := 0; i < len(purls); i += batchSize {
		end := i + batchSize
		if end > len(purls) {
			end = len(purls)
		}
		batch := purls[i:end]

		placeholders := make([]string, len(batch))
		args := make([]interface{}, len(batch)+1)
		args[0] = staleThreshold.Format(time.RFC3339)
		for j, purl := range batch {
			placeholders[j] = "?"
			args[j+1] = purl
		}

		query := `SELECT purl, repository_url, repository_parent, repository_parent_synced_at
			FROM packages
			WHERE repository_parent_synced_at >= ? AND purl IN (` + strings.Join(placeholders, ",") + `)`

		rows, err := db.Query(query, args...)
		if err != nil {
			return nil, err
		}

		for rows.Next() {
			var cached CachedRepositoryParent
			var parent sql.NullString
			var syncedAt string
			if err := rows.Scan(&cached.PURL, &cached.RepositoryURL, &parent, &syncedAt); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if parent.Valid && parent.String != "" {
				cached.Parent = &RepositoryParent{}
				if err := json.Unmarshal([]byte(parent.String), cached.Parent); err != nil {
					continue
				}
			}
			cached.SyncedAt, _ = time.Parse(time.RFC3339, syncedAt)
			result[cached.PURL] = &cached
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}

	return result, nil
}

// SavePackageRepositoryParentBatch saves repository parent lookups in a single
// transaction.
func (db *DB) SavePackageRepositoryParentBatch(packages []PackageRepositoryParentData) error {
	if len(packages) == 0 {
		return nil
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}

	now := time.Now().Format(time.RFC3339)
	stmt, err := tx.Prepare(`
		INSERT INTO packages (purl, ecosystem, name, repository_url, repository_parent, repository_parent_synced_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(purl) DO UPDATE SET
			repository_url = excluded.repository_url,
			repository_parent = excluded.repository_parent,
			repository_parent_synced_at = excluded.repository_parent_synced_at,
			updated_at = excluded.updated_at`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}

	for _, p := range packages {
		var parent sql.NullString
		if p.Parent != nil {
			raw, err := json.Marshal(p.Parent)
			if err != nil {
				_ = stmt.Close()
				_ = tx.Rollback()
				return err
			}
			parent = sql.NullString{String: string(raw), Valid: true}
		}
		_, err = stmt.Exec(p.PURL, p.Ecosystem, p.Name, p.RepositoryURL, parent, now, now, now)
		if err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			return err
		}
	}

	_ = stmt.Close()
	return tx.Commit()
}

// PackageMaintainersData holds maintainer data for batch saving.
type PackageMaintainersData struct {
	PURL        string
	Ecosystem   string
	Name        string
	Maintainers string
}

// SavePackageMaintainersBatch saves package maintainer data in a single transaction.
func (db *DB) SavePackageMaintainersBatch(packages []PackageMaintainersData) error {
	if len(packages) == 0 {
		return nil
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}

	now := time.Now().Format(time.RFC3339)
	stmt, err := tx.Prepare(`
		INSERT INTO packages (purl, ecosystem, name, maintainers, maintainers_synced_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(purl) DO UPDATE SET
			maintainers = excluded.maintainers,
			maintainers_synced_at = excluded.maintainers_synced_at,
			updated_at = excluded.updated_at`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}

	for _, p := range packages {
		_, err = stmt.Exec(p.PURL, p.Ecosystem, p.Name, p.Maintainers, now, now, now)
		if err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			return err
		}
	}

	_ = stmt.Close()
	return tx.Commit()
}

// PackageHealthData holds package maintenance health data for batch saving.
type PackageHealthData struct {
	PURL                   string
	Ecosystem              string
	Name                   string
	Downloads              int
	DownloadsPeriod        string
	DependentPackagesCount int
	DependentReposCount    int
}

// SavePackageHealthBatch saves package health data in a single transaction.
func (db *DB) SavePackageHealthBatch(packages []PackageHealthData) error {
	if len(packages) == 0 {
		return nil
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}

	now := time.Now().Format(time.RFC3339)
	stmt, err := tx.Prepare(`
		INSERT INTO packages (
			purl, ecosystem, name, downloads, downloads_period,
			dependent_packages_count, dependent_repos_count, health_synced_at,
			created_at, updated_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(purl) DO UPDATE SET
			downloads = excluded.downloads,
			downloads_period = excluded.downloads_period,
			dependent_packages_count = excluded.dependent_packages_count,
			dependent_repos_count = excluded.dependent_repos_count,
			health_synced_at = excluded.health_synced_at,
			updated_at = excluded.updated_at`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}

	for _, p := range packages {
		_, err = stmt.Exec(
			p.PURL,
			p.Ecosystem,
			p.Name,
			p.Downloads,
			p.DownloadsPeriod,
			p.DependentPackagesCount,
			p.DependentReposCount,
			now,
			now,
			now,
		)
		if err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			return err
		}
	}

	_ = stmt.Close()
	return tx.Commit()
}

// GetCachedVersions returns cached version data for a package that isn't stale.
func (db *DB) GetCachedVersions(packagePurl string, staleDuration time.Duration) ([]CachedVersion, error) {
	staleThreshold := time.Now().Add(-staleDuration)
	return db.getCachedVersions(packagePurl, &staleThreshold)
}

// GetCachedVersionsIncludingStale returns cached version data regardless of age.
func (db *DB) GetCachedVersionsIncludingStale(packagePurl string) ([]CachedVersion, error) {
	return db.getCachedVersions(packagePurl, nil)
}

func (db *DB) getCachedVersions(packagePurl string, staleThreshold *time.Time) ([]CachedVersion, error) {
	query := `
		SELECT purl, package_purl, license, published_at, integrity, integrity_checked_at, status, status_checked_at, metadata
		FROM versions
		WHERE package_purl = ?`
	args := []interface{}{packagePurl}
	if staleThreshold != nil {
		query += " AND enriched_at >= ?"
		args = append(args, staleThreshold.Format(time.RFC3339))
	}
	query += " ORDER BY published_at DESC"

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var result []CachedVersion
	for rows.Next() {
		var cv CachedVersion
		var license, integrity, integrityCheckedAt, status, statusCheckedAt, metadata sql.NullString
		var publishedAt string
		if err := rows.Scan(&cv.PURL, &cv.PackagePURL, &license, &publishedAt, &integrity, &integrityCheckedAt, &status, &statusCheckedAt, &metadata); err != nil {
			return nil, err
		}
		if license.Valid {
			cv.License = license.String
		}
		if integrity.Valid {
			cv.Integrity = integrity.String
		}
		if integrityCheckedAt.Valid {
			cv.IntegrityCheckedAt, _ = time.Parse(time.RFC3339, integrityCheckedAt.String)
		}
		if status.Valid {
			cv.Status = status.String
		}
		if statusCheckedAt.Valid {
			cv.StatusCheckedAt, _ = time.Parse(time.RFC3339, statusCheckedAt.String)
		}
		if metadata.Valid && metadata.String != "" {
			_ = json.Unmarshal([]byte(metadata.String), &cv.Metadata)
		}
		cv.PublishedAt, _ = time.Parse(time.RFC3339, publishedAt)
		result = append(result, cv)
	}
	return result, rows.Err()
}

// GetCachedVersionList returns a complete cached version list when it is fresh.
func (db *DB) GetCachedVersionList(packagePURL string, staleDuration time.Duration) ([]CachedVersion, error) {
	staleThreshold := time.Now().Add(-staleDuration).Format(time.RFC3339)
	var syncedAt string
	err := db.QueryRow(
		"SELECT synced_at FROM version_lists WHERE package_purl = ? AND synced_at >= ?",
		packagePURL,
		staleThreshold,
	).Scan(&syncedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return db.GetCachedVersions(packagePURL, staleDuration)
}

// GetCachedVersionIntegrities returns fresh integrity hashes for exact version PURLs.
func (db *DB) GetCachedVersionIntegrities(purls []string, staleDuration time.Duration) (map[string]string, error) {
	result := make(map[string]string)
	if len(purls) == 0 {
		return result, nil
	}

	staleThreshold := time.Now().Add(-staleDuration).Format(time.RFC3339)
	const batchSize = 500
	for i := 0; i < len(purls); i += batchSize {
		end := i + batchSize
		if end > len(purls) {
			end = len(purls)
		}
		batch := purls[i:end]
		placeholders := make([]string, len(batch))
		args := make([]interface{}, 0, len(batch)+1)
		for j, purl := range batch {
			placeholders[j] = "?"
			args = append(args, purl)
		}
		args = append(args, staleThreshold)

		rows, err := db.Query(
			"SELECT purl, integrity FROM versions WHERE purl IN ("+strings.Join(placeholders, ",")+") AND integrity != '' AND integrity_checked_at >= ?",
			args...,
		)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var purl, integrity string
			if err := rows.Scan(&purl, &integrity); err != nil {
				_ = rows.Close()
				return nil, err
			}
			result[purl] = integrity
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}

	return result, nil
}

// SaveVersions saves version history for a package.
func (db *DB) SaveVersions(versions []CachedVersion) error {
	if len(versions) == 0 {
		return nil
	}

	now := time.Now().Format(time.RFC3339)
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.Prepare(`
		INSERT INTO versions (purl, package_purl, license, published_at, status, status_checked_at, metadata, enriched_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(purl) DO UPDATE SET
			license = CASE WHEN excluded.license != '' THEN excluded.license ELSE versions.license END,
			published_at = CASE WHEN excluded.published_at != '' THEN excluded.published_at ELSE versions.published_at END,
			status = CASE WHEN excluded.status_checked_at != '' THEN excluded.status ELSE versions.status END,
			status_checked_at = CASE WHEN excluded.status_checked_at != '' THEN excluded.status_checked_at ELSE versions.status_checked_at END,
			metadata = CASE WHEN excluded.status_checked_at != '' THEN excluded.metadata ELSE versions.metadata END,
			enriched_at = excluded.enriched_at,
			updated_at = excluded.updated_at`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()

	for _, v := range versions {
		publishedAt := ""
		if !v.PublishedAt.IsZero() {
			publishedAt = v.PublishedAt.Format(time.RFC3339)
		}
		statusCheckedAt := ""
		if !v.StatusCheckedAt.IsZero() {
			statusCheckedAt = v.StatusCheckedAt.Format(time.RFC3339)
		}
		metadata := ""
		if len(v.Metadata) > 0 {
			raw, err := json.Marshal(v.Metadata)
			if err != nil {
				return err
			}
			metadata = string(raw)
		}
		if _, err := stmt.Exec(v.PURL, v.PackagePURL, v.License, publishedAt, v.Status, statusCheckedAt, metadata, now, now, now); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// SaveVersionList stores a complete version list and marks it fresh for the package.
func (db *DB) SaveVersionList(packagePURL string, versions []CachedVersion) error {
	if len(versions) == 0 {
		return nil
	}
	if err := db.SaveVersions(versions); err != nil {
		return err
	}
	_, err := db.Exec(`
		INSERT INTO version_lists (package_purl, synced_at)
		VALUES (?, ?)
		ON CONFLICT(package_purl) DO UPDATE SET synced_at = excluded.synced_at`,
		packagePURL,
		time.Now().Format(time.RFC3339),
	)
	return err
}

// SaveVersionIntegrity stores exact-version integrity data with its own freshness marker.
func (db *DB) SaveVersionIntegrity(versions []CachedVersion) error {
	if len(versions) == 0 {
		return nil
	}

	now := time.Now().Format(time.RFC3339)
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.Prepare(`
		INSERT INTO versions (purl, package_purl, integrity, integrity_checked_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(purl) DO UPDATE SET
			integrity = excluded.integrity,
			integrity_checked_at = excluded.integrity_checked_at,
			updated_at = excluded.updated_at`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()

	for _, v := range versions {
		if v.PURL == "" || v.PackagePURL == "" || v.Integrity == "" {
			continue
		}
		if _, err := stmt.Exec(v.PURL, v.PackagePURL, v.Integrity, now, now, now); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// Note represents a user-attached note on a PURL.
type Note struct {
	ID        int64             `json:"id"`
	PURL      string            `json:"purl"`
	Namespace string            `json:"namespace"`
	Origin    string            `json:"origin"`
	Message   string            `json:"message,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	CreatedAt string            `json:"created_at"`
	UpdatedAt string            `json:"updated_at"`
}

func (db *DB) InsertNote(note Note) error {
	now := time.Now().Format(time.RFC3339)
	metadataJSON := encodeMetadata(note.Metadata)
	origin := note.Origin
	if origin == "" {
		origin = "git-pkgs"
	}
	_, err := db.Exec(`
		INSERT INTO notes (purl, namespace, origin, message, metadata, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(purl, namespace) DO UPDATE SET
			message = excluded.message,
			metadata = excluded.metadata,
			origin = excluded.origin,
			updated_at = excluded.updated_at
	`, note.PURL, note.Namespace, origin, note.Message, metadataJSON, now, now)
	return err
}

func (db *DB) UpdateNote(note Note) error {
	now := time.Now().Format(time.RFC3339)
	metadataJSON := encodeMetadata(note.Metadata)
	origin := note.Origin
	if origin == "" {
		origin = "git-pkgs"
	}
	_, err := db.Exec(`
		UPDATE notes SET message = ?, metadata = ?, origin = ?, updated_at = ?
		WHERE purl = ? AND namespace = ?
	`, note.Message, metadataJSON, origin, now, note.PURL, note.Namespace)
	return err
}

func (db *DB) GetNote(purl, namespace string) (*Note, error) {
	var n Note
	var message, metadata sql.NullString
	err := db.QueryRow(`
		SELECT id, purl, namespace, origin, message, metadata, created_at, updated_at
		FROM notes WHERE purl = ? AND namespace = ?
	`, purl, namespace).Scan(&n.ID, &n.PURL, &n.Namespace, &n.Origin, &message, &metadata, &n.CreatedAt, &n.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if message.Valid {
		n.Message = message.String
	}
	if metadata.Valid {
		n.Metadata = decodeMetadata(metadata.String)
	}
	return &n, nil
}

func (db *DB) ListNotes(namespace, purlFilter string) ([]Note, error) {
	query := "SELECT id, purl, namespace, origin, message, metadata, created_at, updated_at FROM notes WHERE 1=1"
	var args []any

	if namespace != "" {
		query += " AND namespace = ?"
		args = append(args, namespace)
	}
	if purlFilter != "" {
		query += " AND purl LIKE ?"
		args = append(args, "%"+purlFilter+"%")
	}

	query += " ORDER BY purl, namespace"

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var notes []Note
	for rows.Next() {
		var n Note
		var message, metadata sql.NullString
		if err := rows.Scan(&n.ID, &n.PURL, &n.Namespace, &n.Origin, &message, &metadata, &n.CreatedAt, &n.UpdatedAt); err != nil {
			return nil, err
		}
		if message.Valid {
			n.Message = message.String
		}
		if metadata.Valid {
			n.Metadata = decodeMetadata(metadata.String)
		}
		notes = append(notes, n)
	}
	return notes, rows.Err()
}

type NamespaceCount struct {
	Namespace string `json:"namespace"`
	Count     int    `json:"count"`
}

func (db *DB) ListNoteNamespaces(purlFilter string) ([]NamespaceCount, error) {
	query := "SELECT namespace, COUNT(*) as count FROM notes"
	var args []any
	if purlFilter != "" {
		query += " WHERE purl LIKE ?"
		args = append(args, "%"+purlFilter+"%")
	}
	query += " GROUP BY namespace ORDER BY count DESC, namespace"
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var results []NamespaceCount
	for rows.Next() {
		var nc NamespaceCount
		if err := rows.Scan(&nc.Namespace, &nc.Count); err != nil {
			return nil, err
		}
		results = append(results, nc)
	}
	return results, rows.Err()
}

func (db *DB) DeleteNote(purl, namespace string) error {
	result, err := db.Exec("DELETE FROM notes WHERE purl = ? AND namespace = ?", purl, namespace)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return fmt.Errorf("no note found for %s (namespace %q)", purl, namespace)
	}
	return nil
}

func (db *DB) AppendNote(purl, namespace, origin, message string, metadata map[string]string) error {
	existing, err := db.GetNote(purl, namespace)
	if err != nil {
		return err
	}
	if existing == nil {
		return db.InsertNote(Note{
			PURL:      purl,
			Namespace: namespace,
			Origin:    origin,
			Message:   message,
			Metadata:  metadata,
		})
	}

	newMessage := existing.Message
	if message != "" {
		if newMessage != "" {
			newMessage += "\n" + message
		} else {
			newMessage = message
		}
	}

	merged := existing.Metadata
	if merged == nil {
		merged = make(map[string]string)
	}
	for k, v := range metadata {
		merged[k] = v
	}

	return db.UpdateNote(Note{
		PURL:      purl,
		Namespace: namespace,
		Origin:    existing.Origin,
		Message:   newMessage,
		Metadata:  merged,
	})
}

func encodeMetadata(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	data, _ := json.Marshal(m)
	return string(data)
}

func decodeMetadata(s string) map[string]string {
	if s == "" {
		return nil
	}
	var m map[string]string
	if json.Unmarshal([]byte(s), &m) != nil {
		return nil
	}
	return m
}

// BisectCandidate represents a commit that changed dependencies, for use in bisect.
type BisectCandidate struct {
	SHA      string `json:"sha"`
	Message  string `json:"message"`
	Position int    `json:"position"`
}

// BisectOptions specifies filters for finding bisect candidates.
type BisectOptions struct {
	EcosystemFilterOptions
	BranchID     int64
	StartSHA     string // good commit (older)
	EndSHA       string // bad commit (newer)
	Ecosystem    string
	PackageName  string
	ManifestPath string
}

// GetBisectCandidates returns commits with dependency changes between two commits.
// The results are ordered from oldest to newest (good -> bad direction).
func (db *DB) GetBisectCandidates(opts BisectOptions) ([]BisectCandidate, error) {
	// First, get the positions of the start and end commits
	var startPos, endPos int
	err := db.QueryRow(`
		SELECT bc.position
		FROM commits c
		JOIN branch_commits bc ON bc.commit_id = c.id
		WHERE c.sha = ? AND bc.branch_id = ?
	`, opts.StartSHA, opts.BranchID).Scan(&startPos)
	if err != nil {
		return nil, fmt.Errorf("finding start commit position: %w", err)
	}

	err = db.QueryRow(`
		SELECT bc.position
		FROM commits c
		JOIN branch_commits bc ON bc.commit_id = c.id
		WHERE c.sha = ? AND bc.branch_id = ?
	`, opts.EndSHA, opts.BranchID).Scan(&endPos)
	if err != nil {
		return nil, fmt.Errorf("finding end commit position: %w", err)
	}

	// Build query to find commits with dependency changes between the two positions
	query := `
		SELECT DISTINCT c.sha, c.message, bc.position
		FROM commits c
		JOIN branch_commits bc ON bc.commit_id = c.id
		JOIN dependency_changes dc ON dc.commit_id = c.id
		JOIN manifests m ON m.id = dc.manifest_id
		WHERE bc.branch_id = ?
		AND bc.position > ?
		AND bc.position <= ?
	`
	args := []any{opts.BranchID, startPos, endPos}

	if opts.Ecosystem != "" {
		query += filterEcosystem
		args = append(args, opts.Ecosystem)
	}
	query, args = appendEcosystemConfigFilter(query, args, "m.ecosystem", opts.EcosystemFilterOptions)
	if opts.PackageName != "" {
		query += " AND dc.name = ?"
		args = append(args, opts.PackageName)
	}
	if opts.ManifestPath != "" {
		query += " AND m.path = ?"
		args = append(args, opts.ManifestPath)
	}

	query += " ORDER BY bc.position ASC"

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var candidates []BisectCandidate
	for rows.Next() {
		var c BisectCandidate
		var message sql.NullString
		if err := rows.Scan(&c.SHA, &message, &c.Position); err != nil {
			return nil, err
		}
		if message.Valid {
			c.Message = message.String
		}
		candidates = append(candidates, c)
	}

	return candidates, rows.Err()
}

// GetCommitPosition returns the position of a commit in a branch.
func (db *DB) GetCommitPosition(sha string, branchID int64) (int, error) {
	var pos int
	err := db.QueryRow(`
		SELECT bc.position
		FROM commits c
		JOIN branch_commits bc ON bc.commit_id = c.id
		WHERE c.sha = ? AND bc.branch_id = ?
	`, sha, branchID).Scan(&pos)
	return pos, err
}

// StoreSnapshot stores dependency snapshot data for a commit.
// Creates the commit and branch_commit records if they don't exist.
func (db *DB) StoreSnapshot(branchID int64, commit CommitInfo, snapshots []SnapshotInfo) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now()

	// Get or create the commit
	var commitID int64
	err = tx.QueryRow("SELECT id FROM commits WHERE sha = ?", commit.SHA).Scan(&commitID)
	if err == sql.ErrNoRows {
		result, err := tx.Exec(`
			INSERT INTO commits (sha, message, author_name, author_email, committed_at, has_dependency_changes, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, 1, ?, ?)
		`, commit.SHA, commit.Message, commit.AuthorName, commit.AuthorEmail, commit.CommittedAt, now, now)
		if err != nil {
			return fmt.Errorf("inserting commit: %w", err)
		}
		commitID, err = result.LastInsertId()
		if err != nil {
			return err
		}
	} else if err != nil {
		return fmt.Errorf("checking commit: %w", err)
	}

	// Check if already linked to this branch
	var existingLink int
	err = tx.QueryRow("SELECT 1 FROM branch_commits WHERE branch_id = ? AND commit_id = ?", branchID, commitID).Scan(&existingLink)
	if err == sql.ErrNoRows {
		// Get next position
		var maxPos sql.NullInt64
		_ = tx.QueryRow("SELECT MAX(position) FROM branch_commits WHERE branch_id = ?", branchID).Scan(&maxPos)
		pos := 1
		if maxPos.Valid {
			pos = int(maxPos.Int64) + 1
		}
		_, err = tx.Exec("INSERT INTO branch_commits (branch_id, commit_id, position) VALUES (?, ?, ?)", branchID, commitID, pos)
		if err != nil {
			return fmt.Errorf("linking commit to branch: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("checking branch_commit: %w", err)
	}

	// Check if we already have snapshots for this commit
	var snapshotCount int
	_ = tx.QueryRow("SELECT COUNT(*) FROM dependency_snapshots WHERE commit_id = ?", commitID).Scan(&snapshotCount)
	if snapshotCount > 0 {
		// Already have snapshots, nothing to do
		return tx.Commit()
	}

	// Create manifests and snapshots
	manifestCache := make(map[string]int64)
	for _, s := range snapshots {
		// Get or create manifest
		manifestID, ok := manifestCache[s.ManifestPath]
		if !ok {
			err = tx.QueryRow("SELECT id FROM manifests WHERE path = ?", s.ManifestPath).Scan(&manifestID)
			if err == sql.ErrNoRows {
				result, err := tx.Exec(
					"INSERT INTO manifests (path, ecosystem, kind, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
					s.ManifestPath, s.ManifestEcosystem, s.Kind, now, now,
				)
				if err != nil {
					return fmt.Errorf("inserting manifest: %w", err)
				}
				manifestID, err = result.LastInsertId()
				if err != nil {
					return err
				}
			} else if err != nil {
				return fmt.Errorf("checking manifest: %w", err)
			}
			manifestCache[s.ManifestPath] = manifestID
		}

		// Insert snapshot (use OR IGNORE to handle duplicates within the same manifest)
		_, err = tx.Exec(`
			INSERT OR IGNORE INTO dependency_snapshots (commit_id, manifest_id, name, ecosystem, purl, requirement, source, dependency_type, integrity, direct, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, commitID, manifestID, s.Name, s.Ecosystem, s.PURL, s.Requirement, s.Source, s.DependencyType, s.Integrity, s.Direct, now, now)
		if err != nil {
			return fmt.Errorf("inserting snapshot: %w", err)
		}
	}

	return tx.Commit()
}
