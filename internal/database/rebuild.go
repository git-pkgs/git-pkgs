package database

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
)

// RebuildFunc populates Git-derived tables in a fresh replacement database.
type RebuildFunc func(previous, replacement *DB) error

// RebuildRequiredError is returned when derived data is out of date and no
// rebuild function was supplied.
type RebuildRequiredError struct {
	CurrentVersion int
	TargetVersion  int
}

func (e *RebuildRequiredError) Error() string {
	return fmt.Sprintf(
		"database index version %d must be rebuilt for version %d",
		e.CurrentVersion,
		e.TargetVersion,
	)
}

// OpenWithRebuild publishes schema and index changes in the same transaction.
func OpenWithRebuild(path string, rebuild RebuildFunc) (*DB, UpgradeResult, error) {
	db, err := open(path)
	if err != nil {
		return nil, UpgradeResult{}, err
	}
	result, err := db.upgrade(rebuild)
	if err != nil {
		_ = db.Close()
		return nil, result, err
	}
	return db, result, nil
}

func (db *DB) rebuildIndex(ctx context.Context, conn *sql.Conn, rebuild RebuildFunc, path string) error {
	replacement, err := Create(path)
	if err != nil {
		return err
	}
	if err := rebuild(db, replacement); err != nil {
		_ = replacement.Close()
		return err
	}
	if err := replacement.Close(); err != nil {
		return err
	}
	if err := installIndex(ctx, conn, path); err != nil {
		return fmt.Errorf("installing rebuilt index: %w", err)
	}
	return nil
}

func installIndex(ctx context.Context, conn *sql.Conn, path string) error {
	if _, err := conn.ExecContext(ctx, "ATTACH DATABASE ? AS rebuilt", path); err != nil {
		return err
	}

	// Recreate the tables so column order matches the fresh index after ALTER TABLE.
	tables := []string{"branches", "commits", "manifests", "branch_commits", "manifest_licenses", "dependency_changes", "dependency_snapshots"}
	for i := len(tables) - 1; i >= 0; i-- {
		if _, err := conn.ExecContext(ctx, "DROP TABLE IF EXISTS main."+tables[i]); err != nil {
			return err
		}
	}
	if _, err := conn.ExecContext(ctx, indexSchema); err != nil {
		return err
	}
	for _, table := range tables {
		if _, err := conn.ExecContext(ctx, "INSERT INTO main."+table+" SELECT * FROM rebuilt."+table); err != nil {
			return err
		}
	}
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA main.user_version = %d", IndexVersion)); err != nil {
		return err
	}
	return nil
}

// OpenSnapshotCache keeps enrichment data available when the checkout lacks history.
func OpenSnapshotCache(path string) (*DB, error) {
	source, err := open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = source.Close() }()
	dir, err := os.MkdirTemp("", "git-pkgs-snapshot-*")
	if err != nil {
		return nil, err
	}
	copyPath := filepath.Join(dir, "snapshot.sqlite3")
	if _, err := source.Exec("VACUUM INTO ?", copyPath); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("copying snapshot cache: %w", err)
	}
	db, _, err := OpenWithRebuild(copyPath, func(_, _ *DB) error { return nil })
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	db.tempDir = dir
	return db, nil
}

// MissingHistory compares branch membership, since equal commit counts can hide a truncated branch.
func (db *DB) MissingHistory(previous *DB) (bool, error) {
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, "ATTACH DATABASE ? AS previous", previous.path); err != nil {
		return false, err
	}
	defer func() { _, _ = conn.ExecContext(ctx, "DETACH DATABASE previous") }()
	var missing bool
	err = conn.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT bc.branch_id, c.sha FROM previous.branch_commits bc
		JOIN previous.commits c ON c.id = bc.commit_id
		JOIN previous.branches b ON b.id = bc.branch_id
		WHERE COALESCE(b.last_analyzed_sha, '') != ''
		EXCEPT
		SELECT bc.branch_id, c.sha FROM main.branch_commits bc
		JOIN main.commits c ON c.id = bc.commit_id
	)`).Scan(&missing)
	return missing, err
}
