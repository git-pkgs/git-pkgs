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

// OpenWithRebuild updates derived history in one transaction after schema migration.
func OpenWithRebuild(path string, rebuild RebuildFunc) (*DB, UpgradeResult, error) {
	db, result, err := openAndUpgrade(path)
	if err != nil || !result.RequiresRebuild() {
		return db, result, err
	}
	if rebuild == nil {
		_ = db.Close()
		return nil, result, &RebuildRequiredError{CurrentVersion: result.ToIndexVersion, TargetVersion: IndexVersion}
	}
	rebuilt, err := db.rebuildIndex(rebuild)
	if err != nil {
		_ = db.Close()
		return nil, result, err
	}
	result.Rebuilt = rebuilt
	result.ToIndexVersion = IndexVersion
	return db, result, nil
}

func (db *DB) rebuildIndex(rebuild RebuildFunc) (bool, error) {
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout = %d", migrationBusyTimeoutMS)); err != nil {
		return false, err
	}
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return false, fmt.Errorf("locking database for rebuild: %w", err)
	}
	var dir string
	defer func() {
		if dir != "" {
			_ = os.RemoveAll(dir)
		}
	}()
	defer func() {
		_, _ = conn.ExecContext(ctx, "ROLLBACK")
		_, _ = conn.ExecContext(ctx, "DETACH DATABASE rebuilt")
	}()

	// Another process may have finished the rebuild while we waited.
	version, err := indexVersion(ctx, conn)
	if err != nil || version == IndexVersion {
		return false, err
	}
	if version > IndexVersion && version != rebuildRequiredIndexVersion {
		return false, fmt.Errorf("unsupported index version %d", version)
	}
	dir, err = os.MkdirTemp(filepath.Dir(db.path), ".git-pkgs-rebuild-*")
	if err != nil {
		return false, err
	}
	path := filepath.Join(dir, "index.sqlite3")
	replacement, err := Create(path)
	if err != nil {
		return false, err
	}
	if err := rebuild(db, replacement); err != nil {
		_ = replacement.Close()
		return false, err
	}
	if err := replacement.Close(); err != nil {
		return false, err
	}
	if err := installIndex(ctx, conn, path); err != nil {
		return false, fmt.Errorf("installing rebuilt index: %w", err)
	}
	return true, nil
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
	_, err := conn.ExecContext(ctx, "COMMIT")
	return err
}
