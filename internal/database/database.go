package database

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

const (
	// SchemaVersion changes when the SQLite schema changes.
	SchemaVersion = 19
	// IndexVersion changes when existing Git history must be processed again,
	// including parser changes and new derived data.
	IndexVersion = 1
)

type DB struct {
	*sql.DB
	path    string
	tempDir string
}

func (db *DB) Close() error {
	err := db.DB.Close()
	if db.tempDir != "" {
		if cleanupErr := os.RemoveAll(db.tempDir); err == nil {
			err = cleanupErr
		}
	}
	return err
}

func Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func Create(path string) (*DB, error) {
	if err := ensureParentDir(path); err != nil {
		return nil, err
	}

	if Exists(path) {
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("removing existing database: %w", err)
		}
	}

	db, err := open(path)
	if err != nil {
		return nil, err
	}

	if err := db.CreateSchema(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("creating schema: %w", err)
	}

	return db, nil
}

// OpenOrCreate opens an existing database or creates a new one if it doesn't exist.
func OpenOrCreate(path string) (*DB, bool, error) {
	existed := Exists(path)
	if existed {
		db, err := Open(path)
		return db, true, err
	}
	if err := ensureParentDir(path); err != nil {
		return nil, false, err
	}

	db, err := open(path)
	if err != nil {
		return nil, false, err
	}

	if err := db.CreateSchema(); err != nil {
		_ = db.Close()
		return nil, false, fmt.Errorf("creating schema: %w", err)
	}

	return db, false, nil
}

func ensureParentDir(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("creating database directory: %w", err)
	}
	return nil
}

func Open(path string) (*DB, error) {
	db, _, err := OpenWithRebuild(path, nil)
	return db, err
}

func open(path string) (*DB, error) {
	sqlDB, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	db := &DB{DB: sqlDB, path: path}
	if err := db.OptimizeForReads(); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("optimizing database: %w", err)
	}

	return db, nil
}

func (db *DB) OptimizeForBulkWrites() error {
	_, err := db.Exec(`
		PRAGMA synchronous = OFF;
		PRAGMA journal_mode = WAL;
		PRAGMA cache_size = -64000;
	`)
	return err
}

func (db *DB) OptimizeForReads() error {
	// The first WAL reader may be recovering the shared-memory index.
	_, err := db.Exec(fmt.Sprintf(`
		PRAGMA busy_timeout = %d;
		PRAGMA synchronous = NORMAL;
		PRAGMA journal_mode = WAL;
	`, migrationBusyTimeoutMS))
	return err
}
