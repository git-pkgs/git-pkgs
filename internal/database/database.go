package database

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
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
	path string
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

func openAndUpgrade(path string) (*DB, UpgradeResult, error) {
	db, err := open(path)
	if err != nil {
		return nil, UpgradeResult{}, err
	}

	result, err := db.UpgradeSchema()
	if err != nil {
		_ = db.Close()
		return nil, result, err
	}

	return db, result, nil
}

func open(path string) (*DB, error) {
	sqlDB, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	db := &DB{DB: sqlDB, path: path}
	if err := db.OptimizeForReads(); err != nil {
		_ = sqlDB.Close()
		var sqliteErr *sqlite.Error
		if errors.As(err, &sqliteErr) && sqliteErr.Code() == sqlite3.SQLITE_READONLY_DIRECTORY && standaloneDatabase(path) {
			// A standalone WAL database needs immutable mode when SQLite cannot create sidecars.
			abs, err := filepath.Abs(path)
			if err != nil {
				return nil, err
			}
			u := url.URL{Scheme: "file", Path: filepath.ToSlash(abs), RawQuery: "mode=ro&immutable=1"}
			db.DB, err = sql.Open("sqlite", u.String())
			return db, err
		}
		return nil, fmt.Errorf("optimizing database: %w", err)
	}

	return db, nil
}

func standaloneDatabase(path string) bool {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Stat(path + suffix); !os.IsNotExist(err) {
			return false
		}
	}
	return true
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
	_, err := db.Exec(`
		PRAGMA synchronous = NORMAL;
		PRAGMA journal_mode = WAL;
	`)
	return err
}
