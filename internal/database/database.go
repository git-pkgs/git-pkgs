package database

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

const SchemaVersion = 19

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

	db, err := Open(path)
	if err != nil {
		return nil, err
	}

	if err := db.CreateSchema(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("creating schema: %w", err)
	}

	return db, nil
}

// walSuffixes are the files SQLite keeps beside a database in WAL mode.
var walSuffixes = []string{"-wal", "-shm"}

// Remove deletes the database at path and its write-ahead log files. It is
// not an error for any of them to be missing.
func Remove(path string) error {
	if err := removeFile(path); err != nil {
		return err
	}
	return removeWALFiles(path)
}

// Replace moves the database at replacement to path, taking the place of any
// database already there. Both must be closed and checkpointed, so that each
// file holds all of its data.
func Replace(path, replacement string) error {
	// A log left by the old database must not be read as part of the new one.
	if err := removeWALFiles(path); err != nil {
		return err
	}
	if err := os.Rename(replacement, path); err != nil {
		return fmt.Errorf("replacing database: %w", err)
	}
	// The new database is in place, so the replace has succeeded. A log file
	// still beside the old name holds nothing and is left to Remove.
	_ = removeWALFiles(replacement)
	return nil
}

func removeWALFiles(path string) error {
	for _, suffix := range walSuffixes {
		if err := removeFile(path + suffix); err != nil {
			return err
		}
	}
	return nil
}

func removeFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing %s: %w", filepath.Base(path), err)
	}
	return nil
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

	db, err := Open(path)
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

// Checkpoint moves everything in the write-ahead log into the database file,
// so the file can be moved or copied by itself once the database is closed.
// It fails while another connection still needs the log.
func (db *DB) Checkpoint() error {
	var busy, logFrames, checkpointed int
	err := db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &checkpointed)
	if err != nil {
		return fmt.Errorf("checkpointing database: %w", err)
	}
	if busy != 0 {
		return errors.New("checkpointing database: database is in use")
	}
	return nil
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
