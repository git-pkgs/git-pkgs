package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// localTables hold what cannot be rebuilt from Git: notes and enrichment caches.
var localTables = []string{
	"notes",
	"packages",
	"versions",
	"version_lists",
	"vulnerabilities",
	"vulnerability_packages",
}

// CopyLocalData copies the notes and enrichment caches of the database at
// path into db, whose own must be empty. The other database may have an older
// schema: only the tables and columns that both have are copied.
func (db *DB) CopyLocalData(path string) error {
	ctx := context.Background()

	// An attached database is visible to one connection only.
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("copying notes and caches: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, "ATTACH DATABASE ? AS previous", path); err != nil {
		return fmt.Errorf("attaching previous database: %w", err)
	}
	defer func() { _, _ = conn.ExecContext(ctx, "DETACH DATABASE previous") }()

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("copying notes and caches: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, table := range localTables {
		columns, err := sharedColumns(ctx, tx, table)
		if err != nil {
			return fmt.Errorf("reading columns of %s: %w", table, err)
		}
		if len(columns) == 0 {
			continue
		}
		list := strings.Join(columns, ", ")
		query := fmt.Sprintf("INSERT INTO main.%s (%s) SELECT %s FROM previous.%s", table, list, list, table)
		if _, err := tx.ExecContext(ctx, query); err != nil {
			return fmt.Errorf("copying %s: %w", table, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("copying notes and caches: %w", err)
	}
	return nil
}

// sharedColumns returns the columns that table has in both databases. There
// are none when the previous database doesn't have the table.
func sharedColumns(ctx context.Context, tx *sql.Tx, table string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT name FROM pragma_table_info(?, 'main')
		INTERSECT
		SELECT name FROM pragma_table_info(?, 'previous')
	`, table, table)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var columns []string
	for rows.Next() {
		var column string
		if err := rows.Scan(&column); err != nil {
			return nil, err
		}
		columns = append(columns, column)
	}
	return columns, rows.Err()
}
