// Package store provides SQLite WAL persistence for trusted hashes,
// blocked hashes, quarantined artifacts, path metadata cache, config snapshots,
// and append-only audit events.
package store

import (
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

//go:embed schema.sql
var schemaSQL string

// QuarantineMode describes how a quarantined artifact is isolated.
type QuarantineMode string

const (
	ModeMove      QuarantineMode = "move"
	ModeInPlace   QuarantineMode = "in_place"
	ModeAlertOnly QuarantineMode = "alert_only"
)

// QuarantineStatus tracks the lifecycle state of a quarantined artifact.
type QuarantineStatus string

const (
	StatusAuditing QuarantineStatus = "auditing"
	StatusReview   QuarantineStatus = "review"
	StatusBlocked  QuarantineStatus = "blocked"
	StatusApproved QuarantineStatus = "approved"
	StatusRejected QuarantineStatus = "rejected"
)

// QuarantineItem represents an artifact currently or previously in quarantine.
type QuarantineItem struct {
	ID                 string
	Name               string
	Channel            string
	OriginalPath       string
	QuarantinePath     string
	Mode               QuarantineMode
	OrigPermsJSON      string
	SHA256             string
	Status             QuarantineStatus
	StaticFindingsJSON string
	LLMVerdictJSON     string
	DiffText           string
	CreatedAt          int64
	UpdatedAt          int64
}

// TrustEntry records an approved artifact content hash.
type TrustEntry struct {
	SHA256     string
	Verdict    string
	Source     string
	ApprovedBy string
	Notes      string
	ApprovedAt int64
}

// PathCacheEntry caches stat metadata and content hash for fast hook lookups.
type PathCacheEntry struct {
	Path    string
	MtimeNS int64
	Size    int64
	SHA256  string
}

// Store wraps an open SQLite WAL database for skillgate state.
type Store struct {
	db *sql.DB
}

const quarantineColumns = `id, name, channel, original_path, quarantine_path, mode,
	orig_perms_json, sha256, status, static_findings_json, llm_verdict_json,
	diff_text, created_at, updated_at`

type rowScanner interface {
	Scan(dest ...any) error
}

// Open initializes or opens the SQLite database at dbPath in WAL mode with
// 0700 parent directory and 0600 file permissions.
func Open(dbPath string) (*Store, error) {
	if dbPath == "" {
		return nil, errors.New("db path cannot be empty")
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("resolve db path %q: %w", dbPath, err)
	}
	clean := filepath.Clean(absPath)

	parent := filepath.Dir(clean)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, fmt.Errorf("create db parent dir %s: %w", parent, err)
	}

	// Ensure the DB file is created with 0600 before SQLite opens it.
	f, err := os.OpenFile(clean, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("prepare db file %s: %w", clean, err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("close prepared db file %s: %w", clean, err)
	}
	if err := os.Chmod(clean, 0o600); err != nil {
		return nil, fmt.Errorf("chmod db file %s: %w", clean, err)
	}

	dsn := (&url.URL{
		Scheme:   "file",
		Path:     clean,
		RawQuery: "_journal_mode=WAL&_busy_timeout=5000&_synchronous=NORMAL&_txlock=immediate",
	}).String()

	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", clean, err)
	}

	// A single pooled connection per Store handle avoids intra-process write-lock
	// upgrade contention while WAL + busy_timeout coordinates separate handles.
	db.SetMaxOpenConns(1)

	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("configure sqlite pragmas: %w", err)
	}

	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply sqlite schema: %w", err)
	}

	return &Store{db: db}, nil
}

// Close closes the underlying database connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// IsTrusted reports whether sha256 is recorded in trusted_hashes.
func (s *Store) IsTrusted(sha256 string) (*TrustEntry, bool, error) {
	if sha256 == "" {
		return nil, false, nil
	}
	var e TrustEntry
	err := s.db.QueryRow(
		`SELECT sha256, verdict, source, approved_by, notes, approved_at
		 FROM trusted_hashes
		 WHERE sha256 = ?`,
		sha256,
	).Scan(&e.SHA256, &e.Verdict, &e.Source, &e.ApprovedBy, &e.Notes, &e.ApprovedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("query trusted hash %q: %w", sha256, err)
	}
	return &e, true, nil
}

// IsBlocked reports whether sha256 is recorded in blocked_hashes.
func (s *Store) IsBlocked(sha256 string) (bool, error) {
	if sha256 == "" {
		return false, nil
	}
	var one int
	err := s.db.QueryRow(
		`SELECT 1 FROM blocked_hashes WHERE sha256 = ? LIMIT 1`,
		sha256,
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("query blocked hash %q: %w", sha256, err)
	}
	return true, nil
}

// UpsertTrusted inserts or updates a trusted hash entry.
func (s *Store) UpsertTrusted(e TrustEntry) error {
	if e.SHA256 == "" {
		return errors.New("trusted sha256 cannot be empty")
	}
	if e.ApprovedAt == 0 {
		e.ApprovedAt = time.Now().Unix()
	}
	_, err := s.db.Exec(
		`INSERT INTO trusted_hashes (sha256, verdict, source, approved_by, notes, approved_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(sha256) DO UPDATE SET
			verdict = excluded.verdict,
			source = excluded.source,
			approved_by = excluded.approved_by,
			notes = excluded.notes,
			approved_at = excluded.approved_at`,
		e.SHA256, e.Verdict, e.Source, e.ApprovedBy, e.Notes, e.ApprovedAt,
	)
	if err != nil {
		return fmt.Errorf("upsert trusted hash %q: %w", e.SHA256, err)
	}
	return nil
}

// DeleteTrusted removes sha256 from trusted_hashes if present.
func (s *Store) DeleteTrusted(sha256 string) error {
	if sha256 == "" {
		return nil
	}
	if _, err := s.db.Exec(`DELETE FROM trusted_hashes WHERE sha256 = ?`, sha256); err != nil {
		return fmt.Errorf("delete trusted hash %q: %w", sha256, err)
	}
	return nil
}

// AddBlocked inserts or updates a blocked hash entry.
func (s *Store) AddBlocked(sha256, reason string) error {
	if sha256 == "" {
		return errors.New("blocked sha256 cannot be empty")
	}
	now := time.Now().Unix()
	_, err := s.db.Exec(
		`INSERT INTO blocked_hashes (sha256, reason, blocked_at)
		 VALUES (?, ?, ?)
		 ON CONFLICT(sha256) DO UPDATE SET
			reason = excluded.reason,
			blocked_at = excluded.blocked_at`,
		sha256, reason, now,
	)
	if err != nil {
		return fmt.Errorf("add blocked hash %q: %w", sha256, err)
	}
	return nil
}

// UpsertQuarantine inserts or updates a quarantine item.
// On update of an existing item, the original created_at timestamp is preserved.
func (s *Store) UpsertQuarantine(item QuarantineItem) error {
	if item.ID == "" {
		return errors.New("quarantine item id cannot be empty")
	}
	if item.OriginalPath == "" {
		return errors.New("quarantine item original_path cannot be empty")
	}

	now := time.Now().Unix()
	if item.CreatedAt == 0 {
		item.CreatedAt = now
	}
	if item.UpdatedAt == 0 {
		item.UpdatedAt = now
	}

	origPath := cleanPath(item.OriginalPath)
	quarPath := cleanPath(item.QuarantinePath)

	_, err := s.db.Exec(
		`INSERT INTO quarantine_items (
			id, name, channel, original_path, quarantine_path, mode,
			orig_perms_json, sha256, status, static_findings_json, llm_verdict_json,
			diff_text, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			channel = excluded.channel,
			original_path = excluded.original_path,
			quarantine_path = excluded.quarantine_path,
			mode = excluded.mode,
			orig_perms_json = excluded.orig_perms_json,
			sha256 = excluded.sha256,
			status = excluded.status,
			static_findings_json = excluded.static_findings_json,
			llm_verdict_json = excluded.llm_verdict_json,
			diff_text = excluded.diff_text,
			updated_at = excluded.updated_at`,
		item.ID, item.Name, item.Channel, origPath, quarPath, string(item.Mode),
		item.OrigPermsJSON, item.SHA256, string(item.Status), item.StaticFindingsJSON, item.LLMVerdictJSON,
		item.DiffText, item.CreatedAt, item.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("upsert quarantine item %q: %w", item.ID, err)
	}
	return nil
}

// GetQuarantine retrieves a quarantine item by ID, returning sql.ErrNoRows if absent.
func (s *Store) GetQuarantine(id string) (*QuarantineItem, error) {
	if id == "" {
		return nil, fmt.Errorf("get quarantine %q: %w", id, sql.ErrNoRows)
	}
	row := s.db.QueryRow(
		`SELECT `+quarantineColumns+` FROM quarantine_items WHERE id = ?`,
		id,
	)
	item, err := scanQuarantineItem(row)
	if err != nil {
		return nil, fmt.Errorf("get quarantine %q: %w", id, err)
	}
	return &item, nil
}

// FindQuarantineByPath finds the most specific active quarantine item
// (status in auditing, review, blocked) matching path directly or as an ancestor
// directory on a path-separator boundary. Returns (nil, nil) if none match.
func (s *Store) FindQuarantineByPath(path string) (*QuarantineItem, error) {
	if path == "" {
		return nil, nil
	}
	norm := cleanPath(path)

	// Avoid SQL LIKE so '_' and '%' in path names are matched literally.
	row := s.db.QueryRow(
		`SELECT `+quarantineColumns+`
		 FROM quarantine_items
		 WHERE status IN (?, ?, ?)
		   AND (
		     original_path = ?
		     OR (original_path != '/' AND substr(?, 1, length(original_path) + 1) = original_path || '/')
		     OR (original_path = '/' AND substr(?, 1, 1) = '/')
		   )
		 ORDER BY length(original_path) DESC, updated_at DESC
		 LIMIT 1`,
		string(StatusAuditing), string(StatusReview), string(StatusBlocked),
		norm, norm, norm,
	)
	item, err := scanQuarantineItem(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("find quarantine by path %q: %w", path, err)
	}
	return &item, nil
}

// ListQuarantine returns quarantine items, optionally including resolved
// (approved/rejected) entries, ordered newest first.
func (s *Store) ListQuarantine(includeResolved bool) ([]QuarantineItem, error) {
	query := `SELECT ` + quarantineColumns + ` FROM quarantine_items`
	var args []any
	if !includeResolved {
		query += ` WHERE status IN (?, ?, ?)`
		args = append(args, string(StatusAuditing), string(StatusReview), string(StatusBlocked))
	}
	query += ` ORDER BY created_at DESC, id ASC`

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list quarantine: %w", err)
	}
	defer rows.Close()

	items := make([]QuarantineItem, 0)
	for rows.Next() {
		item, err := scanQuarantineItem(rows)
		if err != nil {
			return nil, fmt.Errorf("scan quarantine item: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate quarantine items: %w", err)
	}
	return items, nil
}

// GetPathCache looks up cached stat and hash metadata for path.
func (s *Store) GetPathCache(path string) (*PathCacheEntry, bool, error) {
	if path == "" {
		return nil, false, nil
	}
	norm := cleanPath(path)
	var e PathCacheEntry
	err := s.db.QueryRow(
		`SELECT path, mtime_ns, size, sha256 FROM path_cache WHERE path = ?`,
		norm,
	).Scan(&e.Path, &e.MtimeNS, &e.Size, &e.SHA256)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("get path cache %q: %w", path, err)
	}
	return &e, true, nil
}

// PutPathCache inserts or updates a path_cache entry.
func (s *Store) PutPathCache(e PathCacheEntry) error {
	if e.Path == "" {
		return errors.New("path_cache path cannot be empty")
	}
	norm := cleanPath(e.Path)
	now := time.Now().Unix()
	_, err := s.db.Exec(
		`INSERT INTO path_cache (path, mtime_ns, size, sha256, updated_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(path) DO UPDATE SET
			mtime_ns = excluded.mtime_ns,
			size = excluded.size,
			sha256 = excluded.sha256,
			updated_at = excluded.updated_at`,
		norm, e.MtimeNS, e.Size, e.SHA256, now,
	)
	if err != nil {
		return fmt.Errorf("put path cache %q: %w", e.Path, err)
	}
	return nil
}

// GetConfigSnapshot retrieves the last stored SHA-256 and content for path.
func (s *Store) GetConfigSnapshot(path string) (string, string, bool, error) {
	if path == "" {
		return "", "", false, nil
	}
	norm := cleanPath(path)
	var sha, content string
	err := s.db.QueryRow(
		`SELECT sha256, content FROM config_snapshots WHERE path = ?`,
		norm,
	).Scan(&sha, &content)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, fmt.Errorf("get config snapshot %q: %w", path, err)
	}
	return sha, content, true, nil
}

// PutConfigSnapshot inserts or updates the stored snapshot for path.
func (s *Store) PutConfigSnapshot(path, sha256, content string) error {
	if path == "" {
		return errors.New("config snapshot path cannot be empty")
	}
	norm := cleanPath(path)
	now := time.Now().Unix()
	_, err := s.db.Exec(
		`INSERT INTO config_snapshots (path, sha256, content, updated_at)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(path) DO UPDATE SET
			sha256 = excluded.sha256,
			content = excluded.content,
			updated_at = excluded.updated_at`,
		norm, sha256, content, now,
	)
	if err != nil {
		return fmt.Errorf("put config snapshot %q: %w", path, err)
	}
	return nil
}

// AppendEvent appends an audit event row to audit_events.
func (s *Store) AppendEvent(kind, artifactPath, sha256, detail string) error {
	if kind == "" {
		return errors.New("audit event kind cannot be empty")
	}
	now := time.Now().Unix()
	_, err := s.db.Exec(
		`INSERT INTO audit_events (kind, artifact_path, sha256, detail, created_at)
		 VALUES (?, ?, ?, ?, ?)`,
		kind, cleanPath(artifactPath), sha256, detail, now,
	)
	if err != nil {
		return fmt.Errorf("append audit event %q: %w", kind, err)
	}
	return nil
}

// Stats returns counts of trusted hashes, blocked hashes, and pending quarantine items.
func (s *Store) Stats() (trustedCount, blockedCount, pendingCount int, err error) {
	err = s.db.QueryRow(
		`SELECT
			(SELECT COUNT(*) FROM trusted_hashes),
			(SELECT COUNT(*) FROM blocked_hashes),
			(SELECT COUNT(*) FROM quarantine_items WHERE status IN (?, ?, ?))`,
		string(StatusAuditing), string(StatusReview), string(StatusBlocked),
	).Scan(&trustedCount, &blockedCount, &pendingCount)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("query stats: %w", err)
	}
	return trustedCount, blockedCount, pendingCount, nil
}

// CountOldEvents returns the number of audit_events rows older than olderThanUnix.
func (s *Store) CountOldEvents(olderThanUnix int64) (int64, error) {
	var n int64
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE created_at < ?`, olderThanUnix).Scan(&n); err != nil {
		return 0, fmt.Errorf("count old audit events: %w", err)
	}
	return n, nil
}

// PruneOldEvents deletes audit_events rows older than olderThanUnix and returns the number removed.
func (s *Store) PruneOldEvents(olderThanUnix int64) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM audit_events WHERE created_at < ?`, olderThanUnix)
	if err != nil {
		return 0, fmt.Errorf("prune old audit events: %w", err)
	}
	return res.RowsAffected()
}

// ListResolvedQuarantineOlderThan returns approved/rejected quarantine items updated before olderThanUnix.
func (s *Store) ListResolvedQuarantineOlderThan(olderThanUnix int64) ([]QuarantineItem, error) {
	rows, err := s.db.Query(
		`SELECT `+quarantineColumns+`
		 FROM quarantine_items
		 WHERE status IN (?, ?) AND updated_at < ?
		 ORDER BY updated_at ASC`,
		string(StatusApproved), string(StatusRejected), olderThanUnix,
	)
	if err != nil {
		return nil, fmt.Errorf("list old resolved quarantine items: %w", err)
	}
	defer rows.Close()

	var items []QuarantineItem
	for rows.Next() {
		item, err := scanQuarantineItem(rows)
		if err != nil {
			return nil, fmt.Errorf("scan old resolved quarantine item: %w", err)
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// DeleteResolvedQuarantine deletes a resolved (approved/rejected) quarantine record by ID.
func (s *Store) DeleteResolvedQuarantine(id string) error {
	if id == "" {
		return nil
	}
	_, err := s.db.Exec(
		`DELETE FROM quarantine_items WHERE id = ? AND status IN (?, ?)`,
		id, string(StatusApproved), string(StatusRejected),
	)
	if err != nil {
		return fmt.Errorf("delete resolved quarantine %q: %w", id, err)
	}
	return nil
}

// AllQuarantineIDs returns a set of every quarantine item ID currently recorded in SQLite.
func (s *Store) AllQuarantineIDs() (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT id FROM quarantine_items`)
	if err != nil {
		return nil, fmt.Errorf("list quarantine ids: %w", err)
	}
	defer rows.Close()

	ids := make(map[string]bool)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan quarantine id: %w", err)
		}
		ids[id] = true
	}
	return ids, rows.Err()
}

// CheckpointWAL truncates the SQLite WAL file after pruning.
func (s *Store) CheckpointWAL() error {
	if _, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE);`); err != nil {
		return fmt.Errorf("checkpoint WAL: %w", err)
	}
	return nil
}

func scanQuarantineItem(r rowScanner) (QuarantineItem, error) {
	var item QuarantineItem
	var mode, status string
	err := r.Scan(
		&item.ID,
		&item.Name,
		&item.Channel,
		&item.OriginalPath,
		&item.QuarantinePath,
		&mode,
		&item.OrigPermsJSON,
		&item.SHA256,
		&status,
		&item.StaticFindingsJSON,
		&item.LLMVerdictJSON,
		&item.DiffText,
		&item.CreatedAt,
		&item.UpdatedAt,
	)
	if err != nil {
		return QuarantineItem{}, err
	}
	item.Mode = QuarantineMode(mode)
	item.Status = QuarantineStatus(status)
	return item, nil
}

func cleanPath(p string) string {
	if p == "" {
		return ""
	}
	return filepath.Clean(p)
}
