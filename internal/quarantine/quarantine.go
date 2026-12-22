// Package quarantine isolates suspicious artifacts according to their channel
// (atomic move for global installs, reversible in-place chmod 000 for auto-sync
// and project hidden harness dirs, and diff-only alerts for shared configs/lockfiles).
package quarantine

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/notcodev/skillgate/internal/artifact"
	"github.com/notcodev/skillgate/internal/store"
)

const (
	permMask        = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky
	diffContextSize = 3
	maxLCSCells     = 1_000_000
)

// SuppressFunc notifies the filesystem watcher to ignore daemon-initiated mutations for path.
type SuppressFunc func(path string)

// Manager performs channel-aware quarantine, release, and rejection operations.
type Manager struct {
	quarantineDir string
	store         *store.Store
	suppress      SuppressFunc
}

type quarantineMeta struct {
	ID             string                 `json:"id"`
	Name           string                 `json:"name"`
	Channel        string                 `json:"channel"`
	OriginalPath   string                 `json:"original_path"`
	QuarantinePath string                 `json:"quarantine_path,omitempty"`
	Mode           store.QuarantineMode   `json:"mode"`
	SHA256         string                 `json:"sha256"`
	Status         store.QuarantineStatus `json:"status"`
	CreatedAt      int64                  `json:"created_at"`
	UpdatedAt      int64                  `json:"updated_at"`
}

type permEntry struct {
	rel  string
	path string
	mode fs.FileMode
}

type diffOpKind uint8

const (
	diffEqual diffOpKind = iota
	diffDelete
	diffInsert
)

type diffOp struct {
	kind diffOpKind
	line string
}

// NewManager creates a Manager storing ModeMove payloads under quarantineDir.
func NewManager(quarantineDir string, st *store.Store, suppress SuppressFunc) *Manager {
	dir := ""
	if quarantineDir != "" {
		dir = cleanAbsPath(quarantineDir)
	}
	return &Manager{
		quarantineDir: dir,
		store:         st,
		suppress:      suppress,
	}
}

// Quarantine isolates art according to its channel and records the item in Store.
func (m *Manager) Quarantine(art artifact.Artifact, sha256 string) (store.QuarantineItem, error) {
	mode, err := modeForChannel(art.Channel)
	if err != nil {
		return store.QuarantineItem{}, err
	}
	return m.QuarantineWithMode(art, sha256, mode)
}

// QuarantineWithMode isolates art using an explicit QuarantineMode override
// (for example, ModeAlertOnly when auto_sync_mode="alert" is configured).
func (m *Manager) QuarantineWithMode(art artifact.Artifact, sha256 string, mode store.QuarantineMode) (store.QuarantineItem, error) {
	if m == nil || m.store == nil {
		return store.QuarantineItem{}, errors.New("quarantine store cannot be nil")
	}
	if strings.TrimSpace(art.Root) == "" {
		return store.QuarantineItem{}, errors.New("artifact root cannot be empty")
	}

	origPath := cleanAbsPath(art.Root)
	name := art.Name
	if name == "" {
		name = filepath.Base(origPath)
	}

	id, err := newID()
	if err != nil {
		return store.QuarantineItem{}, fmt.Errorf("generate quarantine id: %w", err)
	}
	now := time.Now().Unix()

	switch mode {
	case store.ModeMove:
		return m.quarantineMove(id, name, art, origPath, sha256, now)
	case store.ModeInPlace:
		return m.quarantineInPlace(id, name, art, origPath, sha256, now)
	case store.ModeAlertOnly:
		return m.quarantineAlertOnly(id, name, art, origPath, sha256, now)
	default:
		return store.QuarantineItem{}, fmt.Errorf("unsupported quarantine mode %q", mode)
	}
}

// Release restores a quarantined artifact (moving it back, restoring modes top-down,
// or recording the approved config snapshot for alert-only items).
func (m *Manager) Release(item store.QuarantineItem) error {
	if m == nil || m.store == nil {
		return errors.New("quarantine store cannot be nil")
	}
	if item.ID == "" {
		return errors.New("quarantine item id cannot be empty")
	}
	if item.OriginalPath == "" {
		return errors.New("quarantine item original_path cannot be empty")
	}

	now := time.Now().Unix()
	switch item.Mode {
	case store.ModeMove:
		if item.QuarantinePath == "" {
			return fmt.Errorf("release move item %q: empty quarantine_path", item.ID)
		}
		origPath := cleanAbsPath(item.OriginalPath)
		payloadPath := cleanAbsPath(item.QuarantinePath)
		if _, err := os.Lstat(origPath); err == nil {
			return fmt.Errorf("release move item %q: destination %s already exists", item.ID, origPath)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("lstat destination %s: %w", origPath, err)
		}
		if err := os.MkdirAll(filepath.Dir(origPath), 0o755); err != nil {
			return fmt.Errorf("create destination parent for %s: %w", origPath, err)
		}
		m.suppressPath(payloadPath)
		m.suppressPath(origPath)
		if err := movePath(payloadPath, origPath); err != nil {
			return fmt.Errorf("restore payload %s -> %s: %w", payloadPath, origPath, err)
		}
		item.Status = store.StatusApproved
		item.UpdatedAt = now
		if err := m.store.UpsertQuarantine(item); err != nil {
			m.suppressPath(origPath)
			m.suppressPath(payloadPath)
			_ = movePath(origPath, payloadPath)
			return fmt.Errorf("persist released item %q: %w", item.ID, err)
		}
		return updateMetaIfDirExists(filepath.Dir(payloadPath), item)

	case store.ModeInPlace:
		perms, err := parseAndValidatePerms(item.OrigPermsJSON)
		if err != nil {
			return fmt.Errorf("release in-place item %q: %w", item.ID, err)
		}
		origPath := cleanAbsPath(item.OriginalPath)
		if err := m.restorePermsTopDown(origPath, perms); err != nil {
			return fmt.Errorf("restore permissions for %s: %w", origPath, err)
		}
		item.Status = store.StatusApproved
		item.UpdatedAt = now
		return m.store.UpsertQuarantine(item)

	case store.ModeAlertOnly:
		origPath := cleanAbsPath(item.OriginalPath)
		if info, statErr := os.Stat(origPath); statErr == nil && !info.IsDir() {
			currBytes, err := os.ReadFile(origPath)
			if err == nil {
				if err := m.store.PutConfigSnapshot(origPath, item.SHA256, string(currBytes)); err != nil {
					return fmt.Errorf("update approved snapshot for %s: %w", origPath, err)
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("read %s for snapshot update: %w", origPath, err)
			}
		}
		item.Status = store.StatusApproved
		item.UpdatedAt = now
		return m.store.UpsertQuarantine(item)

	default:
		return fmt.Errorf("unsupported quarantine mode %q", item.Mode)
	}
}

// Reject marks item as rejected. When deleteFiles is true, ModeMove payloads and
// ModeInPlace artifacts are removed; ModeAlertOnly shared configs/lockfiles are never deleted.
func (m *Manager) Reject(item store.QuarantineItem, deleteFiles bool) error {
	if m == nil || m.store == nil {
		return errors.New("quarantine store cannot be nil")
	}
	if item.ID == "" {
		return errors.New("quarantine item id cannot be empty")
	}

	now := time.Now().Unix()
	switch item.Mode {
	case store.ModeMove:
		if deleteFiles && item.QuarantinePath != "" {
			payloadPath := cleanAbsPath(item.QuarantinePath)
			m.suppressPath(payloadPath)
			if err := os.RemoveAll(payloadPath); err != nil {
				return fmt.Errorf("remove payload %s: %w", payloadPath, err)
			}
		}
		item.Status = store.StatusRejected
		item.UpdatedAt = now
		if err := m.store.UpsertQuarantine(item); err != nil {
			return err
		}
		if item.QuarantinePath != "" {
			return updateMetaIfDirExists(filepath.Dir(cleanAbsPath(item.QuarantinePath)), item)
		}
		return nil

	case store.ModeInPlace:
		if deleteFiles && item.OriginalPath != "" {
			origPath := cleanAbsPath(item.OriginalPath)
			if item.OrigPermsJSON != "" {
				perms, err := parseAndValidatePerms(item.OrigPermsJSON)
				if err != nil {
					return fmt.Errorf("reject in-place item %q: %w", item.ID, err)
				}
				m.unlockDirsTopDown(origPath, perms)
			}
			m.suppressPath(origPath)
			if err := os.RemoveAll(origPath); err != nil {
				return fmt.Errorf("remove rejected artifact %s: %w", origPath, err)
			}
		}
		item.Status = store.StatusRejected
		item.UpdatedAt = now
		return m.store.UpsertQuarantine(item)

	case store.ModeAlertOnly:
		// Never delete or mutate shared harness configs or lockfiles.
		item.Status = store.StatusRejected
		item.UpdatedAt = now
		return m.store.UpsertQuarantine(item)

	default:
		return fmt.Errorf("unsupported quarantine mode %q", item.Mode)
	}
}

func (m *Manager) quarantineMove(id, name string, art artifact.Artifact, origPath, sha256 string, now int64) (store.QuarantineItem, error) {
	if m.quarantineDir == "" {
		return store.QuarantineItem{}, errors.New("quarantine directory cannot be empty for move mode")
	}

	// If a global harness entry is a symlink to another canonical location (e.g.
	// ~/.claude/skills/foo -> ~/.agents/skills/foo), move the target once and leave
	// the symlink intact. Checking ModeSymlink avoids rewriting /var -> /private/var
	// on macOS for ordinary directories.
	if art.CanonicalTarget != "" {
		canon := cleanAbsPath(art.CanonicalTarget)
		if canon != origPath {
			if linfo, err := os.Lstat(origPath); err == nil && linfo.Mode()&os.ModeSymlink != 0 {
				origPath = canon
			}
		}
	}

	if _, err := os.Lstat(origPath); err != nil {
		return store.QuarantineItem{}, fmt.Errorf("lstat %s: %w", origPath, err)
	}

	if err := os.MkdirAll(m.quarantineDir, 0o700); err != nil {
		return store.QuarantineItem{}, fmt.Errorf("create quarantine dir %s: %w", m.quarantineDir, err)
	}

	itemDir := filepath.Join(m.quarantineDir, id)
	if err := os.Mkdir(itemDir, 0o700); err != nil {
		return store.QuarantineItem{}, fmt.Errorf("create quarantine item dir %s: %w", itemDir, err)
	}
	payloadPath := filepath.Join(itemDir, "payload")

	m.suppressPath(origPath)
	m.suppressPath(payloadPath)
	if err := movePath(origPath, payloadPath); err != nil {
		_ = os.RemoveAll(itemDir)
		return store.QuarantineItem{}, fmt.Errorf("move %s -> %s: %w", origPath, payloadPath, err)
	}

	item := store.QuarantineItem{
		ID:             id,
		Name:           name,
		Channel:        string(art.Channel),
		OriginalPath:   origPath,
		QuarantinePath: payloadPath,
		Mode:           store.ModeMove,
		SHA256:         sha256,
		Status:         store.StatusAuditing,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	if err := writeMeta(itemDir, item); err != nil {
		return store.QuarantineItem{}, m.rollbackMove(itemDir, payloadPath, origPath, err)
	}

	if err := m.store.UpsertQuarantine(item); err != nil {
		return store.QuarantineItem{}, m.rollbackMove(itemDir, payloadPath, origPath, err)
	}

	return item, nil
}

func (m *Manager) rollbackMove(itemDir, payloadPath, origPath string, cause error) error {
	m.suppressPath(payloadPath)
	m.suppressPath(origPath)
	if _, err := os.Lstat(origPath); err == nil {
		return fmt.Errorf("%w (rollback skipped because %s already exists; payload preserved at %s)", cause, origPath, payloadPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w (rollback lstat %s failed; payload preserved at %s: %w)", cause, origPath, payloadPath, err)
	}
	if rbErr := movePath(payloadPath, origPath); rbErr != nil {
		return fmt.Errorf("%w (rollback move failed; payload preserved at %s: %w)", cause, payloadPath, rbErr)
	}
	_ = os.RemoveAll(itemDir)
	return cause
}

func (m *Manager) quarantineInPlace(id, name string, art artifact.Artifact, origPath, sha256 string, now int64) (store.QuarantineItem, error) {
	rootInfo, err := os.Lstat(origPath)
	if err != nil {
		return store.QuarantineItem{}, fmt.Errorf("lstat %s: %w", origPath, err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 {
		return store.QuarantineItem{}, fmt.Errorf("refusing in-place quarantine on symlink %s", origPath)
	}

	perms := make(map[string]uint32)
	var files, dirs []permEntry

	switch {
	case rootInfo.Mode().IsRegular():
		mode := rootInfo.Mode() & permMask
		perms["."] = uint32(mode)
		files = append(files, permEntry{rel: ".", path: origPath, mode: mode})
	case rootInfo.IsDir():
		if err := collectInPlaceEntries(origPath, "", perms, &files, &dirs); err != nil {
			return store.QuarantineItem{}, err
		}
	default:
		return store.QuarantineItem{}, fmt.Errorf("unsupported file type for in-place quarantine: %s", origPath)
	}

	slices.SortFunc(files, compareDeepestFirst)
	slices.SortFunc(dirs, compareDeepestFirst)

	locked := make(map[string]uint32, len(perms))
	for _, entry := range files {
		m.suppressPath(entry.path)
		if err := os.Chmod(entry.path, 0o000); err != nil {
			_ = m.restorePermsTopDown(origPath, locked)
			return store.QuarantineItem{}, fmt.Errorf("lock file %s: %w", entry.path, err)
		}
		locked[entry.rel] = uint32(entry.mode)
	}
	for _, entry := range dirs {
		m.suppressPath(entry.path)
		if err := os.Chmod(entry.path, 0o000); err != nil {
			_ = m.restorePermsTopDown(origPath, locked)
			return store.QuarantineItem{}, fmt.Errorf("lock dir %s: %w", entry.path, err)
		}
		locked[entry.rel] = uint32(entry.mode)
	}

	permsJSON, err := json.Marshal(perms)
	if err != nil {
		_ = m.restorePermsTopDown(origPath, locked)
		return store.QuarantineItem{}, fmt.Errorf("marshal orig perms: %w", err)
	}

	item := store.QuarantineItem{
		ID:            id,
		Name:          name,
		Channel:       string(art.Channel),
		OriginalPath:  origPath,
		Mode:          store.ModeInPlace,
		OrigPermsJSON: string(permsJSON),
		SHA256:        sha256,
		Status:        store.StatusAuditing,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	if err := m.store.UpsertQuarantine(item); err != nil {
		_ = m.restorePermsTopDown(origPath, locked)
		return store.QuarantineItem{}, err
	}

	return item, nil
}

func (m *Manager) quarantineAlertOnly(id, name string, art artifact.Artifact, origPath, sha256 string, now int64) (store.QuarantineItem, error) {
	info, err := os.Lstat(origPath)
	if err != nil {
		return store.QuarantineItem{}, fmt.Errorf("lstat %s: %w", origPath, err)
	}
	diffText := ""
	if info.IsDir() {
		if art.Channel == artifact.ChannelSharedConfig || art.Channel == artifact.ChannelLockfile {
			return store.QuarantineItem{}, fmt.Errorf("alert-only artifact must be a file: %s", origPath)
		}
	} else {
		currBytes, err := os.ReadFile(origPath)
		if err != nil {
			return store.QuarantineItem{}, fmt.Errorf("read %s: %w", origPath, err)
		}
		currContent := string(currBytes)

		_, prevContent, found, err := m.store.GetConfigSnapshot(origPath)
		if err != nil {
			return store.QuarantineItem{}, err
		}

		if !found || prevContent != currContent {
			diffText = unifiedDiff(filepath.Base(origPath), prevContent, currContent, found)
		}
	}

	item := store.QuarantineItem{
		ID:           id,
		Name:         name,
		Channel:      string(art.Channel),
		OriginalPath: origPath,
		Mode:         store.ModeAlertOnly,
		SHA256:       sha256,
		Status:       store.StatusReview,
		DiffText:     diffText,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := m.store.UpsertQuarantine(item); err != nil {
		return store.QuarantineItem{}, err
	}
	return item, nil
}

func (m *Manager) restorePermsTopDown(origPath string, perms map[string]uint32) error {
	if rootInfo, err := os.Lstat(origPath); err == nil && rootInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("root path %s was replaced with a symlink", origPath)
	}

	keys := make([]string, 0, len(perms))
	for rel := range perms {
		keys = append(keys, rel)
	}
	slices.SortFunc(keys, compareShallowestFirst)

	var dirs []permEntry
	var errs []error
	symlinkPrefixes := make(map[string]bool)

	for _, rel := range keys {
		if hasSymlinkPrefix(rel, symlinkPrefixes) {
			continue
		}
		fullPath := joinRel(origPath, rel)
		info, err := os.Lstat(fullPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && rel != "." {
				continue
			}
			errs = append(errs, fmt.Errorf("lstat %s: %w", fullPath, err))
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if rel == "." {
				errs = append(errs, fmt.Errorf("root path %s was replaced with a symlink", fullPath))
				break
			}
			symlinkPrefixes[rel] = true
			continue
		}

		targetMode := fs.FileMode(perms[rel]) & permMask
		if info.IsDir() {
			dirs = append(dirs, permEntry{rel: rel, path: fullPath, mode: targetMode})
			m.suppressPath(fullPath)
			if err := os.Chmod(fullPath, 0o700); err != nil {
				errs = append(errs, fmt.Errorf("chmod 0700 %s: %w", fullPath, err))
			}
			continue
		}
		m.suppressPath(fullPath)
		if err := os.Chmod(fullPath, targetMode); err != nil {
			errs = append(errs, fmt.Errorf("chmod %#o %s: %w", targetMode, fullPath, err))
		}
	}

	for i := len(dirs) - 1; i >= 0; i-- {
		d := dirs[i]
		m.suppressPath(d.path)
		if err := os.Chmod(d.path, d.mode); err != nil {
			errs = append(errs, fmt.Errorf("chmod %#o %s: %w", d.mode, d.path, err))
		}
	}

	return errors.Join(errs...)
}

func (m *Manager) unlockDirsTopDown(origPath string, perms map[string]uint32) {
	keys := make([]string, 0, len(perms))
	for rel := range perms {
		keys = append(keys, rel)
	}
	slices.SortFunc(keys, compareShallowestFirst)

	symlinkPrefixes := make(map[string]bool)
	for _, rel := range keys {
		if hasSymlinkPrefix(rel, symlinkPrefixes) {
			continue
		}
		fullPath := joinRel(origPath, rel)
		info, err := os.Lstat(fullPath)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			symlinkPrefixes[rel] = true
			continue
		}
		if info.IsDir() {
			m.suppressPath(fullPath)
			_ = os.Chmod(fullPath, 0o700)
		}
	}
}

func (m *Manager) suppressPath(path string) {
	if m.suppress != nil && path != "" {
		m.suppress(path)
	}
}

func modeForChannel(ch artifact.Channel) (store.QuarantineMode, error) {
	switch ch {
	case artifact.ChannelGlobal:
		return store.ModeMove, nil
	case artifact.ChannelAutoSync, artifact.ChannelProject:
		return store.ModeInPlace, nil
	case artifact.ChannelSharedConfig, artifact.ChannelLockfile:
		return store.ModeAlertOnly, nil
	default:
		return "", fmt.Errorf("unsupported artifact channel %q", ch)
	}
}

func collectInPlaceEntries(dir, relPrefix string, perms map[string]uint32, files, dirs *[]permEntry) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("lstat %s: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil
	}

	rel := "."
	if relPrefix != "" {
		rel = relPrefix
	}
	mode := info.Mode() & permMask
	perms[rel] = uint32(mode)
	*dirs = append(*dirs, permEntry{rel: rel, path: dir, mode: mode})

	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("readdir %s: %w", dir, err)
	}
	for _, de := range entries {
		name := de.Name()
		if name == ".git" {
			continue
		}
		fullPath := filepath.Join(dir, name)
		childRel := name
		if relPrefix != "" {
			childRel = relPrefix + "/" + name
		}
		einfo, err := os.Lstat(fullPath)
		if err != nil {
			return fmt.Errorf("lstat %s: %w", fullPath, err)
		}
		if einfo.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if einfo.IsDir() {
			if err := collectInPlaceEntries(fullPath, childRel, perms, files, dirs); err != nil {
				return err
			}
			continue
		}
		if einfo.Mode().IsRegular() {
			fmode := einfo.Mode() & permMask
			perms[childRel] = uint32(fmode)
			*files = append(*files, permEntry{rel: childRel, path: fullPath, mode: fmode})
		}
	}
	return nil
}

func parseAndValidatePerms(raw string) (map[string]uint32, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("orig_perms_json is empty")
	}
	var perms map[string]uint32
	if err := json.Unmarshal([]byte(raw), &perms); err != nil {
		return nil, fmt.Errorf("parse orig_perms_json: %w", err)
	}
	for rel := range perms {
		if rel == "." {
			continue
		}
		if rel == "" || strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) {
			return nil, fmt.Errorf("invalid relative path %q in orig_perms_json", rel)
		}
		cleaned := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
		if cleaned == ".." || strings.HasPrefix(cleaned, "../") || cleaned != rel {
			return nil, fmt.Errorf("unsafe relative path %q in orig_perms_json", rel)
		}
	}
	return perms, nil
}

func relDepth(rel string) int {
	if rel == "." {
		return 0
	}
	return strings.Count(rel, "/") + 1
}

func compareShallowestFirst(a, b string) int {
	da, db := relDepth(a), relDepth(b)
	if da != db {
		return da - db
	}
	return strings.Compare(a, b)
}

func compareDeepestFirst(a, b permEntry) int {
	da, db := relDepth(a.rel), relDepth(b.rel)
	if da != db {
		return db - da
	}
	return strings.Compare(b.rel, a.rel)
}

func hasSymlinkPrefix(rel string, symlinkPrefixes map[string]bool) bool {
	if len(symlinkPrefixes) == 0 {
		return false
	}
	if symlinkPrefixes["."] {
		return true
	}
	cur := rel
	for {
		idx := strings.LastIndexByte(cur, '/')
		if idx < 0 {
			return false
		}
		cur = cur[:idx]
		if symlinkPrefixes[cur] {
			return true
		}
	}
}

func joinRel(origPath, rel string) string {
	if rel == "." {
		return origPath
	}
	return filepath.Join(origPath, filepath.FromSlash(rel))
}

func movePath(src, dst string) error {
	err := os.Rename(src, dst)
	if err == nil {
		return nil
	}
	if !errors.Is(err, syscall.EXDEV) {
		return err
	}
	if err := copyEntry(src, dst); err != nil {
		_ = os.RemoveAll(dst)
		return err
	}
	return os.RemoveAll(src)
}

func copyEntry(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(target, dst)
	}
	if info.IsDir() {
		if err := os.Mkdir(dst, 0o700); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, de := range entries {
			if err := copyEntry(filepath.Join(src, de.Name()), filepath.Join(dst, de.Name())); err != nil {
				return err
			}
		}
		return os.Chmod(dst, info.Mode()&permMask)
	}
	if info.Mode().IsRegular() {
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode()&permMask)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	}
	return fmt.Errorf("unsupported file type for cross-device move: %s", src)
}

func writeMeta(itemDir string, item store.QuarantineItem) error {
	meta := quarantineMeta{
		ID:             item.ID,
		Name:           item.Name,
		Channel:        item.Channel,
		OriginalPath:   item.OriginalPath,
		QuarantinePath: item.QuarantinePath,
		Mode:           item.Mode,
		SHA256:         item.SHA256,
		Status:         item.Status,
		CreatedAt:      item.CreatedAt,
		UpdatedAt:      item.UpdatedAt,
	}
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal meta.json: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(itemDir, ".meta-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp meta.json: %w", err)
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod temp meta.json: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp meta.json: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp meta.json: %w", err)
	}
	if err := os.Rename(tmpPath, filepath.Join(itemDir, "meta.json")); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename meta.json: %w", err)
	}
	return nil
}

func updateMetaIfDirExists(itemDir string, item store.QuarantineItem) error {
	info, err := os.Stat(itemDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !info.IsDir() {
		return nil
	}
	return writeMeta(itemDir, item)
}

func newID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func cleanAbsPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	return filepath.Clean(abs)
}

func unifiedDiff(name, prev, curr string, hadPrev bool) string {
	oldLines := splitLines(prev)
	newLines := splitLines(curr)

	ops := computeDiffOps(oldLines, newLines)
	if len(ops) == 0 {
		return ""
	}

	var changed []int
	for i, op := range ops {
		if op.kind != diffEqual {
			changed = append(changed, i)
		}
	}
	if len(changed) == 0 {
		return ""
	}

	var b strings.Builder
	if !hadPrev {
		b.WriteString("--- /dev/null\n")
	} else {
		fmt.Fprintf(&b, "--- a/%s\n", name)
	}
	fmt.Fprintf(&b, "+++ b/%s\n", name)

	// Precompute 1-based line coordinates before each op.
	oldPos := make([]int, len(ops)+1)
	newPos := make([]int, len(ops)+1)
	oi, ni := 1, 1
	for i, op := range ops {
		oldPos[i] = oi
		newPos[i] = ni
		if op.kind != diffInsert {
			oi++
		}
		if op.kind != diffDelete {
			ni++
		}
	}
	oldPos[len(ops)] = oi
	newPos[len(ops)] = ni

	// Group nearby changes into hunks separated by more than 2*diffContextSize equal lines.
	for idx := 0; idx < len(changed); {
		start := max(0, changed[idx]-diffContextSize)
		end := min(len(ops), changed[idx]+diffContextSize+1)
		idx++
		for idx < len(changed) && changed[idx]-diffContextSize <= end {
			end = min(len(ops), changed[idx]+diffContextSize+1)
			idx++
		}

		oldCount, newCount := 0, 0
		for i := start; i < end; i++ {
			if ops[i].kind != diffInsert {
				oldCount++
			}
			if ops[i].kind != diffDelete {
				newCount++
			}
		}
		oldStart := oldPos[start]
		if oldCount == 0 {
			oldStart--
		}
		newStart := newPos[start]
		if newCount == 0 {
			newStart--
		}

		fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", oldStart, oldCount, newStart, newCount)
		for i := start; i < end; i++ {
			switch ops[i].kind {
			case diffEqual:
				b.WriteByte(' ')
			case diffDelete:
				b.WriteByte('-')
			case diffInsert:
				b.WriteByte('+')
			}
			b.WriteString(ops[i].line)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func computeDiffOps(a, b []string) []diffOp {
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	midA := a[prefix : len(a)-suffix]
	midB := b[prefix : len(b)-suffix]

	ops := make([]diffOp, 0, len(a)+len(b))
	for i := 0; i < prefix; i++ {
		ops = append(ops, diffOp{kind: diffEqual, line: a[i]})
	}

	if len(midA)*len(midB) <= maxLCSCells {
		ops = append(ops, lcsDiffOps(midA, midB)...)
	} else {
		for _, line := range midA {
			ops = append(ops, diffOp{kind: diffDelete, line: line})
		}
		for _, line := range midB {
			ops = append(ops, diffOp{kind: diffInsert, line: line})
		}
	}

	for i := len(a) - suffix; i < len(a); i++ {
		ops = append(ops, diffOp{kind: diffEqual, line: a[i]})
	}
	return ops
}

func lcsDiffOps(a, b []string) []diffOp {
	n, m := len(a), len(b)
	if n == 0 && m == 0 {
		return nil
	}
	cols := m + 1
	dp := make([]int32, (n+1)*cols)
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i*cols+j] = dp[(i+1)*cols+(j+1)] + 1
			} else if dp[(i+1)*cols+j] >= dp[i*cols+(j+1)] {
				dp[i*cols+j] = dp[(i+1)*cols+j]
			} else {
				dp[i*cols+j] = dp[i*cols+(j+1)]
			}
		}
	}

	ops := make([]diffOp, 0, n+m)
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			ops = append(ops, diffOp{kind: diffEqual, line: a[i]})
			i++
			j++
		} else if dp[(i+1)*cols+j] >= dp[i*cols+(j+1)] {
			ops = append(ops, diffOp{kind: diffDelete, line: a[i]})
			i++
		} else {
			ops = append(ops, diffOp{kind: diffInsert, line: b[j]})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, diffOp{kind: diffDelete, line: a[i]})
	}
	for ; j < m; j++ {
		ops = append(ops, diffOp{kind: diffInsert, line: b[j]})
	}
	return ops
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	lines := strings.Split(s, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}
