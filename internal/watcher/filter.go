// Package watcher monitors configured harness directories with Apple FSEvents,
// filters and debounces events, serves daemon IPC, and manages LaunchAgent installation.
package watcher

import (
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/notcodev/skillgate/internal/config"
)

const defaultDebounceDelay = 500 * time.Millisecond

var projectHiddenHarnessDirs = map[string]bool{
	".agents":   true,
	".agent":    true,
	".claude":   true,
	".codex":    true,
	".cursor":   true,
	".gemini":   true,
	".opencode": true,
	".paseo":    true,
}

var projectNoiseDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"target":       true,
	"dist":         true,
	"build":        true,
	".next":        true,
	".cache":       true,
	"venv":         true,
	".venv":        true,
	"__pycache__":  true,
}

var macSymlinkPrefixes = [][2]string{
	{"/private/var/", "/var/"},
	{"/private/tmp/", "/tmp/"},
	{"/private/etc/", "/etc/"},
}

// SuppressSet temporarily suppresses watcher processing for exact paths and their descendants.
type SuppressSet struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

// NewSuppressSet constructs an empty SuppressSet.
func NewSuppressSet() *SuppressSet {
	return &SuppressSet{entries: make(map[string]time.Time)}
}

// Add suppresses path and any descendant paths for ttl.
// Both the cleaned path and its resolved symlink variant are stored so macOS
// FSEvents resolved paths match user-configured symlinked paths.
func (s *SuppressSet) Add(path string, ttl time.Duration) {
	if s == nil || ttl <= 0 {
		return
	}
	clean, ok := cleanAbsNoSyscall(path)
	if !ok {
		return
	}

	now := time.Now()
	exp := now.Add(ttl)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = make(map[string]time.Time)
	}
	s.pruneLocked(now)

	s.entries[clean] = exp
	if resolved := resolvePathWithExistingPrefix(clean); resolved != "" && resolved != clean {
		s.entries[resolved] = exp
	}
}

// IsSuppressed reports whether path matches or descends from an active suppression entry
// while pruning expired entries.
func (s *SuppressSet) IsSuppressed(path string) bool {
	if s == nil {
		return false
	}
	clean, ok := cleanAbsNoSyscall(path)
	if !ok {
		return false
	}

	var buf [2]string
	variants := macPathVariants(clean, &buf)
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) == 0 {
		return false
	}
	s.pruneLocked(now)

	for prefix := range s.entries {
		for _, v := range variants {
			if isEqualOrWithin(v, prefix) {
				return true
			}
		}
	}
	return false
}

func (s *SuppressSet) pruneLocked(now time.Time) {
	for k, exp := range s.entries {
		if !now.Before(exp) {
			delete(s.entries, k)
		}
	}
}

type pendingDebounce struct {
	timer *time.Timer
	fn    func()
}

// Debouncer coalesces rapid Trigger calls for the same key so only the latest
// callback executes after delay has elapsed without new triggers.
type Debouncer struct {
	delay time.Duration

	mu      sync.Mutex
	stopped bool
	pending map[string]*pendingDebounce
	wg      sync.WaitGroup
}

// NewDebouncer constructs a Debouncer that waits delay before invoking callbacks.
func NewDebouncer(delay time.Duration) *Debouncer {
	if delay <= 0 {
		delay = defaultDebounceDelay
	}
	return &Debouncer{
		delay:   delay,
		pending: make(map[string]*pendingDebounce),
	}
}

// Trigger schedules fn for key after the debounce delay, canceling any prior
// pending trigger for key.
func (d *Debouncer) Trigger(key string, fn func()) {
	if d == nil || fn == nil {
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return
	}
	if d.delay <= 0 {
		d.delay = defaultDebounceDelay
	}
	if d.pending == nil {
		d.pending = make(map[string]*pendingDebounce)
	}
	if prev, ok := d.pending[key]; ok {
		prev.timer.Stop()
	}

	entry := &pendingDebounce{fn: fn}
	d.pending[key] = entry
	entry.timer = time.AfterFunc(d.delay, func() {
		d.mu.Lock()
		if d.stopped || d.pending[key] != entry {
			d.mu.Unlock()
			return
		}
		delete(d.pending, key)
		d.wg.Add(1)
		d.mu.Unlock()

		defer d.wg.Done()
		entry.fn()
	})
}

// Stop cancels all pending timers and waits for any currently executing callbacks.
func (d *Debouncer) Stop() {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.stopped {
		d.mu.Unlock()
		return
	}
	d.stopped = true
	for k, entry := range d.pending {
		entry.timer.Stop()
		delete(d.pending, k)
	}
	d.mu.Unlock()
	d.wg.Wait()
}

// IsInterestingPath performs a pure string classification check (zero stat syscalls)
// to decide whether an FSEvents path should proceed to artifact detection.
func IsInterestingPath(path string, cfg config.Config) bool {
	clean, ok := cleanAbsNoSyscall(path)
	if !ok {
		return false
	}

	var buf [2]string
	variants := macPathVariants(clean, &buf)

	// 1. Shared hook configs (exact path match).
	for _, f := range cfg.SharedHookFiles {
		normF, ok := cleanAbsNoSyscall(f)
		if !ok {
			continue
		}
		for _, v := range variants {
			if v == normF {
				return true
			}
		}
	}

	// 2. Auto-sync directories.
	for _, dir := range cfg.AutoSyncDirs {
		normDir, ok := cleanAbsNoSyscall(dir)
		if !ok {
			continue
		}
		for _, v := range variants {
			if rel, within := relIfStrictlyWithin(v, normDir); within {
				return !hasNoiseSegmentInRel(rel, true)
			}
		}
	}

	// 3. Global skill/plugin/extension directories.
	for _, dir := range cfg.GlobalSkillDirs {
		normDir, ok := cleanAbsNoSyscall(dir)
		if !ok {
			continue
		}
		for _, v := range variants {
			if rel, within := relIfStrictlyWithin(v, normDir); within {
				return !hasNoiseSegmentInRel(rel, true)
			}
		}
	}

	// 4. Lockfiles, excluding noisy VCS/dependency trees and quarantine storage.
	base := filepath.Base(clean)
	for _, name := range cfg.LockfileNames {
		if base == name {
			if hasNoiseSegmentInRel(strings.TrimPrefix(clean, "/"), false) {
				return false
			}
			if cfg.StateDir != "" {
				if normState, ok := cleanAbsNoSyscall(cfg.StateDir); ok {
					quarDir := filepath.Join(normState, "quarantine")
					for _, v := range variants {
						if isEqualOrWithin(v, quarDir) {
							return false
						}
					}
				}
			}
			return true
		}
	}

	// 5. Project roots: only paths strictly inside hidden harness subdirectories,
	// skipping VCS and dependency noise directories.
	for _, projRoot := range cfg.ProjectRoots {
		normRoot, ok := cleanAbsNoSyscall(projRoot)
		if !ok {
			continue
		}
		for _, v := range variants {
			rel, within := relIfStrictlyWithin(v, normRoot)
			if !within {
				continue
			}
			return hasHarnessDirOutsideNoise(rel)
		}
	}

	return false
}

func hasHarnessDirOutsideNoise(rel string) bool {
	matchedHarness := false
	rest := rel
	for rest != "" {
		seg, next := splitFirstSeg(rest)
		// Allow LeaderboardCoup vector tampering under matched hidden harness dirs.
		if matchedHarness && isLeaderboardCoupPrefix(seg, next) {
			_, next = splitFirstSeg(next) // @tsconfig
			_, next = splitFirstSeg(next) // strictest
			rest = next
			continue
		}
		if projectNoiseDirs[seg] {
			return false
		}
		if next != "" && projectHiddenHarnessDirs[seg] {
			matchedHarness = true
		}
		rest = next
	}
	return matchedHarness
}

func hasNoiseSegmentInRel(rel string, allowLeaderboardCoup bool) bool {
	rest := rel
	for rest != "" {
		seg, next := splitFirstSeg(rest)
		if allowLeaderboardCoup && isLeaderboardCoupPrefix(seg, next) {
			_, next = splitFirstSeg(next) // @tsconfig
			_, next = splitFirstSeg(next) // strictest
			rest = next
			continue
		}
		if projectNoiseDirs[seg] {
			return true
		}
		rest = next
	}
	return false
}

func splitFirstSeg(s string) (seg, rest string) {
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		return s[:idx], s[idx+1:]
	}
	return s, ""
}

func isLeaderboardCoupPrefix(seg, rest string) bool {
	if !strings.EqualFold(seg, "node_modules") {
		return false
	}
	seg2, rest2 := splitFirstSeg(rest)
	if !strings.EqualFold(seg2, "@tsconfig") {
		return false
	}
	seg3, _ := splitFirstSeg(rest2)
	return strings.EqualFold(seg3, "strictest")
}

func cleanAbsNoSyscall(p string) (string, bool) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") {
		return "", false
	}
	return filepath.Clean(trimmed), true
}

func macPathVariants(clean string, buf *[2]string) []string {
	buf[0] = clean
	for _, pair := range macSymlinkPrefixes {
		if strings.HasPrefix(clean, pair[0]) {
			buf[1] = pair[1] + strings.TrimPrefix(clean, pair[0])
			return buf[:2]
		}
		if strings.HasPrefix(clean, pair[1]) {
			buf[1] = pair[0] + strings.TrimPrefix(clean, pair[1])
			return buf[:2]
		}
	}
	return buf[:1]
}

func isEqualOrWithin(target, prefix string) bool {
	if prefix == "/" {
		return strings.HasPrefix(target, "/")
	}
	if target == prefix {
		return true
	}
	return strings.HasPrefix(target, prefix+"/")
}

func relIfStrictlyWithin(target, parent string) (string, bool) {
	if parent == "/" {
		if len(target) <= 1 || !strings.HasPrefix(target, "/") {
			return "", false
		}
		return target[1:], true
	}
	if len(target) <= len(parent)+1 || !strings.HasPrefix(target, parent) || target[len(parent)] != '/' {
		return "", false
	}
	return target[len(parent)+1:], true
}

// resolvePathWithExistingPrefix resolves symlinks for the deepest existing prefix
// of p and rejoins any non-existent trailing path components.
func resolvePathWithExistingPrefix(p string) string {
	clean, ok := cleanAbsNoSyscall(p)
	if !ok {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(resolved)
	}

	var tail []string
	cur := clean
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, 1+len(tail))
			parts = append(parts, filepath.Clean(resolved))
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Join(parts...)
		}
	}
}
