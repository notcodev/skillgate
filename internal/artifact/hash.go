package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// HashResult holds the deterministic SHA-256 tree digest plus symlink safety diagnostics.
type HashResult struct {
	SHA256           string
	FileCount        int
	TotalBytes       int64
	EscapingSymlinks []string
	SymlinkCycles    []string
}

type devIno struct {
	dev uint64
	ino uint64
}

type walkEntry struct {
	rel  string
	path string
	info os.FileInfo
}

// HashTree computes a canonical SHA-256 hash of root using os.Lstat (never following symlinks
// during traversal), skipping .git and .DS_Store, breaking symlink cycles via (dev, ino),
// and flagging symlinks that resolve outside root and allowlistedSymlinkRoots.
func HashTree(root string, allowlistedSymlinkRoots []string) (HashResult, error) {
	cleanRoot, ok := cleanAbs(root)
	if !ok {
		return HashResult{}, fmt.Errorf("invalid root path %q", root)
	}

	linfo, err := os.Lstat(cleanRoot)
	if err != nil {
		return HashResult{}, fmt.Errorf("lstat %s: %w", cleanRoot, err)
	}

	allowRoots := make([]string, 0, len(allowlistedSymlinkRoots))
	for _, ar := range allowlistedSymlinkRoots {
		if norm, ok := cleanAbs(ar); ok {
			allowRoots = append(allowRoots, resolveOrClean(norm))
		}
	}

	var res HashResult
	h := sha256.New()

	walkRoot := cleanRoot
	if linfo.Mode()&os.ModeSymlink != 0 {
		if targetInfo, err := os.Stat(cleanRoot); err == nil && targetInfo.IsDir() {
			resolved, err := filepath.EvalSymlinks(cleanRoot)
			if err != nil {
				return HashResult{}, fmt.Errorf("eval symlinks %s: %w", cleanRoot, err)
			}
			walkRoot = resolved
			linfo = targetInfo
		} else {
			base := filepath.Base(cleanRoot)
			if err := hashSymlink(h, base, cleanRoot, filepath.Dir(cleanRoot), allowRoots, nil, &res); err != nil {
				return HashResult{}, err
			}
			res.SHA256 = hex.EncodeToString(h.Sum(nil))
			return res, nil
		}
	}

	if !linfo.IsDir() {
		if linfo.Mode().IsRegular() {
			n, err := hashFile(h, filepath.Base(walkRoot), walkRoot, linfo)
			if err != nil {
				return HashResult{}, err
			}
			res.FileCount = 1
			res.TotalBytes = n
		}
		res.SHA256 = hex.EncodeToString(h.Sum(nil))
		return res, nil
	}

	realRoot := resolveOrClean(walkRoot)
	ancestors := make(map[devIno]bool)
	var entries []walkEntry

	if err := collectEntries(realRoot, "", ancestors, &entries, &res); err != nil {
		return HashResult{}, err
	}

	slices.SortFunc(entries, func(a, b walkEntry) int {
		return strings.Compare(a.rel, b.rel)
	})

	for _, entry := range entries {
		switch {
		case entry.info.Mode()&os.ModeSymlink != 0:
			if err := hashSymlink(h, entry.rel, entry.path, realRoot, allowRoots, entryAncestors(realRoot, entry.path), &res); err != nil {
				return HashResult{}, err
			}
		case entry.info.Mode().IsRegular():
			n, err := hashFile(h, entry.rel, entry.path, entry.info)
			if err != nil {
				return HashResult{}, err
			}
			res.FileCount++
			res.TotalBytes += n
		}
	}

	slices.Sort(res.EscapingSymlinks)
	slices.Sort(res.SymlinkCycles)
	res.SHA256 = hex.EncodeToString(h.Sum(nil))
	return res, nil
}

// HashSharedHookSubtree returns the canonical SHA-256 digest of the "hooks" JSON subtree
// for settings.json, or the full file contents for hooks.json / hooks.toml and other files.
func HashSharedHookSubtree(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}

	if filepath.Base(path) != "settings.json" {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), nil
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return "", fmt.Errorf("parse %s: %w", path, err)
	}

	var decoded any
	if raw, ok := top["hooks"]; ok {
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return "", fmt.Errorf("parse hooks subtree in %s: %w", path, err)
		}
	}

	canonical, err := json.Marshal(decoded)
	if err != nil {
		return "", fmt.Errorf("marshal canonical hooks subtree in %s: %w", path, err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func collectEntries(dir, relPrefix string, ancestors map[devIno]bool, out *[]walkEntry, res *HashResult) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("lstat %s: %w", dir, err)
	}
	di, hasDI := statDevIno(info)
	if hasDI {
		if ancestors[di] {
			if relPrefix != "" {
				res.SymlinkCycles = append(res.SymlinkCycles, relPrefix)
			}
			return nil
		}
		ancestors[di] = true
		defer delete(ancestors, di)
	}

	dirEntries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("readdir %s: %w", dir, err)
	}

	for _, de := range dirEntries {
		name := de.Name()
		if name == ".git" || name == ".DS_Store" || strings.HasPrefix(name, ".skillgate") {
			continue
		}
		fullPath := filepath.Join(dir, name)
		rel := name
		if relPrefix != "" {
			rel = relPrefix + "/" + name
		}

		einfo, err := os.Lstat(fullPath)
		if err != nil {
			return fmt.Errorf("lstat %s: %w", fullPath, err)
		}

		if einfo.Mode()&os.ModeSymlink != 0 {
			*out = append(*out, walkEntry{rel: rel, path: fullPath, info: einfo})
			continue
		}
		if einfo.IsDir() {
			if err := collectEntries(fullPath, rel, ancestors, out, res); err != nil {
				return err
			}
			continue
		}
		if einfo.Mode().IsRegular() {
			*out = append(*out, walkEntry{rel: rel, path: fullPath, info: einfo})
		}
	}
	return nil
}

func hashFile(w io.Writer, rel, path string, info os.FileInfo) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	execBit := "0"
	if info.Mode()&0o111 != 0 {
		execBit = "1"
	}
	header := "F\x00" + rel + "\x00" + execBit + "\x00" + strconv.FormatInt(info.Size(), 10) + "\x00"
	if _, err := io.WriteString(w, header); err != nil {
		return 0, fmt.Errorf("hash header %s: %w", rel, err)
	}
	n, err := io.Copy(w, f)
	if err != nil {
		return 0, fmt.Errorf("hash content %s: %w", rel, err)
	}
	return n, nil
}

func hashSymlink(w io.Writer, rel, path, realRoot string, allowRoots []string, ancestors map[devIno]bool, res *HashResult) error {
	target, err := os.Readlink(path)
	if err != nil {
		return fmt.Errorf("readlink %s: %w", path, err)
	}
	if _, err := io.WriteString(w, "L\x00"+rel+"\x00"+target); err != nil {
		return fmt.Errorf("hash symlink %s: %w", rel, err)
	}

	resolved, evalErr := filepath.EvalSymlinks(path)
	if evalErr != nil {
		if isSymlinkLoop(evalErr) {
			res.SymlinkCycles = append(res.SymlinkCycles, rel)
			return nil
		}
		if errors.Is(evalErr, os.ErrNotExist) {
			candidate := target
			if !filepath.IsAbs(candidate) {
				candidate = filepath.Join(filepath.Dir(path), candidate)
			}
			candidate = filepath.Clean(candidate)
			resolvedCandidate, cyclic, resolveErr := resolveDanglingTarget(candidate)
			if resolveErr != nil {
				return fmt.Errorf("resolve dangling symlink %s: %w", path, resolveErr)
			}
			if cyclic {
				res.SymlinkCycles = append(res.SymlinkCycles, rel)
				return nil
			}
			if !isWithinAny(resolvedCandidate, realRoot, allowRoots) {
				res.EscapingSymlinks = append(res.EscapingSymlinks, rel)
			}
			return nil
		}
		return fmt.Errorf("eval symlinks %s: %w", path, evalErr)
	}

	if ancestors != nil {
		if targetInfo, err := os.Stat(resolved); err == nil {
			if di, ok := statDevIno(targetInfo); ok && ancestors[di] {
				res.SymlinkCycles = append(res.SymlinkCycles, rel)
			}
		}
	}

	if !isWithinAny(resolved, realRoot, allowRoots) {
		res.EscapingSymlinks = append(res.EscapingSymlinks, rel)
	}
	return nil
}

// entryAncestors computes the (dev, ino) set of real directories from realRoot through filepath.Dir(entryPath).
func entryAncestors(realRoot, entryPath string) map[devIno]bool {
	anc := make(map[devIno]bool)
	dir := filepath.Dir(entryPath)
	for {
		if info, err := os.Lstat(dir); err == nil {
			if di, ok := statDevIno(info); ok {
				anc[di] = true
			}
		}
		if dir == realRoot {
			break
		}
		next := filepath.Dir(dir)
		if next == dir || !isWithinOrEqual(next, realRoot) {
			break
		}
		dir = next
	}
	return anc
}

func statDevIno(info os.FileInfo) (devIno, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return devIno{}, false
	}
	return devIno{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true
}

func isSymlinkLoop(err error) bool {
	return errors.Is(err, syscall.ELOOP) || strings.Contains(err.Error(), "too many links")
}

// resolveDanglingTarget walks up to the longest existing ancestor prefix of candidate,
// resolves symlinks on that prefix, and reattaches the missing tail segments.
func resolveDanglingTarget(candidate string) (string, bool, error) {
	cur := candidate
	var tail []string
	for {
		prefix, err := filepath.EvalSymlinks(cur)
		if err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, prefix)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...)), false, nil
		}
		if isSymlinkLoop(err) {
			return "", true, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", false, err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return candidate, false, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func resolveOrClean(path string) string {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return filepath.Clean(path)
	}
	return resolved
}

func isWithinAny(target, root string, allowRoots []string) bool {
	if isWithinOrEqual(target, root) {
		return true
	}
	for _, allow := range allowRoots {
		if isWithinOrEqual(target, allow) {
			return true
		}
	}
	return false
}

func isWithinOrEqual(target, parent string) bool {
	rel, err := filepath.Rel(parent, target)
	if err != nil || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
