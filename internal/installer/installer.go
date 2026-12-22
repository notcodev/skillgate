// Package installer safely stages remote or local git skill repositories,
// runs full two-stage SkillGate auditing before writing to any harness directory,
// and records approved content hashes in the trust database.
package installer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/notcodev/skillgate/internal/artifact"
	"github.com/notcodev/skillgate/internal/auditor"
	"github.com/notcodev/skillgate/internal/auth"
	"github.com/notcodev/skillgate/internal/config"
	"github.com/notcodev/skillgate/internal/engine"
	"github.com/notcodev/skillgate/internal/ipc"
	"github.com/notcodev/skillgate/internal/scanner"
	"github.com/notcodev/skillgate/internal/store"
)

const ipcSuppressTimeout = 500 * time.Millisecond

var (
	ownerRepoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	scpSourceRe = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[A-Za-z0-9._/-]+$`)
	skillNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
)

// InstallOptions specifies the git source, optional skill subdirectory, target harnesses,
// and whether REVIEW verdicts should prompt interactively on stdin before Touch ID.
type InstallOptions struct {
	Source      string
	SkillName   string
	Targets     []string
	Interactive bool
}

// Install clones opts.Source safely into <cfg.StateDir>/staging/, locates the target
// skill, runs full two-stage auditing via eng, and installs into target harness dir(s)
// only when CLEAN or after user approval + au.Verify succeeds on REVIEW.
func Install(ctx context.Context, opts InstallOptions, cfg config.Config, eng *engine.Engine, au auth.Authenticator) error {
	return installWithIO(ctx, opts, cfg, eng, au, os.Stdin, os.Stdout)
}

func installWithIO(ctx context.Context, opts InstallOptions, cfg config.Config, eng *engine.Engine, au auth.Authenticator, stdin io.Reader, stdout io.Writer) error {
	if eng == nil {
		return errors.New("installer engine cannot be nil")
	}
	if cfg.StateDir == "" {
		return errors.New("state directory cannot be empty")
	}
	if stdout == nil {
		stdout = io.Discard
	}

	cloneURL, err := normalizeSource(opts.Source)
	if err != nil {
		return err
	}

	if opts.SkillName != "" {
		if err := validateSkillName(opts.SkillName); err != nil {
			return fmt.Errorf("invalid skill name %q: %w", opts.SkillName, err)
		}
	}

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("resolve home directory: %w", err)
	}
	targets, targetDirs, err := resolveTargets(homeDir, opts.Targets)
	if err != nil {
		return err
	}

	stagingRoot := filepath.Join(cfg.StateDir, "staging")
	if err := os.MkdirAll(stagingRoot, 0o700); err != nil {
		return fmt.Errorf("create staging dir %s: %w", stagingRoot, err)
	}
	stagingDir, err := os.MkdirTemp(stagingRoot, "install-*")
	if err != nil {
		return fmt.Errorf("create temp staging dir: %w", err)
	}
	defer os.RemoveAll(stagingDir)

	if err := cloneSafe(ctx, cloneURL, stagingDir); err != nil {
		return err
	}

	skillDir, installedName, err := locateSkillDir(stagingDir, opts.SkillName, opts.Source)
	if err != nil {
		return err
	}
	if err := validateSkillName(installedName); err != nil {
		return fmt.Errorf("invalid resolved skill name %q: %w", installedName, err)
	}

	destDirs := make([]string, len(targetDirs))
	for i, baseDir := range targetDirs {
		destDir := filepath.Join(baseDir, installedName)
		if _, statErr := os.Lstat(destDir); statErr == nil {
			return fmt.Errorf("target already exists: %s (remove it first before reinstalling)", destDir)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("stat target %s: %w", destDir, statErr)
		}
		destDirs[i] = destDir
	}

	hashRes, scanRes, llmVerdict, finalVerdict, err := eng.AuditDirectory(ctx, skillDir, false)
	if err != nil {
		return fmt.Errorf("audit %s: %w", installedName, err)
	}

	dbPath := filepath.Join(cfg.StateDir, "trust.db")
	checkSt, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("open trust store %s: %w", dbPath, err)
	}
	blocked, bErr := checkSt.IsBlocked(hashRes.SHA256)
	trustEntry, trusted, tErr := checkSt.IsTrusted(hashRes.SHA256)
	_ = checkSt.Close()
	if bErr != nil {
		return fmt.Errorf("check blocked hashes for %s: %w", installedName, bErr)
	}
	if tErr != nil {
		return fmt.Errorf("check trusted hashes for %s: %w", installedName, tErr)
	}
	hasUserOverride := trusted && trustEntry.ApprovedBy == "user"
	if blocked && !hasUserOverride {
		return fmt.Errorf("installation of %q BLOCKED: hash %s is in blocked_hashes", installedName, hashRes.SHA256)
	}

	approvedBy := "auto"
	effectiveVerdict := finalVerdict
	if effectiveVerdict == scanner.VerdictClean && cfg.StrictMode && !hasUserOverride {
		effectiveVerdict = scanner.VerdictReview
	}
	switch effectiveVerdict {
	case scanner.VerdictBlocked:
		return formatBlockedError(installedName, scanRes, llmVerdict)

	case scanner.VerdictClean:
		if hasUserOverride {
			approvedBy = "user"
		} else {
			approvedBy = "auto"
		}

	default:
		// REVIEW (including strict_mode CLEAN holds and fail-closed for any unexpected verdict).
		writeReviewSummary(stdout, installedName, targets, scanRes, llmVerdict)
		if opts.Interactive {
			confirmed, promptErr := promptConfirm(stdin, stdout, installedName, targets)
			if promptErr != nil {
				return promptErr
			}
			if !confirmed {
				return fmt.Errorf("installation of %q aborted by user", installedName)
			}
		}
		if au == nil {
			return fmt.Errorf("install %q: %w", installedName, auth.ErrAuthUnavailable)
		}
		if err := au.Verify(fmt.Sprintf("SkillGate: install reviewed skill %q", installedName)); err != nil {
			return fmt.Errorf("install %q: %w", installedName, err)
		}
		approvedBy = "user"
	}

	sockPath := filepath.Join(cfg.StateDir, "skillgate.sock")

	// Assemble and hash-verify the clean copy inside the unwatched stagingDir first.
	cleanStage := filepath.Join(stagingDir, ".skillgate-clean")
	if err := os.Mkdir(cleanStage, 0o700); err != nil {
		return fmt.Errorf("create clean stage dir: %w", err)
	}
	if err := copyDirClean(skillDir, cleanStage); err != nil {
		return fmt.Errorf("copy skill into clean stage: %w", err)
	}
	stageHash, err := artifact.HashTree(cleanStage, cfg.AllowlistedSymlinkRoots)
	if err != nil {
		return fmt.Errorf("verify clean stage hash: %w", err)
	}
	if stageHash.SHA256 != hashRes.SHA256 {
		return fmt.Errorf("clean stage hash mismatch (got %s, want %s)", stageHash.SHA256, hashRes.SHA256)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("open trust store %s: %w", dbPath, err)
	}
	defer st.Close()

	// Trust the verified hash before writing anything into watched harness dirs.
	if err := st.UpsertTrusted(store.TrustEntry{
		SHA256:     hashRes.SHA256,
		Verdict:    string(finalVerdict),
		Source:     opts.Source,
		ApprovedBy: approvedBy,
		Notes:      llmVerdict.Summary,
		ApprovedAt: time.Now().Unix(),
	}); err != nil {
		return fmt.Errorf("record trusted hash: %w", err)
	}

	for _, destDir := range destDirs {
		baseDir := filepath.Dir(destDir)
		if err := os.MkdirAll(baseDir, 0o755); err != nil {
			return fmt.Errorf("create target dir %s: %w", baseDir, err)
		}
		tmpID, err := randomHex(8)
		if err != nil {
			return fmt.Errorf("generate temp target name: %w", err)
		}
		tmpDest := filepath.Join(baseDir, ".skillgate-install-"+tmpID)

		// Best-effort suppress tmpDest before creating or populating it inside a watched dir.
		_, _ = ipc.Call(sockPath, ipc.Request{Op: ipc.OpSuppress, Path: tmpDest}, ipcSuppressTimeout)

		if err := os.Mkdir(tmpDest, 0o700); err != nil {
			return fmt.Errorf("create temp target dir %s: %w", tmpDest, err)
		}
		if err := copyDirClean(cleanStage, tmpDest); err != nil {
			_ = os.RemoveAll(tmpDest)
			return fmt.Errorf("copy skill into staging target %s: %w", destDir, err)
		}
		postHash, err := artifact.HashTree(tmpDest, cfg.AllowlistedSymlinkRoots)
		if err != nil {
			_ = os.RemoveAll(tmpDest)
			return fmt.Errorf("verify staged copy hash for %s: %w", destDir, err)
		}
		if postHash.SHA256 != hashRes.SHA256 {
			_ = os.RemoveAll(tmpDest)
			return fmt.Errorf("staged copy hash mismatch for %s (got %s, want %s)", destDir, postHash.SHA256, hashRes.SHA256)
		}

		// Best-effort suppress final destination immediately before rename.
		_, _ = ipc.Call(sockPath, ipc.Request{Op: ipc.OpSuppress, Path: destDir}, ipcSuppressTimeout)

		if err := os.Rename(tmpDest, destDir); err != nil {
			_ = os.RemoveAll(tmpDest)
			return fmt.Errorf("install %s -> %s: %w", installedName, destDir, err)
		}

		if info, statErr := os.Lstat(destDir); statErr == nil {
			_ = st.PutPathCache(store.PathCacheEntry{
				Path:    destDir,
				MtimeNS: info.ModTime().UnixNano(),
				Size:    info.Size(),
				SHA256:  hashRes.SHA256,
			})
		}
		_ = st.AppendEvent("installed", destDir, hashRes.SHA256, fmt.Sprintf("source=%s verdict=%s approved_by=%s", opts.Source, finalVerdict, approvedBy))
	}

	return nil
}

func normalizeSource(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("git source cannot be empty")
	}
	if strings.HasPrefix(s, "-") {
		return "", fmt.Errorf("invalid git source %q: must not start with '-'", s)
	}
	if strings.Contains(strings.ToLower(s), "ext::") || strings.Contains(s, "::") {
		return "", fmt.Errorf("unsupported git transport in source %q", s)
	}

	if ownerRepoRe.MatchString(s) {
		owner, repo, _ := strings.Cut(s, "/")
		if owner == "." || owner == ".." || repo == "." || repo == ".." ||
			strings.HasPrefix(owner, "-") || strings.HasPrefix(repo, "-") ||
			strings.Contains(owner, "..") || strings.Contains(repo, "..") {
			return "", fmt.Errorf("invalid repository shorthand %q", s)
		}
		repo = strings.TrimSuffix(repo, ".git")
		if repo == "" || repo == "." || repo == ".." {
			return "", fmt.Errorf("invalid repository shorthand %q", s)
		}
		return "https://github.com/" + owner + "/" + repo + ".git", nil
	}

	for _, prefix := range []string{"https://", "http://", "ssh://", "file://", "git://"} {
		if strings.HasPrefix(s, prefix) {
			return s, nil
		}
	}
	if scpSourceRe.MatchString(s) {
		return s, nil
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") {
		info, err := os.Stat(s)
		if err != nil || !info.IsDir() {
			return "", fmt.Errorf("local git source %q does not exist or is not a directory", s)
		}
		return s, nil
	}
	return "", fmt.Errorf("unsupported git source %q (expected owner/repo, git URL, or local path)", s)
}

func gitCloneArgs(url, stagingDir string) []string {
	return []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "submodule.recurse=false",
		"-c", "protocol.ext.allow=never",
		"clone",
		"--depth", "1",
		"--",
		url,
		stagingDir,
	}
}

func cloneSafe(ctx context.Context, url, stagingDir string) error {
	args := gitCloneArgs(url, stagingDir)
	cmd := exec.CommandContext(ctx, "git", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("git clone %q failed: %w: %s", url, err, msg)
		}
		return fmt.Errorf("git clone %q failed: %w", url, err)
	}
	return nil
}

func validateSkillName(name string) error {
	if name == "" {
		return errors.New("skill name cannot be empty")
	}
	if name == "." || name == ".." || strings.Contains(name, "..") {
		return errors.New("skill name must not contain path traversal")
	}
	if !skillNameRe.MatchString(name) {
		return errors.New("skill name contains invalid characters")
	}
	return nil
}

func resolveTargets(homeDir string, rawTargets []string) ([]string, []string, error) {
	seen := make(map[string]bool)
	var targets []string
	for _, entry := range rawTargets {
		for _, part := range strings.Split(entry, ",") {
			t := strings.ToLower(strings.TrimSpace(part))
			if t == "" || seen[t] {
				continue
			}
			seen[t] = true
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		targets = []string{"agents"}
	}

	dirs := make([]string, 0, len(targets))
	seenDirs := make(map[string]bool, len(targets))
	resolvedTargets := make([]string, 0, len(targets))
	for _, t := range targets {
		dir, err := targetDirForHarness(homeDir, t)
		if err != nil {
			return nil, nil, err
		}
		cleanDir := filepath.Clean(dir)
		if seenDirs[cleanDir] {
			continue
		}
		seenDirs[cleanDir] = true
		resolvedTargets = append(resolvedTargets, t)
		dirs = append(dirs, cleanDir)
	}
	return resolvedTargets, dirs, nil
}

func targetDirForHarness(homeDir, harness string) (string, error) {
	switch harness {
	case "agents":
		return filepath.Join(homeDir, ".agents", "skills"), nil
	case "claude":
		return filepath.Join(homeDir, ".claude", "skills"), nil
	case "gemini", "agy":
		return filepath.Join(homeDir, ".gemini", "config", "skills"), nil
	case "codex":
		return filepath.Join(homeDir, ".codex", "skills"), nil
	default:
		return "", fmt.Errorf("unsupported target harness %q (expected agents, claude, codex, gemini, or agy)", harness)
	}
}

func locateSkillDir(stagingDir, requestedName, source string) (string, string, error) {
	realStaging, err := filepath.EvalSymlinks(stagingDir)
	if err != nil {
		return "", "", fmt.Errorf("resolve staging dir: %w", err)
	}

	if requestedName != "" {
		candidates := []string{
			filepath.Join(stagingDir, "skills", requestedName),
			filepath.Join(stagingDir, requestedName),
		}
		for _, cand := range candidates {
			if dir, ok := validSkillDirWithin(realStaging, cand); ok {
				return dir, requestedName, nil
			}
		}
		if hasRegularSkillMD(stagingDir) {
			fmName := parseSkillFrontmatterName(filepath.Join(stagingDir, "SKILL.md"))
			repoName := repoBaseName(source)
			if fmName == requestedName || repoName == requestedName {
				return stagingDir, requestedName, nil
			}
		}
		available := listSkillsInDir(realStaging, filepath.Join(stagingDir, "skills"))
		if len(available) > 0 {
			return "", "", fmt.Errorf("skill %q not found (available: %s)", requestedName, strings.Join(available, ", "))
		}
		return "", "", fmt.Errorf("skill %q not found in repository", requestedName)
	}

	if hasRegularSkillMD(stagingDir) {
		name := parseSkillFrontmatterName(filepath.Join(stagingDir, "SKILL.md"))
		if name == "" || validateSkillName(name) != nil {
			name = repoBaseName(source)
		}
		if err := validateSkillName(name); err != nil {
			return "", "", fmt.Errorf("cannot derive valid skill name from %q; pass --skill <name>: %w", source, err)
		}
		return stagingDir, name, nil
	}

	available := listSkillsInDir(realStaging, filepath.Join(stagingDir, "skills"))
	switch len(available) {
	case 1:
		dir := filepath.Join(stagingDir, "skills", available[0])
		return dir, available[0], nil
	case 0:
		return "", "", errors.New("no SKILL.md found in repository root or skills/")
	default:
		return "", "", fmt.Errorf("multiple skills found (%s); specify --skill <name>", strings.Join(available, ", "))
	}
}

func validSkillDirWithin(realStaging, candidate string) (string, bool) {
	info, err := os.Lstat(candidate)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", false
	}
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(realStaging, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	if !hasRegularSkillMD(candidate) {
		return "", false
	}
	return candidate, true
}

func hasRegularSkillMD(dir string) bool {
	info, err := os.Lstat(filepath.Join(dir, "SKILL.md"))
	return err == nil && info.Mode().IsRegular()
}

func listSkillsInDir(realStaging, skillsRoot string) []string {
	info, err := os.Lstat(skillsRoot)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	entries, err := os.ReadDir(skillsRoot)
	if err != nil {
		return nil
	}
	var names []string
	for _, de := range entries {
		name := de.Name()
		if validateSkillName(name) != nil {
			continue
		}
		if _, ok := validSkillDirWithin(realStaging, filepath.Join(skillsRoot, name)); ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func parseSkillFrontmatterName(skillMDPath string) string {
	data, err := os.ReadFile(skillMDPath)
	if err != nil {
		return ""
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return ""
	}
	for _, line := range lines[1:] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "---" {
			break
		}
		key, val, ok := strings.Cut(trimmed, ":")
		if !ok || strings.TrimSpace(key) != "name" {
			continue
		}
		val = strings.TrimSpace(val)
		val = strings.Trim(val, `"'`)
		return strings.TrimSpace(val)
	}
	return ""
}

func repoBaseName(source string) string {
	s := strings.TrimRight(strings.TrimSpace(source), "/")
	if idx := strings.LastIndexAny(s, "/:"); idx >= 0 {
		s = s[idx+1:]
	}
	s = strings.TrimSuffix(s, ".git")
	return s
}

func formatBlockedError(name string, scanRes scanner.ScanResult, llm auditor.LLMVerdict) error {
	var parts []string
	for _, f := range scanRes.Findings {
		if f.Severity == scanner.SevCritical {
			parts = append(parts, fmt.Sprintf("%s (%s): %s", f.RuleID, f.Path, f.Message))
		}
	}
	if llm.Summary != "" {
		parts = append(parts, "LLM: "+llm.Summary)
	}
	if len(parts) == 0 {
		return fmt.Errorf("installation of %q BLOCKED by SkillGate policy", name)
	}
	return fmt.Errorf("installation of %q BLOCKED: %s", name, strings.Join(parts, "; "))
}

func writeReviewSummary(w io.Writer, name string, targets []string, scanRes scanner.ScanResult, llm auditor.LLMVerdict) {
	fmt.Fprintf(w, "SkillGate REVIEW required for %q (targets: %s)\n", name, strings.Join(targets, ", "))
	fmt.Fprintf(w, "Static floor: %s\n", scanRes.Floor)
	if len(scanRes.Findings) > 0 {
		fmt.Fprintln(w, "Findings:")
		for _, f := range scanRes.Findings {
			fmt.Fprintf(w, "  - [%s] %s (%s): %s\n", f.Severity, f.RuleID, f.Path, f.Message)
		}
	}
	if llm.Summary != "" {
		fmt.Fprintf(w, "LLM summary: %s\n", llm.Summary)
	}
	for _, c := range llm.Concerns {
		fmt.Fprintf(w, "  - concern: %s\n", c)
	}
}

func promptConfirm(stdin io.Reader, stdout io.Writer, name string, targets []string) (bool, error) {
	if stdin == nil {
		return false, errors.New("interactive confirmation requires stdin")
	}
	fmt.Fprintf(stdout, "Install %q into [%s]? [y/N]: ", name, strings.Join(targets, ", "))
	reader := bufio.NewReader(stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("read confirmation: %w", err)
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes", nil
}

func copyDirClean(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, de := range entries {
		name := de.Name()
		if name == ".git" || name == ".DS_Store" || strings.HasPrefix(name, ".skillgate") {
			continue
		}
		srcPath := filepath.Join(src, name)
		dstPath := filepath.Join(dst, name)

		info, err := os.Lstat(srcPath)
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(srcPath)
			if err != nil {
				return err
			}
			if err := os.Symlink(target, dstPath); err != nil {
				return err
			}
		case info.IsDir():
			if err := os.Mkdir(dstPath, 0o700); err != nil {
				return err
			}
			if err := copyDirClean(srcPath, dstPath); err != nil {
				return err
			}
			if err := os.Chmod(dstPath, info.Mode().Perm()|0o700); err != nil {
				return err
			}
		case info.Mode().IsRegular():
			if err := copyFile(srcPath, dstPath, info.Mode().Perm()); err != nil {
				return err
			}
		}
	}
	return nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
