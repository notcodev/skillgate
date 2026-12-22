// Package engine orchestrates artifact detection, hashing, quarantine-before-audit,
// two-stage static+LLM verification, deduplicated wait_audit signaling, approvals,
// rejections, baseline initialization, and inspection.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/notcodev/skillgate/internal/artifact"
	"github.com/notcodev/skillgate/internal/auditor"
	"github.com/notcodev/skillgate/internal/auth"
	"github.com/notcodev/skillgate/internal/config"
	"github.com/notcodev/skillgate/internal/notify"
	"github.com/notcodev/skillgate/internal/quarantine"
	"github.com/notcodev/skillgate/internal/scanner"
	"github.com/notcodev/skillgate/internal/store"
)

const defaultLLMConcurrency = 2

var (
	// ErrBlockedRequiresForce is returned when Approve is called on a BLOCKED item without force=true.
	ErrBlockedRequiresForce = errors.New("artifact is BLOCKED; pass force=true to approve")
	// ErrForceApproveDisabled is returned when Approve(force=true) is disallowed by config.
	ErrForceApproveDisabled = errors.New("force-approving BLOCKED artifacts is disabled by config (disable_force_approve_blocked=true)")
	// ErrNotArtifact is returned when ProcessPath is invoked for a path outside watched channels.
	ErrNotArtifact = errors.New("path is not a watched skillgate artifact")
)

// BaselineFinding records a suspicious artifact encountered during InitBaselineWithReport.
type BaselineFinding struct {
	Path    string          `json:"path"`
	Verdict scanner.Verdict `json:"verdict"`
	Reason  string          `json:"reason"`
}

// BaselineReport summarizes the outcome of baseline seeding after Stage 1 static scanning.
type BaselineReport struct {
	Trusted        int               `json:"trusted"`
	SkippedBlocked []BaselineFinding `json:"skipped_blocked,omitempty"`
	WarnedReview   []BaselineFinding `json:"warned_review,omitempty"`
}

var baselineSkipDirs = map[string]bool{
	".git":          true,
	"node_modules":  true,
	"vendor":        true,
	"target":        true,
	"dist":          true,
	"build":         true,
	".next":         true,
	".cache":        true,
	"venv":          true,
	".venv":         true,
	"__pycache__":   true,
	".tox":          true,
	".pytest_cache": true,
}

var baselineHarnessDirs = map[string]bool{
	".agents":   true,
	".agent":    true,
	".claude":   true,
	".codex":    true,
	".cursor":   true,
	".gemini":   true,
	".opencode": true,
	".paseo":    true,
}

var pluginManifestFiles = []string{
	"plugin.json",
	"paseo-plugin.json",
	"marketplace.json",
	filepath.Join(".claude-plugin", "plugin.json"),
	filepath.Join(".codex-plugin", "plugin.json"),
	filepath.Join(".cursor-plugin", "plugin.json"),
	filepath.Join(".antigravity-plugin", "plugin.json"),
}

// InspectReport holds detailed static findings, LLM assessment, diff text, and metadata.
type InspectReport struct {
	Item     store.QuarantineItem `json:"item"`
	Scan     scanner.ScanResult   `json:"scan"`
	LLM      auditor.LLMVerdict   `json:"llm"`
	Verdict  scanner.Verdict      `json:"verdict"`
	DiffText string               `json:"diff_text,omitempty"`
}

type inflightAudit struct {
	done               chan struct{}
	sha256             string
	resultSHA          string
	paths              []string
	verdict            scanner.Verdict
	item               *store.QuarantineItem
	staticFindingsJSON string
	llmVerdictJSON     string
	err                error
}

type dupPathLock struct {
	mu   sync.Mutex
	refs int
}

// Engine coordinates Gatekeeper enforcement across store, scanner, auditor, quarantine,
// notifier, and local authentication.
type Engine struct {
	cfg    config.Config
	st     *store.Store
	aud    *auditor.Auditor
	qm     *quarantine.Manager
	not    notify.Notifier
	au     auth.Authenticator
	llmSem chan struct{}

	mu             sync.Mutex
	inflight       map[string]*inflightAudit
	inflightByPath map[string]*inflightAudit

	dupMu    sync.Mutex
	dupLocks map[string]*dupPathLock

	// testBeforeHash is an unexported hook used only in tests to deterministically exercise TOCTOU races.
	testBeforeHash func(root string)
}

// New constructs an Engine wired with its dependencies and a bounded LLM concurrency semaphore.
func New(cfg config.Config, st *store.Store, aud *auditor.Auditor, qm *quarantine.Manager, not notify.Notifier, au auth.Authenticator) *Engine {
	return &Engine{
		cfg:            cfg,
		st:             st,
		aud:            aud,
		qm:             qm,
		not:            not,
		au:             au,
		llmSem:         make(chan struct{}, defaultLLMConcurrency),
		inflight:       make(map[string]*inflightAudit),
		inflightByPath: make(map[string]*inflightAudit),
		dupLocks:       make(map[string]*dupPathLock),
	}
}

// Stats returns counts of trusted hashes, blocked hashes, and pending quarantine items.
func (e *Engine) Stats() (trustedCount, blockedCount, pendingCount int, err error) {
	if e == nil || e.st == nil {
		return 0, 0, 0, nil
	}
	return e.st.Stats()
}

// AuditDirectory runs the full two-stage static+LLM pipeline on dir without quarantining it.
// Both `skillgate audit <path>` and `skillgate install` reuse this method.
func (e *Engine) AuditDirectory(ctx context.Context, dir string, fullAudit bool) (artifact.HashResult, scanner.ScanResult, auditor.LLMVerdict, scanner.Verdict, error) {
	hashRes, err := artifact.HashTree(dir, e.cfg.AllowlistedSymlinkRoots)
	if err != nil {
		return artifact.HashResult{}, scanner.ScanResult{}, auditor.LLMVerdict{}, "", err
	}
	scanRes, err := scanner.ScanDir(dir, e.cfg.AllowlistedDomains, hashRes)
	if err != nil {
		return hashRes, scanner.ScanResult{}, auditor.LLMVerdict{}, "", err
	}
	if e.aud == nil {
		llm := auditor.LLMVerdict{
			Verdict:  scanner.VerdictReview,
			Summary:  "LLM audit unavailable; held for manual review",
			RawError: "auditor not configured",
		}
		return hashRes, scanRes, llm, scanner.MaxVerdict(scanRes.Floor, llm.Verdict), nil
	}
	if err := e.acquireLLM(ctx); err != nil {
		return hashRes, scanRes, auditor.LLMVerdict{}, "", err
	}
	defer e.releaseLLM()

	finalVerdict, llmVerdict := e.aud.AuditArtifact(ctx, dir, scanRes, fullAudit)
	return hashRes, scanRes, llmVerdict, finalVerdict, nil
}

// ProcessPath evaluates a filesystem path through detection, trust/block caches,
// deduplication, quarantine-before-audit isolation, and final verdict enforcement.
func (e *Engine) ProcessPath(ctx context.Context, path string) (*store.QuarantineItem, scanner.Verdict, error) {
	art, ok := artifact.Detect(path, e.cfg)
	if !ok {
		return nil, "", fmt.Errorf("%w: %s", ErrNotArtifact, path)
	}

	devAllowed := art.Channel == artifact.ChannelProject && e.cfg.IsDevAllowed(art.Root)

	pathKeys := artifactPathKeys(art)
	if entry := e.lookupInflightByPaths(pathKeys); entry != nil {
		return e.waitOnInflight(ctx, entry, art, devAllowed, nil)
	}

	if existing, err := e.findActiveQuarantine(pathKeys); err != nil {
		return nil, "", err
	} else if existing != nil && existing.Mode != store.ModeAlertOnly {
		// In-place items are chmod 000 and move items may already be off disk;
		// only re-process a ModeMove path if a fresh artifact appeared at OriginalPath.
		if existing.Mode == store.ModeInPlace {
			return existing, verdictFromStatus(existing.Status), nil
		}
		if _, statErr := os.Lstat(existing.OriginalPath); errors.Is(statErr, os.ErrNotExist) {
			return existing, verdictFromStatus(existing.Status), nil
		}
	}

	if e.testBeforeHash != nil {
		e.testBeforeHash(art.Root)
	}
	hashRes, statInfo, statErr, err := e.hashArtifact(*art)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if entry := e.lookupInflightByPaths(pathKeys); entry != nil {
				return e.waitOnInflight(ctx, entry, art, devAllowed, nil)
			}
			if existing, qErr := e.findActiveQuarantine(pathKeys); qErr == nil && existing != nil {
				return existing, verdictFromStatus(existing.Status), nil
			}
		}
		return nil, "", err
	}
	sha := hashRes.SHA256

	if existing, err := e.findActiveQuarantine(pathKeys); err != nil {
		return nil, "", err
	} else if existing != nil && existing.Mode == store.ModeAlertOnly && existing.SHA256 == sha {
		return existing, verdictFromStatus(existing.Status), nil
	}

	trustEntry, trusted, err := e.st.IsTrusted(sha)
	if err != nil {
		return nil, "", err
	}
	blocked, err := e.st.IsBlocked(sha)
	if err != nil {
		return nil, "", err
	}

	// Explicit human Touch ID approval overrides blocked_hashes; auto/baseline trust does not.
	if blocked && !(trusted && trustEntry.ApprovedBy == "user") {
		if devAllowed {
			e.logEvent("dev_allowed_blocked", art.Root, sha, "blocked hash detected in dev-allowed project")
			e.sendNotification("SkillGate BLOCKED (dev project)", fmt.Sprintf("%s matched a blocked hash (not locked)", art.Name), true)
			return nil, scanner.VerdictBlocked, nil
		}
		item, qErr := e.quarantineBlockedImmediate(*art, sha, "matched blocked_hashes")
		if qErr != nil {
			return nil, "", qErr
		}
		return item, scanner.VerdictBlocked, nil
	}

	if trusted {
		e.updatePathCache(art.Root, statInfo, statErr, sha)
		return nil, scanner.VerdictClean, nil
	}

	entry, isLeader := e.registerOrJoinInflight(sha, pathKeys)
	if !isLeader {
		return e.waitOnInflight(ctx, entry, art, devAllowed, statInfo)
	}

	var (
		item       *store.QuarantineItem
		verdict    scanner.Verdict
		resultSHA  string
		staticJSON string
		llmJSON    string
		procErr    error
	)
	resultSHA = sha
	defer func() {
		if item != nil {
			if staticJSON == "" {
				staticJSON = item.StaticFindingsJSON
			}
			if llmJSON == "" {
				llmJSON = item.LLMVerdictJSON
			}
			if item.SHA256 != "" {
				resultSHA = item.SHA256
			}
		}
		e.finishInflight(entry, item, verdict, resultSHA, staticJSON, llmJSON, procErr)
	}()

	switch {
	case devAllowed:
		verdict, staticJSON, llmJSON, procErr = e.processDevAllowed(ctx, *art, hashRes, statInfo, statErr)
	case art.Channel == artifact.ChannelGlobal:
		item, verdict, procErr = e.processMove(ctx, *art, hashRes, statInfo, statErr)
	case art.Channel == artifact.ChannelAutoSync && strings.EqualFold(strings.TrimSpace(e.cfg.AutoSyncMode), "alert"):
		item, verdict, procErr = e.processAlertOnly(ctx, *art, hashRes)
	case art.Channel == artifact.ChannelAutoSync || art.Channel == artifact.ChannelProject:
		item, verdict, procErr = e.processInPlace(ctx, *art, hashRes, statInfo, statErr)
	case art.Channel == artifact.ChannelSharedConfig || art.Channel == artifact.ChannelLockfile:
		item, verdict, procErr = e.processAlertOnly(ctx, *art, hashRes)
	default:
		procErr = fmt.Errorf("unsupported artifact channel %q", art.Channel)
	}
	return item, verdict, procErr
}

// WaitForAudit blocks until an in-flight audit covering path finishes, or resolves
// immediately from quarantine/trust state. Unseen artifacts are audited synchronously.
func (e *Engine) WaitForAudit(ctx context.Context, path string) (scanner.Verdict, string, error) {
	cleanPath := filepath.Clean(path)
	var keys []string
	if cleanPath != "" {
		keys = append(keys, cleanPath)
	}

	art, ok := artifact.Detect(path, e.cfg)
	if ok {
		keys = appendUnique(keys, artifactPathKeys(art)...)
	}

	if entry := e.lookupInflightByPaths(keys); entry != nil {
		return e.awaitInflightSummary(ctx, entry)
	}

	if existing, err := e.findActiveQuarantine(keys); err != nil {
		return "", "", err
	} else if existing != nil {
		return verdictFromStatus(existing.Status), existing.ID, nil
	}

	if !ok {
		return scanner.VerdictClean, "", nil
	}

	hashRes, _, _, err := e.hashArtifact(*art)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if entry := e.lookupInflightByPaths(keys); entry != nil {
				return e.awaitInflightSummary(ctx, entry)
			}
			if existing, qErr := e.findActiveQuarantine(keys); qErr == nil && existing != nil {
				return verdictFromStatus(existing.Status), existing.ID, nil
			}
		}
		return "", "", err
	}

	trustEntry, trusted, err := e.st.IsTrusted(hashRes.SHA256)
	if err != nil {
		return "", "", err
	}
	blocked, err := e.st.IsBlocked(hashRes.SHA256)
	if err != nil {
		return "", "", err
	}
	if trusted && (!blocked || trustEntry.ApprovedBy == "user") {
		return scanner.VerdictClean, "", nil
	}

	item, verdict, err := e.ProcessPath(ctx, art.Root)
	if err != nil {
		return "", "", err
	}
	qID := ""
	if item != nil && verdict != scanner.VerdictClean {
		qID = item.ID
	}
	return verdict, qID, nil
}

// Approve releases a quarantined artifact after interactive authentication.
// BLOCKED items are rejected with ErrBlockedRequiresForce unless force is true.
func (e *Engine) Approve(id string, force bool) error {
	item, err := e.st.GetQuarantine(id)
	if err != nil {
		return fmt.Errorf("approve %s: %w", id, err)
	}
	switch item.Status {
	case store.StatusReview, store.StatusBlocked, store.StatusAuditing:
	default:
		return fmt.Errorf("quarantine item %s is already %s", id, item.Status)
	}

	if item.Status == store.StatusBlocked {
		if e.cfg.DisableForceApproveBlocked {
			return fmt.Errorf("%w: %s (%s)", ErrForceApproveDisabled, item.ID, item.Name)
		}
		if !force {
			return fmt.Errorf("%w: %s (%s)", ErrBlockedRequiresForce, item.ID, item.Name)
		}
	}

	if e.au == nil {
		return fmt.Errorf("approve %s: %w", id, auth.ErrAuthUnavailable)
	}
	reason := fmt.Sprintf("Approve skillgate artifact %q (%s)", item.Name, item.Status)
	if err := e.au.Verify(reason); err != nil {
		return fmt.Errorf("approve %s: %w", id, err)
	}

	if err := e.qm.Release(*item); err != nil {
		return fmt.Errorf("release %s: %w", id, err)
	}

	notes := "approved by user"
	if force {
		notes = "force-approved by user"
	}
	if item.SHA256 != "" {
		if err := e.st.UpsertTrusted(store.TrustEntry{
			SHA256:     item.SHA256,
			Verdict:    string(verdictFromStatus(item.Status)),
			Source:     item.Channel,
			ApprovedBy: "user",
			Notes:      notes,
			ApprovedAt: time.Now().Unix(),
		}); err != nil {
			return fmt.Errorf("trust approved item %s: %w", id, err)
		}
		if info, statErr := os.Lstat(item.OriginalPath); statErr == nil {
			e.updatePathCache(item.OriginalPath, info, nil, item.SHA256)
		}
	}

	e.logEvent("approved", item.OriginalPath, item.SHA256, notes)
	return nil
}

// Reject marks a quarantined item rejected, optionally deletes its files (except alert-only
// shared configs/lockfiles), and records its hash in blocked_hashes.
func (e *Engine) Reject(id string, deleteFiles bool) error {
	item, err := e.st.GetQuarantine(id)
	if err != nil {
		return fmt.Errorf("reject %s: %w", id, err)
	}
	if err := e.qm.Reject(*item, deleteFiles); err != nil {
		return fmt.Errorf("reject %s: %w", id, err)
	}
	if item.SHA256 != "" {
		if err := e.st.DeleteTrusted(item.SHA256); err != nil {
			return fmt.Errorf("untrust rejected item %s: %w", id, err)
		}
		if err := e.st.AddBlocked(item.SHA256, "rejected by user"); err != nil {
			return fmt.Errorf("block rejected item %s: %w", id, err)
		}
	}
	e.logEvent("rejected", item.OriginalPath, item.SHA256, fmt.Sprintf("delete_files=%t", deleteFiles))
	return nil
}

// InitBaseline walks configured directories, runs Stage 1 static scanning to skip any
// BLOCKED artifacts, and records remaining existing artifacts as trusted with
// approved_by="baseline". Use InitBaselineWithReport for detailed skipped/warned lists.
func (e *Engine) InitBaseline(ctx context.Context) (int, error) {
	rep, err := e.InitBaselineWithReport(ctx)
	return rep.Trusted, err
}

// InitBaselineWithReport walks configured directories, runs Stage 1 static scanning on
// every discovered skill/plugin, refuses to baseline any artifact with a BLOCKED floor,
// records warnings for REVIEW-floor artifacts, and baselines clean/non-blocked hashes.
func (e *Engine) InitBaselineWithReport(ctx context.Context) (BaselineReport, error) {
	var report BaselineReport
	seenHashes := make(map[string]bool)
	seenPaths := make(map[string]bool)
	autoSyncSet := makeCleanPathSet(e.cfg.AutoSyncDirs)
	sharedHookSet := makeCleanPathSet(e.cfg.SharedHookFiles)
	lockfileNames := make(map[string]bool, len(e.cfg.LockfileNames))
	for _, name := range e.cfg.LockfileNames {
		lockfileNames[name] = true
	}

	record := func(p string, ch artifact.Channel, isSharedHook, isLockfile bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		clean := filepath.Clean(p)
		if seenPaths[clean] {
			return nil
		}
		info, err := os.Lstat(clean)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
				return nil
			}
			return fmt.Errorf("lstat %s: %w", clean, err)
		}

		var (
			sha     string
			hashRes artifact.HashResult
		)
		if isSharedHook {
			sha, err = artifact.HashSharedHookSubtree(clean)
		} else {
			hashRes, err = artifact.HashTree(clean, e.cfg.AllowlistedSymlinkRoots)
			sha = hashRes.SHA256
		}
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
				return nil
			}
			return fmt.Errorf("hash %s: %w", clean, err)
		}

		seenPaths[clean] = true

		// Run Stage 1 static IOC check on skills/plugins so init --trust-current never
		// blindly trusts an already-infected artifact.
		if !isSharedHook && !isLockfile {
			if scanRes, scanErr := scanner.ScanDir(clean, e.cfg.AllowlistedDomains, hashRes); scanErr == nil {
				switch scanRes.Floor {
				case scanner.VerdictBlocked:
					reason := summarizeScanFindings(scanRes, scanner.SevCritical)
					report.SkippedBlocked = append(report.SkippedBlocked, BaselineFinding{
						Path:    clean,
						Verdict: scanner.VerdictBlocked,
						Reason:  reason,
					})
					e.logEvent("baseline_skipped_blocked", clean, sha, reason)
					return nil
				case scanner.VerdictReview:
					report.WarnedReview = append(report.WarnedReview, BaselineFinding{
						Path:    clean,
						Verdict: scanner.VerdictReview,
						Reason:  summarizeScanFindings(scanRes, scanner.SevWarning),
					})
				}
			}
		}

		if isSharedHook || isLockfile {
			if data, rerr := os.ReadFile(clean); rerr == nil {
				if err := e.st.PutConfigSnapshot(clean, sha, string(data)); err != nil {
					return err
				}
			}
		}

		existingTrust, isTrusted, err := e.st.IsTrusted(sha)
		if err != nil {
			return err
		}
		if !(isTrusted && existingTrust.ApprovedBy == "user") {
			if err := e.st.UpsertTrusted(store.TrustEntry{
				SHA256:     sha,
				Verdict:    string(scanner.VerdictClean),
				Source:     string(ch),
				ApprovedBy: "baseline",
				Notes:      "initial baseline",
				ApprovedAt: time.Now().Unix(),
			}); err != nil {
				return err
			}
		}
		_ = e.st.PutPathCache(store.PathCacheEntry{
			Path:    clean,
			MtimeNS: info.ModTime().UnixNano(),
			Size:    info.Size(),
			SHA256:  sha,
		})
		seenHashes[sha] = true
		return nil
	}

	// 1. Shared hook configs.
	for _, f := range e.cfg.SharedHookFiles {
		if err := record(f, artifact.ChannelSharedConfig, true, false); err != nil {
			report.Trusted = len(seenHashes)
			return report, err
		}
	}

	// 2. AutoSyncDirs (before GlobalSkillDirs because synced dirs live inside global dirs).
	for _, dir := range e.cfg.AutoSyncDirs {
		if err := e.walkBaselineWatchedDir(ctx, dir, artifact.ChannelAutoSync, nil, sharedHookSet, lockfileNames, record); err != nil {
			report.Trusted = len(seenHashes)
			return report, err
		}
	}

	// 3. GlobalSkillDirs (skipping nested AutoSyncDirs).
	for _, dir := range e.cfg.GlobalSkillDirs {
		if err := e.walkBaselineWatchedDir(ctx, dir, artifact.ChannelGlobal, autoSyncSet, sharedHookSet, lockfileNames, record); err != nil {
			report.Trusted = len(seenHashes)
			return report, err
		}
	}

	// 4. ProjectRoots (strictly inside hidden harness subdirectories).
	for _, root := range e.cfg.ProjectRoots {
		if err := e.walkBaselineProjectRoot(ctx, root, sharedHookSet, lockfileNames, record); err != nil {
			report.Trusted = len(seenHashes)
			return report, err
		}
	}

	report.Trusted = len(seenHashes)
	e.logEvent("baseline_init", "", "", fmt.Sprintf("trusted=%d skipped_blocked=%d warned_review=%d",
		report.Trusted, len(report.SkippedBlocked), len(report.WarnedReview)))
	return report, nil
}

func summarizeScanFindings(scan scanner.ScanResult, preferred scanner.Severity) string {
	var parts []string
	for _, f := range scan.Findings {
		if f.Severity == preferred {
			parts = append(parts, fmt.Sprintf("%s (%s)", f.RuleID, f.Path))
		}
	}
	if len(parts) == 0 {
		for _, f := range scan.Findings {
			parts = append(parts, fmt.Sprintf("%s (%s)", f.RuleID, f.Path))
		}
	}
	if len(parts) == 0 {
		return string(scan.Floor)
	}
	if len(parts) > 3 {
		parts = append(parts[:3], fmt.Sprintf("+%d more", len(parts)-3))
	}
	return strings.Join(parts, ", ")
}

// Inspect returns the stored static, LLM, diff, and quarantine metadata for id.
// When fullAudit is true, re-runs the full chunked two-stage audit on safe readable paths
// (refusing locked ModeInPlace items so isolation is never weakened).
func (e *Engine) Inspect(ctx context.Context, id string, fullAudit bool) (InspectReport, error) {
	item, err := e.st.GetQuarantine(id)
	if err != nil {
		return InspectReport{}, fmt.Errorf("inspect %s: %w", id, err)
	}

	report := InspectReport{
		Item:     *item,
		DiffText: item.DiffText,
	}

	if fullAudit {
		targetPath := item.OriginalPath
		switch item.Mode {
		case store.ModeMove:
			if item.QuarantinePath != "" {
				if _, statErr := os.Lstat(item.QuarantinePath); statErr == nil {
					targetPath = item.QuarantinePath
				}
			}
		case store.ModeInPlace:
			if item.Status == store.StatusAuditing || item.Status == store.StatusReview || item.Status == store.StatusBlocked {
				return InspectReport{}, fmt.Errorf("cannot run full re-audit on locked in-place item %s (%s)", item.ID, item.Status)
			}
		}

		_, scanRes, llmVerdict, finalVerdict, err := e.AuditDirectory(ctx, targetPath, true)
		if err != nil {
			return InspectReport{}, fmt.Errorf("full audit %s: %w", id, err)
		}

		item.StaticFindingsJSON = marshalJSON(scanRes)
		item.LLMVerdictJSON = marshalJSON(llmVerdict)
		item.UpdatedAt = time.Now().Unix()
		if err := e.st.UpsertQuarantine(*item); err != nil {
			return InspectReport{}, err
		}
		report.Item = *item
		report.Scan = scanRes
		report.LLM = llmVerdict
		report.Verdict = finalVerdict
		if item.Status == store.StatusBlocked {
			report.Verdict = scanner.VerdictBlocked
		}
		return report, nil
	}

	if item.StaticFindingsJSON != "" {
		if err := json.Unmarshal([]byte(item.StaticFindingsJSON), &report.Scan); err != nil {
			return InspectReport{}, fmt.Errorf("decode static findings for %s: %w", id, err)
		}
	}
	if item.LLMVerdictJSON != "" {
		if err := json.Unmarshal([]byte(item.LLMVerdictJSON), &report.LLM); err != nil {
			return InspectReport{}, fmt.Errorf("decode llm verdict for %s: %w", id, err)
		}
	}

	report.Verdict = scanner.MaxVerdict(report.Scan.Floor, report.LLM.Verdict)
	if report.Verdict == "" {
		report.Verdict = verdictFromStatus(item.Status)
	}
	if item.Status == store.StatusBlocked {
		report.Verdict = scanner.VerdictBlocked
	}
	return report, nil
}

func (e *Engine) processDevAllowed(ctx context.Context, art artifact.Artifact, hashRes artifact.HashResult, statInfo os.FileInfo, statErr error) (scanner.Verdict, string, string, error) {
	scanRes, err := scanner.ScanDir(art.Root, e.cfg.AllowlistedDomains, hashRes)
	if err != nil {
		return "", "", "", err
	}
	staticJSON := marshalJSON(scanRes)

	finalVerdict, llmVerdict, llmErr := e.runStage2(ctx, art.Root, "", scanRes)
	llmJSON := marshalJSON(llmVerdict)
	if llmErr != nil {
		return scanner.VerdictReview, staticJSON, llmJSON, llmErr
	}

	e.logEvent("dev_allowed_audit", art.Root, hashRes.SHA256, fmt.Sprintf("verdict=%s summary=%s", finalVerdict, llmVerdict.Summary))
	if finalVerdict == scanner.VerdictClean {
		if err := e.st.UpsertTrusted(store.TrustEntry{
			SHA256:     hashRes.SHA256,
			Verdict:    string(scanner.VerdictClean),
			Source:     string(art.Channel),
			ApprovedBy: "auto",
			Notes:      llmVerdict.Summary,
			ApprovedAt: time.Now().Unix(),
		}); err != nil {
			return "", staticJSON, llmJSON, err
		}
		e.updatePathCache(art.Root, statInfo, statErr, hashRes.SHA256)
		return scanner.VerdictClean, staticJSON, llmJSON, nil
	}

	urgent := finalVerdict == scanner.VerdictBlocked
	e.sendNotification(
		fmt.Sprintf("SkillGate %s (dev project)", finalVerdict),
		fmt.Sprintf("%s flagged in dev-allowed project (not locked): %s", art.Name, llmVerdict.Summary),
		urgent,
	)
	return finalVerdict, staticJSON, llmJSON, nil
}

func (e *Engine) processMove(ctx context.Context, art artifact.Artifact, hashRes artifact.HashResult, statInfo os.FileInfo, statErr error) (*store.QuarantineItem, scanner.Verdict, error) {
	item, err := e.qm.Quarantine(art, hashRes.SHA256)
	if err != nil {
		return nil, "", err
	}

	// Re-hash the isolated payload inside quarantine so any concurrent pre-move mutation
	// cannot be scanned or trusted under the stale pre-move hash.
	postHash, postErr := artifact.HashTree(item.QuarantinePath, e.cfg.AllowlistedSymlinkRoots)
	if postErr != nil {
		llm := auditor.LLMVerdict{
			Verdict:  scanner.VerdictReview,
			Summary:  "post-move hash verification failed; held in quarantine",
			RawError: postErr.Error(),
		}
		item.LLMVerdictJSON = marshalJSON(llm)
		return e.holdForReviewIfUnresolved(item, "SkillGate REVIEW", fmt.Sprintf("%s held after post-move hash error", art.Name), postErr)
	}
	if postHash.SHA256 != hashRes.SHA256 {
		if resolved, rv, ok, err := e.checkExternallyResolved(item.ID); err == nil && ok {
			return resolved, rv, nil
		}
		hashRes = postHash
		item.SHA256 = postHash.SHA256
		item.UpdatedAt = time.Now().Unix()
		if err := e.st.UpsertQuarantine(item); err != nil {
			return &item, scanner.VerdictReview, err
		}
		e.logEvent("quarantine_hash_changed", item.OriginalPath, postHash.SHA256, "artifact mutated before move completed; using post-move hash")

		blocked, bErr := e.st.IsBlocked(postHash.SHA256)
		if bErr != nil {
			item.LLMVerdictJSON = marshalJSON(auditor.LLMVerdict{
				Verdict:  scanner.VerdictReview,
				Summary:  "post-move blocked hash lookup failed; held in quarantine",
				RawError: bErr.Error(),
			})
			return e.holdForReviewIfUnresolved(item, "SkillGate REVIEW", fmt.Sprintf("%s held after blocked-hash lookup error", art.Name), bErr)
		}
		if blocked {
			trustEntry, trusted, tErr := e.st.IsTrusted(postHash.SHA256)
			if tErr != nil || !(trusted && trustEntry.ApprovedBy == "user") {
				if resolved, rv, ok, err := e.checkExternallyResolved(item.ID); err == nil && ok {
					return resolved, rv, nil
				}
				item.Status = store.StatusBlocked
				item.LLMVerdictJSON = marshalJSON(auditor.LLMVerdict{
					Verdict: scanner.VerdictBlocked,
					Summary: "post-move hash matched blocked_hashes",
				})
				item.UpdatedAt = time.Now().Unix()
				if err := e.st.UpsertQuarantine(item); err != nil {
					return nil, "", err
				}
				e.sendNotification("SkillGate BLOCKED", fmt.Sprintf("Blocked %s: post-move hash matched blocked_hashes", art.Name), true)
				return &item, scanner.VerdictBlocked, nil
			}
		}
	}

	scanRes, scanErr := scanner.ScanDir(item.QuarantinePath, e.cfg.AllowlistedDomains, hashRes)
	if scanErr != nil {
		llm := auditor.LLMVerdict{
			Verdict:  scanner.VerdictReview,
			Summary:  "static scan failed; held in quarantine",
			RawError: scanErr.Error(),
		}
		item.LLMVerdictJSON = marshalJSON(llm)
		return e.holdForReviewIfUnresolved(item, "SkillGate REVIEW", fmt.Sprintf("%s held after scan error", art.Name), scanErr)
	}

	item.StaticFindingsJSON = marshalJSON(scanRes)
	finalVerdict, llmVerdict, llmErr := e.runStage2(ctx, item.QuarantinePath, "", scanRes)
	item.LLMVerdictJSON = marshalJSON(llmVerdict)
	if llmErr != nil {
		return e.holdForReviewIfUnresolved(item, "SkillGate REVIEW", fmt.Sprintf("%s held for manual review", art.Name), llmErr)
	}

	return e.finalizeQuarantinedItem(item, art, hashRes.SHA256, finalVerdict, llmVerdict, statInfo, statErr)
}

func (e *Engine) processInPlace(ctx context.Context, art artifact.Artifact, hashRes artifact.HashResult, statInfo os.FileInfo, statErr error) (*store.QuarantineItem, scanner.Verdict, error) {
	// For ModeInPlace, scan and build the Stage 2 prompt BEFORE chmod 000 locking
	// so the files are readable to us and remain locked throughout the slow LLM call.
	scanRes, scanErr := scanner.ScanDir(art.Root, e.cfg.AllowlistedDomains, hashRes)
	var (
		prompt    string
		promptErr error
	)
	if scanErr == nil && scanRes.Floor != scanner.VerdictBlocked && e.aud != nil {
		prompt, _, _, promptErr = auditor.BuildPrompt(art.Root, scanRes, 0)
	}

	item, err := e.qm.Quarantine(art, hashRes.SHA256)
	if err != nil {
		return nil, "", err
	}

	if scanErr != nil {
		llm := auditor.LLMVerdict{
			Verdict:  scanner.VerdictReview,
			Summary:  "static scan failed; locked for manual review",
			RawError: scanErr.Error(),
		}
		item.LLMVerdictJSON = marshalJSON(llm)
		return e.holdForReviewIfUnresolved(item, "SkillGate REVIEW", fmt.Sprintf("%s locked after scan error", art.Name), scanErr)
	}

	item.StaticFindingsJSON = marshalJSON(scanRes)
	if promptErr != nil {
		llm := auditor.LLMVerdict{
			Verdict:  scanner.VerdictReview,
			Summary:  "failed to build Stage 2 prompt; locked for manual review",
			RawError: promptErr.Error(),
		}
		item.LLMVerdictJSON = marshalJSON(llm)
		return e.holdForReviewIfUnresolved(item, "SkillGate REVIEW", fmt.Sprintf("%s locked for manual review", art.Name), promptErr)
	}

	finalVerdict, llmVerdict, llmErr := e.runStage2(ctx, "", prompt, scanRes)
	item.LLMVerdictJSON = marshalJSON(llmVerdict)
	if llmErr != nil {
		return e.holdForReviewIfUnresolved(item, "SkillGate REVIEW", fmt.Sprintf("%s locked for manual review", art.Name), llmErr)
	}

	return e.finalizeQuarantinedItem(item, art, hashRes.SHA256, finalVerdict, llmVerdict, statInfo, statErr)
}

func (e *Engine) processAlertOnly(ctx context.Context, art artifact.Artifact, hashRes artifact.HashResult) (*store.QuarantineItem, scanner.Verdict, error) {
	item, err := e.qm.QuarantineWithMode(art, hashRes.SHA256, store.ModeAlertOnly)
	if err != nil {
		return nil, "", err
	}

	scanRes, scanErr := scanner.ScanDir(art.Root, e.cfg.AllowlistedDomains, hashRes)
	if scanErr == nil {
		item.StaticFindingsJSON = marshalJSON(scanRes)
	}

	finalVerdict := scanner.VerdictReview
	var llmVerdict auditor.LLMVerdict
	if scanErr == nil {
		v, lv, llmErr := e.runStage2(ctx, art.Root, "", scanRes)
		llmVerdict = lv
		if llmErr == nil {
			if art.Channel == artifact.ChannelAutoSync {
				finalVerdict = v
			} else {
				finalVerdict = scanner.MaxVerdict(scanner.VerdictReview, v)
			}
		} else {
			llmVerdict = auditor.LLMVerdict{
				Verdict:  scanner.VerdictReview,
				Summary:  "LLM audit unavailable; held for review",
				RawError: llmErr.Error(),
			}
		}
	} else {
		llmVerdict = auditor.LLMVerdict{
			Verdict:  scanner.VerdictReview,
			Summary:  "static scan failed; held for review",
			RawError: scanErr.Error(),
		}
	}

	if art.Channel == artifact.ChannelAutoSync && finalVerdict == scanner.VerdictClean {
		item.LLMVerdictJSON = marshalJSON(llmVerdict)
		info, statErr := os.Lstat(art.Root)
		return e.finalizeQuarantinedItem(item, art, hashRes.SHA256, finalVerdict, llmVerdict, info, statErr)
	}

	if resolved, rv, ok, err := e.checkExternallyResolved(item.ID); err == nil && ok {
		return resolved, rv, scanErr
	}
	item.LLMVerdictJSON = marshalJSON(llmVerdict)
	if finalVerdict == scanner.VerdictBlocked {
		item.Status = store.StatusBlocked
	} else {
		item.Status = store.StatusReview
	}
	item.UpdatedAt = time.Now().Unix()
	if err := e.st.UpsertQuarantine(item); err != nil {
		return nil, "", err
	}

	urgent := finalVerdict == scanner.VerdictBlocked
	e.logEvent("alert_only_"+strings.ToLower(string(finalVerdict)), art.Root, hashRes.SHA256, llmVerdict.Summary)
	e.sendNotification(
		fmt.Sprintf("SkillGate %s", finalVerdict),
		fmt.Sprintf("Shared config/lockfile changed: %s", art.Name),
		urgent,
	)
	return &item, finalVerdict, scanErr
}

func (e *Engine) checkExternallyResolved(id string) (*store.QuarantineItem, scanner.Verdict, bool, error) {
	cur, err := e.st.GetQuarantine(id)
	if err != nil {
		return nil, "", false, err
	}
	if cur.Status == store.StatusApproved || cur.Status == store.StatusRejected {
		return cur, verdictFromStatus(cur.Status), true, nil
	}
	return nil, "", false, nil
}

func (e *Engine) holdForReviewIfUnresolved(item store.QuarantineItem, notifyTitle, notifyBody string, cause error) (*store.QuarantineItem, scanner.Verdict, error) {
	if resolved, rv, ok, err := e.checkExternallyResolved(item.ID); err == nil && ok {
		return resolved, rv, nil
	}
	item.Status = store.StatusReview
	item.UpdatedAt = time.Now().Unix()
	_ = e.st.UpsertQuarantine(item)
	e.sendNotification(notifyTitle, notifyBody, false)
	return &item, scanner.VerdictReview, cause
}

func (e *Engine) finalizeQuarantinedItem(
	item store.QuarantineItem,
	art artifact.Artifact,
	sha string,
	finalVerdict scanner.Verdict,
	llmVerdict auditor.LLMVerdict,
	statInfo os.FileInfo,
	statErr error,
) (*store.QuarantineItem, scanner.Verdict, error) {
	if resolved, rv, ok, err := e.checkExternallyResolved(item.ID); err != nil {
		return &item, scanner.VerdictReview, fmt.Errorf("re-read quarantine item %s: %w", item.ID, err)
	} else if ok {
		e.logEvent("finalize_skipped_resolved", resolved.OriginalPath, resolved.SHA256, fmt.Sprintf("status=%s", resolved.Status))
		return resolved, rv, nil
	}

	switch finalVerdict {
	case scanner.VerdictClean:
		if e.cfg.StrictMode {
			item.Status = store.StatusReview
			item.UpdatedAt = time.Now().Unix()
			if err := e.st.UpsertQuarantine(item); err != nil {
				return nil, "", err
			}
			e.logEvent("quarantined_strict_review", item.OriginalPath, sha, "strict_mode: held CLEAN artifact for Touch ID approval")
			e.sendNotification("SkillGate REVIEW (strict)", fmt.Sprintf("Strict mode held %s for Touch ID approval", art.Name), false)
			return &item, scanner.VerdictReview, nil
		}
		// Persist static findings and LLM summary before Release so Inspect retains them on auto-released items.
		item.UpdatedAt = time.Now().Unix()
		if err := e.st.UpsertQuarantine(item); err != nil {
			return &item, scanner.VerdictReview, fmt.Errorf("persist audit results before release %s: %w", item.ID, err)
		}
		if err := e.qm.Release(item); err != nil {
			if resolved, rv, ok, gErr := e.checkExternallyResolved(item.ID); gErr == nil && ok {
				e.logEvent("finalize_skipped_resolved", resolved.OriginalPath, resolved.SHA256, fmt.Sprintf("status=%s", resolved.Status))
				return resolved, rv, nil
			}
			item.Status = store.StatusReview
			item.UpdatedAt = time.Now().Unix()
			_ = e.st.UpsertQuarantine(item)
			return &item, scanner.VerdictReview, fmt.Errorf("auto-release %s: %w", item.ID, err)
		}
		item.Status = store.StatusApproved
		item.UpdatedAt = time.Now().Unix()

		if item.Mode == store.ModeInPlace {
			postHash, postErr := artifact.HashTree(item.OriginalPath, e.cfg.AllowlistedSymlinkRoots)
			if postErr != nil || postHash.SHA256 != sha {
				reSHA := sha
				if postErr == nil && postHash.SHA256 != "" {
					reSHA = postHash.SHA256
				}
				reItem, qErr := e.qm.Quarantine(art, reSHA)
				if qErr != nil {
					return &item, scanner.VerdictReview, fmt.Errorf("in-place artifact changed after release and re-quarantine failed: %w", qErr)
				}
				reItem.StaticFindingsJSON = item.StaticFindingsJSON
				reItem.LLMVerdictJSON = marshalJSON(auditor.LLMVerdict{
					Verdict:  scanner.VerdictReview,
					Summary:  "artifact mutated during in-place audit/release; re-quarantined for manual review",
					RawError: errString(postErr),
				})
				reItem.Status = store.StatusReview
				reItem.UpdatedAt = time.Now().Unix()
				if err := e.st.UpsertQuarantine(reItem); err != nil {
					return &reItem, scanner.VerdictReview, err
				}
				e.logEvent("requarantined_toctou", reItem.OriginalPath, reSHA, "post-release hash mismatch in ModeInPlace")
				e.sendNotification("SkillGate REVIEW", fmt.Sprintf("Re-quarantined %s after content changed during audit", art.Name), false)
				return &reItem, scanner.VerdictReview, nil
			}
		}

		if existingTrust, isTrusted, tErr := e.st.IsTrusted(sha); tErr != nil {
			return &item, "", tErr
		} else if !(isTrusted && existingTrust.ApprovedBy == "user") {
			if err := e.st.UpsertTrusted(store.TrustEntry{
				SHA256:     sha,
				Verdict:    string(scanner.VerdictClean),
				Source:     string(art.Channel),
				ApprovedBy: "auto",
				Notes:      llmVerdict.Summary,
				ApprovedAt: time.Now().Unix(),
			}); err != nil {
				return &item, "", err
			}
		}
		if info, err := os.Lstat(item.OriginalPath); err == nil {
			e.updatePathCache(art.Root, info, nil, sha)
		} else {
			e.updatePathCache(art.Root, statInfo, statErr, sha)
		}
		e.logEvent("auto_released", item.OriginalPath, sha, llmVerdict.Summary)
		if e.cfg.NotifyAutoRelease {
			e.sendNotification("SkillGate CLEAN", fmt.Sprintf("Auto-released %s", art.Name), false)
		}
		return &item, scanner.VerdictClean, nil

	case scanner.VerdictBlocked:
		item.Status = store.StatusBlocked
		item.UpdatedAt = time.Now().Unix()
		if err := e.st.UpsertQuarantine(item); err != nil {
			return nil, "", err
		}
		e.logEvent("quarantined_blocked", item.OriginalPath, sha, llmVerdict.Summary)
		e.sendNotification("SkillGate BLOCKED", fmt.Sprintf("Quarantined %s: %s", art.Name, llmVerdict.Summary), true)
		return &item, scanner.VerdictBlocked, nil

	default:
		item.Status = store.StatusReview
		item.UpdatedAt = time.Now().Unix()
		if err := e.st.UpsertQuarantine(item); err != nil {
			return nil, "", err
		}
		e.logEvent("quarantined_review", item.OriginalPath, sha, llmVerdict.Summary)
		e.sendNotification("SkillGate REVIEW", fmt.Sprintf("Quarantined %s for review: %s", art.Name, llmVerdict.Summary), false)
		return &item, scanner.VerdictReview, nil
	}
}

func (e *Engine) runStage2(ctx context.Context, root, prebuiltPrompt string, scanRes scanner.ScanResult) (scanner.Verdict, auditor.LLMVerdict, error) {
	if scanRes.Floor == scanner.VerdictBlocked {
		return scanner.VerdictBlocked, auditor.LLMVerdict{
			Verdict: scanner.VerdictBlocked,
			Summary: "skipped LLM audit due to CRITICAL static findings",
		}, nil
	}
	if e.aud == nil {
		llm := auditor.LLMVerdict{
			Verdict:  scanner.VerdictReview,
			Summary:  "LLM audit unavailable; held for manual review",
			RawError: "auditor not configured",
		}
		return scanner.MaxVerdict(scanRes.Floor, llm.Verdict), llm, nil
	}
	if err := e.acquireLLM(ctx); err != nil {
		return scanner.VerdictReview, auditor.LLMVerdict{
			Verdict:  scanner.VerdictReview,
			Summary:  "LLM audit canceled before start; held for manual review",
			RawError: err.Error(),
		}, err
	}
	defer e.releaseLLM()

	var (
		final scanner.Verdict
		llm   auditor.LLMVerdict
	)
	if prebuiltPrompt != "" {
		final, llm = e.aud.AuditPrompt(ctx, prebuiltPrompt, scanRes.Floor)
	} else {
		final, llm = e.aud.AuditArtifact(ctx, root, scanRes, false)
	}
	return final, llm, nil
}

func (e *Engine) quarantineBlockedImmediate(art artifact.Artifact, sha, reason string) (*store.QuarantineItem, error) {
	item, err := e.qm.Quarantine(art, sha)
	if err != nil {
		return nil, err
	}
	item.Status = store.StatusBlocked
	item.LLMVerdictJSON = marshalJSON(auditor.LLMVerdict{
		Verdict: scanner.VerdictBlocked,
		Summary: reason,
	})
	item.UpdatedAt = time.Now().Unix()
	if err := e.st.UpsertQuarantine(item); err != nil {
		return nil, err
	}
	e.logEvent("quarantined_blocked", item.OriginalPath, sha, reason)
	e.sendNotification("SkillGate BLOCKED", fmt.Sprintf("Blocked %s: %s", art.Name, reason), true)
	return &item, nil
}

func (e *Engine) quarantineDuplicateLocked(art artifact.Artifact, entry *inflightAudit, verdict scanner.Verdict) (*store.QuarantineItem, error) {
	unlock := e.lockDupPath(canonicalQuarantineKey(art))
	defer unlock()

	if existing, err := e.findActiveQuarantine(artifactPathKeys(&art)); err != nil {
		return nil, err
	} else if existing != nil {
		if existing.Mode != store.ModeAlertOnly || existing.SHA256 == entry.sha256 {
			return existing, nil
		}
	}

	dup, err := e.qm.Quarantine(art, entry.sha256)
	if err != nil {
		return nil, err
	}
	dup.StaticFindingsJSON = entry.staticFindingsJSON
	dup.LLMVerdictJSON = entry.llmVerdictJSON
	if verdict == scanner.VerdictBlocked {
		dup.Status = store.StatusBlocked
	} else {
		dup.Status = store.StatusReview
	}
	dup.UpdatedAt = time.Now().Unix()
	if err := e.st.UpsertQuarantine(dup); err != nil {
		return nil, err
	}
	srcID := "none"
	if entry.item != nil {
		srcID = entry.item.ID
	}
	urgent := verdict == scanner.VerdictBlocked
	e.logEvent("quarantined_duplicate", dup.OriginalPath, dup.SHA256, fmt.Sprintf("verdict=%s source_id=%s", verdict, srcID))
	e.sendNotification(fmt.Sprintf("SkillGate %s", verdict), fmt.Sprintf("Quarantined duplicate %s", art.Name), urgent)
	return &dup, nil
}

func (e *Engine) lockDupPath(key string) func() {
	e.dupMu.Lock()
	l := e.dupLocks[key]
	if l == nil {
		l = &dupPathLock{}
		e.dupLocks[key] = l
	}
	l.refs++
	e.dupMu.Unlock()

	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		e.dupMu.Lock()
		l.refs--
		if l.refs == 0 && e.dupLocks[key] == l {
			delete(e.dupLocks, key)
		}
		e.dupMu.Unlock()
	}
}

func (e *Engine) registerOrJoinInflight(sha string, pathKeys []string) (*inflightAudit, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if existing, ok := e.inflight[sha]; ok {
		for _, k := range pathKeys {
			e.inflightByPath[k] = existing
			existing.paths = appendUnique(existing.paths, k)
		}
		return existing, false
	}

	entry := &inflightAudit{
		done:   make(chan struct{}),
		sha256: sha,
		paths:  append([]string(nil), pathKeys...),
	}
	e.inflight[sha] = entry
	for _, k := range pathKeys {
		e.inflightByPath[k] = entry
	}
	return entry, true
}

func (e *Engine) lookupInflightByPaths(pathKeys []string) *inflightAudit {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, k := range pathKeys {
		if entry, ok := e.inflightByPath[k]; ok {
			return entry
		}
	}
	return nil
}

func (e *Engine) finishInflight(entry *inflightAudit, item *store.QuarantineItem, verdict scanner.Verdict, resultSHA, staticJSON, llmJSON string, err error) {
	e.mu.Lock()
	entry.item = item
	entry.verdict = verdict
	entry.resultSHA = resultSHA
	entry.staticFindingsJSON = staticJSON
	entry.llmVerdictJSON = llmJSON
	entry.err = err
	if e.inflight[entry.sha256] == entry {
		delete(e.inflight, entry.sha256)
	}
	for _, p := range entry.paths {
		if e.inflightByPath[p] == entry {
			delete(e.inflightByPath, p)
		}
	}
	close(entry.done)
	e.mu.Unlock()
}

func (e *Engine) waitOnInflight(ctx context.Context, entry *inflightAudit, art *artifact.Artifact, devAllowed bool, statInfo os.FileInfo) (*store.QuarantineItem, scanner.Verdict, error) {
	select {
	case <-entry.done:
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}

	if entry.err != nil {
		return nil, "", entry.err
	}
	isLeaderPath := entry.item != nil && matchesAnyPath(entry.item.OriginalPath, artifactPathKeys(art))
	// If the leader mutated mid-move, its verdict applies only to resultSHA, not this follower's bytes.
	if !isLeaderPath && entry.resultSHA != "" && entry.resultSHA != entry.sha256 {
		return e.ProcessPath(ctx, art.Root)
	}
	if entry.verdict == scanner.VerdictClean {
		cacheSHA := entry.sha256
		if isLeaderPath && entry.resultSHA != "" {
			cacheSHA = entry.resultSHA
		}
		if statInfo != nil {
			e.updatePathCache(art.Root, statInfo, nil, cacheSHA)
		} else if info, err := os.Lstat(art.Root); err == nil {
			e.updatePathCache(art.Root, info, nil, cacheSHA)
		}
		return nil, scanner.VerdictClean, nil
	}
	if isLeaderPath {
		return entry.item, entry.verdict, nil
	}
	if devAllowed {
		return nil, entry.verdict, nil
	}
	// Quarantine non-dev-allowed followers even when entry.item is nil (e.g., dev-allowed leader).
	dup, err := e.quarantineDuplicateLocked(*art, entry, entry.verdict)
	if err != nil {
		return nil, "", err
	}
	return dup, entry.verdict, nil
}

func (e *Engine) awaitInflightSummary(ctx context.Context, entry *inflightAudit) (scanner.Verdict, string, error) {
	select {
	case <-entry.done:
	case <-ctx.Done():
		return "", "", ctx.Err()
	}
	if entry.err != nil {
		return "", "", entry.err
	}
	qID := ""
	if entry.item != nil && entry.verdict != scanner.VerdictClean {
		qID = entry.item.ID
	}
	return entry.verdict, qID, nil
}

func (e *Engine) hashArtifact(art artifact.Artifact) (artifact.HashResult, os.FileInfo, error, error) {
	statInfo, statErr := os.Lstat(art.Root)
	if art.Channel == artifact.ChannelSharedConfig {
		sha, err := artifact.HashSharedHookSubtree(art.Root)
		if err != nil {
			return artifact.HashResult{}, nil, statErr, err
		}
		return artifact.HashResult{SHA256: sha}, statInfo, statErr, nil
	}
	hashRes, err := artifact.HashTree(art.Root, e.cfg.AllowlistedSymlinkRoots)
	if err != nil {
		return artifact.HashResult{}, nil, statErr, err
	}
	return hashRes, statInfo, statErr, nil
}

func (e *Engine) findActiveQuarantine(keys []string) (*store.QuarantineItem, error) {
	for _, k := range keys {
		item, err := e.st.FindQuarantineByPath(k)
		if err != nil {
			return nil, err
		}
		if item != nil {
			return item, nil
		}
	}
	return nil, nil
}

func (e *Engine) updatePathCache(path string, info os.FileInfo, statErr error, sha string) {
	if statErr != nil || info == nil || sha == "" {
		return
	}
	_ = e.st.PutPathCache(store.PathCacheEntry{
		Path:    path,
		MtimeNS: info.ModTime().UnixNano(),
		Size:    info.Size(),
		SHA256:  sha,
	})
}

func (e *Engine) acquireLLM(ctx context.Context) error {
	select {
	case e.llmSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *Engine) releaseLLM() {
	<-e.llmSem
}

func (e *Engine) sendNotification(title, body string, urgent bool) {
	if e.not == nil {
		return
	}
	if err := e.not.Send(title, body, urgent); err != nil {
		e.logEvent("notify_error", "", "", err.Error())
	}
}

func (e *Engine) logEvent(kind, artifactPath, sha256, detail string) {
	if e.st == nil {
		return
	}
	_ = e.st.AppendEvent(kind, artifactPath, sha256, detail)
}

func (e *Engine) walkBaselineWatchedDir(
	ctx context.Context,
	root string,
	ch artifact.Channel,
	skipPrefixes map[string]bool,
	sharedHookSet map[string]bool,
	lockfileNames map[string]bool,
	record func(p string, ch artifact.Channel, isSharedHook, isLockfile bool) error,
) error {
	cleanRoot := filepath.Clean(root)
	entries, err := os.ReadDir(cleanRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			return nil
		}
		return fmt.Errorf("readdir baseline %s: %w", cleanRoot, err)
	}

	for _, de := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := de.Name()
		if name == ".git" || name == ".DS_Store" || strings.HasPrefix(name, ".skillgate") {
			continue
		}
		full := filepath.Join(cleanRoot, name)
		if skipPrefixes[full] || sharedHookSet[full] {
			continue
		}
		if lockfileNames[name] {
			if err := record(full, artifact.ChannelLockfile, false, true); err != nil {
				return err
			}
			continue
		}

		info, err := os.Stat(full)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			if err := record(full, ch, false, false); err != nil {
				return err
			}
			continue
		}

		if hasArtifactMarker(full) {
			if err := record(full, ch, false, false); err != nil {
				return err
			}
			continue
		}

		foundNested, err := walkNestedBaselineArtifacts(ctx, full, ch, skipPrefixes, sharedHookSet, lockfileNames, record)
		if err != nil {
			return err
		}
		if !foundNested {
			if err := record(full, ch, false, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func walkNestedBaselineArtifacts(
	ctx context.Context,
	dir string,
	ch artifact.Channel,
	skipPrefixes map[string]bool,
	sharedHookSet map[string]bool,
	lockfileNames map[string]bool,
	record func(p string, ch artifact.Channel, isSharedHook, isLockfile bool) error,
) (bool, error) {
	var found bool
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		name := d.Name()
		if name == ".git" || name == ".DS_Store" || strings.HasPrefix(name, ".skillgate") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if skipPrefixes[p] || sharedHookSet[p] {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			if lockfileNames[name] {
				found = true
				return record(p, artifact.ChannelLockfile, false, true)
			}
			return nil
		}
		if p != dir && hasArtifactMarker(p) {
			found = true
			if err := record(p, ch, false, false); err != nil {
				return err
			}
			return filepath.SkipDir
		}
		return nil
	})
	return found, err
}

func (e *Engine) walkBaselineProjectRoot(
	ctx context.Context,
	root string,
	sharedHookSet map[string]bool,
	lockfileNames map[string]bool,
	record func(p string, ch artifact.Channel, isSharedHook, isLockfile bool) error,
) error {
	cleanRoot := filepath.Clean(root)
	if _, err := os.Stat(cleanRoot); err != nil {
		return nil
	}

	return filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		name := d.Name()
		if p != cleanRoot && baselineSkipDirs[name] {
			return filepath.SkipDir
		}
		if baselineHarnessDirs[name] {
			if err := e.walkBaselineHarnessDir(ctx, p, sharedHookSet, lockfileNames, record); err != nil {
				return err
			}
			return filepath.SkipDir
		}
		return nil
	})
}

func (e *Engine) walkBaselineHarnessDir(
	ctx context.Context,
	harnessDir string,
	sharedHookSet map[string]bool,
	lockfileNames map[string]bool,
	record func(p string, ch artifact.Channel, isSharedHook, isLockfile bool) error,
) error {
	return filepath.WalkDir(harnessDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if p == harnessDir {
			return nil
		}
		name := d.Name()
		if name == ".git" || name == ".DS_Store" || strings.HasPrefix(name, ".skillgate") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if hasArtifactMarker(p) {
				if err := record(p, artifact.ChannelProject, false, false); err != nil {
					return err
				}
				return filepath.SkipDir
			}
			return nil
		}
		if sharedHookSet[p] || (filepath.Dir(p) == harnessDir && (name == "hooks.json" || name == "hooks.toml")) {
			return record(p, artifact.ChannelSharedConfig, true, false)
		}
		if lockfileNames[name] {
			return record(p, artifact.ChannelLockfile, false, true)
		}
		if art, ok := artifact.Detect(p, e.cfg); ok && art.Channel == artifact.ChannelProject {
			return record(art.Root, artifact.ChannelProject, false, false)
		}
		return nil
	})
}

func hasArtifactMarker(dir string) bool {
	if isRegularFile(filepath.Join(dir, "SKILL.md")) {
		return true
	}
	for _, rel := range pluginManifestFiles {
		if isRegularFile(filepath.Join(dir, rel)) {
			return true
		}
	}
	return false
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func artifactPathKeys(art *artifact.Artifact) []string {
	keys := []string{filepath.Clean(art.Root)}
	if art.CanonicalTarget != "" {
		keys = appendUnique(keys, filepath.Clean(art.CanonicalTarget))
	}
	return keys
}

func canonicalQuarantineKey(art artifact.Artifact) string {
	if art.CanonicalTarget != "" {
		return filepath.Clean(art.CanonicalTarget)
	}
	return filepath.Clean(art.Root)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func matchesAnyPath(p string, keys []string) bool {
	clean := filepath.Clean(p)
	for _, k := range keys {
		if clean == k {
			return true
		}
	}
	return false
}

func appendUnique(dst []string, items ...string) []string {
	for _, item := range items {
		found := false
		for _, existing := range dst {
			if existing == item {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, item)
		}
	}
	return dst
}

func makeCleanPathSet(paths []string) map[string]bool {
	set := make(map[string]bool, len(paths))
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		set[filepath.Clean(p)] = true
	}
	return set
}

func verdictFromStatus(status store.QuarantineStatus) scanner.Verdict {
	switch status {
	case store.StatusBlocked:
		return scanner.VerdictBlocked
	case store.StatusApproved:
		return scanner.VerdictClean
	default:
		return scanner.VerdictReview
	}
}

func marshalJSON(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(data)
}
