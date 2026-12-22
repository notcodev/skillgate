package scanner

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/notcodev/skillgate/internal/artifact"
)

// MaxVerdict returns the stricter verdict according to CLEAN < REVIEW < BLOCKED.
func MaxVerdict(a, b Verdict) Verdict {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	if verdictRank(b) > verdictRank(a) {
		return b
	}
	return a
}

func verdictRank(v Verdict) int {
	switch v {
	case VerdictClean:
		return 0
	case VerdictReview:
		return 1
	case VerdictBlocked:
		return 2
	default:
		// Treat unrecognized non-empty verdicts conservatively as REVIEW.
		return 1
	}
}

type scanState struct {
	res             ScanResult
	allowDomains    []string
	urlSet          map[string]bool
	dedupeFindings  bool
	ethCallFile     string
	ethRPCFile      string
	ethReportedSame bool
}

func (s *scanState) addFinding(f Finding) {
	if s.dedupeFindings {
		for _, existing := range s.res.Findings {
			if existing.RuleID == f.RuleID && existing.Severity == f.Severity && existing.Path == f.Path && existing.Snippet == f.Snippet {
				return
			}
		}
	}
	s.res.Findings = append(s.res.Findings, f)
	switch f.Severity {
	case SevCritical:
		s.res.Floor = MaxVerdict(s.res.Floor, VerdictBlocked)
	case SevWarning:
		s.res.Floor = MaxVerdict(s.res.Floor, VerdictReview)
	}
}

// ScanDir runs Stage 1 deterministic static analysis on root (directory or single file)
// and computes the enforceable verdict floor (CLEAN < REVIEW < BLOCKED).
func ScanDir(root string, allowlistedDomains []string, hashRes artifact.HashResult) (ScanResult, error) {
	cleanRoot := filepath.Clean(root)
	info, err := os.Lstat(cleanRoot)
	if err != nil {
		return ScanResult{}, fmt.Errorf("lstat %s: %w", cleanRoot, err)
	}

	st := &scanState{
		res:          ScanResult{Floor: VerdictClean},
		allowDomains: normalizeAllowlist(allowlistedDomains),
		urlSet:       make(map[string]bool),
	}

	for _, sym := range hashRes.EscapingSymlinks {
		st.addFinding(Finding{
			RuleID:   "ESCAPING_SYMLINK",
			Severity: SevWarning,
			Path:     sym,
			Message:  "Symlink resolves outside artifact root and allowlisted symlink roots",
		})
	}
	for _, cyc := range hashRes.SymlinkCycles {
		st.addFinding(Finding{
			RuleID:   "SYMLINK_CYCLE",
			Severity: SevWarning,
			Path:     cyc,
			Message:  "Symlink cycle detected inside artifact",
		})
	}

	switch {
	case info.Mode()&os.ModeSymlink != 0:
		// Do not follow symlinks; symlink diagnostics come from hashRes.
	case info.IsDir():
		if err := walkDir(st, cleanRoot, "", false); err != nil {
			return ScanResult{}, err
		}
	case info.Mode().IsRegular():
		if err := scanFile(st, filepath.Base(cleanRoot), cleanRoot, info); err != nil {
			return ScanResult{}, err
		}
	}

	if st.ethCallFile != "" && st.ethRPCFile != "" && !st.ethReportedSame {
		st.addFinding(Finding{
			RuleID:   "IOC_ETHERHIDING",
			Severity: SevCritical,
			Path:     st.ethRPCFile,
			Message:  fmt.Sprintf("EtherHiding indicators split across files (eth_call in %s, RPC endpoint in %s)", st.ethCallFile, st.ethRPCFile),
		})
	}

	if st.res.TotalTextBytes > MaxAuditTextBytes {
		st.res.TextOverflow = true
		st.addFinding(Finding{
			RuleID:   "TEXT_BUDGET_OVERFLOW",
			Severity: SevWarning,
			Path:     ".",
			Message:  fmt.Sprintf("Auditable text size %d bytes exceeds Stage 2 cap of %d bytes", st.res.TotalTextBytes, MaxAuditTextBytes),
		})
	}

	if len(st.urlSet) > 0 {
		st.res.ExtractedURLs = make([]string, 0, len(st.urlSet))
		for u := range st.urlSet {
			st.res.ExtractedURLs = append(st.res.ExtractedURLs, u)
		}
		slices.Sort(st.res.ExtractedURLs)
	}
	slices.Sort(st.res.ScriptFiles)

	return st.res, nil
}

func shouldSkipEntry(name string) bool {
	return name == ".git" || name == ".DS_Store" || strings.HasPrefix(name, ".skillgate")
}

func walkDir(st *scanState, dir, relPrefix string, inNodeModules bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("readdir %s: %w", dir, err)
	}

	for _, de := range entries {
		name := de.Name()
		if shouldSkipEntry(name) {
			continue
		}

		fullPath := filepath.Join(dir, name)
		rel := name
		if relPrefix != "" {
			rel = relPrefix + "/" + name
		}

		info, err := os.Lstat(fullPath)
		if err != nil {
			return fmt.Errorf("lstat %s: %w", fullPath, err)
		}

		if info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if info.IsDir() {
			nextInNM := inNodeModules
			if strings.EqualFold(name, "node_modules") {
				if !inNodeModules {
					st.addFinding(Finding{
						RuleID:   "NODE_MODULES_DIR",
						Severity: SevWarning,
						Path:     rel,
						Message:  "Bundled node_modules directory inside artifact",
					})
				}
				nextInNM = true
			}
			if err := walkDir(st, fullPath, rel, nextInNM); err != nil {
				return err
			}
			continue
		}
		if info.Mode().IsRegular() {
			if err := scanFile(st, rel, fullPath, info); err != nil {
				return err
			}
		}
	}
	return nil
}

func scanFile(st *scanState, rel, fullPath string, info os.FileInfo) error {
	// Path and filename checks apply even to binary files.
	if reTsconfigStrictestJS.MatchString(rel) {
		st.addFinding(Finding{
			RuleID:   "IOC_TSCONFIG_STRICTEST_JS",
			Severity: SevCritical,
			Path:     rel,
			Message:  "JavaScript payload inside node_modules/@tsconfig/strictest/ (LeaderboardCoup IOC)",
		})
	}
	if isMalwareFilename(rel) {
		st.addFinding(Finding{
			RuleID:   "IOC_MALWARE_FILENAME",
			Severity: SevCritical,
			Path:     rel,
			Message:  "Known malicious filename IOC detected",
		})
	}
	if isHookFilename(rel) {
		st.addFinding(Finding{
			RuleID:   "LIFECYCLE_HOOK",
			Severity: SevWarning,
			Path:     rel,
			Message:  "Lifecycle hook configuration file inside artifact",
		})
	}

	isScript := isScriptExt(rel)
	if isScript {
		st.res.ScriptFiles = append(st.res.ScriptFiles, rel)
		st.addFinding(Finding{
			RuleID:   "SCRIPT_FILE",
			Severity: SevWarning,
			Path:     rel,
			Message:  "Executable script file inside artifact",
		})
	}

	f, err := os.Open(fullPath)
	if err != nil {
		return fmt.Errorf("open %s: %w", fullPath, err)
	}
	defer f.Close()

	var headBuf [512]byte
	n, err := f.Read(headBuf[:])
	if err != nil && err != io.EOF {
		return fmt.Errorf("read header %s: %w", fullPath, err)
	}
	sample := headBuf[:n]

	if desc, ok := detectBinaryMagic(sample, rel); ok {
		st.addFinding(Finding{
			RuleID:   "NATIVE_BINARY",
			Severity: SevWarning,
			Path:     rel,
			Message:  desc,
		})
		return nil
	}
	if isBinaryContent(sample) && isBinaryAssetExt(rel) {
		return nil
	}

	if !isScript && hasShebang(sample) {
		st.res.ScriptFiles = append(st.res.ScriptFiles, rel)
		st.addFinding(Finding{
			RuleID:   "SCRIPT_FILE",
			Severity: SevWarning,
			Path:     rel,
			Message:  "Executable script detected via shebang header",
		})
	}

	st.res.TotalTextBytes += info.Size()

	remaining := maxScanFileBytes - int64(n)
	var rest []byte
	if remaining > 0 {
		rest, err = io.ReadAll(io.LimitReader(f, remaining))
		if err != nil {
			return fmt.Errorf("read content %s: %w", fullPath, err)
		}
	}

	raw := sample
	if len(rest) > 0 {
		raw = make([]byte, n+len(rest))
		copy(raw, sample)
		copy(raw[n:], rest)
	}

	texts, hadNUL := normalizeTextCandidates(raw)
	if hadNUL {
		st.addFinding(Finding{
			RuleID:   "UNEXPECTED_NUL_BYTES",
			Severity: SevWarning,
			Path:     rel,
			Message:  "Unexpected NUL bytes detected in non-asset file; content decoded/stripped and scanned",
		})
	}

	prevDedupe := st.dedupeFindings
	for i, content := range texts {
		if i > 0 {
			st.dedupeFindings = true
		}
		scanTextContent(st, rel, content)
	}
	st.dedupeFindings = prevDedupe
	return nil
}

func scanTextContent(st *scanState, rel, content string) {
	lower := strings.ToLower(content)

	// CRITICAL rules.
	if strings.Contains(lower, "surge.sh") {
		if snip, ok := findSingleMatch(reSurgeSH, content); ok {
			st.addFinding(Finding{
				RuleID:   "IOC_SURGE_SH",
				Severity: SevCritical,
				Path:     rel,
				Message:  "surge.sh domain IOC detected",
				Snippet:  snip,
			})
		}
	}
	if strings.Contains(lower, "preset_grammar") {
		if snip, ok := findSingleMatch(rePresetGrammar, content); ok {
			st.addFinding(Finding{
				RuleID:   "IOC_PRESET_GRAMMAR",
				Severity: SevCritical,
				Path:     rel,
				Message:  "PRESET_GRAMMAR malware marker detected",
				Snippet:  snip,
			})
		}
	}
	if strings.Contains(content, "runInThisContext") {
		if snip, ok := findSingleMatch(reRunInThisContext, content); ok {
			st.addFinding(Finding{
				RuleID:   "IOC_VM_RUN_IN_THIS_CONTEXT",
				Severity: SevCritical,
				Path:     rel,
				Message:  "vm.runInThisContext dynamic execution detected",
				Snippet:  snip,
			})
		}
	}

	hasEthCall := strings.Contains(lower, "eth_call") && reEthCall.MatchString(content)
	ethRPCSnip, hasEthRPC := findSingleMatch(reEthRPC, content)
	if hasEthCall && st.ethCallFile == "" {
		st.ethCallFile = rel
	}
	if hasEthRPC && st.ethRPCFile == "" {
		st.ethRPCFile = rel
	}
	if hasEthCall && hasEthRPC {
		st.ethReportedSame = true
		st.addFinding(Finding{
			RuleID:   "IOC_ETHERHIDING",
			Severity: SevCritical,
			Path:     rel,
			Message:  "EtherHiding indicator (eth_call combined with Ethereum RPC endpoint)",
			Snippet:  ethRPCSnip,
		})
	}

	if strings.Contains(content, "__filename") || strings.Contains(content, "argv") {
		if snip, ok := findSingleMatch(reSelfOverwrite, content); ok {
			st.addFinding(Finding{
				RuleID:   "IOC_SELF_OVERWRITE",
				Severity: SevCritical,
				Path:     rel,
				Message:  "Script self-overwrite pattern detected",
				Snippet:  snip,
			})
		}
	}
	if finding, ok := checkHiddenUnicode(rel, content); ok {
		st.addFinding(finding)
	}
	if strings.Contains(lower, "curl") || strings.Contains(lower, "wget") {
		checkPipeToInterpreter(st, rel, content)
	}
	if snip, ok := findFirstMatch(rePromptInjections, content); ok {
		st.addFinding(Finding{
			RuleID:   "PROMPT_INJECTION",
			Severity: SevCritical,
			Path:     rel,
			Message:  "High-confidence prompt injection directive detected",
			Snippet:  snip,
		})
	}
	if snip, ok := checkObfuscatedPayload(content, lower); ok {
		st.addFinding(Finding{
			RuleID:   "OBFUSCATED_PAYLOAD",
			Severity: SevCritical,
			Path:     rel,
			Message:  "Obfuscated dynamic code or encoded payload detected",
			Snippet:  snip,
		})
	}

	// WARNING rules.
	if !isHookFilename(rel) {
		if snip, ok := findFirstMatch(reHookContents, content); ok {
			st.addFinding(Finding{
				RuleID:   "LIFECYCLE_HOOK",
				Severity: SevWarning,
				Path:     rel,
				Message:  "Lifecycle hook reference detected inside artifact",
				Snippet:  snip,
			})
		}
	}
	if strings.Contains(lower, "npx") || strings.Contains(lower, "pnpx") || strings.Contains(lower, "bunx") || strings.Contains(lower, "uvx") {
		if snip, ok := findSingleMatch(reUnpinnedExec, content); ok {
			st.addFinding(Finding{
				RuleID:   "UNPINNED_REMOTE_EXEC",
				Severity: SevWarning,
				Path:     rel,
				Message:  "Unpinned remote package execution command detected",
				Snippet:  snip,
			})
		}
	}
	if snip, ok := findSensitiveMatch(content, lower); ok {
		st.addFinding(Finding{
			RuleID:   "SENSITIVE_ACCESS",
			Severity: SevWarning,
			Path:     rel,
			Message:  "Sensitive credential, path, or capture API reference detected",
			Snippet:  snip,
		})
	}
	if isLockfile(rel) && strings.Contains(lower, "-kit") {
		if snip, ok := findFirstMatch(reKitRepoURLs, content); ok {
			st.addFinding(Finding{
				RuleID:   "SUSPICIOUS_PROVENANCE_KIT_REPO",
				Severity: SevWarning,
				Path:     rel,
				Message:  "Lockfile references a GitHub repository ending in -kit",
				Snippet:  snip,
			})
		}
	}

	if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") {
		for _, u := range extractURLs(content) {
			if st.urlSet[u] {
				continue
			}
			st.urlSet[u] = true
			if !isAllowedURL(u, st.allowDomains) {
				st.addFinding(Finding{
					RuleID:   "OUTBOUND_URL",
					Severity: SevWarning,
					Path:     rel,
					Message:  "Outbound URL outside allowlisted domains",
					Snippet:  u,
				})
			}
		}
	}
}

var ugcPipeHosts = []string{
	"github.com",
	"raw.githubusercontent.com",
	"gist.githubusercontent.com",
}

func isAllowedPipeURL(rawURL string, allow []string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	for _, ugc := range ugcPipeHosts {
		if host == ugc || strings.HasSuffix(host, "."+ugc) {
			return false
		}
	}
	return isAllowedURL(rawURL, allow)
}

func checkPipeToInterpreter(st *scanState, rel, content string) {
	for _, re := range []*regexp.Regexp{rePipeToShell, reShellSubCurl} {
		locs := re.FindAllStringIndex(content, -1)
		for _, loc := range locs {
			segment := content[loc[0]:loc[1]]
			urls := extractURLs(segment)
			untrusted := len(urls) == 0
			for _, u := range urls {
				if !isAllowedPipeURL(u, st.allowDomains) {
					untrusted = true
					break
				}
			}
			if untrusted {
				st.addFinding(Finding{
					RuleID:   "PIPE_TO_INTERPRETER",
					Severity: SevCritical,
					Path:     rel,
					Message:  "Download piped directly into shell interpreter from non-allowlisted or dynamic source",
					Snippet:  makeSnippet(content, loc[0], loc[1]),
				})
				return
			}
		}
	}
}

func checkObfuscatedPayload(content, lower string) (string, bool) {
	if snip, ok := findFirstMatch(reObfuscated, content); ok {
		return snip, true
	}
	if strings.Contains(lower, "buffer.from") {
		if snip, ok := findSingleMatch(reBufferFromEncoded, content); ok {
			return snip, true
		}
	}
	if strings.Contains(lower, "atob") {
		if snip, ok := findSingleMatch(reAtobEncoded, content); ok {
			return snip, true
		}
	}
	if strings.Contains(lower, "b64decode") {
		if snip, ok := findSingleMatch(reB64DecodeEncoded, content); ok {
			return snip, true
		}
	}
	if strings.Contains(content, `\x`) {
		if snip, ok := findSingleMatch(reHexEscapeBlob, content); ok {
			return snip, true
		}
	}
	if snip, ok := findLongEncodedBlob(content); ok {
		return snip, true
	}
	return findLongHexBlob(content)
}

func findSensitiveMatch(content, lower string) (string, bool) {
	if snip, ok := findFirstMatch(reSensitive, content); ok {
		return snip, true
	}
	if strings.Contains(lower, "cookies") {
		if snip, ok := findSingleMatch(reSensitiveCookies, content); ok {
			return snip, true
		}
	}
	return "", false
}
