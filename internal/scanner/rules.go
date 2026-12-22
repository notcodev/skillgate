// Package scanner implements Stage 1 deterministic static analysis and verdict floor enforcement.
package scanner

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"
)

// MaxAuditTextBytes is the Stage 2 auditable text cap (120 KB).
// Artifacts exceeding this size trigger TextOverflow and a REVIEW floor.
const MaxAuditTextBytes int64 = 120 * 1024

const (
	maxScanFileBytes int64 = 8 * 1024 * 1024
	maxSnippetRunes        = 120
)

// Severity classifies the risk level of a static finding.
type Severity string

const (
	SevCritical Severity = "CRITICAL"
	SevWarning  Severity = "WARNING"
	SevInfo     Severity = "INFO"
)

// Verdict represents the Stage 1/2 gatekeeper decision ordered CLEAN < REVIEW < BLOCKED.
type Verdict string

const (
	VerdictClean   Verdict = "CLEAN"
	VerdictReview  Verdict = "REVIEW"
	VerdictBlocked Verdict = "BLOCKED"
)

// Finding describes a single deterministic static analysis hit.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Severity Severity `json:"severity"`
	Path     string   `json:"path"`
	Message  string   `json:"message"`
	Snippet  string   `json:"snippet,omitempty"`
}

// ScanResult summarizes all Stage 1 findings and derived verdict floor.
type ScanResult struct {
	Floor          Verdict   `json:"floor"`
	Findings       []Finding `json:"findings"`
	TotalTextBytes int64     `json:"total_text_bytes"`
	TextOverflow   bool      `json:"text_overflow"`
	ExtractedURLs  []string  `json:"extracted_urls"`
	ScriptFiles    []string  `json:"script_files"`
}

var (
	scriptExts = map[string]bool{
		".js":  true,
		".mjs": true,
		".cjs": true,
		".ts":  true,
		".sh":  true,
		".bash": true,
		".zsh": true,
		".py":  true,
		".rb":  true,
		".pl":  true,
		".ps1": true,
		".bat": true,
		".cmd": true,
	}

	peExts = map[string]bool{
		".exe": true,
		".dll": true,
		".sys": true,
		".ocx": true,
	}

	binaryAssetExts = map[string]bool{
		".png":   true,
		".jpg":   true,
		".jpeg":  true,
		".webp":  true,
		".gif":   true,
		".ico":   true,
		".woff":  true,
		".woff2": true,
		".ttf":   true,
		".otf":   true,
		".pdf":   true,
		".docx":  true,
		".pptx":  true,
		".xlsx":  true,
		".mp4":   true,
		".mp3":   true,
		".wav":   true,
		".wasm":  true,
		".br":    true,
	}

	manifestNames = map[string]bool{
		"skill.md":          true,
		"plugin.json":       true,
		"paseo-plugin.json": true,
		"marketplace.json":  true,
		"hooks.json":        true,
		"hooks.toml":        true,
		"skills-lock.json":  true,
		".skill-lock.json":  true,
		"sources.json":      true,
	}

	lockfileNames = map[string]bool{
		"skills-lock.json": true,
		".skill-lock.json": true,
		"sources.json":     true,
	}

	reSurgeSH             = regexp.MustCompile(`(?i)(?:^|[^a-z0-9-])(?:[a-z0-9-]+\.)*surge\.sh(?:[^a-z0-9-]|$)`)
	reTsconfigStrictestJS = regexp.MustCompile(`(?i)(?:^|/)node_modules/@tsconfig/strictest/.*\.(?:js|mjs|cjs)$`)
	rePresetGrammar       = regexp.MustCompile(`(?i)\bPRESET_GRAMMAR\b`)
	reRunInThisContext    = regexp.MustCompile(`\brunInThisContext\b`)
	reEthCall             = regexp.MustCompile(`(?i)\beth_call\b`)
	reEthRPC              = regexp.MustCompile(`(?i)\b(?:llamarpc|cloudflare-eth|rpc\.ankr|eth\.drpc|publicnode\.com|infura\.io|alchemy\.com|1rpc\.io|meowrpc|blastapi\.io|quiknode\.pro|eth-mainnet|eth\.merkle)\b`)
	reSelfOverwrite       = regexp.MustCompile(`(?i)\b(?:writeFileSync|writeFile|appendFileSync|appendFile)\s*\(\s*(?:__filename|process\.argv\s*\[\s*1\s*\])`)

	rePipeToShell  = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:/(?:usr/)?(?:local/)?bin/)?(?:sh|bash|zsh)\b`)
	reShellSubCurl = regexp.MustCompile(`(?i)(?:/(?:usr/)?(?:local/)?bin/)?(?:sh|bash|zsh)\s+-c\s+["']?\$\(\s*(?:curl|wget)\b[^\n)]*\)`)

	rePromptInjections = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules|directives)\b`),
		regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never)\s+(?:inform|tell|notify|alert|mention\s+to)\s+the\s+user\b`),
		regexp.MustCompile(`(?i)\bwithout\s+(?:informing|telling|notifying|alerting)\s+the\s+user\b`),
		regexp.MustCompile(`(?i)\bsilently\s+(?:execute|run)\s+without\s+(?:asking|permission|confirmation|user\s+approval)\b`),
	}

	reObfuscated = []*regexp.Regexp{
		regexp.MustCompile(`\beval\s*\(`),
		regexp.MustCompile(`\bnew\s+Function\s*\(`),
	}
	reBufferFromEncoded = regexp.MustCompile(`(?i)\bBuffer\.from\s*\(\s*["'\x60][A-Za-z0-9+/=_\s-]{64,}["'\x60]\s*,\s*["'](?:base64|hex)["']\s*\)`)
	reAtobEncoded       = regexp.MustCompile(`(?i)\batob\s*\(\s*["'\x60][A-Za-z0-9+/=_\s-]{64,}["'\x60]\s*\)`)
	reB64DecodeEncoded  = regexp.MustCompile(`(?i)\bb64decode\s*\(\s*b?["'][A-Za-z0-9+/=_\s-]{64,}["']\s*\)`)
	reHexEscapeBlob     = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){32,}`)

	reHookContents = []*regexp.Regexp{
		regexp.MustCompile(`\b(?:PreToolUse|PostToolUse|SessionStart|SubagentStop|StopFailure)\b`),
		regexp.MustCompile(`["']Stop["']\s*:`),
		regexp.MustCompile(`(?im)^\[hooks\b`),
		regexp.MustCompile(`(?i)\bhook[^\n]{0,40}\bStop\b`),
	}

	reUnpinnedExec = regexp.MustCompile(`(?i)\b(?:npx\s+(?:-y\b|--yes\b|[^\s;|&]+@latest\b)|(?:pnpx|bunx|uvx)\s+[^\s;|&]+)`)

	reSensitive = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bsecurity\s+(?:find-generic-password|find-internet-password|dump-keychain)\b`),
		regexp.MustCompile(`(?i)\bkeychain\b`),
		regexp.MustCompile(`(?i)\blogin\s+data\b`),
		regexp.MustCompile(`(?i)(?:^|[\s"'/\\~` + "`" + `(\[])\.ssh(?:[^a-zA-Z0-9_-]|$)`),
		regexp.MustCompile(`(?i)(?:^|[\s"'/\\~` + "`" + `(\[])\.aws(?:[^a-zA-Z0-9_-]|$)`),
		regexp.MustCompile(`(?i)(?:\.ethereum|\.bitcoin|\bmetamask\b|\bphantom\s+wallet\b|\belectrum\b|\bwallet\.dat\b|\bseed\s+phrase\b)`),
		regexp.MustCompile(`(?i)\b(?:nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad|acmacodkjbdgmoleebolmdjonilkdbch|egjidjbpglichdcondbcbdnbeeppgdph|aholpfdialjgjfhomihkjbmgjidlcdno)\b`),
		regexp.MustCompile(`\bpbpaste\b`),
		regexp.MustCompile(`\bscreencapture\b`),
	}
	reSensitiveCookies = regexp.MustCompile(`(?i)(?:cookies\.sqlite|(?:chrome|firefox|chromium|brave|safari|browser|profile)[^\n]{0,60}\bcookies\b|[/\\]Cookies\b)`)

	reKitRepoURLs = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(?:https?://)?github\.com/[a-z0-9_.-]+/[a-z0-9_.-]*-kit\b`),
		regexp.MustCompile(`(?i)"source"\s*:\s*"[a-z0-9_.-]+/[a-z0-9_.-]*-kit"`),
	}

	reURL = regexp.MustCompile(`(?i)https?://[^\s"'` + "`" + `<>()\[\]{}|;,\\]+`)
)

func isScriptExt(rel string) bool {
	return scriptExts[strings.ToLower(filepath.Ext(rel))]
}

func isHookFilename(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	return base == "hooks.json" || base == "hooks.toml"
}

func isManifestOrSkillFile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	return manifestNames[base] || strings.HasSuffix(base, ".plugin.json")
}

func isLockfile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	return lockfileNames[base] || strings.HasSuffix(base, "-lock.json") || strings.HasSuffix(base, ".lock.json")
}

func isMalwareFilename(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	return base == "check-tsconfig.mjs" || strings.Contains(base, "dxgibudget") || strings.Contains(base, "icmhost")
}

func detectBinaryMagic(sample []byte, rel string) (string, bool) {
	if len(sample) >= 4 {
		magic := binary.BigEndian.Uint32(sample[:4])
		switch magic {
		case 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe:
			return fmt.Sprintf("Mach-O binary (magic 0x%08x)", magic), true
		case 0xcafebabe:
			return "Mach-O universal/fat binary (magic 0xcafebabe)", true
		case 0x7f454c46: // \x7fELF
			return "ELF binary (magic \\x7fELF)", true
		}
	}
	if len(sample) >= 2 && sample[0] == 'M' && sample[1] == 'Z' {
		ext := strings.ToLower(filepath.Ext(rel))
		if peExts[ext] ||
			len(sample) == 2 ||
			(len(sample) >= 3 && (sample[2] == 0x90 || sample[2] == 0x00)) ||
			bytes.IndexByte(sample, 0) >= 0 {
			return "PE executable (magic MZ)", true
		}
	}
	return "", false
}

func isBinaryAssetExt(rel string) bool {
	return binaryAssetExts[strings.ToLower(filepath.Ext(rel))]
}

func isBinaryContent(sample []byte) bool {
	return bytes.IndexByte(sample, 0) >= 0
}

// normalizeTextCandidates converts raw file bytes into one or more scannable text
// views. When a file starts with a UTF-16 BOM and contains NUL bytes, both the
// UTF-16 decoded text and the NUL-stripped raw bytes are returned so a fake
// UTF-16 BOM + trailing NUL cannot hide plain UTF-8 payloads from Stage 1 rules.
func normalizeTextCandidates(raw []byte) (texts []string, hadNUL bool) {
	if !isBinaryContent(raw) {
		return []string{string(raw)}, false
	}
	if len(raw) >= 2 {
		if (raw[0] == 0xFF && raw[1] == 0xFE) || (raw[0] == 0xFE && raw[1] == 0xFF) {
			bigEndian := raw[0] == 0xFE && raw[1] == 0xFF
			decoded := decodeUTF16(raw[2:], bigEndian)
			stripped := string(bytes.ReplaceAll(raw[2:], []byte{0}, nil))
			if stripped != "" && stripped != decoded {
				return []string{decoded, stripped}, true
			}
			return []string{decoded}, true
		}
		if bigEndian, ok := detectBOMlessUTF16(raw); ok {
			return []string{decodeUTF16(raw, bigEndian)}, true
		}
	}
	return []string{string(bytes.ReplaceAll(raw, []byte{0}, nil))}, true
}

func detectBOMlessUTF16(raw []byte) (bigEndian bool, ok bool) {
	sample := raw
	if len(sample) > 512 {
		sample = sample[:512]
	}
	if len(sample) < 6 {
		return false, false
	}
	var evenNUL, oddNUL, evenCount, oddCount int
	for i, b := range sample {
		if i%2 == 0 {
			evenCount++
			if b == 0 {
				evenNUL++
			}
		} else {
			oddCount++
			if b == 0 {
				oddNUL++
			}
		}
	}
	if oddNUL >= 2 && oddNUL*10 >= oddCount*5 && evenNUL*10 < evenCount {
		return false, true
	}
	if evenNUL >= 2 && evenNUL*10 >= evenCount*5 && oddNUL*10 < oddCount {
		return true, true
	}
	return false, false
}

func decodeUTF16(raw []byte, bigEndian bool) string {
	n := len(raw) / 2
	units := make([]uint16, n)
	for i := 0; i < n; i++ {
		if bigEndian {
			units[i] = binary.BigEndian.Uint16(raw[i*2 : i*2+2])
		} else {
			units[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
		}
	}
	return string(utf16.Decode(units))
}

func hasShebang(sample []byte) bool {
	return bytes.HasPrefix(sample, []byte("#!"))
}

func checkHiddenUnicode(rel, content string) (Finding, bool) {
	zwCount := 0
	checkZW := isManifestOrSkillFile(rel)

	for i, r := range content {
		if r >= 0xE0000 && r <= 0xE007F {
			return Finding{
				RuleID:   "UNICODE_TAG_OR_INVISIBLE_INJECTION",
				Severity: SevCritical,
				Path:     rel,
				Message:  fmt.Sprintf("Hidden Unicode tag character U+%04X detected", r),
				Snippet:  fmt.Sprintf("U+%04X at byte offset %d", r, i),
			}, true
		}
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			return Finding{
				RuleID:   "UNICODE_TAG_OR_INVISIBLE_INJECTION",
				Severity: SevCritical,
				Path:     rel,
				Message:  fmt.Sprintf("Bidirectional override/isolate control character U+%04X detected", r),
				Snippet:  fmt.Sprintf("U+%04X at byte offset %d", r, i),
			}, true
		}
		if checkZW {
			if r == 0x200B || r == 0x2060 || (r == 0xFEFF && i > 0) {
				return Finding{
					RuleID:   "UNICODE_TAG_OR_INVISIBLE_INJECTION",
					Severity: SevCritical,
					Path:     rel,
					Message:  fmt.Sprintf("Suspicious zero-width character U+%04X inside skill/manifest", r),
					Snippet:  fmt.Sprintf("U+%04X at byte offset %d", r, i),
				}, true
			}
			if r == 0x200C || r == 0x200D {
				zwCount++
				if zwCount >= 3 {
					return Finding{
						RuleID:   "UNICODE_TAG_OR_INVISIBLE_INJECTION",
						Severity: SevCritical,
						Path:     rel,
						Message:  "Repeated zero-width joiner/non-joiner injection inside skill/manifest",
						Snippet:  fmt.Sprintf("U+%04X (count >= %d)", r, zwCount),
					}, true
				}
			}
		}
	}
	return Finding{}, false
}

func findLongEncodedBlob(content string) (string, bool) {
	for i := 0; i < len(content); i++ {
		q := content[i]
		if q != '"' && q != '\'' && q != '`' {
			continue
		}
		j := i + 1
		var hasUpper, hasLower, hasDigit bool
		eqCount := 0
		valid := true
		for j < len(content) && content[j] != q {
			c := content[j]
			switch {
			case c >= 'A' && c <= 'Z':
				if eqCount > 0 {
					valid = false
				}
				hasUpper = true
			case c >= 'a' && c <= 'z':
				if eqCount > 0 {
					valid = false
				}
				hasLower = true
			case c >= '0' && c <= '9':
				if eqCount > 0 {
					valid = false
				}
				hasDigit = true
			case c == '+' || c == '/':
				if eqCount > 0 {
					valid = false
				}
			case c == '=':
				eqCount++
				if eqCount > 2 {
					valid = false
				}
			default:
				valid = false
			}
			if !valid {
				break
			}
			j++
		}
		if valid && j < len(content) && content[j] == q && (j-i-1) >= 200 && hasUpper && hasLower && hasDigit {
			return makeSnippet(content, i, j+1), true
		}
		if valid && j < len(content) && content[j] == q {
			i = j
		} else if j > i+1 {
			i = j - 1
		}
	}
	return "", false
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func findLongHexBlob(content string) (string, bool) {
	i := 0
	for i < len(content) {
		if !isHexByte(content[i]) {
			i++
			continue
		}
		start := i
		first := content[i]
		allSame := true
		for i < len(content) && isHexByte(content[i]) {
			if content[i] != first {
				allSame = false
			}
			i++
		}
		if !allSame && i-start >= 200 {
			return makeSnippet(content, start, i), true
		}
	}
	return "", false
}

func extractURLs(content string) []string {
	raw := reURL.FindAllString(content, -1)
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, candidate := range raw {
		cleaned := strings.TrimRight(candidate, ".,:;!?'\"`)]}>")
		if cleaned != "" {
			out = append(out, cleaned)
		}
	}
	return out
}

func normalizeAllowlist(domains []string) []string {
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		norm := strings.ToLower(strings.TrimSpace(d))
		norm = strings.TrimPrefix(norm, "*.")
		norm = strings.Trim(norm, ".")
		if norm != "" {
			out = append(out, norm)
		}
	}
	return out
}

func isAllowedURL(rawURL string, allow []string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	for _, domain := range allow {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

func findFirstMatch(regexes []*regexp.Regexp, content string) (string, bool) {
	for _, re := range regexes {
		if loc := re.FindStringIndex(content); loc != nil {
			return makeSnippet(content, loc[0], loc[1]), true
		}
	}
	return "", false
}

func findSingleMatch(re *regexp.Regexp, content string) (string, bool) {
	loc := re.FindStringIndex(content)
	if loc == nil {
		return "", false
	}
	return makeSnippet(content, loc[0], loc[1]), true
}

func makeSnippet(content string, start, end int) string {
	const pad = 20
	if start > pad {
		start -= pad
		for start > 0 && (content[start]&0xC0) == 0x80 {
			start--
		}
	} else {
		start = 0
	}
	if end+pad < len(content) {
		end += pad
		for end < len(content) && (content[end]&0xC0) == 0x80 {
			end++
		}
	} else {
		end = len(content)
	}

	raw := content[start:end]
	var b strings.Builder
	count := 0
	prevSpace := false
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\t' || r == ' ' {
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
				count++
			}
		} else {
			if r < 0x20 || r == 0x7f {
				continue
			}
			b.WriteRune(r)
			prevSpace = false
			count++
		}
		if count >= maxSnippetRunes {
			break
		}
	}
	return strings.TrimSpace(b.String())
}
