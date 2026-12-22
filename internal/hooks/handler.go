// Package hooks evaluates harness PreToolUse/SessionStart events with a fast-path
// trust cache and shell-evasion gate, and non-destructively manages harness hook configs.
package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/notcodev/skillgate/internal/artifact"
	"github.com/notcodev/skillgate/internal/config"
	"github.com/notcodev/skillgate/internal/ipc"
	"github.com/notcodev/skillgate/internal/store"
)

const (
	waitAuditTimeoutMS = 10000
	waitAuditRPCLimit  = 11 * time.Second
	maxShellDepth      = 5
)

// Decision represents the hook evaluation outcome for a harness event.
type Decision struct {
	Allow   bool   `json:"allow"`
	Reason  string `json:"reason,omitempty"`
	Warning string `json:"warning,omitempty"`
}

// ipcCaller is overridden only in unit tests to verify wait_audit behavior deterministically.
var ipcCaller = ipc.Call

type agyToolCall struct {
	ID   string         `json:"id"`
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

type hookPayload struct {
	HookEventName      string         `json:"hook_event_name"`
	CamelHookEventName string         `json:"hookEventName"`
	Event              string         `json:"event"`
	ToolName           string         `json:"tool_name"`
	ToolInput          map[string]any `json:"tool_input"`
	ToolCall           *agyToolCall   `json:"toolCall"`
	Command            string         `json:"command"`
	CWD                string         `json:"cwd"`
	WorkspacePaths     []string       `json:"workspacePaths"`
}

var envAssignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

var applyPatchFileRe = regexp.MustCompile(`(?m)^\*\*\*\s+(?:Update File|Add File|Delete File|Move to):\s*(.+?)\s*$`)

// HandleEvent evaluates a single harness hook JSON payload from stdin and returns
// whether the action should proceed, along with any denial reason or session warning.
func HandleEvent(harness string, rawStdin []byte, cfg config.Config, st *store.Store, sockPath string) (Decision, error) {
	trimmed := strings.TrimSpace(string(rawStdin))
	if trimmed == "" {
		return Decision{Allow: true}, nil
	}

	var payload hookPayload
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		return Decision{
			Allow:  false,
			Reason: "invalid hook event JSON (fail-closed)",
		}, fmt.Errorf("decode %s hook payload: %w", harness, err)
	}

	eventName := payload.HookEventName
	if eventName == "" {
		eventName = payload.CamelHookEventName
	}
	if eventName == "" {
		eventName = payload.Event
	}
	toolName := payload.ToolName
	toolInput := payload.ToolInput
	if payload.ToolCall != nil {
		if toolName == "" {
			toolName = payload.ToolCall.Name
		}
		if toolInput == nil {
			toolInput = payload.ToolCall.Args
		}
	}
	cwd := payload.CWD
	if cwd == "" {
		cwd = stringField(toolInput, "cwd")
	}
	if cwd == "" && len(payload.WorkspacePaths) > 0 {
		cwd = payload.WorkspacePaths[0]
	}

	switch strings.ToLower(eventName) {
	case "sessionstart", "beforeagent":
		return handleSessionStart(cwd, cfg, st), nil
	case "beforeshellexecution":
		cmd := payload.Command
		if cmd == "" {
			cmd = firstStringField(toolInput, "command", "CommandLine")
		}
		if cmd == "" {
			return Decision{Allow: true}, nil
		}
		return checkShellCommand(cmd, cwd, cfg, st), nil
	}

	// Cursor shell payloads may omit hook_event_name and provide top-level "command".
	if toolName == "" && payload.Command != "" {
		return checkShellCommand(payload.Command, cwd, cfg, st), nil
	}

	switch strings.ToLower(toolName) {
	case "bash", "shell", "run_command", "run_shell_command":
		cmd := firstStringField(toolInput, "command", "CommandLine", "cmd")
		if cmd == "" {
			cmd = payload.Command
		}
		if cmd == "" {
			return Decision{Allow: true}, nil
		}
		return checkShellCommand(cmd, cwd, cfg, st), nil

	case "read", "read_file", "readfile", "view_file":
		target := firstStringField(toolInput, "file_path", "path", "Path", "AbsolutePath", "target_file", "TargetFile")
		if target == "" {
			return Decision{Allow: true}, nil
		}
		return handleRead(target, cwd, cfg, st, sockPath), nil

	case "write", "edit", "multiedit", "write_file", "write_to_file", "edit_file", "replace_file_content", "multi_replace_file_content", "apply_patch":
		targets := extractWriteTargets(toolName, toolInput)
		if len(targets) == 0 {
			return Decision{Allow: true}, nil
		}
		return handleWrite(targets, cwd, cfg, st), nil

	default:
		return Decision{Allow: true}, nil
	}
}

func handleSessionStart(cwd string, cfg config.Config, st *store.Store) Decision {
	if st == nil {
		return Decision{Allow: true}
	}
	items, err := st.ListQuarantine(false)
	if err != nil || len(items) == 0 {
		return Decision{Allow: true}
	}
	if strings.TrimSpace(cwd) == "" {
		return Decision{
			Allow:   true,
			Warning: fmt.Sprintf("skillgate: %d artifact(s) pending review; run 'skillgate list' or 'skillgate inspect <id>'", len(items)),
		}
	}

	cwdCandidates := expandAndResolveCandidates(cwd, "", cfg)
	matched := 0
	for _, it := range items {
		if it.OriginalPath == "" {
			continue
		}
		origCandidates := expandAndResolveCandidates(it.OriginalPath, "", cfg)
		if anyCandidatesOverlap(cwdCandidates, origCandidates) {
			matched++
		}
	}
	if matched == 0 {
		return Decision{Allow: true}
	}
	return Decision{
		Allow:   true,
		Warning: fmt.Sprintf("skillgate: %d artifact(s) pending review in %s; run 'skillgate list' or 'skillgate inspect <id>'", matched, filepath.Clean(cwd)),
	}
}

func handleRead(target, cwd string, cfg config.Config, st *store.Store, sockPath string) Decision {
	candidates := expandAndResolveCandidates(target, cwd, cfg)
	resCfg := resolvedConfig(cfg)
	checked := make(map[string]bool, len(candidates))
	for _, absPath := range candidates {
		art, ok := artifact.Detect(absPath, cfg)
		altRoot := ""
		if !ok {
			art, ok = artifact.Detect(absPath, resCfg)
			if ok {
				altRoot = remapResolvedToLiteral(art.Root, cfg, resCfg)
			}
		}
		if !ok {
			continue
		}
		dedupKey := resolveExistingPrefix(filepath.Clean(art.Root))
		if checked[dedupKey] {
			continue
		}
		checked[dedupKey] = true
		if dec := evaluateReadArtifact(absPath, art, altRoot, cfg, resCfg, st, sockPath); !dec.Allow {
			return dec
		}
	}
	return Decision{Allow: true}
}

func evaluateReadArtifact(absPath string, art *artifact.Artifact, altRoot string, cfg, resCfg config.Config, st *store.Store, sockPath string) Decision {
	if art.Channel == artifact.ChannelProject && (cfg.IsDevAllowed(art.Root) || resCfg.IsDevAllowed(art.Root) || (altRoot != "" && cfg.IsDevAllowed(altRoot))) {
		return Decision{Allow: true}
	}

	rootCandidates := []string{art.Root}
	if altRoot != "" && altRoot != art.Root {
		rootCandidates = append(rootCandidates, altRoot)
	}

	if st != nil {
		qItem, err := findActiveQuarantine(st, absPath, art, altRoot)
		if err != nil {
			return Decision{
				Allow:  false,
				Reason: fmt.Sprintf("skillgate quarantine lookup failed for %s (fail-closed): %v", art.Name, err),
			}
		}
		if qItem != nil {
			if qItem.Status == store.StatusAuditing {
				return waitAuditAndDecide(sockPath, art.Root, art.Name)
			}
			return Decision{
				Allow:  false,
				Reason: fmt.Sprintf("artifact %s is quarantined (%s, id=%s); run 'skillgate inspect %s'", art.Name, qItem.Status, qItem.ID, qItem.ID),
			}
		}

		for _, rc := range rootCandidates {
			info, statErr := os.Lstat(rc)
			if statErr != nil {
				continue
			}
			if entry, found, err := st.GetPathCache(rc); err == nil && found &&
				entry.MtimeNS == info.ModTime().UnixNano() && entry.Size == info.Size() {
				trustEntry, trusted, tErr := st.IsTrusted(entry.SHA256)
				blocked, bErr := st.IsBlocked(entry.SHA256)
				if tErr == nil && bErr == nil {
					if blocked && !(trusted && trustEntry.ApprovedBy == "user") {
						return Decision{
							Allow:  false,
							Reason: fmt.Sprintf("artifact %s matches a blocked hash", art.Name),
						}
					}
					if trusted {
						return Decision{Allow: true}
					}
				}
			}
		}
	}

	return waitAuditAndDecide(sockPath, art.Root, art.Name)
}

func findActiveQuarantine(st *store.Store, absPath string, art *artifact.Artifact, altRoot string) (*store.QuarantineItem, error) {
	candidates := []string{absPath, art.Root}
	if altRoot != "" && altRoot != art.Root {
		candidates = append(candidates, altRoot)
	}
	if art.CanonicalTarget != "" && art.CanonicalTarget != art.Root {
		candidates = append(candidates, art.CanonicalTarget)
	}
	for _, c := range candidates {
		item, err := st.FindQuarantineByPath(c)
		if err != nil {
			return nil, err
		}
		if item != nil {
			return item, nil
		}
	}
	return nil, nil
}

func waitAuditAndDecide(sockPath, artRoot, artName string) Decision {
	resp, err := ipcCaller(sockPath, ipc.Request{
		Op:        ipc.OpWaitAudit,
		Path:      artRoot,
		TimeoutMS: waitAuditTimeoutMS,
	}, waitAuditRPCLimit)
	if err != nil {
		return Decision{
			Allow:  false,
			Reason: fmt.Sprintf("skillgate daemon unavailable for %s (fail-closed): %v", artName, err),
		}
	}
	if !resp.OK {
		return Decision{
			Allow:  false,
			Reason: fmt.Sprintf("skillgate audit failed for %s: %s", artName, resp.Error),
		}
	}
	if resp.Verdict == "CLEAN" {
		return Decision{Allow: true}
	}
	if resp.QuarantineID != "" {
		return Decision{
			Allow:  false,
			Reason: fmt.Sprintf("artifact %s verdict is %s (quarantine id=%s); run 'skillgate inspect %s'", artName, resp.Verdict, resp.QuarantineID, resp.QuarantineID),
		}
	}
	return Decision{
		Allow:  false,
		Reason: fmt.Sprintf("artifact %s verdict is %s; blocked pending review", artName, resp.Verdict),
	}
}

func handleWrite(targets []string, cwd string, cfg config.Config, st *store.Store) Decision {
	qPaths := loadActiveQuarantinePaths(st)
	resCfg := resolvedConfig(cfg)
	for _, raw := range targets {
		for _, absPath := range expandAndResolveCandidates(raw, cwd, cfg) {
			if isProtectedPath(absPath, cfg, qPaths) {
				return Decision{
					Allow:  false,
					Reason: fmt.Sprintf("direct agent modification of protected path %s is blocked", absPath),
				}
			}
			art, ok := artifact.Detect(absPath, cfg)
			if !ok {
				art, ok = artifact.Detect(absPath, resCfg)
			}
			if ok {
				// Decision 3A: project hidden harness dirs are writable (daemon audits asynchronously).
				if art.Channel == artifact.ChannelProject {
					continue
				}
				return Decision{
					Allow:  false,
					Reason: fmt.Sprintf("direct agent write to protected artifact %s (%s) is blocked", art.Root, art.Channel),
				}
			}
		}
	}
	return Decision{Allow: true}
}

func extractWriteTargets(toolName string, input map[string]any) []string {
	var targets []string
	if p := firstStringField(input, "file_path", "path", "Path", "AbsolutePath", "target_file", "TargetFile", "destination", "new_path"); p != "" {
		targets = append(targets, p)
	}
	if strings.EqualFold(toolName, "apply_patch") {
		patchText := firstStringField(input, "patch", "input", "command")
		for _, m := range applyPatchFileRe.FindAllStringSubmatch(patchText, -1) {
			if len(m) > 1 && m[1] != "" {
				targets = append(targets, m[1])
			}
		}
	}
	return targets
}

type segKind uint8

const (
	segCmd segKind = iota
	segSubshellOpen
	segSubshellClose
)

type shellSegment struct {
	kind       segKind
	tokens     []string
	redirects  []string
	nested     []string
	inPipeline bool
	background bool
}

type cwdFrame struct {
	cwd  string
	prev string
}

func checkShellCommand(cmd, cwd string, cfg config.Config, st *store.Store) Decision {
	qPaths := loadActiveQuarantinePaths(st)
	if reason := inspectShellString(cmd, cwd, cfg, qPaths, 0); reason != "" {
		return Decision{Allow: false, Reason: reason}
	}
	return Decision{Allow: true}
}

func inspectShellString(cmd, cwd string, cfg config.Config, qPaths []string, depth int) string {
	if depth > maxShellDepth {
		return "shell command nesting exceeds safety limit (fail-closed)"
	}

	curCWD := cwd
	prevCWD := cwd
	var stack []cwdFrame

	segments := parseShellSegments(cmd)
	for _, seg := range segments {
		switch seg.kind {
		case segSubshellOpen:
			stack = append(stack, cwdFrame{cwd: curCWD, prev: prevCWD})
			continue
		case segSubshellClose:
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				curCWD = top.cwd
				prevCWD = top.prev
			}
			continue
		}

		for _, sub := range seg.nested {
			if reason := inspectShellString(sub, curCWD, cfg, qPaths, depth+1); reason != "" {
				return reason
			}
		}

		for _, redir := range seg.redirects {
			if isAnyExpandedProtected(redir, curCWD, cfg, qPaths) {
				return fmt.Sprintf("shell redirection targeting protected path %s is blocked", redir)
			}
		}

		if len(seg.tokens) == 0 {
			continue
		}

		tokens, effCWD, skip, errReason := stripShellWrappers(seg.tokens, curCWD, cfg)
		if errReason != "" {
			return errReason
		}
		if skip || len(tokens) == 0 {
			continue
		}

		base := filepath.Base(tokens[0])
		args := tokens[1:]

		if base == "cd" {
			if !seg.inPipeline && !seg.background {
				if nextCWD, ok := evalCDTarget(args, effCWD, prevCWD, cfg); ok {
					prevCWD = curCWD
					curCWD = nextCWD
				}
			}
			continue
		}

		if reason := checkCommandRule(base, args, effCWD, cfg, qPaths, depth); reason != "" {
			return reason
		}
	}
	return ""
}

func evalCDTarget(args []string, curCWD, prevCWD string, cfg config.Config) (string, bool) {
	target := ""
	afterDD := false
	for _, a := range args {
		if !afterDD && a == "--" {
			afterDD = true
			continue
		}
		if !afterDD && strings.HasPrefix(a, "-") && a != "-" {
			continue
		}
		target = a
		break
	}
	if target == "" {
		return resolveInputPath("~", curCWD, cfg), true
	}
	if target == "-" {
		if prevCWD == "" {
			return curCWD, false
		}
		return prevCWD, true
	}
	return resolveInputPath(target, curCWD, cfg), true
}

func checkCommandRule(base string, args []string, cwd string, cfg config.Config, qPaths []string, depth int) string {
	switch base {
	case "sh", "bash", "zsh", "dash", "ksh":
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "--" {
				break
			}
			if a == "-c" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c')) {
				if i+1 < len(args) {
					return inspectShellString(args[i+1], cwd, cfg, qPaths, depth+1)
				}
				break
			}
		}
		return ""

	case "eval":
		if len(args) > 0 {
			return inspectShellString(strings.Join(args, " "), cwd, cfg, qPaths, depth+1)
		}
		return ""

	case "skillgate":
		return checkSkillgateCommand(args)

	case "npx", "pnpx", "bunx":
		return checkPackageRunner(base, args, cwd, cfg, qPaths, depth)

	case "npm":
		if sub, rest, subCWD := findSubcommandWithFlags(args, cwd, cfg, npmValueFlags, npmCWDFlags); sub == "exec" || sub == "x" {
			return checkPackageRunner("npm "+sub, rest, subCWD, cfg, qPaths, depth)
		}
		return ""

	case "pnpm":
		if sub, rest, subCWD := findSubcommandWithFlags(args, cwd, cfg, pnpmValueFlags, pnpmCWDFlags); sub == "dlx" {
			return checkPackageRunner("pnpm dlx", rest, subCWD, cfg, qPaths, depth)
		}
		return ""

	case "yarn":
		if sub, rest, subCWD := findSubcommandWithFlags(args, cwd, cfg, yarnValueFlags, yarnCWDFlags); sub == "dlx" {
			return checkPackageRunner("yarn dlx", rest, subCWD, cfg, qPaths, depth)
		}
		return ""

	case "bun":
		if sub, rest, subCWD := findSubcommandWithFlags(args, cwd, cfg, bunValueFlags, bunCWDFlags); sub == "x" {
			return checkPackageRunner("bun x", rest, subCWD, cfg, qPaths, depth)
		}
		return ""

	case "skills":
		if sub := firstNonFlagArg(args); sub != "" {
			switch sub {
			case "add", "install", "i", "find", "update", "upgrade", "sync", "remove", "rm":
				return fmt.Sprintf("direct 'skills %s' invocation is blocked; use 'skillgate install'", sub)
			}
		}
		return ""

	case "git":
		return checkGitCommand(args, cwd, cfg, qPaths)

	case "chmod", "chown", "chflags", "mv", "rm", "rmdir", "truncate":
		for _, a := range nonFlagArgs(args) {
			if isAnyExpandedProtectedOrAncestor(a, cwd, cfg, qPaths) {
				return fmt.Sprintf("command '%s' targeting protected path %s is blocked", base, a)
			}
		}
		return ""

	case "tee", "touch", "install":
		for _, a := range nonFlagArgs(args) {
			if isAnyExpandedProtected(a, cwd, cfg, qPaths) {
				return fmt.Sprintf("command '%s' targeting protected path %s is blocked", base, a)
			}
		}
		return ""

	case "cp", "ln", "rsync", "ditto":
		for _, a := range destinationArgs(args, base == "cp" || base == "ln") {
			if isAnyExpandedProtected(a, cwd, cfg, qPaths) {
				return fmt.Sprintf("command '%s' targeting protected path %s is blocked", base, a)
			}
		}
		return ""

	case "dd":
		for _, a := range args {
			if strings.HasPrefix(a, "of=") {
				target := strings.TrimPrefix(a, "of=")
				if isAnyExpandedProtected(target, cwd, cfg, qPaths) {
					return fmt.Sprintf("command 'dd' writing to protected path %s is blocked", target)
				}
			}
		}
		return ""

	case "sqlite3":
		for _, a := range nonFlagArgs(args) {
			clean := strings.TrimPrefix(a, "file:")
			if idx := strings.IndexByte(clean, '?'); idx >= 0 {
				clean = clean[:idx]
			}
			if isAnyExpandedProtected(clean, cwd, cfg, qPaths) {
				return fmt.Sprintf("direct sqlite3 access to protected path %s is blocked", a)
			}
		}
		return ""

	case "curl", "wget":
		for i := 0; i < len(args); i++ {
			a := args[i]
			var out string
			switch {
			case base == "curl" && (a == "-o" || a == "--output") && i+1 < len(args):
				out = args[i+1]
				i++
			case base == "curl" && strings.HasPrefix(a, "--output="):
				out = strings.TrimPrefix(a, "--output=")
			case base == "curl" && strings.HasPrefix(a, "-o") && len(a) > 2:
				out = a[2:]
			case base == "wget" && (a == "-O" || a == "--output-document") && i+1 < len(args):
				out = args[i+1]
				i++
			case base == "wget" && strings.HasPrefix(a, "--output-document="):
				out = strings.TrimPrefix(a, "--output-document=")
			case base == "wget" && strings.HasPrefix(a, "-O") && len(a) > 2:
				out = a[2:]
			}
			if out != "" && out != "-" && isAnyExpandedProtected(out, cwd, cfg, qPaths) {
				return fmt.Sprintf("command '%s' writing to protected path %s is blocked", base, out)
			}
		}
		return ""

	case "sed", "perl":
		inPlace := false
		for _, a := range args {
			if a == "--" {
				break
			}
			if a == "-i" || a == "--in-place" || strings.HasPrefix(a, "--in-place=") ||
				(strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'i')) {
				inPlace = true
				break
			}
		}
		if inPlace {
			for _, a := range nonFlagArgs(args) {
				if isAnyExpandedProtected(a, cwd, cfg, qPaths) {
					return fmt.Sprintf("in-place '%s' targeting protected path %s is blocked", base, a)
				}
			}
		}
		return ""

	case "launchctl":
		sub := strings.ToLower(firstNonFlagArg(args))
		switch sub {
		case "unload", "bootout", "remove", "disable", "kill", "stop":
			for _, a := range args {
				if strings.Contains(strings.ToLower(a), "skillgate") {
					return "agent cannot stop or disable the skillgate launch agent"
				}
			}
		}
		return ""

	case "pkill", "killall":
		for _, a := range args {
			if strings.Contains(strings.ToLower(a), "skillgate") {
				return fmt.Sprintf("agent cannot terminate skillgate via '%s'", base)
			}
		}
		return ""
	}
	return ""
}

func checkSkillgateCommand(args []string) string {
	idx := firstNonFlagIndex(args)
	if idx < 0 {
		return "agent cannot invoke bare 'skillgate'"
	}
	sub := args[idx]
	switch sub {
	case "list", "ls", "status", "inspect", "show", "audit", "doctor", "help", "version":
		return ""
	case "daemon":
		if firstNonFlagArg(args[idx+1:]) == "status" {
			return ""
		}
		return "agent cannot control the skillgate daemon"
	case "hooks":
		if firstNonFlagArg(args[idx+1:]) == "status" {
			return ""
		}
		return "agent cannot modify skillgate harness hooks"
	default:
		if strings.HasPrefix(sub, "-") {
			return ""
		}
		return fmt.Sprintf("agent cannot invoke 'skillgate %s'", sub)
	}
}

func checkGitCommand(args []string, cwd string, cfg config.Config, qPaths []string) string {
	gitDir := cwd
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if a == "-C" && i+1 < len(args) {
			gitDir = resolveInputPath(args[i+1], gitDir, cfg)
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-C") && len(a) > 2 {
			gitDir = resolveInputPath(a[2:], gitDir, cfg)
			i++
			continue
		}
		if a == "-c" || a == "--git-dir" || a == "--work-tree" || a == "--namespace" {
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-") {
			i++
			continue
		}
		break
	}
	if i >= len(args) {
		return ""
	}
	sub := args[i]
	rest := args[i+1:]

	switch sub {
	case "clone":
		pos := gitClonePositionals(rest)
		if len(pos) >= 2 {
			dest := pos[1]
			if isAnyExpandedProtected(dest, gitDir, cfg, qPaths) {
				return fmt.Sprintf("git clone into protected path %s is blocked; use 'skillgate install'", dest)
			}
			if isNonDevProjectArtifact(dest, gitDir, cfg) {
				return fmt.Sprintf("git clone into watched project artifact path %s is blocked", dest)
			}
		} else if gitDir != "" && (isAnyExpandedProtected(gitDir, "", cfg, qPaths) || isNonDevProjectArtifact(gitDir, "", cfg)) {
			return fmt.Sprintf("git clone inside protected path %s is blocked", gitDir)
		}
	case "pull", "checkout", "reset", "apply", "submodule":
		if gitDir != "" && isAnyExpandedProtected(gitDir, "", cfg, qPaths) {
			return fmt.Sprintf("git %s inside protected path %s is blocked", sub, gitDir)
		}
	}
	return ""
}

func gitClonePositionals(args []string) []string {
	var pos []string
	afterDD := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !afterDD && a == "--" {
			afterDD = true
			continue
		}
		if !afterDD && strings.HasPrefix(a, "-") {
			switch a {
			case "-b", "--branch", "-o", "--origin", "--depth", "--reference", "--reference-if-able",
				"--separate-git-dir", "-u", "--upload-pack", "--template", "-c", "--config",
				"--filter", "--bundle-uri", "--jobs", "-j", "--server-option":
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return pos
}

var (
	npmValueFlags  = map[string]bool{"-C": true, "--prefix": true, "--userconfig": true, "--cache": true, "--registry": true, "--workspace": true, "-w": true, "--tag": true, "--loglevel": true, "--fetch-retries": true}
	npmCWDFlags    = map[string]bool{"-C": true, "--prefix": true}
	pnpmValueFlags = map[string]bool{"-C": true, "--dir": true, "--filter": true, "-F": true, "--prefix": true, "--store-dir": true, "--config": true, "--registry": true, "--loglevel": true}
	pnpmCWDFlags   = map[string]bool{"-C": true, "--dir": true, "--prefix": true}
	yarnValueFlags = map[string]bool{"--cwd": true, "--registry": true}
	yarnCWDFlags   = map[string]bool{"--cwd": true}
	bunValueFlags  = map[string]bool{"--cwd": true, "--config": true, "-c": true, "--env-file": true}
	bunCWDFlags    = map[string]bool{"--cwd": true}
)

func findSubcommandWithFlags(args []string, cwd string, cfg config.Config, valueFlags, cwdFlags map[string]bool) (string, []string, string) {
	effCWD := cwd
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return "", nil, effCWD
		}
		if valueFlags[a] {
			if i+1 < len(args) {
				if cwdFlags[a] {
					effCWD = resolveInputPath(args[i+1], effCWD, cfg)
				}
				i++
			}
			continue
		}
		if k, v, hasEq := strings.Cut(a, "="); hasEq && valueFlags[k] {
			if cwdFlags[k] {
				effCWD = resolveInputPath(v, effCWD, cfg)
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a, args[i+1:], effCWD
	}
	return "", nil, effCWD
}

func checkPackageRunner(label string, args []string, cwd string, cfg config.Config, qPaths []string, depth int) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) && isSkillsPackage(args[i+1]) {
				return fmt.Sprintf("direct %s %s invocation is blocked; use 'skillgate install'", label, args[i+1])
			}
			return ""
		}
		if a == "-p" || a == "--package" {
			if i+1 < len(args) {
				if isSkillsPackage(args[i+1]) {
					return fmt.Sprintf("direct %s %s invocation is blocked; use 'skillgate install'", label, args[i+1])
				}
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--package=") {
			pkg := strings.TrimPrefix(a, "--package=")
			if isSkillsPackage(pkg) {
				return fmt.Sprintf("direct %s %s invocation is blocked; use 'skillgate install'", label, pkg)
			}
			continue
		}
		if strings.HasPrefix(a, "-p") && len(a) > 2 {
			pkg := a[2:]
			if isSkillsPackage(pkg) {
				return fmt.Sprintf("direct %s %s invocation is blocked; use 'skillgate install'", label, pkg)
			}
			continue
		}
		if a == "-c" || a == "--call" {
			if i+1 < len(args) {
				if reason := inspectShellString(args[i+1], cwd, cfg, qPaths, depth+1); reason != "" {
					return reason
				}
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--call=") {
			if reason := inspectShellString(strings.TrimPrefix(a, "--call="), cwd, cfg, qPaths, depth+1); reason != "" {
				return reason
			}
			continue
		}
		if strings.HasPrefix(a, "-c") && len(a) > 2 {
			if reason := inspectShellString(a[2:], cwd, cfg, qPaths, depth+1); reason != "" {
				return reason
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if isSkillsPackage(a) {
			return fmt.Sprintf("direct %s %s invocation is blocked; use 'skillgate install'", label, a)
		}
		return ""
	}
	return ""
}

func isSkillsPackage(raw string) bool {
	if raw == "" {
		return false
	}
	pkg := strings.TrimPrefix(raw, "npm:")
	if strings.HasPrefix(pkg, "@") {
		if idx := strings.IndexByte(pkg[1:], '@'); idx >= 0 {
			pkg = pkg[:idx+1]
		}
	} else if idx := strings.IndexByte(pkg, '@'); idx >= 0 {
		pkg = pkg[:idx]
	}
	pkg = strings.ToLower(pkg)
	return pkg == "skills" || pkg == "skills-cli" || strings.HasSuffix(pkg, "/skills") || strings.HasSuffix(pkg, "/skills-cli")
}

const maxWrapperExpansions = 16

func stripShellWrappers(tokens []string, cwd string, cfg config.Config) (remaining []string, effCWD string, skip bool, errReason string) {
	effCWD = cwd
	expansions := 0
	i := 0
outer:
	for i < len(tokens) {
		tok := tokens[i]
		if envAssignRe.MatchString(tok) {
			i++
			continue
		}
		base := filepath.Base(tok)
		switch base {
		case "env":
			i++
			for i < len(tokens) {
				a := tokens[i]
				if a == "--" {
					i++
					break
				}
				if a == "-S" || a == "--split-string" {
					if i+1 < len(tokens) {
						expansions++
						if expansions > maxWrapperExpansions {
							return nil, effCWD, false, "shell wrapper expansion exceeds safety limit (fail-closed)"
						}
						expanded := splitShellWords(tokens[i+1])
						tokens = rebuildEnvTokens(expanded, tokens[i+2:])
						i = 0
						continue outer
					}
					i++
					continue
				}
				if strings.HasPrefix(a, "--split-string=") {
					expansions++
					if expansions > maxWrapperExpansions {
						return nil, effCWD, false, "shell wrapper expansion exceeds safety limit (fail-closed)"
					}
					expanded := splitShellWords(strings.TrimPrefix(a, "--split-string="))
					tokens = rebuildEnvTokens(expanded, tokens[i+1:])
					i = 0
					continue outer
				}
				if strings.HasPrefix(a, "-S") && len(a) > 2 {
					expansions++
					if expansions > maxWrapperExpansions {
						return nil, effCWD, false, "shell wrapper expansion exceeds safety limit (fail-closed)"
					}
					expanded := splitShellWords(a[2:])
					tokens = rebuildEnvTokens(expanded, tokens[i+1:])
					i = 0
					continue outer
				}
				if a == "-C" || a == "--chdir" {
					if i+1 < len(tokens) {
						effCWD = resolveInputPath(tokens[i+1], effCWD, cfg)
						i += 2
						continue
					}
					i++
					continue
				}
				if strings.HasPrefix(a, "--chdir=") {
					effCWD = resolveInputPath(strings.TrimPrefix(a, "--chdir="), effCWD, cfg)
					i++
					continue
				}
				if strings.HasPrefix(a, "-C") && len(a) > 2 {
					effCWD = resolveInputPath(a[2:], effCWD, cfg)
					i++
					continue
				}
				if a == "-u" || a == "-P" || a == "--unset" {
					i += 2
					continue
				}
				if strings.HasPrefix(a, "-") || envAssignRe.MatchString(a) {
					i++
					continue
				}
				break
			}
		case "command":
			i++
			for i < len(tokens) {
				a := tokens[i]
				if a == "--" {
					i++
					break
				}
				if a == "-v" || a == "-V" {
					return nil, effCWD, true, ""
				}
				if strings.HasPrefix(a, "-") {
					i++
					continue
				}
				break
			}
		case "builtin", "nohup", "time", "setsid":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				if tokens[i] == "--" {
					i++
					break
				}
				i++
			}
		case "exec":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				a := tokens[i]
				if a == "--" {
					i++
					break
				}
				if a == "-a" {
					i += 2
					continue
				}
				i++
			}
		case "sudo":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				a := tokens[i]
				if a == "--" {
					i++
					break
				}
				if a == "-u" || a == "-g" || a == "-C" || a == "-p" || a == "-r" || a == "-t" || a == "-U" {
					i += 2
					continue
				}
				i++
			}
		case "timeout":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				a := tokens[i]
				if a == "--" {
					i++
					break
				}
				if a == "-s" || a == "-k" || a == "--signal" || a == "--kill-after" {
					i += 2
					continue
				}
				i++
			}
			// Skip timeout duration argument.
			if i < len(tokens) {
				i++
			}
		case "nice":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				a := tokens[i]
				if a == "--" {
					i++
					break
				}
				if a == "-n" || a == "--adjustment" {
					i += 2
					continue
				}
				i++
			}
		case "stdbuf":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				a := tokens[i]
				if a == "--" {
					i++
					break
				}
				if a == "-i" || a == "-o" || a == "-e" {
					i += 2
					continue
				}
				i++
			}
		case "xargs":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				a := tokens[i]
				if a == "--" {
					i++
					break
				}
				if a == "-I" || a == "-n" || a == "-P" || a == "-d" || a == "-L" || a == "-s" || a == "-E" || a == "-a" {
					i += 2
					continue
				}
				i++
			}
		case "caffeinate":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				a := tokens[i]
				if a == "--" {
					i++
					break
				}
				if a == "-t" || a == "-w" {
					i += 2
					continue
				}
				i++
			}
		default:
			return tokens[i:], effCWD, false, ""
		}
	}
	return nil, effCWD, false, ""
}

// parseShellSegments tokenizes a shell command line into segments across ;, &&, ||, |, &,
// newlines, and parentheses, while collecting output redirection targets and nested subshells.
func parseShellSegments(input string) []shellSegment {
	var segments []shellSegment
	var cur shellSegment
	var buf strings.Builder
	hasToken := false
	pendingWriteRedir := false
	pendingSkipRedir := false
	prevWasPipe := false

	flushToken := func() {
		if !hasToken {
			return
		}
		tok := buf.String()
		buf.Reset()
		hasToken = false
		switch {
		case pendingWriteRedir:
			cur.redirects = append(cur.redirects, tok)
			pendingWriteRedir = false
		case pendingSkipRedir:
			pendingSkipRedir = false
		default:
			cur.tokens = append(cur.tokens, tok)
		}
	}

	flushSegment := func(isPipeEnd, isBgEnd bool) {
		flushToken()
		pendingWriteRedir = false
		pendingSkipRedir = false
		if prevWasPipe || isPipeEnd {
			cur.inPipeline = true
		}
		if isBgEnd {
			cur.background = true
		}
		if len(cur.tokens) > 0 || len(cur.redirects) > 0 || len(cur.nested) > 0 {
			segments = append(segments, cur)
			cur = shellSegment{}
		}
		prevWasPipe = isPipeEnd
	}

	n := len(input)
	inSingle := false
	inDouble := false

	for i := 0; i < n; i++ {
		ch := input[i]

		if inSingle {
			if ch == '\'' {
				inSingle = false
			} else {
				buf.WriteByte(ch)
			}
			continue
		}

		if inDouble {
			switch ch {
			case '"':
				inDouble = false
			case '\\':
				if i+1 < n {
					next := input[i+1]
					if next == '"' || next == '\\' || next == '$' || next == '`' || next == '\n' {
						if next != '\n' {
							buf.WriteByte(next)
						}
						i++
					} else {
						buf.WriteByte(ch)
					}
				}
			case '$':
				if i+1 < n && input[i+1] == '(' {
					sub, end := readBalancedSubshell(input, i+2)
					cur.nested = append(cur.nested, sub)
					buf.WriteString("$(")
					buf.WriteString(sub)
					buf.WriteByte(')')
					i = end
				} else {
					buf.WriteByte(ch)
				}
			case '`':
				sub, end := readBacktick(input, i+1)
				cur.nested = append(cur.nested, sub)
				buf.WriteByte('`')
				buf.WriteString(sub)
				buf.WriteByte('`')
				i = end
			default:
				buf.WriteByte(ch)
			}
			continue
		}

		switch ch {
		case '\'':
			inSingle = true
			hasToken = true
		case '"':
			inDouble = true
			hasToken = true
		case '\\':
			if i+1 < n {
				if input[i+1] == '\n' {
					i++
					continue
				}
				buf.WriteByte(input[i+1])
				hasToken = true
				i++
			}
		case ' ', '\t', '\r':
			flushToken()
		case '\n', ';':
			flushSegment(false, false)
		case '(':
			flushSegment(false, false)
			segments = append(segments, shellSegment{kind: segSubshellOpen})
		case ')':
			flushSegment(false, false)
			segments = append(segments, shellSegment{kind: segSubshellClose})
		case '|':
			if i+1 < n && input[i+1] == '|' {
				flushSegment(false, false)
				i++
			} else {
				flushSegment(true, false)
				if i+1 < n && input[i+1] == '&' {
					i++
				}
			}
		case '&':
			if i+1 < n && input[i+1] == '>' {
				flushToken()
				pendingWriteRedir = true
				i++
				if i+1 < n && input[i+1] == '>' {
					i++
				}
			} else if i+1 < n && input[i+1] == '&' {
				flushSegment(false, false)
				i++
			} else {
				flushSegment(false, true)
			}
		case '>':
			// Treat numeric fd prefix like "2>" as redirection rather than a command arg.
			if hasToken && isAllDigits(buf.String()) {
				buf.Reset()
				hasToken = false
			} else {
				flushToken()
			}
			if i+1 < n && input[i+1] == '&' {
				pendingSkipRedir = true
				i++
			} else {
				pendingWriteRedir = true
				if i+1 < n && (input[i+1] == '>' || input[i+1] == '|') {
					i++
				}
			}
		case '<':
			if hasToken && isAllDigits(buf.String()) {
				buf.Reset()
				hasToken = false
			} else {
				flushToken()
			}
			pendingSkipRedir = true
			for i+1 < n && (input[i+1] == '<' || input[i+1] == '>') {
				i++
			}
		case '#':
			if !hasToken {
				for i < n && input[i] != '\n' {
					i++
				}
				flushSegment(false, false)
			} else {
				buf.WriteByte(ch)
			}
		case '$':
			if i+1 < n && input[i+1] == '(' {
				sub, end := readBalancedSubshell(input, i+2)
				cur.nested = append(cur.nested, sub)
				buf.WriteString("$(")
				buf.WriteString(sub)
				buf.WriteByte(')')
				hasToken = true
				i = end
			} else {
				buf.WriteByte(ch)
				hasToken = true
			}
		case '`':
			sub, end := readBacktick(input, i+1)
			cur.nested = append(cur.nested, sub)
			buf.WriteByte('`')
			buf.WriteString(sub)
			buf.WriteByte('`')
			hasToken = true
			i = end
		default:
			buf.WriteByte(ch)
			hasToken = true
		}
	}

	flushSegment(false, false)
	return segments
}

// splitShellWords splits a single command line into unquoted argv words using POSIX quoting rules.
func splitShellWords(input string) []string {
	var words []string
	var buf strings.Builder
	hasToken := false
	inSingle := false
	inDouble := false

	flush := func() {
		if !hasToken {
			return
		}
		words = append(words, buf.String())
		buf.Reset()
		hasToken = false
	}

	for i := 0; i < len(input); i++ {
		ch := input[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			} else {
				buf.WriteByte(ch)
			}
			continue
		}
		if inDouble {
			switch ch {
			case '"':
				inDouble = false
			case '\\':
				if i+1 < len(input) {
					buf.WriteByte(input[i+1])
					i++
				}
			default:
				buf.WriteByte(ch)
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
			hasToken = true
		case '"':
			inDouble = true
			hasToken = true
		case '\\':
			if i+1 < len(input) {
				buf.WriteByte(input[i+1])
				hasToken = true
				i++
			}
		case ' ', '\t', '\r', '\n':
			flush()
		default:
			buf.WriteByte(ch)
			hasToken = true
		}
	}
	flush()
	return words
}

func readBalancedSubshell(input string, start int) (string, int) {
	depth := 1
	inSingle := false
	inDouble := false
	for i := start; i < len(input); i++ {
		ch := input[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(input) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		switch ch {
		case '\\':
			i++
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return input[start:i], i
			}
		}
	}
	return input[start:], len(input) - 1
}

func readBacktick(input string, start int) (string, int) {
	var buf strings.Builder
	for i := start; i < len(input); i++ {
		ch := input[i]
		if ch == '\\' && i+1 < len(input) {
			next := input[i+1]
			if next == '`' || next == '\\' || next == '$' {
				buf.WriteByte(next)
				i++
				continue
			}
		}
		if ch == '`' {
			return buf.String(), i
		}
		buf.WriteByte(ch)
	}
	return buf.String(), len(input) - 1
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func nonFlagArgs(args []string) []string {
	var out []string
	afterDD := false
	for _, a := range args {
		if !afterDD && a == "--" {
			afterDD = true
			continue
		}
		if !afterDD && strings.HasPrefix(a, "-") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func rebuildEnvTokens(expanded, rest []string) []string {
	// Keep leading "env" so flags or "--" inside -S payloads are parsed as env options.
	out := make([]string, 0, 1+len(expanded)+len(rest))
	out = append(out, "env")
	out = append(out, expanded...)
	out = append(out, rest...)
	return out
}

func destinationArgs(args []string, supportsTargetDir bool) []string {
	var targets []string
	var pos []string
	afterDD := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !afterDD && a == "--" {
			afterDD = true
			continue
		}
		if supportsTargetDir && !afterDD && (a == "-t" || a == "--target-directory") && i+1 < len(args) {
			targets = append(targets, args[i+1])
			i++
			continue
		}
		if supportsTargetDir && !afterDD && strings.HasPrefix(a, "--target-directory=") {
			targets = append(targets, strings.TrimPrefix(a, "--target-directory="))
			continue
		}
		if supportsTargetDir && !afterDD && strings.HasPrefix(a, "-t") && len(a) > 2 {
			targets = append(targets, a[2:])
			continue
		}
		if !afterDD && strings.HasPrefix(a, "-") {
			continue
		}
		pos = append(pos, a)
	}
	if len(targets) > 0 {
		return targets
	}
	if len(pos) > 0 {
		return []string{pos[len(pos)-1]}
	}
	return nil
}

func firstNonFlagArg(args []string) string {
	idx := firstNonFlagIndex(args)
	if idx < 0 {
		return ""
	}
	return args[idx]
}

func firstNonFlagIndex(args []string) int {
	for i, a := range args {
		if a == "--" {
			if i+1 < len(args) {
				return i + 1
			}
			return -1
		}
		if !strings.HasPrefix(a, "-") {
			return i
		}
	}
	return -1
}

func loadActiveQuarantinePaths(st *store.Store) []string {
	if st == nil {
		return nil
	}
	items, err := st.ListQuarantine(false)
	if err != nil {
		return nil
	}
	paths := make([]string, 0, len(items)*2)
	for _, it := range items {
		if it.OriginalPath != "" {
			paths = append(paths, filepath.Clean(it.OriginalPath))
		}
		if it.QuarantinePath != "" {
			paths = append(paths, filepath.Clean(it.QuarantinePath))
		}
	}
	return paths
}

func isAnyExpandedProtected(raw, cwd string, cfg config.Config, qPaths []string) bool {
	for _, candidate := range expandAndResolveCandidates(raw, cwd, cfg) {
		if isProtectedPath(candidate, cfg, qPaths) {
			return true
		}
	}
	return false
}

func isAnyExpandedProtectedOrAncestor(raw, cwd string, cfg config.Config, qPaths []string) bool {
	for _, candidate := range expandAndResolveCandidates(raw, cwd, cfg) {
		if isProtectedOrAncestorPath(candidate, cfg, qPaths) {
			return true
		}
	}
	return false
}

func expandAndResolveCandidates(raw, cwd string, cfg config.Config) []string {
	base := expandPathCandidates(raw, cwd, cfg)
	if len(base) == 0 {
		return nil
	}
	out := make([]string, 0, len(base)*2)
	seen := make(map[string]bool, len(base)*2)
	add := func(p string) {
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	for _, c := range base {
		add(c)
		if resolved := resolveExistingPrefix(c); resolved != filepath.Clean(c) {
			add(resolved)
		}
	}
	return out
}

func anyCandidatesOverlap(a, b []string) bool {
	for _, pa := range a {
		for _, pb := range b {
			if pathsOverlap(pa, pb) {
				return true
			}
		}
	}
	return false
}

func pathsOverlap(a, b string) bool {
	return isWithinOrEqual(a, b) || isWithinOrEqual(b, a)
}

func isNonDevProjectArtifact(raw, cwd string, cfg config.Config) bool {
	resCfg := resolvedConfig(cfg)
	for _, candidate := range expandAndResolveCandidates(raw, cwd, cfg) {
		art, ok := artifact.Detect(candidate, cfg)
		if !ok {
			art, ok = artifact.Detect(candidate, resCfg)
		}
		if ok {
			if art.Channel == artifact.ChannelProject && (cfg.IsDevAllowed(art.Root) || resCfg.IsDevAllowed(art.Root)) {
				continue
			}
			return true
		}
	}
	return false
}

func resolvedConfig(cfg config.Config) config.Config {
	out := cfg
	out.StateDir = resolveIfSet(cfg.StateDir)
	out.GlobalSkillDirs = resolveSlice(cfg.GlobalSkillDirs)
	out.AutoSyncDirs = resolveSlice(cfg.AutoSyncDirs)
	out.ProjectRoots = resolveSlice(cfg.ProjectRoots)
	out.SharedHookFiles = resolveSlice(cfg.SharedHookFiles)
	out.DevAllowedProjects = resolveSlice(cfg.DevAllowedProjects)
	if cfg.HarnessHookPaths != nil {
		out.HarnessHookPaths = make(map[string]string, len(cfg.HarnessHookPaths))
		for k, v := range cfg.HarnessHookPaths {
			out.HarnessHookPaths[k] = resolveIfSet(v)
		}
	}
	return out
}

func resolveIfSet(p string) string {
	if p == "" {
		return ""
	}
	return resolveExistingPrefix(p)
}

func resolveSlice(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := make([]string, len(in))
	for i, p := range in {
		out[i] = resolveIfSet(p)
	}
	return out
}

func isProtectedPath(absPath string, cfg config.Config, qPaths []string) bool {
	return matchesProtected(filepath.Clean(absPath), cfg, qPaths, false)
}

func isProtectedOrAncestorPath(absPath string, cfg config.Config, qPaths []string) bool {
	return matchesProtected(filepath.Clean(absPath), cfg, qPaths, true)
}

func matchesProtected(clean string, cfg config.Config, qPaths []string, allowAncestor bool) bool {
	matchDir := func(root string) bool {
		if root == "" {
			return false
		}
		cr := filepath.Clean(root)
		rr := resolveExistingPrefix(cr)
		if allowAncestor {
			return pathsOverlap(clean, cr) || (rr != cr && pathsOverlap(clean, rr))
		}
		return isWithinOrEqual(clean, cr) || (rr != cr && isWithinOrEqual(clean, rr))
	}
	matchFile := func(f string) bool {
		if f == "" {
			return false
		}
		cf := filepath.Clean(f)
		rf := resolveExistingPrefix(cf)
		if allowAncestor {
			return pathsOverlap(clean, cf) || (rf != cf && pathsOverlap(clean, rf))
		}
		return clean == cf || (rf != cf && clean == rf)
	}

	if matchDir(cfg.StateDir) {
		return true
	}
	for _, dir := range cfg.GlobalSkillDirs {
		if matchDir(dir) {
			return true
		}
	}
	for _, dir := range cfg.AutoSyncDirs {
		if matchDir(dir) {
			return true
		}
	}
	for _, f := range cfg.SharedHookFiles {
		if matchFile(f) {
			return true
		}
	}
	for _, f := range cfg.HarnessHookPaths {
		if matchFile(f) {
			return true
		}
	}
	for _, qp := range qPaths {
		if matchDir(qp) {
			return true
		}
	}
	return false
}

func expandPathCandidates(raw, cwd string, cfg config.Config) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}

	var homes []string
	if cfg.StateDir != "" && filepath.Base(filepath.Clean(cfg.StateDir)) == ".skillgate" {
		homes = append(homes, filepath.Dir(filepath.Clean(cfg.StateDir)))
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		found := false
		for _, existing := range homes {
			if existing == h {
				found = true
				break
			}
		}
		if !found {
			homes = append(homes, h)
		}
	}

	var candidates []string
	switch {
	case trimmed == "~":
		candidates = append(candidates, homes...)
	case strings.HasPrefix(trimmed, "~/"):
		rel := trimmed[2:]
		for _, h := range homes {
			candidates = append(candidates, filepath.Join(h, rel))
		}
	case strings.HasPrefix(trimmed, "$HOME/"):
		rel := trimmed[len("$HOME/"):]
		for _, h := range homes {
			candidates = append(candidates, filepath.Join(h, rel))
		}
	case strings.HasPrefix(trimmed, "${HOME}/"):
		rel := trimmed[len("${HOME}/"):]
		for _, h := range homes {
			candidates = append(candidates, filepath.Join(h, rel))
		}
	default:
		candidates = append(candidates, resolveAgainstBase(trimmed, cwd))
	}
	return candidates
}

func resolveInputPath(raw, cwd string, cfg config.Config) string {
	candidates := expandPathCandidates(raw, cwd, cfg)
	if len(candidates) > 0 {
		return filepath.Clean(candidates[0])
	}
	return filepath.Clean(raw)
}

func resolveAgainstBase(p, base string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	if base != "" {
		return filepath.Clean(filepath.Join(base, p))
	}
	if abs, err := filepath.Abs(p); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(p)
}

func resolveExistingPrefix(path string) string {
	return resolveExistingPrefixHops(path, 0)
}

func resolveExistingPrefixHops(path string, hops int) string {
	const maxHops = 40
	cur := filepath.Clean(path)
	var tail []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
		// Follow dangling symlinks so Write targets pointing at not-yet-existing protected files are caught.
		if hops < maxHops {
			if linfo, lerr := os.Lstat(cur); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
				if linkTarget, rerr := os.Readlink(cur); rerr == nil {
					if !filepath.IsAbs(linkTarget) {
						linkTarget = filepath.Join(filepath.Dir(cur), linkTarget)
					}
					parts := make([]string, 0, len(tail)+1)
					parts = append(parts, filepath.Clean(linkTarget))
					for i := len(tail) - 1; i >= 0; i-- {
						parts = append(parts, tail[i])
					}
					return resolveExistingPrefixHops(filepath.Join(parts...), hops+1)
				}
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(path)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func remapResolvedToLiteral(resolvedPath string, cfg, resCfg config.Config) string {
	clean := filepath.Clean(resolvedPath)
	tryPairs := func(orig, res []string) string {
		for i := range orig {
			if i >= len(res) || orig[i] == "" || res[i] == "" || orig[i] == res[i] {
				continue
			}
			if isWithinOrEqual(clean, res[i]) {
				rel, err := filepath.Rel(res[i], clean)
				if err == nil {
					return filepath.Clean(filepath.Join(orig[i], rel))
				}
			}
		}
		return ""
	}
	if mapped := tryPairs(cfg.AutoSyncDirs, resCfg.AutoSyncDirs); mapped != "" {
		return mapped
	}
	if mapped := tryPairs(cfg.GlobalSkillDirs, resCfg.GlobalSkillDirs); mapped != "" {
		return mapped
	}
	if mapped := tryPairs(cfg.ProjectRoots, resCfg.ProjectRoots); mapped != "" {
		return mapped
	}
	if mapped := tryPairs(cfg.SharedHookFiles, resCfg.SharedHookFiles); mapped != "" {
		return mapped
	}
	return ""
}

func isWithinOrEqual(target, parent string) bool {
	rel, err := filepath.Rel(parent, target)
	if err != nil || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func stringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key].(string)
	if !ok {
		return ""
	}
	return v
}

func firstStringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v := stringField(m, k); v != "" {
			return v
		}
	}
	return ""
}
