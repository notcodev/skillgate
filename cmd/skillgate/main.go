package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/notcodev/skillgate/internal/artifact"
	"github.com/notcodev/skillgate/internal/auditor"
	"github.com/notcodev/skillgate/internal/auth"
	"github.com/notcodev/skillgate/internal/config"
	"github.com/notcodev/skillgate/internal/engine"
	"github.com/notcodev/skillgate/internal/hooks"
	"github.com/notcodev/skillgate/internal/installer"
	"github.com/notcodev/skillgate/internal/ipc"
	"github.com/notcodev/skillgate/internal/notify"
	"github.com/notcodev/skillgate/internal/quarantine"
	"github.com/notcodev/skillgate/internal/scanner"
	"github.com/notcodev/skillgate/internal/store"
	"github.com/notcodev/skillgate/internal/watcher"
)

const (
	appVersion = "0.3.0"

	exitOK      = 0
	exitErr     = 1
	exitUsage   = 2
	exitReview  = 10
	exitBlocked = 20

	maxHookStdinBytes   = 4 << 20
	ipcSuppressTimeout = 500 * time.Millisecond
	ipcStatusTimeout   = 2 * time.Second
	watcherSuppressTTL = 2 * time.Second
	daemonLogTailLines = 100
)

type cliDeps struct {
	homeDir            func() (string, error)
	binPath            func() (string, error)
	lookPath           func(string) (string, error)
	checkCLI           func(bin string) error
	checkHTTP          func(endpoint string) error
	newAuth            func() auth.Authenticator
	newAuditor         func(cfg config.Config) *auditor.Auditor
	newNotifier        func() notify.Notifier
	installLaunchAgent func(plistPath, binPath, logPath string) error
	runLaunchctl       func(args ...string) error
	runDaemon          func(ctx context.Context, cfg config.Config, eng *engine.Engine, suppress *watcher.SuppressSet) error
	installHooks       func(cfg config.Config, binPath string) ([]string, error)
	uninstallHooks     func(cfg config.Config) ([]string, error)
	statusHooks        func(cfg config.Config) ([]hooks.HarnessHookStatus, error)
	ipcCall            func(sockPath string, req ipc.Request, timeout time.Duration) (ipc.Response, error)
	isInteractive      func(r any) bool
}

func defaultDeps() cliDeps {
	return cliDeps{
		homeDir:            os.UserHomeDir,
		binPath:            os.Executable,
		lookPath:           exec.LookPath,
		checkCLI:           defaultCheckCLI,
		checkHTTP:          defaultCheckHTTP,
		newAuth:            auth.NewSystemAuthenticator,
		newAuditor:         buildAuditor,
		newNotifier:        notify.NewMacNotifier,
		installLaunchAgent: watcher.InstallLaunchAgent,
		runLaunchctl:       defaultRunLaunchctl,
		runDaemon:          watcher.RunDaemon,
		installHooks:       hooks.InstallAll,
		uninstallHooks:     hooks.UninstallAll,
		statusHooks:        hooks.StatusAll,
		ipcCall:            ipc.Call,
		isInteractive: func(r any) bool {
			f, ok := r.(*os.File)
			if !ok {
				return false
			}
			info, err := f.Stat()
			return err == nil && (info.Mode()&os.ModeCharDevice) != 0
		},
	}
}

func buildAuditor(cfg config.Config) *auditor.Auditor {
	primary := makeRunner(cfg.AuditorBackend, cfg.AuditorModel, cfg.AuditorEndpoint)
	fallback := makeRunner(cfg.AuditorFallback, "", cfg.AuditorEndpoint)
	timeout := time.Duration(cfg.AuditorTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	return auditor.New(primary, fallback, timeout)
}

func makeRunner(backend, model, endpoint string) auditor.Runner {
	switch strings.ToLower(strings.TrimSpace(backend)) {
	case "claude":
		return auditor.NewClaudeRunner("", model)
	case "codex":
		return auditor.NewCodexRunner("")
	case "agy":
		return auditor.NewAgyRunner("", model)
	case "local", "ollama":
		return auditor.NewLocalRunner(endpoint, model)
	default:
		return nil
	}
}

func defaultCheckCLI(bin string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--version")
	if err := cmd.Run(); err != nil {
		// Some CLIs use --help instead of --version.
		cmd2 := exec.CommandContext(ctx, bin, "--help")
		if err2 := cmd2.Run(); err2 != nil {
			return err
		}
	}
	return nil
}

func defaultCheckHTTP(endpoint string) error {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		ep = auditor.DefaultLocalEndpoint
	}
	u, err := url.Parse(ep)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid endpoint URL %q", ep)
	}
	probeURL := u.Scheme + "://" + u.Host + "/"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func defaultRunLaunchctl(args ...string) error {
	cmd := exec.Command("launchctl", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("launchctl %v: %w: %s", args, err, msg)
		}
		return fmt.Errorf("launchctl %v: %w", args, err)
	}
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, defaultDeps()))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	if len(args) == 0 {
		printUsage(stdout)
		return exitOK
	}

	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "-h", "--help", "help":
		printUsage(stdout)
		return exitOK
	case "-v", "--version", "version":
		fmt.Fprintf(stdout, "skillgate %s\n", appVersion)
		return exitOK
	case "init":
		return cmdInit(rest, stdin, stdout, stderr, deps)
	case "install":
		return cmdInstall(rest, stdin, stdout, stderr, deps)
	case "status":
		return cmdStatus(rest, stdout, stderr, deps)
	case "list", "ls":
		return cmdList(rest, stdout, stderr, deps)
	case "inspect", "show":
		return cmdInspect(rest, stdout, stderr, deps)
	case "approve":
		return cmdApprove(rest, stdin, stdout, stderr, deps)
	case "reject":
		return cmdReject(rest, stdout, stderr, deps)
	case "dev-allow":
		return cmdDevAllow(rest, stdout, stderr, deps)
	case "audit":
		return cmdAudit(rest, stdout, stderr, deps)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr, deps)
	case "gc":
		return cmdGC(rest, stdout, stderr, deps)
	case "uninstall":
		return cmdUninstall(rest, stdin, stdout, stderr, deps)
	case "daemon":
		return cmdDaemon(rest, stdout, stderr, deps)
	case "hooks":
		return cmdHooks(rest, stdout, stderr, deps)
	case "hook":
		return cmdHook(rest, stdin, stdout, stderr, deps)
	default:
		fmt.Fprintf(stderr, "skillgate: unknown command %q\n\n", cmd)
		printUsage(stderr)
		return exitUsage
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `skillgate - macOS Gatekeeper-style quarantine & audit for AI agent skills

Usage:
  skillgate <command> [arguments]

Commands:
  init [--trust-current] [--auditor claude|codex|agy|local|none] [--fallback ...] [--model ...] [--endpoint ...] [--strict] [--harnesses all|csv] [--yes]
                                                 Initialize ~/.skillgate, choose auditor/harnesses, LaunchAgent, and hooks
  install <url|owner/repo> [--skill <name>] [--target <list>] [--yes]
                                                 Stage, audit, and safely install a skill
  status                                         Show daemon health, roots, policy, and DB counts
  doctor                                         Diagnose config, daemon, hooks, binary paths, and auditor CLIs
  list [--all]                                   List quarantined (or all) artifacts
  inspect <id> [--full-audit]                    Inspect static findings, LLM summary, and diff
  approve <id> [--force] [--yes]                 Approve and restore a quarantined item (Touch ID)
  reject <id> [--delete]                         Reject and block a quarantined item's hash
  dev-allow <project-path> [--remove]            Exempt a project from chmod 000 locking (Touch ID)
  audit <path> [--static-only]                   Audit a directory (exit 0=CLEAN, 10=REVIEW, 20=BLOCKED)
  gc [--days N] [--dry-run]                      Prune old audit logs, resolved quarantine items, and orphan dirs
  uninstall [--purge] [--yes]                    Cleanly stop daemon, remove LaunchAgent and hooks (Touch ID)
  daemon run|start|stop|restart|logs|status      Manage the background FSEvents daemon (stop: Touch ID)
  hooks install|uninstall|status                 Manage harness hooks (uninstall: Touch ID)
  hook <harness>                                 Evaluate a PreToolUse/SessionStart hook JSON payload
  version                                        Print version information
  help                                           Show this help message
`)
}

func loadConfigAndPaths(deps cliDeps) (homeDir, cfgPath string, cfg config.Config, err error) {
	homeDir, err = deps.homeDir()
	if err != nil {
		return "", "", config.Config{}, fmt.Errorf("resolve home directory: %w", err)
	}
	cfg = config.DefaultConfig(homeDir)
	cfgPath = filepath.Join(cfg.StateDir, "config.toml")
	if _, statErr := os.Stat(cfgPath); statErr == nil {
		loaded, loadErr := config.Load(cfgPath)
		if loadErr != nil {
			return "", "", config.Config{}, loadErr
		}
		cfg = loaded
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", "", config.Config{}, fmt.Errorf("stat config %s: %w", cfgPath, statErr)
	}
	return homeDir, cfgPath, cfg, nil
}

func openEngine(cfg config.Config, deps cliDeps, supFn quarantine.SuppressFunc) (*store.Store, *engine.Engine, error) {
	dbPath := filepath.Join(cfg.StateDir, "trust.db")
	st, err := store.Open(dbPath)
	if err != nil {
		return nil, nil, err
	}
	qm := quarantine.NewManager(filepath.Join(cfg.StateDir, "quarantine"), st, supFn)
	var not notify.Notifier
	if deps.newNotifier != nil {
		not = deps.newNotifier()
	}
	var au auth.Authenticator
	if deps.newAuth != nil {
		au = deps.newAuth()
	}
	var aud *auditor.Auditor
	if deps.newAuditor != nil {
		aud = deps.newAuditor(cfg)
	}
	eng := engine.New(cfg, st, aud, qm, not, au)
	return st, eng, nil
}

func reorderFlags(args []string, valueFlags map[string]bool) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	return append(flags, positional...)
}

func cmdInit(args []string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	trustCurrent := fs.Bool("trust-current", false, "scan existing skills/plugins with Stage 1 and baseline non-BLOCKED hashes")
	auditorFlag := fs.String("auditor", "", "primary Stage 2 LLM auditor backend (claude, codex, agy, local, none)")
	fallbackFlag := fs.String("fallback", "", "fallback Stage 2 LLM auditor backend (claude, codex, agy, local, none)")
	modelFlag := fs.String("model", "", "model override for primary auditor (empty uses CLI default)")
	endpointFlag := fs.String("endpoint", "", "OpenAI-compatible endpoint URL for local/ollama auditor")
	strictFlag := fs.Bool("strict", false, "strict mode: require Touch ID approval even for CLEAN unseen skills")
	harnessesFlag := fs.String("harnesses", "", "harnesses to install hooks for: all or comma-separated (claude,codex,cursor,gemini,agy)")
	yesFlag := fs.Bool("yes", false, "skip interactive setup wizard and use flags/defaults")
	nonInteractiveFlag := fs.Bool("non-interactive", false, "skip interactive setup wizard and use flags/defaults")

	reordered := reorderFlags(args, map[string]bool{
		"auditor":   true,
		"fallback":  true,
		"model":     true,
		"endpoint":  true,
		"harnesses": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return exitUsage
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	homeDir, cfgPath, cfg, err := loadConfigAndPaths(deps)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate init: %v\n", err)
		return exitErr
	}

	_, cfgStatErr := os.Stat(cfgPath)
	cfgExists := cfgStatErr == nil
	configDirty := !cfgExists

	installedCLIs := detectInstalledAuditors(deps.lookPath)
	interactive := !*yesFlag && !*nonInteractiveFlag && !setFlags["auditor"] && deps.isInteractive != nil && deps.isInteractive(stdin)

	if interactive {
		if err := runInteractiveInitSetup(stdin, stdout, homeDir, &cfg, setFlags, installedCLIs); err != nil {
			fmt.Fprintf(stderr, "skillgate init: %v\n", err)
			return exitErr
		}
		configDirty = true
	} else if !cfgExists && !setFlags["auditor"] && deps.lookPath != nil {
		if autoPrimary, autoFallback, ok := pickAutoAuditors(installedCLIs); ok {
			prevBackend := cfg.AuditorBackend
			cfg.AuditorBackend = autoPrimary
			if !setFlags["fallback"] {
				cfg.AuditorFallback = autoFallback
			}
			if !setFlags["model"] {
				adjustAuditorModelOnSwitch(&cfg, prevBackend)
			}
		}
	}

	if setFlags["auditor"] {
		chosen, err := normalizeAuditorBackend(*auditorFlag)
		if err != nil {
			fmt.Fprintf(stderr, "skillgate init: %v\n", err)
			return exitUsage
		}
		prevBackend := cfg.AuditorBackend
		cfg.AuditorBackend = chosen
		if !setFlags["model"] {
			adjustAuditorModelOnSwitch(&cfg, prevBackend)
		}
		configDirty = true
	}

	if setFlags["fallback"] {
		chosen, err := normalizeAuditorBackend(*fallbackFlag)
		if err != nil {
			fmt.Fprintf(stderr, "skillgate init: %v\n", err)
			return exitUsage
		}
		cfg.AuditorFallback = chosen
		configDirty = true
	}

	if setFlags["model"] {
		cfg.AuditorModel = strings.TrimSpace(*modelFlag)
		configDirty = true
	}

	if setFlags["endpoint"] {
		cfg.AuditorEndpoint = strings.TrimSpace(*endpointFlag)
		configDirty = true
	}

	if setFlags["strict"] {
		cfg.StrictMode = *strictFlag
		configDirty = true
	}

	if setFlags["harnesses"] {
		selectedHooks, err := parseHarnessSelection(*harnessesFlag, homeDir, cfg.HarnessHookPaths)
		if err != nil {
			fmt.Fprintf(stderr, "skillgate init: %v\n", err)
			return exitUsage
		}
		cfg.HarnessHookPaths = selectedHooks
		configDirty = true
	}

	for _, dir := range []string{
		cfg.StateDir,
		filepath.Join(cfg.StateDir, "quarantine"),
		filepath.Join(cfg.StateDir, "staging"),
		filepath.Join(cfg.StateDir, "logs"),
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			fmt.Fprintf(stderr, "skillgate init: create %s: %v\n", dir, err)
			return exitErr
		}
	}

	if configDirty {
		if err := config.Save(cfgPath, cfg); err != nil {
			fmt.Fprintf(stderr, "skillgate init: %v\n", err)
			return exitErr
		}
	}

	binPath, err := deps.binPath()
	if err != nil {
		fmt.Fprintf(stderr, "skillgate init: resolve binary path: %v\n", err)
		return exitErr
	}

	modified, err := deps.installHooks(cfg, binPath)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate init: install hooks: %v\n", err)
		return exitErr
	}
	syncHookConfigState(cfg, modified, deps)

	st, eng, err := openEngine(cfg, deps, nil)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate init: %v\n", err)
		return exitErr
	}
	defer st.Close()

	if *trustCurrent {
		rep, err := eng.InitBaselineWithReport(context.Background())
		if err != nil {
			fmt.Fprintf(stderr, "skillgate init: baseline failed: %v\n", err)
			return exitErr
		}
		fmt.Fprintf(stdout, "Baselined %d unique artifact hash(es).\n", rep.Trusted)
		if len(rep.SkippedBlocked) > 0 {
			fmt.Fprintf(stderr, "WARNING: Skipped %d BLOCKED artifact(s) during baseline (NOT trusted):\n", len(rep.SkippedBlocked))
			for _, f := range rep.SkippedBlocked {
				fmt.Fprintf(stderr, "  - %s: %s\n", f.Path, f.Reason)
			}
		}
		if len(rep.WarnedReview) > 0 {
			fmt.Fprintf(stdout, "Note: %d baselined artifact(s) contain scripts/hooks or other REVIEW-level traits (run 'skillgate audit <path>' to review).\n", len(rep.WarnedReview))
		}
	}

	plistPath := filepath.Join(homeDir, "Library", "LaunchAgents", watcher.LaunchAgentLabel+".plist")
	logPath := filepath.Join(cfg.StateDir, "logs", "daemon.log")
	if err := deps.installLaunchAgent(plistPath, binPath, logPath); err != nil {
		fmt.Fprintf(stderr, "skillgate init: install LaunchAgent: %v\n", err)
		return exitErr
	}

	modelLabel := cfg.AuditorModel
	if modelLabel == "" {
		modelLabel = "default"
	}
	fmt.Fprintf(stdout, "Initialized SkillGate in %s\n", cfg.StateDir)
	fmt.Fprintf(stdout, "Auditor: %s (model=%s, fallback=%s)\n", cfg.AuditorBackend, modelLabel, cfg.AuditorFallback)
	if cfg.StrictMode {
		fmt.Fprintln(stdout, "Mode:    strict (all new unseen skills require Touch ID approval)")
	}
	fmt.Fprintf(stdout, "LaunchAgent installed: %s\n", plistPath)
	if len(modified) > 0 {
		fmt.Fprintf(stdout, "Hooks updated: %s\n", strings.Join(modified, ", "))
	}
	return exitOK
}

var auditorOrder = []string{"claude", "codex", "agy"}

func detectInstalledAuditors(lookPath func(string) (string, error)) map[string]bool {
	found := make(map[string]bool, len(auditorOrder))
	if lookPath == nil {
		return found
	}
	for _, bin := range auditorOrder {
		if _, err := lookPath(bin); err == nil {
			found[bin] = true
		}
	}
	return found
}

func pickAutoAuditors(installed map[string]bool) (primary, fallback string, ok bool) {
	// Prefer claude -> agy -> codex when auto-selecting from detected CLIs.
	prefOrder := []string{"claude", "agy", "codex"}
	var avail []string
	for _, name := range prefOrder {
		if installed[name] {
			avail = append(avail, name)
		}
	}
	if len(avail) == 0 {
		return "", "", false
	}
	primary = avail[0]
	fallback = "none"
	if len(avail) > 1 {
		fallback = avail[1]
	}
	return primary, fallback, true
}

func normalizeAuditorBackend(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "1", "claude":
		return "claude", nil
	case "2", "codex":
		return "codex", nil
	case "3", "agy", "antigravity":
		return "agy", nil
	case "4", "local", "ollama":
		return "local", nil
	case "5", "none", "":
		return "none", nil
	default:
		return "", fmt.Errorf("invalid auditor backend %q (expected claude, codex, agy, local, or none)", raw)
	}
}

func adjustAuditorModelOnSwitch(cfg *config.Config, prevBackend string) {
	cur := strings.ToLower(strings.TrimSpace(cfg.AuditorBackend))
	prev := strings.ToLower(strings.TrimSpace(prevBackend))
	if cur == prev {
		return
	}
	if cur == "claude" {
		if strings.TrimSpace(cfg.AuditorModel) == "" {
			cfg.AuditorModel = "sonnet"
		}
		return
	}
	if strings.EqualFold(strings.TrimSpace(cfg.AuditorModel), "sonnet") || prev == "claude" {
		cfg.AuditorModel = ""
	}
}

func parseHarnessSelection(raw, homeDir string, existing map[string]string) (map[string]string, error) {
	defaults := config.DefaultConfig(homeDir).HarnessHookPaths
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "all") {
		merged := make(map[string]string, len(defaults)+len(existing))
		for k, v := range defaults {
			merged[k] = v
		}
		for k, v := range existing {
			if strings.TrimSpace(v) != "" {
				merged[k] = v
			}
		}
		return merged, nil
	}

	selected := make(map[string]string)
	for _, part := range strings.Split(trimmed, ",") {
		name := strings.ToLower(strings.TrimSpace(part))
		if name == "" {
			continue
		}
		if name == "antigravity" {
			name = "agy"
		}
		if p, ok := existing[name]; ok && strings.TrimSpace(p) != "" {
			selected[name] = p
			continue
		}
		if p, ok := defaults[name]; ok {
			selected[name] = p
			continue
		}
		return nil, fmt.Errorf("unsupported harness %q (expected all or comma-separated claude,codex,cursor,gemini,agy)", part)
	}
	if len(selected) == 0 {
		return nil, errors.New("at least one harness must be selected (or pass 'all')")
	}
	return selected, nil
}

func runInteractiveInitSetup(stdin io.Reader, stdout io.Writer, homeDir string, cfg *config.Config, setFlags map[string]bool, installed map[string]bool) error {
	reader := bufio.NewReader(stdin)

	defaultPrimary := cfg.AuditorBackend
	if autoP, _, ok := pickAutoAuditors(installed); ok && !installed[defaultPrimary] {
		defaultPrimary = autoP
	}
	if _, err := normalizeAuditorBackend(defaultPrimary); err != nil {
		defaultPrimary = "none"
	}

	fmt.Fprintln(stdout, "Select Stage 2 LLM auditor:")
	for i, name := range auditorOrder {
		status := "not found"
		if installed[name] {
			status = "installed"
		}
		fmt.Fprintf(stdout, "  %d) %-6s [%s]\n", i+1, name, status)
	}
	fmt.Fprintln(stdout, "  4) local  (Ollama / OpenAI-compatible HTTP endpoint, no cloud egress)")
	fmt.Fprintln(stdout, "  5) none   (static scan only; new skills held for manual review)")

	prevBackend := cfg.AuditorBackend
	ans, err := promptLine(reader, stdout, fmt.Sprintf("Primary auditor [%s]: ", defaultPrimary))
	if err != nil {
		return err
	}
	if ans == "" {
		cfg.AuditorBackend = defaultPrimary
	} else {
		chosen, err := normalizeAuditorBackend(ans)
		if err != nil {
			return err
		}
		cfg.AuditorBackend = chosen
	}
	if !setFlags["model"] {
		adjustAuditorModelOnSwitch(cfg, prevBackend)
	}

	if cfg.AuditorBackend == "local" && !setFlags["endpoint"] {
		defaultEP := cfg.AuditorEndpoint
		if defaultEP == "" {
			defaultEP = auditor.DefaultLocalEndpoint
		}
		ans, err := promptLine(reader, stdout, fmt.Sprintf("Local OpenAI-compatible endpoint [%s]: ", defaultEP))
		if err != nil {
			return err
		}
		if ans == "" {
			cfg.AuditorEndpoint = defaultEP
		} else {
			cfg.AuditorEndpoint = ans
		}
	}

	if !setFlags["fallback"] {
		defaultFallback := cfg.AuditorFallback
		if defaultFallback == cfg.AuditorBackend || (defaultFallback != "none" && defaultFallback != "local" && !installed[defaultFallback]) {
			defaultFallback = "none"
			for _, cand := range []string{"claude", "agy", "codex"} {
				if cand != cfg.AuditorBackend && installed[cand] {
					defaultFallback = cand
					break
				}
			}
		}
		ans, err := promptLine(reader, stdout, fmt.Sprintf("Fallback auditor (claude/codex/agy/local/none) [%s]: ", defaultFallback))
		if err != nil {
			return err
		}
		if ans == "" {
			cfg.AuditorFallback = defaultFallback
		} else {
			chosen, err := normalizeAuditorBackend(ans)
			if err != nil {
				return err
			}
			cfg.AuditorFallback = chosen
		}
	}

	if !setFlags["model"] && (cfg.AuditorBackend == "claude" || cfg.AuditorBackend == "agy" || cfg.AuditorBackend == "local") {
		defaultModel := cfg.AuditorModel
		label := defaultModel
		if label == "" {
			if cfg.AuditorBackend == "local" {
				label = auditor.DefaultLocalModel
			} else {
				label = "default"
			}
		}
		ans, err := promptLine(reader, stdout, fmt.Sprintf("Model override for %s ('-' for CLI default) [%s]: ", cfg.AuditorBackend, label))
		if err != nil {
			return err
		}
		if ans == "-" {
			cfg.AuditorModel = ""
		} else if ans != "" {
			cfg.AuditorModel = ans
		}
	}

	if !setFlags["harnesses"] {
		ans, err := promptLine(reader, stdout, "Harnesses to install hooks for (all or csv: claude,codex,cursor,gemini,agy) [all]: ")
		if err != nil {
			return err
		}
		selected, err := parseHarnessSelection(ans, homeDir, cfg.HarnessHookPaths)
		if err != nil {
			return err
		}
		cfg.HarnessHookPaths = selected
	}

	if !setFlags["strict"] {
		defaultStrict := "y/N"
		if cfg.StrictMode {
			defaultStrict = "Y/n"
		}
		ans, err := promptLine(reader, stdout, fmt.Sprintf("Enable strict mode (require Touch ID even for CLEAN skills)? [%s]: ", defaultStrict))
		if err != nil {
			return err
		}
		lower := strings.ToLower(ans)
		if lower == "y" || lower == "yes" {
			cfg.StrictMode = true
		} else if lower == "n" || lower == "no" {
			cfg.StrictMode = false
		}
	}
	return nil
}

func promptLine(reader *bufio.Reader, stdout io.Writer, prompt string) (string, error) {
	fmt.Fprint(stdout, prompt)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read input: %w", err)
	}
	return strings.TrimSpace(line), nil
}

func cmdInstall(args []string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	skillName := fs.String("skill", "", "skill name within repository")
	target := fs.String("target", "agents", "comma-separated target harnesses (agents,claude,codex,gemini,agy)")
	yes := fs.Bool("yes", false, "skip interactive y/N prompt before Touch ID on REVIEW")
	reordered := reorderFlags(args, map[string]bool{"skill": true, "target": true})
	if err := fs.Parse(reordered); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "Usage: skillgate install <git-url|owner/repo> [--skill <name>] [--target agents,claude,codex,gemini,agy] [--yes]")
		return exitUsage
	}

	_, _, cfg, err := loadConfigAndPaths(deps)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate install: %v\n", err)
		return exitErr
	}
	st, eng, err := openEngine(cfg, deps, nil)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate install: %v\n", err)
		return exitErr
	}
	defer st.Close()

	targets := strings.Split(*target, ",")
	interactive := !*yes && deps.isInteractive != nil && deps.isInteractive(stdin)
	au := deps.newAuth()

	opts := installer.InstallOptions{
		Source:      fs.Arg(0),
		SkillName:   *skillName,
		Targets:     targets,
		Interactive: interactive,
	}
	if err := installer.Install(context.Background(), opts, cfg, eng, au); err != nil {
		fmt.Fprintf(stderr, "skillgate install: %v\n", err)
		return exitErr
	}
	fmt.Fprintf(stdout, "Installed skill from %s into [%s].\n", opts.Source, strings.Join(targets, ","))
	return exitOK
}

func cmdStatus(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	_, cfgPath, cfg, err := loadConfigAndPaths(deps)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate status: %v\n", err)
		return exitErr
	}

	sockPath := filepath.Join(cfg.StateDir, "skillgate.sock")
	daemonState := "stopped"
	var trusted, blocked, pending int
	if resp, err := deps.ipcCall(sockPath, ipc.Request{Op: ipc.OpStatus}, ipcStatusTimeout); err == nil && resp.OK {
		daemonState = "running"
		trusted = resp.Trusted
		pending = resp.Pending
	}

	dbPath := filepath.Join(cfg.StateDir, "trust.db")
	if _, statErr := os.Stat(dbPath); statErr == nil {
		if st, err := store.Open(dbPath); err == nil {
			if t, b, p, sErr := st.Stats(); sErr == nil {
				trusted, blocked, pending = t, b, p
			}
			_ = st.Close()
		}
	}

	fmt.Fprintf(stdout, "Daemon:  %s\n", daemonState)
	fmt.Fprintf(stdout, "Config:  %s\n", cfgPath)
	fmt.Fprintf(stdout, "Trusted: %d\n", trusted)
	fmt.Fprintf(stdout, "Blocked: %d\n", blocked)
	fmt.Fprintf(stdout, "Pending: %d\n", pending)
	fmt.Fprintf(stdout, "Auditor: %s (model=%s, fallback=%s, timeout=%ds)\n",
		cfg.AuditorBackend, cfg.AuditorModel, cfg.AuditorFallback, cfg.AuditorTimeoutSec)
	if cfg.AuditorEndpoint != "" {
		fmt.Fprintf(stdout, "Endpoint: %s\n", cfg.AuditorEndpoint)
	}
	fmt.Fprintf(stdout, "Policy:  strict=%t, auto_sync=%s, disable_force_blocked=%t, retention=%dd\n",
		cfg.StrictMode, cfg.AutoSyncMode, cfg.DisableForceApproveBlocked, cfg.RetentionDays)
	fmt.Fprintf(stdout, "Watched Global Dirs (%d):\n", len(cfg.GlobalSkillDirs))
	for _, d := range cfg.GlobalSkillDirs {
		fmt.Fprintf(stdout, "  - %s\n", d)
	}
	fmt.Fprintf(stdout, "Watched Auto-Sync Dirs (%d):\n", len(cfg.AutoSyncDirs))
	for _, d := range cfg.AutoSyncDirs {
		fmt.Fprintf(stdout, "  - %s\n", d)
	}
	fmt.Fprintf(stdout, "Watched Project Roots (%d):\n", len(cfg.ProjectRoots))
	for _, d := range cfg.ProjectRoots {
		fmt.Fprintf(stdout, "  - %s\n", d)
	}
	if len(cfg.DevAllowedProjects) > 0 {
		fmt.Fprintf(stdout, "Dev-Allowed Projects (%d):\n", len(cfg.DevAllowedProjects))
		for _, d := range cfg.DevAllowedProjects {
			fmt.Fprintf(stdout, "  - %s\n", d)
		}
	}
	return exitOK
}

func cmdList(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	all := fs.Bool("all", false, "include approved and rejected items")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return exitUsage
	}

	_, _, cfg, err := loadConfigAndPaths(deps)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate list: %v\n", err)
		return exitErr
	}

	st, err := store.Open(filepath.Join(cfg.StateDir, "trust.db"))
	if err != nil {
		fmt.Fprintf(stderr, "skillgate list: %v\n", err)
		return exitErr
	}
	defer st.Close()

	items, err := st.ListQuarantine(*all)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate list: %v\n", err)
		return exitErr
	}
	if len(items) == 0 {
		if *all {
			fmt.Fprintln(stdout, "No quarantine items found.")
		} else {
			fmt.Fprintln(stdout, "No quarantined items pending.")
		}
		return exitOK
	}

	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tVERDICT\tNAME\tCHANNEL\tREASON\tAGE")
	now := time.Now()
	for _, it := range items {
		verdict := strings.ToUpper(string(it.Status))
		reason := summarizeReason(it)
		age := formatAge(now.Sub(time.Unix(it.CreatedAt, 0)))
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", it.ID, verdict, it.Name, it.Channel, reason, age)
	}
	_ = tw.Flush()
	return exitOK
}

func summarizeReason(it store.QuarantineItem) string {
	if it.StaticFindingsJSON != "" {
		var sr scanner.ScanResult
		if err := json.Unmarshal([]byte(it.StaticFindingsJSON), &sr); err == nil && len(sr.Findings) > 0 {
			f := sr.Findings[0]
			if len(sr.Findings) > 1 {
				return fmt.Sprintf("%s (+%d)", f.RuleID, len(sr.Findings)-1)
			}
			return f.RuleID
		}
	}
	if it.LLMVerdictJSON != "" {
		var lv auditor.LLMVerdict
		if err := json.Unmarshal([]byte(it.LLMVerdictJSON), &lv); err == nil && lv.Summary != "" {
			return truncate(lv.Summary, 48)
		}
	}
	if it.DiffText != "" {
		return "config diff changed"
	}
	return "-"
}

func truncate(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

func formatAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

func cmdInspect(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fullAudit := fs.Bool("full-audit", false, "re-run full chunked Stage 2 LLM audit")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "Usage: skillgate inspect <id> [--full-audit]")
		return exitUsage
	}

	_, _, cfg, err := loadConfigAndPaths(deps)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate inspect: %v\n", err)
		return exitErr
	}
	st, eng, err := openEngine(cfg, deps, nil)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate inspect: %v\n", err)
		return exitErr
	}
	defer st.Close()

	report, err := eng.Inspect(context.Background(), fs.Arg(0), *fullAudit)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate inspect: %v\n", err)
		return exitErr
	}

	it := report.Item
	fmt.Fprintf(stdout, "ID:              %s\n", it.ID)
	fmt.Fprintf(stdout, "Name:            %s\n", it.Name)
	fmt.Fprintf(stdout, "Verdict:         %s\n", report.Verdict)
	fmt.Fprintf(stdout, "Status:          %s\n", it.Status)
	fmt.Fprintf(stdout, "Channel:         %s\n", it.Channel)
	fmt.Fprintf(stdout, "Mode:            %s\n", it.Mode)
	fmt.Fprintf(stdout, "Original Path:   %s\n", it.OriginalPath)
	if it.QuarantinePath != "" {
		fmt.Fprintf(stdout, "Quarantine Path: %s\n", it.QuarantinePath)
	}
	fmt.Fprintf(stdout, "SHA-256:         %s\n", it.SHA256)
	fmt.Fprintf(stdout, "Created:         %s\n", time.Unix(it.CreatedAt, 0).Format(time.RFC3339))

	fmt.Fprintf(stdout, "\nStatic Scan (floor=%s, text_bytes=%d, overflow=%t):\n",
		report.Scan.Floor, report.Scan.TotalTextBytes, report.Scan.TextOverflow)
	if len(report.Scan.Findings) == 0 {
		fmt.Fprintln(stdout, "  (none)")
	} else {
		for _, f := range report.Scan.Findings {
			if f.Snippet != "" {
				fmt.Fprintf(stdout, "  - [%s] %s (%s): %s | %s\n", f.Severity, f.RuleID, f.Path, f.Message, f.Snippet)
			} else {
				fmt.Fprintf(stdout, "  - [%s] %s (%s): %s\n", f.Severity, f.RuleID, f.Path, f.Message)
			}
		}
	}

	if len(report.Scan.ScriptFiles) > 0 {
		fmt.Fprintf(stdout, "\nScript Files:\n")
		for _, sf := range report.Scan.ScriptFiles {
			fmt.Fprintf(stdout, "  - %s\n", sf)
		}
	}
	if len(report.Scan.ExtractedURLs) > 0 {
		fmt.Fprintf(stdout, "\nExtracted URLs:\n")
		for _, u := range report.Scan.ExtractedURLs {
			fmt.Fprintf(stdout, "  - %s\n", u)
		}
	}

	fmt.Fprintf(stdout, "\nLLM Audit (verdict=%s):\n", report.LLM.Verdict)
	if report.LLM.Summary != "" {
		fmt.Fprintf(stdout, "  Summary: %s\n", report.LLM.Summary)
	}
	if len(report.LLM.Capabilities) > 0 {
		fmt.Fprintf(stdout, "  Capabilities: %s\n", strings.Join(report.LLM.Capabilities, ", "))
	}
	if len(report.LLM.Concerns) > 0 {
		fmt.Fprintf(stdout, "  Concerns:\n")
		for _, c := range report.LLM.Concerns {
			fmt.Fprintf(stdout, "    - %s\n", c)
		}
	}
	if report.LLM.RawError != "" {
		fmt.Fprintf(stdout, "  Raw Error: %s\n", report.LLM.RawError)
	}

	if report.DiffText != "" {
		fmt.Fprintf(stdout, "\nDiff:\n%s\n", report.DiffText)
	}
	return exitOK
}

func cmdApprove(args []string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	force := fs.Bool("force", false, "force-approve a BLOCKED artifact (still requires Touch ID)")
	yes := fs.Bool("yes", false, "skip interactive typed-ID confirmation before Touch ID on --force")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "Usage: skillgate approve <id> [--force] [--yes]")
		return exitUsage
	}
	id := fs.Arg(0)

	_, _, cfg, err := loadConfigAndPaths(deps)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate approve: %v\n", err)
		return exitErr
	}
	sockPath := filepath.Join(cfg.StateDir, "skillgate.sock")
	var supFn quarantine.SuppressFunc
	if deps.ipcCall != nil {
		supFn = func(p string) {
			_, _ = deps.ipcCall(sockPath, ipc.Request{Op: ipc.OpSuppress, Path: p}, ipcSuppressTimeout)
		}
	}
	st, eng, err := openEngine(cfg, deps, supFn)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate approve: %v\n", err)
		return exitErr
	}
	defer st.Close()

	item, err := st.GetQuarantine(id)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate approve: %v\n", err)
		return exitErr
	}
	if item.Status == store.StatusBlocked {
		if cfg.DisableForceApproveBlocked {
			fmt.Fprintf(stderr, "skillgate approve: %v\n", engine.ErrForceApproveDisabled)
			return exitErr
		}
		if !*force {
			fmt.Fprintf(stderr, "skillgate approve: %s (%s) is BLOCKED; pass --force to approve\n", item.ID, item.Name)
			return exitErr
		}
		if !*yes && deps.isInteractive != nil && deps.isInteractive(stdin) {
			reader := bufio.NewReader(stdin)
			ans, pErr := promptLine(reader, stdout, fmt.Sprintf("WARNING: %s (%s) is BLOCKED. Type its ID (%s) to confirm force-approval: ", item.ID, item.Name, item.ID))
			if pErr != nil {
				fmt.Fprintf(stderr, "skillgate approve: %v\n", pErr)
				return exitErr
			}
			if ans != item.ID {
				fmt.Fprintln(stderr, "skillgate approve: confirmation mismatch; aborted")
				return exitErr
			}
		}
	}

	if err := eng.Approve(id, *force); err != nil {
		fmt.Fprintf(stderr, "skillgate approve: %v\n", err)
		return exitErr
	}
	fmt.Fprintf(stdout, "Approved %s (%s) -> %s\n", item.ID, item.Name, item.OriginalPath)
	return exitOK
}

func cmdReject(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet("reject", flag.ContinueOnError)
	fs.SetOutput(stderr)
	del := fs.Bool("delete", false, "delete quarantined files")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "Usage: skillgate reject <id> [--delete]")
		return exitUsage
	}
	id := fs.Arg(0)

	_, _, cfg, err := loadConfigAndPaths(deps)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate reject: %v\n", err)
		return exitErr
	}
	st, eng, err := openEngine(cfg, deps, nil)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate reject: %v\n", err)
		return exitErr
	}
	defer st.Close()

	if err := eng.Reject(id, *del); err != nil {
		fmt.Fprintf(stderr, "skillgate reject: %v\n", err)
		return exitErr
	}
	fmt.Fprintf(stdout, "Rejected %s (delete=%t).\n", id, *del)
	return exitOK
}

func cmdDevAllow(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet("dev-allow", flag.ContinueOnError)
	fs.SetOutput(stderr)
	remove := fs.Bool("remove", false, "remove project from dev_allowed_projects")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "Usage: skillgate dev-allow <project-path> [--remove]")
		return exitUsage
	}
	projectPath := fs.Arg(0)

	_, cfgPath, cfg, err := loadConfigAndPaths(deps)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate dev-allow: %v\n", err)
		return exitErr
	}

	action := "Add"
	if *remove {
		action = "Remove"
	}
	au := deps.newAuth()
	if au == nil {
		fmt.Fprintf(stderr, "skillgate dev-allow: %v\n", auth.ErrAuthUnavailable)
		return exitErr
	}
	if err := au.Verify(fmt.Sprintf("SkillGate: %s dev-allow project %q", action, projectPath)); err != nil {
		fmt.Fprintf(stderr, "skillgate dev-allow: %v\n", err)
		return exitErr
	}

	if *remove {
		err = cfg.RemoveDevAllowed(projectPath)
	} else {
		err = cfg.AddDevAllowed(projectPath)
	}
	if err != nil {
		fmt.Fprintf(stderr, "skillgate dev-allow: %v\n", err)
		return exitErr
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		fmt.Fprintf(stderr, "skillgate dev-allow: %v\n", err)
		return exitErr
	}
	if *remove {
		fmt.Fprintf(stdout, "Removed %s from dev_allowed_projects.\n", projectPath)
	} else {
		fmt.Fprintf(stdout, "Added %s to dev_allowed_projects.\n", projectPath)
	}
	return exitOK
}

func cmdAudit(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	staticOnly := fs.Bool("static-only", false, "run Stage 1 static analysis only (skip LLM)")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "Usage: skillgate audit <path> [--static-only]")
		return exitUsage
	}
	target := fs.Arg(0)

	_, _, cfg, err := loadConfigAndPaths(deps)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate audit: %v\n", err)
		return exitErr
	}

	var (
		hashRes      artifact.HashResult
		scanRes      scanner.ScanResult
		llmVerdict   auditor.LLMVerdict
		finalVerdict scanner.Verdict
	)

	if *staticOnly {
		hashRes, err = artifact.HashTree(target, cfg.AllowlistedSymlinkRoots)
		if err != nil {
			fmt.Fprintf(stderr, "skillgate audit: %v\n", err)
			return exitErr
		}
		scanRes, err = scanner.ScanDir(target, cfg.AllowlistedDomains, hashRes)
		if err != nil {
			fmt.Fprintf(stderr, "skillgate audit: %v\n", err)
			return exitErr
		}
		finalVerdict = scanRes.Floor
	} else {
		var aud *auditor.Auditor
		if deps.newAuditor != nil {
			aud = deps.newAuditor(cfg)
		}
		eng := engine.New(cfg, nil, aud, nil, nil, nil)
		hashRes, scanRes, llmVerdict, finalVerdict, err = eng.AuditDirectory(context.Background(), target, false)
		if err != nil {
			fmt.Fprintf(stderr, "skillgate audit: %v\n", err)
			return exitErr
		}
	}

	fmt.Fprintf(stdout, "Verdict: %s\n", finalVerdict)
	fmt.Fprintf(stdout, "SHA-256: %s\n", hashRes.SHA256)
	fmt.Fprintf(stdout, "Floor:   %s\n", scanRes.Floor)
	if len(scanRes.Findings) > 0 {
		fmt.Fprintln(stdout, "Findings:")
		for _, f := range scanRes.Findings {
			fmt.Fprintf(stdout, "  - [%s] %s (%s): %s\n", f.Severity, f.RuleID, f.Path, f.Message)
		}
	}
	if !*staticOnly && llmVerdict.Summary != "" {
		fmt.Fprintf(stdout, "LLM:     %s (%s)\n", llmVerdict.Verdict, llmVerdict.Summary)
	}

	switch finalVerdict {
	case scanner.VerdictClean:
		return exitOK
	case scanner.VerdictBlocked:
		return exitBlocked
	default:
		return exitReview
	}
}

func cmdDaemon(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: skillgate daemon <run|start|stop|restart|logs|status>")
		return exitUsage
	}
	sub := args[0]

	homeDir, _, cfg, err := loadConfigAndPaths(deps)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate daemon %s: %v\n", sub, err)
		return exitErr
	}

	domain := fmt.Sprintf("gui/%d", os.Getuid())
	serviceTarget := fmt.Sprintf("%s/%s", domain, watcher.LaunchAgentLabel)
	plistPath := filepath.Join(homeDir, "Library", "LaunchAgents", watcher.LaunchAgentLabel+".plist")
	logPath := filepath.Join(cfg.StateDir, "logs", "daemon.log")
	sockPath := filepath.Join(cfg.StateDir, "skillgate.sock")

	switch sub {
	case "run":
		suppress := watcher.NewSuppressSet()
		supFn := func(path string) {
			suppress.Add(path, watcherSuppressTTL)
		}
		st, eng, err := openEngine(cfg, deps, supFn)
		if err != nil {
			fmt.Fprintf(stderr, "skillgate daemon run: %v\n", err)
			return exitErr
		}
		defer st.Close()

		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := deps.runDaemon(ctx, cfg, eng, suppress); err != nil {
			fmt.Fprintf(stderr, "skillgate daemon run: %v\n", err)
			return exitErr
		}
		return exitOK

	case "start":
		if err := deps.runLaunchctl("bootstrap", domain, plistPath); err != nil {
			fmt.Fprintf(stderr, "skillgate daemon start: %v\n", err)
			return exitErr
		}
		fmt.Fprintln(stdout, "Daemon started.")
		return exitOK

	case "stop":
		au := deps.newAuth()
		if au == nil {
			fmt.Fprintf(stderr, "skillgate daemon stop: %v\n", auth.ErrAuthUnavailable)
			return exitErr
		}
		if err := au.Verify("SkillGate: stop background daemon"); err != nil {
			fmt.Fprintf(stderr, "skillgate daemon stop: %v\n", err)
			return exitErr
		}
		if err := deps.runLaunchctl("bootout", serviceTarget); err != nil {
			fmt.Fprintf(stderr, "skillgate daemon stop: %v\n", err)
			return exitErr
		}
		fmt.Fprintln(stdout, "Daemon stopped.")
		return exitOK

	case "restart":
		if err := deps.runLaunchctl("kickstart", "-k", serviceTarget); err != nil {
			fmt.Fprintf(stderr, "skillgate daemon restart: %v\n", err)
			return exitErr
		}
		fmt.Fprintln(stdout, "Daemon restarted.")
		return exitOK

	case "logs":
		data, err := os.ReadFile(logPath)
		if err != nil {
			fmt.Fprintf(stderr, "skillgate daemon logs: %v\n", err)
			return exitErr
		}
		lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
		if len(lines) > daemonLogTailLines {
			lines = lines[len(lines)-daemonLogTailLines:]
		}
		if len(lines) > 0 && !(len(lines) == 1 && lines[0] == "") {
			fmt.Fprintln(stdout, strings.Join(lines, "\n"))
		}
		return exitOK

	case "status":
		resp, err := deps.ipcCall(sockPath, ipc.Request{Op: ipc.OpStatus}, ipcStatusTimeout)
		if err != nil || !resp.OK {
			fmt.Fprintln(stdout, "stopped")
			return exitOK
		}
		fmt.Fprintf(stdout, "running (trusted=%d, pending=%d)\n", resp.Trusted, resp.Pending)
		return exitOK

	default:
		fmt.Fprintf(stderr, "skillgate daemon: unknown subcommand %q\n", sub)
		return exitUsage
	}
}

func cmdHooks(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: skillgate hooks <install|uninstall|status>")
		return exitUsage
	}
	sub := args[0]

	_, _, cfg, err := loadConfigAndPaths(deps)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate hooks %s: %v\n", sub, err)
		return exitErr
	}

	switch sub {
	case "install":
		binPath, err := deps.binPath()
		if err != nil {
			fmt.Fprintf(stderr, "skillgate hooks install: %v\n", err)
			return exitErr
		}
		modified, err := deps.installHooks(cfg, binPath)
		if err != nil {
			fmt.Fprintf(stderr, "skillgate hooks install: %v\n", err)
			return exitErr
		}
		syncHookConfigState(cfg, modified, deps)
		if len(modified) == 0 {
			fmt.Fprintln(stdout, "All harness hooks are already up to date.")
		} else {
			fmt.Fprintf(stdout, "Installed hooks in: %s\n", strings.Join(modified, ", "))
		}
		return exitOK

	case "uninstall":
		au := deps.newAuth()
		if au == nil {
			fmt.Fprintf(stderr, "skillgate hooks uninstall: %v\n", auth.ErrAuthUnavailable)
			return exitErr
		}
		if err := au.Verify("SkillGate: uninstall harness hooks"); err != nil {
			fmt.Fprintf(stderr, "skillgate hooks uninstall: %v\n", err)
			return exitErr
		}
		modified, err := deps.uninstallHooks(cfg)
		if err != nil {
			fmt.Fprintf(stderr, "skillgate hooks uninstall: %v\n", err)
			return exitErr
		}
		syncHookConfigState(cfg, modified, deps)
		if len(modified) == 0 {
			fmt.Fprintln(stdout, "No SkillGate hooks found to remove.")
		} else {
			fmt.Fprintf(stdout, "Removed SkillGate hooks from: %s\n", strings.Join(modified, ", "))
		}
		return exitOK

	case "status":
		statuses, err := deps.statusHooks(cfg)
		if err != nil {
			fmt.Fprintf(stderr, "skillgate hooks status: %v\n", err)
			return exitErr
		}
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "HARNESS\tSTATUS\tPATH")
		for _, s := range statuses {
			state := "missing"
			switch {
			case s.Error != "":
				state = "error: " + s.Error
			case s.Installed:
				state = "installed"
			case s.Exists:
				state = "not installed"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\n", s.Harness, state, s.Path)
		}
		_ = tw.Flush()
		return exitOK

	default:
		fmt.Fprintf(stderr, "skillgate hooks: unknown subcommand %q\n", sub)
		return exitUsage
	}
}

func syncHookConfigState(cfg config.Config, modified []string, deps cliDeps) {
	if len(modified) == 0 {
		return
	}
	sockPath := filepath.Join(cfg.StateDir, "skillgate.sock")
	if deps.ipcCall != nil {
		for _, p := range modified {
			_, _ = deps.ipcCall(sockPath, ipc.Request{Op: ipc.OpSuppress, Path: p}, ipcSuppressTimeout)
		}
	}
	dbPath := filepath.Join(cfg.StateDir, "trust.db")
	if _, statErr := os.Stat(dbPath); statErr != nil {
		return
	}
	st, err := store.Open(dbPath)
	if err != nil {
		return
	}
	defer st.Close()
	for _, p := range modified {
		data, rErr := os.ReadFile(p)
		if rErr != nil {
			continue
		}
		sha, hErr := artifact.HashSharedHookSubtree(p)
		if hErr != nil {
			continue
		}
		_ = st.PutConfigSnapshot(p, sha, string(data))
	}
}

func writeHookJSON(w io.Writer, v any) {
	if encoded, err := json.Marshal(v); err == nil {
		fmt.Fprintf(w, "%s\n", encoded)
	}
}

func cmdHook(args []string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "Usage: skillgate hook <harness>")
		return exitUsage
	}
	harness := args[0]
	isAgy := strings.EqualFold(harness, "agy")

	_, _, cfg, err := loadConfigAndPaths(deps)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate hook: %v\n", err)
		if isAgy {
			writeHookJSON(stdout, map[string]string{
				"decision": "deny",
				"reason":   fmt.Sprintf("skillgate hook config error (fail-closed): %v", err),
			})
			return exitOK
		}
		return exitUsage
	}

	raw, err := io.ReadAll(io.LimitReader(stdin, maxHookStdinBytes))
	if err != nil {
		fmt.Fprintf(stderr, "skillgate hook: read stdin: %v\n", err)
		if isAgy {
			writeHookJSON(stdout, map[string]string{
				"decision": "deny",
				"reason":   fmt.Sprintf("skillgate hook stdin error (fail-closed): %v", err),
			})
			return exitOK
		}
		return exitUsage
	}

	var st *store.Store
	dbPath := filepath.Join(cfg.StateDir, "trust.db")
	if _, statErr := os.Stat(dbPath); statErr == nil {
		if opened, openErr := store.Open(dbPath); openErr == nil {
			st = opened
			defer st.Close()
		}
	}

	sockPath := filepath.Join(cfg.StateDir, "skillgate.sock")
	dec, evalErr := hooks.HandleEvent(harness, raw, cfg, st, sockPath)

	if isAgy {
		if !dec.Allow {
			reason := dec.Reason
			if reason == "" && evalErr != nil {
				reason = evalErr.Error()
			}
			writeHookJSON(stdout, map[string]string{
				"decision": "deny",
				"reason":   reason,
			})
			fmt.Fprintf(stderr, "%s\n", reason)
			return exitOK
		}
		if evalErr != nil {
			reason := fmt.Sprintf("skillgate hook error (fail-closed): %v", evalErr)
			writeHookJSON(stdout, map[string]string{
				"decision": "deny",
				"reason":   reason,
			})
			fmt.Fprintf(stderr, "skillgate hook: %v\n", evalErr)
			return exitOK
		}
		if dec.Warning != "" {
			writeHookJSON(stdout, map[string]any{
				"injectSteps": []map[string]any{
					{
						"systemMessage": map[string]string{
							"systemMessage": dec.Warning,
						},
					},
				},
			})
			return exitOK
		}
		fmt.Fprintln(stdout, "{}")
		return exitOK
	}

	if !dec.Allow {
		reason := dec.Reason
		if reason == "" && evalErr != nil {
			reason = evalErr.Error()
		}
		if strings.EqualFold(harness, "cursor") {
			writeHookJSON(stdout, map[string]string{
				"permission":   "deny",
				"userMessage":  reason,
				"agentMessage": reason,
			})
		}
		fmt.Fprintf(stderr, "%s\n", reason)
		return exitUsage
	}
	if evalErr != nil {
		fmt.Fprintf(stderr, "skillgate hook: %v\n", evalErr)
		return exitErr
	}
	if dec.Warning != "" {
		fmt.Fprintf(stdout, "%s\n", dec.Warning)
	}
	return exitOK
}
