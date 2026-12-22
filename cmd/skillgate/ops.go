package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/notcodev/skillgate/internal/auditor"
	"github.com/notcodev/skillgate/internal/auth"
	"github.com/notcodev/skillgate/internal/config"
	"github.com/notcodev/skillgate/internal/ipc"
	"github.com/notcodev/skillgate/internal/store"
	"github.com/notcodev/skillgate/internal/watcher"
)

func cmdDoctor(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	var passed, warnings, failures int
	ok := func(label, msg string) {
		passed++
		fmt.Fprintf(stdout, "[OK]   %-14s %s\n", label+":", msg)
	}
	warn := func(label, msg string) {
		warnings++
		fmt.Fprintf(stdout, "[WARN] %-14s %s\n", label+":", msg)
	}
	fail := func(label, msg string) {
		failures++
		fmt.Fprintf(stdout, "[FAIL] %-14s %s\n", label+":", msg)
	}

	fmt.Fprintf(stdout, "SkillGate Doctor (v%s)\n", appVersion)
	fmt.Fprintln(stdout, "-------------------------")

	homeDir, err := deps.homeDir()
	if err != nil {
		fail("Home", err.Error())
		return exitErr
	}

	cfg := config.DefaultConfig(homeDir)
	cfgPath := filepath.Join(cfg.StateDir, "config.toml")
	if _, statErr := os.Stat(cfgPath); errors.Is(statErr, os.ErrNotExist) {
		warn("Config", fmt.Sprintf("%s not found (run 'skillgate init')", cfgPath))
	} else if statErr != nil {
		fail("Config", fmt.Sprintf("stat %s: %v", cfgPath, statErr))
	} else {
		loaded, loadErr := config.Load(cfgPath)
		if loadErr != nil {
			fail("Config", loadErr.Error())
		} else {
			cfg = loaded
			ok("Config", fmt.Sprintf("%s (strict=%t, auto_sync=%s, retention=%dd)",
				cfgPath, cfg.StrictMode, cfg.AutoSyncMode, cfg.RetentionDays))
		}
	}

	// Trust DB check.
	dbPath := filepath.Join(cfg.StateDir, "trust.db")
	if _, statErr := os.Stat(dbPath); errors.Is(statErr, os.ErrNotExist) {
		warn("Trust DB", fmt.Sprintf("%s not initialized yet", dbPath))
	} else if statErr != nil {
		fail("Trust DB", fmt.Sprintf("stat %s: %v", dbPath, statErr))
	} else {
		st, openErr := store.Open(dbPath)
		if openErr != nil {
			fail("Trust DB", openErr.Error())
		} else {
			t, b, p, sErr := st.Stats()
			_ = st.Close()
			if sErr != nil {
				fail("Trust DB", sErr.Error())
			} else {
				ok("Trust DB", fmt.Sprintf("%s (trusted=%d, blocked=%d, pending=%d)", dbPath, t, b, p))
			}
		}
	}

	// Current binary path.
	curBin, binErr := deps.binPath()
	if binErr != nil {
		warn("Binary", fmt.Sprintf("cannot resolve executable path: %v", binErr))
	} else {
		curBin = filepath.Clean(curBin)
		ok("Binary", curBin)
	}

	// LaunchAgent plist check.
	plistPath := filepath.Join(homeDir, "Library", "LaunchAgents", watcher.LaunchAgentLabel+".plist")
	if data, rErr := os.ReadFile(plistPath); errors.Is(rErr, os.ErrNotExist) {
		warn("LaunchAgent", fmt.Sprintf("missing %s (run 'skillgate init')", plistPath))
	} else if rErr != nil {
		fail("LaunchAgent", fmt.Sprintf("read %s: %v", plistPath, rErr))
	} else if curBin != "" && !strings.Contains(string(data), curBin) {
		warn("LaunchAgent", fmt.Sprintf("%s references a different binary path than %s (run 'skillgate init' to update)", plistPath, curBin))
	} else {
		ok("LaunchAgent", plistPath)
	}

	// Daemon IPC check.
	sockPath := filepath.Join(cfg.StateDir, "skillgate.sock")
	if deps.ipcCall != nil {
		if resp, err := deps.ipcCall(sockPath, ipc.Request{Op: ipc.OpStatus}, ipcStatusTimeout); err == nil && resp.OK {
			ok("Daemon", fmt.Sprintf("running (socket %s)", sockPath))
		} else {
			warn("Daemon", "stopped or socket unreachable (run 'skillgate daemon start')")
		}
	}

	// Harness hooks check.
	if deps.statusHooks != nil {
		statuses, err := deps.statusHooks(cfg)
		if err != nil {
			fail("Hooks", err.Error())
		} else {
			for _, s := range statuses {
				label := "Hook " + s.Harness
				if s.Error != "" {
					fail(label, fmt.Sprintf("%s: %s", s.Path, s.Error))
					continue
				}
				if !s.Installed {
					warn(label, fmt.Sprintf("not installed in %s (run 'skillgate hooks install')", s.Path))
					continue
				}
				if len(s.CommandPaths) == 0 {
					ok(label, fmt.Sprintf("installed (%s)", s.Path))
					continue
				}
				var missingBins []string
				var mismatchedBins []string
				for _, p := range s.CommandPaths {
					info, stErr := os.Stat(p)
					if stErr != nil || info.IsDir() || info.Mode()&0o111 == 0 {
						missingBins = append(missingBins, p)
						continue
					}
					if curBin != "" && filepath.Clean(p) != curBin {
						mismatchedBins = append(mismatchedBins, p)
					}
				}
				switch {
				case len(missingBins) > 0:
					fail(label, fmt.Sprintf("hook points to missing/non-executable binary %s (run 'skillgate hooks install')", strings.Join(missingBins, ", ")))
				case len(mismatchedBins) > 0:
					warn(label, fmt.Sprintf("installed in %s, but points to %s instead of %s", s.Path, strings.Join(mismatchedBins, ", "), curBin))
				default:
					ok(label, fmt.Sprintf("installed (%s -> %s)", s.Path, strings.Join(s.CommandPaths, ", ")))
				}
			}
		}
	}

	// Stage 2 auditor primary & fallback checks.
	checkAuditorBackend := func(role, backend string) {
		label := "Auditor(" + role + ")"
		b := strings.ToLower(strings.TrimSpace(backend))
		switch b {
		case "", "none":
			if role == "primary" {
				warn(label, "none (static scan only; new unseen skills held for manual review)")
			} else {
				ok(label, "none")
			}
		case "local", "ollama":
			ep := cfg.AuditorEndpoint
			if ep == "" {
				ep = auditor.DefaultLocalEndpoint
			}
			if deps.checkHTTP != nil {
				if err := deps.checkHTTP(ep); err != nil {
					warn(label, fmt.Sprintf("local endpoint %s unreachable: %v", ep, err))
					return
				}
			}
			ok(label, fmt.Sprintf("local (%s)", ep))
		case "claude", "codex", "agy":
			if deps.lookPath == nil {
				warn(label, fmt.Sprintf("%s (PATH check unavailable)", b))
				return
			}
			path, lpErr := deps.lookPath(b)
			if lpErr != nil {
				warn(label, fmt.Sprintf("%s not found in PATH", b))
				return
			}
			if deps.checkCLI != nil {
				if cErr := deps.checkCLI(path); cErr != nil {
					warn(label, fmt.Sprintf("%s at %s failed health check: %v", b, path, cErr))
					return
				}
			}
			ok(label, fmt.Sprintf("%s (%s)", b, path))
		default:
			fail(label, fmt.Sprintf("unknown auditor backend %q", backend))
		}
	}
	checkAuditorBackend("primary", cfg.AuditorBackend)
	checkAuditorBackend("fallback", cfg.AuditorFallback)

	fmt.Fprintf(stdout, "\nDoctor finished: %d passed, %d warning(s), %d failure(s).\n", passed, warnings, failures)
	if failures > 0 {
		return exitErr
	}
	return exitOK
}

func cmdGC(args []string, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet("gc", flag.ContinueOnError)
	fs.SetOutput(stderr)
	daysFlag := fs.Int("days", 0, "prune resolved items and audit events older than N days (default: config retention_days)")
	dryRun := fs.Bool("dry-run", false, "report what would be pruned without modifying disk or database")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"days": true})); err != nil {
		return exitUsage
	}

	_, _, cfg, err := loadConfigAndPaths(deps)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate gc: %v\n", err)
		return exitErr
	}

	days := *daysFlag
	if days <= 0 {
		days = cfg.RetentionDays
	}
	if days <= 0 {
		days = 90
	}

	dbPath := filepath.Join(cfg.StateDir, "trust.db")
	if _, statErr := os.Stat(dbPath); errors.Is(statErr, os.ErrNotExist) {
		fmt.Fprintln(stdout, "Nothing to clean (trust.db does not exist).")
		return exitOK
	}

	st, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate gc: %v\n", err)
		return exitErr
	}
	defer st.Close()

	cutoff := time.Now().Unix() - int64(days)*86400

	var prunedEvents int64
	if *dryRun {
		prunedEvents, err = st.CountOldEvents(cutoff)
	} else {
		prunedEvents, err = st.PruneOldEvents(cutoff)
	}
	if err != nil {
		fmt.Fprintf(stderr, "skillgate gc: %v\n", err)
		return exitErr
	}

	oldResolved, err := st.ListResolvedQuarantineOlderThan(cutoff)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate gc: %v\n", err)
		return exitErr
	}

	quarantineRoot := filepath.Join(cfg.StateDir, "quarantine")
	prunedResolved := 0
	for _, it := range oldResolved {
		if !*dryRun {
			itemDir := filepath.Join(quarantineRoot, it.ID)
			if _, statErr := os.Lstat(itemDir); statErr == nil {
				_ = os.RemoveAll(itemDir)
			}
			if err := st.DeleteResolvedQuarantine(it.ID); err != nil {
				fmt.Fprintf(stderr, "skillgate gc: delete %s: %v\n", it.ID, err)
				return exitErr
			}
		}
		prunedResolved++
	}

	allIDs, err := st.AllQuarantineIDs()
	if err != nil {
		fmt.Fprintf(stderr, "skillgate gc: %v\n", err)
		return exitErr
	}

	prunedOrphans := 0
	if entries, rErr := os.ReadDir(quarantineRoot); rErr == nil {
		for _, de := range entries {
			name := de.Name()
			if allIDs[name] {
				continue
			}
			if !*dryRun {
				_ = os.RemoveAll(filepath.Join(quarantineRoot, name))
			}
			prunedOrphans++
		}
	}

	if !*dryRun {
		_ = st.CheckpointWAL()
	}

	prefix := "Pruned"
	if *dryRun {
		prefix = "Dry run (would prune)"
	}
	fmt.Fprintf(stdout, "%s (retention=%dd): %d audit event(s), %d resolved quarantine item(s), %d orphan quarantine dir(s).\n",
		prefix, days, prunedEvents, prunedResolved, prunedOrphans)
	return exitOK
}

func cmdUninstall(args []string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	purge := fs.Bool("purge", false, "also delete ~/.skillgate state directory (config, trust.db, quarantine, logs)")
	yes := fs.Bool("yes", false, "skip interactive confirmation prompt for --purge (Touch ID still required)")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return exitUsage
	}

	homeDir, _, cfg, err := loadConfigAndPaths(deps)
	if err != nil {
		fmt.Fprintf(stderr, "skillgate uninstall: %v\n", err)
		return exitErr
	}

	if *purge && !*yes && deps.isInteractive != nil && deps.isInteractive(stdin) {
		reader := bufio.NewReader(stdin)
		ans, pErr := promptLine(reader, stdout, fmt.Sprintf("Delete all SkillGate state in %s (config, trust.db, quarantine)? [y/N]: ", cfg.StateDir))
		if pErr != nil {
			fmt.Fprintf(stderr, "skillgate uninstall: %v\n", pErr)
			return exitErr
		}
		lower := strings.ToLower(ans)
		if lower != "y" && lower != "yes" {
			fmt.Fprintln(stderr, "skillgate uninstall: aborted by user")
			return exitErr
		}
	}

	au := deps.newAuth()
	if au == nil {
		fmt.Fprintf(stderr, "skillgate uninstall: %v\n", auth.ErrAuthUnavailable)
		return exitErr
	}
	if err := au.Verify("SkillGate: uninstall daemon and harness hooks"); err != nil {
		fmt.Fprintf(stderr, "skillgate uninstall: %v\n", err)
		return exitErr
	}

	// 1. Stop and remove LaunchAgent.
	plistPath := filepath.Join(homeDir, "Library", "LaunchAgents", watcher.LaunchAgentLabel+".plist")
	if deps.runLaunchctl != nil {
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		_ = deps.runLaunchctl("bootout", domain, plistPath)
	}
	if err := os.Remove(plistPath); err == nil {
		fmt.Fprintf(stdout, "Removed LaunchAgent: %s\n", plistPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "skillgate uninstall: remove %s: %v\n", plistPath, err)
		return exitErr
	}

	// 2. Remove SkillGate hooks from all configured harnesses.
	if deps.uninstallHooks != nil {
		modified, err := deps.uninstallHooks(cfg)
		if err != nil {
			fmt.Fprintf(stderr, "skillgate uninstall: remove hooks: %v\n", err)
			return exitErr
		}
		if len(modified) > 0 {
			fmt.Fprintf(stdout, "Removed SkillGate hooks from: %s\n", strings.Join(modified, ", "))
		}
	}

	// 3. Optionally purge ~/.skillgate.
	if *purge {
		if err := os.RemoveAll(cfg.StateDir); err != nil {
			fmt.Fprintf(stderr, "skillgate uninstall: purge %s: %v\n", cfg.StateDir, err)
			return exitErr
		}
		fmt.Fprintf(stdout, "Purged state directory: %s\n", cfg.StateDir)
	} else {
		fmt.Fprintf(stdout, "Preserved state directory: %s (pass --purge to remove)\n", cfg.StateDir)
	}

	if binPath, bErr := deps.binPath(); bErr == nil {
		fmt.Fprintf(stdout, "SkillGate uninstalled. To remove the binary itself, run: rm %s\n", binPath)
	} else {
		fmt.Fprintln(stdout, "SkillGate uninstalled.")
	}
	return exitOK
}
