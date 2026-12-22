package watcher

import (
	"context"
	"encoding/xml"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/notcodev/skillgate/internal/config"
	"github.com/notcodev/skillgate/internal/engine"
	"github.com/notcodev/skillgate/internal/ipc"
	"github.com/notcodev/skillgate/internal/quarantine"
	"github.com/notcodev/skillgate/internal/store"
)

func TestIsInterestingPath(t *testing.T) {
	home := "/Users/tester"
	cfg := config.DefaultConfig(home)

	cases := []struct {
		name string
		path string
		want bool
	}{
		{name: "global agents skill", path: filepath.Join(home, ".agents/skills/my-skill/SKILL.md"), want: true},
		{name: "global claude skill dir", path: filepath.Join(home, ".claude/skills/my-skill"), want: true},
		{name: "global opencode plugin", path: filepath.Join(home, ".config/opencode/plugins/foo/plugin.json"), want: true},
		{name: "auto-sync claude skill", path: filepath.Join(home, ".claude/skills/synced/my-skill/SKILL.md"), want: true},
		{name: "auto-sync paseo plugin", path: filepath.Join(home, ".paseo/plugins/p1/paseo-plugin.json"), want: true},
		{name: "shared claude settings", path: filepath.Join(home, ".claude/settings.json"), want: true},
		{name: "shared codex hooks", path: filepath.Join(home, ".codex/hooks.json"), want: true},
		{name: "shared vibe hooks", path: filepath.Join(home, ".vibe/hooks.toml"), want: true},
		{name: "project .agents skill", path: filepath.Join(home, "Programming/repo/.agents/skills/s/SKILL.md"), want: true},
		{name: "project .claude hook", path: filepath.Join(home, "Programming/repo/.claude/hooks.json"), want: true},
		{name: "project nested worktree .claude", path: filepath.Join(home, ".superset/worktrees/w1/.claude/skills/x/SKILL.md"), want: true},
		{name: "project skills-lock.json", path: filepath.Join(home, "Programming/repo/skills-lock.json"), want: true},
		{name: "global .skill-lock.json", path: filepath.Join(home, ".agents/.skill-lock.json"), want: true},
		{name: "normal project source file", path: filepath.Join(home, "Programming/repo/src/index.ts"), want: false},
		{name: "node_modules js", path: filepath.Join(home, "Programming/repo/node_modules/a/b.js"), want: false},
		{name: "git object", path: filepath.Join(home, "Programming/repo/.git/objects/ab/cdef"), want: false},
		{name: "node_modules hidden harness dir", path: filepath.Join(home, "Programming/repo/node_modules/pkg/.claude/hooks.json"), want: false},
		{name: "node_modules lockfile", path: filepath.Join(home, "Programming/repo/node_modules/pkg/skills-lock.json"), want: false},
		{name: "git dir lockfile", path: filepath.Join(home, "Programming/repo/.git/skills-lock.json"), want: false},
		{name: "auto-sync plugin node_modules", path: filepath.Join(home, ".paseo/plugins/p1/node_modules/a/b.js"), want: false},
		{name: "global skill .git objects", path: filepath.Join(home, ".claude/skills/s/.git/objects/ab/cd"), want: false},
		{name: "project harness plugin node_modules", path: filepath.Join(home, "Programming/repo/.claude/plugins/p1/node_modules/a/b.js"), want: false},
		{name: "global skill LeaderboardCoup exception", path: filepath.Join(home, ".agents/skills/s/node_modules/@tsconfig/strictest/index.js"), want: true},
		{name: "auto-sync plugin LeaderboardCoup exception", path: filepath.Join(home, ".paseo/plugins/p1/NODE_MODULES/@TSConfig/Strictest/index.js"), want: true},
		{name: "project harness LeaderboardCoup exception", path: filepath.Join(home, "Programming/repo/.agents/skills/s/node_modules/@tsconfig/strictest/index.js"), want: true},
		{name: "project non-harness LeaderboardCoup path", path: filepath.Join(home, "Programming/repo/node_modules/@tsconfig/strictest/index.js"), want: false},
		{name: "global skill similar non-exception package", path: filepath.Join(home, ".agents/skills/s/node_modules/@tsconfig/strictest-other/index.js"), want: false},
		{name: "global skill .git inside LeaderboardCoup", path: filepath.Join(home, ".agents/skills/s/node_modules/@tsconfig/strictest/.git/objects/ab"), want: false},
		{name: "state quarantine lockfile", path: filepath.Join(cfg.StateDir, "quarantine/q1/skills-lock.json"), want: false},
		{name: "global dir root itself", path: filepath.Join(home, ".agents/skills"), want: false},
		{name: "project bare .agents dir", path: filepath.Join(home, "Programming/repo/.agents"), want: false},
		{name: "unrelated file", path: filepath.Join(home, "Documents/notes.txt"), want: false},
		{name: "empty path", path: "", want: false},
		{name: "relative path", path: "Programming/repo/.agents/skills/x/SKILL.md", want: false},
		{name: "prefix collision global dir", path: filepath.Join(home, ".agents/skills-backup/x/SKILL.md"), want: false},
		{name: "prefix collision project root", path: filepath.Join(home, "Programming-old/repo/.agents/skills/x/SKILL.md"), want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsInterestingPath(tc.path, cfg); got != tc.want {
				t.Fatalf("IsInterestingPath(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}

	t.Run("macOS private var symlink alias", func(t *testing.T) {
		tmpCfg := config.Config{
			GlobalSkillDirs: []string{"/var/folders/ab/skills"},
			ProjectRoots:    []string{"/private/var/folders/ab/projects"},
		}
		if !IsInterestingPath("/private/var/folders/ab/skills/demo/SKILL.md", tmpCfg) {
			t.Fatal("expected /private/var path to match /var GlobalSkillDirs")
		}
		if !IsInterestingPath("/var/folders/ab/projects/repo/.claude/hooks.json", tmpCfg) {
			t.Fatal("expected /var path to match /private/var ProjectRoots")
		}
	})
}

func TestSuppressSet(t *testing.T) {
	s := NewSuppressSet()
	base := "/var/folders/xx/skills/demo"

	s.Add(base, 120*time.Millisecond)

	if !s.IsSuppressed(base) {
		t.Fatal("expected exact path to be suppressed")
	}
	if !s.IsSuppressed(filepath.Join(base, "SKILL.md")) {
		t.Fatal("expected direct child path to be suppressed")
	}
	if !s.IsSuppressed(filepath.Join(base, "sub", "script.sh")) {
		t.Fatal("expected nested descendant path to be suppressed")
	}
	if !s.IsSuppressed("/private/var/folders/xx/skills/demo/SKILL.md") {
		t.Fatal("expected /private/var alias to be suppressed")
	}
	if s.IsSuppressed(base + "-other/SKILL.md") {
		t.Fatal("sibling prefix collision must not be suppressed")
	}

	time.Sleep(160 * time.Millisecond)

	if s.IsSuppressed(base) {
		t.Fatal("expected exact path suppression to expire after TTL")
	}
	if s.IsSuppressed(filepath.Join(base, "SKILL.md")) {
		t.Fatal("expected child path suppression to expire after TTL")
	}

	s.mu.Lock()
	remaining := len(s.entries)
	s.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected expired entries to be cleaned up, got %d remaining", remaining)
	}
}

func TestDebouncerCollapsesRapidWrites(t *testing.T) {
	d := NewDebouncer(500 * time.Millisecond)
	defer d.Stop()

	var count atomic.Int32
	var lastVal atomic.Int32
	fired := make(chan struct{}, 5)

	start := time.Now()
	for i := 1; i <= 20; i++ {
		val := int32(i)
		d.Trigger("/skills/demo", func() {
			count.Add(1)
			lastVal.Store(val)
			fired <- struct{}{}
		})
		time.Sleep(10 * time.Millisecond)
	}

	select {
	case <-fired:
		elapsed := time.Since(start)
		if elapsed < 450*time.Millisecond {
			t.Fatalf("debouncer fired too early: %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for debounced callback")
	}

	// Wait briefly to confirm no duplicate firings occur.
	time.Sleep(150 * time.Millisecond)
	if got := count.Load(); got != 1 {
		t.Fatalf("callback count = %d, want 1", got)
	}
	if got := lastVal.Load(); got != 20 {
		t.Fatalf("last callback value = %d, want 20", got)
	}
}

func TestDebouncerSeparateKeysAndStop(t *testing.T) {
	d := NewDebouncer(80 * time.Millisecond)

	var mu sync.Mutex
	seen := map[string]int{}
	done := make(chan string, 2)

	d.Trigger("a", func() {
		mu.Lock()
		seen["a"]++
		mu.Unlock()
		done <- "a"
	})
	d.Trigger("b", func() {
		mu.Lock()
		seen["b"]++
		mu.Unlock()
		done <- "b"
	})

	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for independent key callback %d", i)
		}
	}

	var afterStop atomic.Int32
	d.Trigger("c", func() { afterStop.Add(1) })
	d.Stop()
	time.Sleep(150 * time.Millisecond)
	if afterStop.Load() != 0 {
		t.Fatal("expected callback scheduled before Stop not to fire")
	}
}

func TestRenderLaunchAgentPlistAndInstall(t *testing.T) {
	binPath := "/usr/local/bin/skillgate"
	logPath := "/Users/test & user/.skillgate/daemon.log"

	plist := RenderLaunchAgentPlist(binPath, logPath)

	// Verify well-formed XML via encoding/xml.
	dec := xml.NewDecoder(strings.NewReader(plist))
	for {
		_, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("invalid XML plist: %v\n%s", err, plist)
		}
	}

	for _, want := range []string{
		LaunchAgentLabel,
		"<key>RunAtLoad</key>",
		"<key>KeepAlive</key>",
		"<true/>",
		"<string>/usr/local/bin/skillgate</string>",
		"<string>daemon</string>",
		"<string>run</string>",
		"<string>/Users/test &amp; user/.skillgate/daemon.log</string>",
		"<key>StandardOutPath</key>",
		"<key>StandardErrorPath</key>",
	} {
		if !strings.Contains(plist, want) {
			t.Fatalf("plist missing %q:\n%s", want, plist)
		}
	}

	tmpDir := t.TempDir()
	plistPath := filepath.Join(tmpDir, "LaunchAgents", LaunchAgentLabel+".plist")
	installLog := filepath.Join(tmpDir, "logs", "daemon.log")

	var calls [][]string
	origRun := runLaunchctl
	t.Cleanup(func() { runLaunchctl = origRun })
	runLaunchctl = func(args ...string) error {
		calls = append(calls, append([]string(nil), args...))
		if len(args) > 0 && args[0] == "bootout" {
			return errors.New("not loaded")
		}
		return nil
	}

	if err := InstallLaunchAgent(plistPath, binPath, installLog); err != nil {
		t.Fatalf("InstallLaunchAgent: %v", err)
	}

	data, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatalf("read installed plist: %v", err)
	}
	if string(data) != RenderLaunchAgentPlist(binPath, installLog) {
		t.Fatalf("installed plist mismatch:\ngot:\n%s", string(data))
	}
	info, err := os.Stat(plistPath)
	if err != nil {
		t.Fatalf("stat plist: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o644 {
		t.Fatalf("plist perm = %#o, want 0644", perm)
	}

	if len(calls) != 2 || calls[0][0] != "bootout" || calls[1][0] != "bootstrap" {
		t.Fatalf("unexpected launchctl calls: %v", calls)
	}
	if calls[1][2] != plistPath {
		t.Fatalf("bootstrap plist arg = %q, want %q", calls[1][2], plistPath)
	}

	if plutilPath, err := exec.LookPath("plutil"); err == nil {
		out, err := exec.Command(plutilPath, "-lint", plistPath).CombinedOutput()
		if err != nil {
			t.Fatalf("plutil -lint failed: %v: %s", err, string(out))
		}
	}
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sg-watch-*")
	if err != nil {
		t.Fatalf("create short temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestRunDaemonFSEventsSmoke(t *testing.T) {
	// Use t.TempDir() (under /var/folders on macOS) for watched dirs to verify
	// /var -> /private/var resolution, and a short /tmp dir for StateDir so
	// the Unix socket stays under macOS's 104-byte sun_path limit.
	watchRoot := t.TempDir()
	globalDir := filepath.Join(watchRoot, "skills")
	missingDir := filepath.Join(watchRoot, "does-not-exist")
	if err := os.MkdirAll(globalDir, 0o700); err != nil {
		t.Fatalf("mkdir globalDir: %v", err)
	}

	stateDir := shortTempDir(t)
	cfg := config.Config{
		StateDir:        stateDir,
		GlobalSkillDirs: []string{globalDir, missingDir},
	}

	st, err := store.Open(filepath.Join(stateDir, "trust.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	suppress := NewSuppressSet()
	qm := quarantine.NewManager(filepath.Join(stateDir, "quarantine"), st, func(p string) {
		suppress.Add(p, 2*time.Second)
	})
	eng := engine.New(cfg, st, nil, qm, nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunDaemon(ctx, cfg, eng, suppress)
	}()

	sockPath := filepath.Join(stateDir, "skillgate.sock")
	waitDeadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Lstat(sockPath); err == nil {
			break
		}
		if time.Now().After(waitDeadline) {
			cancel()
			t.Fatalf("timed out waiting for daemon socket %s", sockPath)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Give FSEventStream a moment to attach before emitting the file event.
	time.Sleep(150 * time.Millisecond)

	// Verify IPC status, suppress, and wait_audit round-trips.
	ipcWorking := false
	suppressedSkill := filepath.Join(globalDir, "suppressed-skill")
	if resp, err := ipc.Call(sockPath, ipc.Request{Op: ipc.OpStatus}, time.Second); err != nil {
		t.Logf("skipping IPC call assertions (socket dial failed): %v", err)
	} else if !resp.OK {
		cancel()
		t.Fatalf("status IPC failed: %+v", resp)
	} else {
		ipcWorking = true
		if sResp, err := ipc.Call(sockPath, ipc.Request{Op: ipc.OpSuppress, Path: suppressedSkill}, time.Second); err != nil || !sResp.OK {
			cancel()
			t.Fatalf("suppress IPC failed: resp=%+v err=%v", sResp, err)
		}
		if err := os.MkdirAll(suppressedSkill, 0o700); err != nil {
			cancel()
			t.Fatalf("mkdir suppressedSkill: %v", err)
		}
		if err := os.WriteFile(filepath.Join(suppressedSkill, "SKILL.md"), []byte("# Suppressed\n"), 0o600); err != nil {
			cancel()
			t.Fatalf("write suppressed SKILL.md: %v", err)
		}
	}

	skillDir := filepath.Join(globalDir, "new-smoke-skill")
	if err := os.MkdirAll(skillDir, 0o700); err != nil {
		cancel()
		t.Fatalf("mkdir skillDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("# Smoke Test Skill\n"), 0o600); err != nil {
		cancel()
		t.Fatalf("write SKILL.md: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	var found *store.QuarantineItem
	for time.Now().Before(deadline) {
		items, err := st.ListQuarantine(true)
		if err != nil {
			cancel()
			t.Fatalf("ListQuarantine: %v", err)
		}
		for i := range items {
			if items[i].OriginalPath == skillDir {
				found = &items[i]
				break
			}
		}
		if found != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	if found == nil {
		cancel()
		<-errCh
		t.Fatalf("timed out waiting for FSEvents to trigger ProcessPath for %s within 2s", skillDir)
	}
	if found.Status != store.StatusReview {
		t.Fatalf("quarantine status = %s, want %s", found.Status, store.StatusReview)
	}
	if ipcWorking {
		// Because suppressedSkill was written before skillDir, skillDir being quarantined
		// proves the debounce window elapsed and suppressedSkill was ignored.
		items, err := st.ListQuarantine(true)
		if err != nil {
			cancel()
			<-errCh
			t.Fatalf("ListQuarantine: %v", err)
		}
		if len(items) != 1 || items[0].OriginalPath != skillDir {
			cancel()
			<-errCh
			t.Fatalf("expected only %s quarantined (not %s), got: %+v", skillDir, suppressedSkill, items)
		}
		wResp, err := ipc.Call(sockPath, ipc.Request{Op: ipc.OpWaitAudit, Path: skillDir, TimeoutMS: 1000}, 2*time.Second)
		if err != nil || !wResp.OK || wResp.Verdict != "REVIEW" || wResp.QuarantineID != found.ID {
			cancel()
			<-errCh
			t.Fatalf("unexpected wait_audit response: resp=%+v err=%v (want id=%s)", wResp, err, found.ID)
		}
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("RunDaemon returned unexpected error on cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RunDaemon shutdown")
	}
}

func TestIPCHandlerOps(t *testing.T) {
	watchRoot := t.TempDir()
	globalDir := filepath.Join(watchRoot, "skills")
	if err := os.MkdirAll(globalDir, 0o700); err != nil {
		t.Fatalf("mkdir globalDir: %v", err)
	}
	stateDir := t.TempDir()
	cfg := config.Config{
		StateDir:        stateDir,
		GlobalSkillDirs: []string{globalDir},
	}

	st, err := store.Open(filepath.Join(stateDir, "trust.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	if err := st.UpsertTrusted(store.TrustEntry{
		SHA256:     "abc123",
		Verdict:    "CLEAN",
		Source:     "global",
		ApprovedBy: "baseline",
	}); err != nil {
		t.Fatalf("UpsertTrusted: %v", err)
	}

	suppress := NewSuppressSet()
	qm := quarantine.NewManager(filepath.Join(stateDir, "quarantine"), st, func(p string) {
		suppress.Add(p, 2*time.Second)
	})
	eng := engine.New(cfg, st, nil, qm, nil, nil)
	handler := makeIPCHandler(context.Background(), eng, suppress, newPathMapper(cfg))

	status := handler(ipc.Request{Op: ipc.OpStatus})
	if !status.OK || status.Trusted != 1 || status.Pending != 0 {
		t.Fatalf("unexpected status response: %+v", status)
	}

	skillDir := filepath.Join(globalDir, "handler-skill")
	if err := os.MkdirAll(skillDir, 0o700); err != nil {
		t.Fatalf("mkdir skillDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("# Handler Test\n"), 0o600); err != nil {
		t.Fatalf("write SKILL.md: %v", err)
	}

	if resp := handler(ipc.Request{Op: ipc.OpSuppress, Path: skillDir}); !resp.OK {
		t.Fatalf("suppress failed: %+v", resp)
	}
	if !suppress.IsSuppressed(skillDir) {
		t.Fatalf("expected %s to be suppressed", skillDir)
	}

	resolvedSkillDir := resolvePathWithExistingPrefix(skillDir)
	waitResp := handler(ipc.Request{Op: ipc.OpWaitAudit, Path: resolvedSkillDir, TimeoutMS: 2000})
	if !waitResp.OK || waitResp.Verdict != "REVIEW" || waitResp.QuarantineID == "" {
		t.Fatalf("unexpected wait_audit response: %+v", waitResp)
	}

	statusAfter := handler(ipc.Request{Op: ipc.OpStatus})
	if !statusAfter.OK || statusAfter.Trusted != 1 || statusAfter.Pending != 1 {
		t.Fatalf("unexpected status after wait_audit: %+v", statusAfter)
	}

	if resp := handler(ipc.Request{Op: ipc.OpSuppress}); resp.OK {
		t.Fatal("expected error for empty suppress path")
	}
	if resp := handler(ipc.Request{Op: ipc.OpWaitAudit}); resp.OK {
		t.Fatal("expected error for empty wait_audit path")
	}
	if resp := handler(ipc.Request{Op: "bogus"}); resp.OK {
		t.Fatal("expected error for unknown op")
	}
}
