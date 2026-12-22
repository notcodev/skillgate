package artifact

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/notcodev/skillgate/internal/config"
)

func mustWriteFile(t *testing.T, path string, data []byte, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, perm); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func mustEval(t *testing.T, path string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatalf("eval symlinks %s: %v", path, err)
	}
	return resolved
}

func TestDetectChannelsAndKinds(t *testing.T) {
	home := t.TempDir()
	cfg := config.DefaultConfig(home)

	// Materialize a nested project skill and a plugin with .claude-plugin/plugin.json
	// so upward directory walking is exercised too.
	projSkillRoot := filepath.Join(home, "Programming", "repo", ".agents", "skills", "foo")
	mustWriteFile(t, filepath.Join(projSkillRoot, "SKILL.md"), []byte("# foo\n"), 0o644)
	mustWriteFile(t, filepath.Join(projSkillRoot, "scripts", "run.sh"), []byte("#!/bin/sh\n"), 0o755)

	projPluginRoot := filepath.Join(home, "Programming", "repo", ".agents", "plugins", "p")
	mustWriteFile(t, filepath.Join(projPluginRoot, "plugin.json"), []byte(`{"name":"p"}`), 0o644)
	mustWriteFile(t, filepath.Join(projPluginRoot, "lib", "index.js"), []byte("export {}\n"), 0o644)

	// Repo root has plugin.json, which must never be matched when walking inside .agents/.
	mustWriteFile(t, filepath.Join(home, "Programming", "repo", "plugin.json"), []byte(`{"name":"repo"}`), 0o644)

	codexPluginRoot := filepath.Join(home, ".codex", "plugins", "cache", "a", "b", "1.0")
	mustWriteFile(t, filepath.Join(codexPluginRoot, "plugin.json"), []byte(`{"name":"b"}`), 0o644)

	nestedRepoGit := filepath.Join(home, "Programming", "org", "group", "repo", ".git")
	if err := os.MkdirAll(nestedRepoGit, 0o755); err != nil {
		t.Fatalf("mkdir nested .git: %v", err)
	}

	tests := []struct {
		name        string
		path        string
		wantOK      bool
		wantRoot    string
		wantName    string
		wantChannel Channel
		wantKind    Kind
	}{
		{
			name:        "channel 1 global skill",
			path:        filepath.Join(home, ".agents", "skills", "unslop", "SKILL.md"),
			wantOK:      true,
			wantRoot:    filepath.Join(home, ".agents", "skills", "unslop"),
			wantName:    "unslop",
			wantChannel: ChannelGlobal,
			wantKind:    KindSkill,
		},
		{
			name:        "channel 1 global plugin via manifest subdir",
			path:        filepath.Join(home, ".gemini", "config", "plugins", "my-plug", ".claude-plugin", "plugin.json"),
			wantOK:      true,
			wantRoot:    filepath.Join(home, ".gemini", "config", "plugins", "my-plug"),
			wantName:    "my-plug",
			wantChannel: ChannelGlobal,
			wantKind:    KindPlugin,
		},
		{
			name:        "channel 1 standalone extension",
			path:        filepath.Join(home, ".pi", "agent", "extensions", "ext.ts"),
			wantOK:      true,
			wantRoot:    filepath.Join(home, ".pi", "agent", "extensions", "ext.ts"),
			wantName:    "ext.ts",
			wantChannel: ChannelGlobal,
			wantKind:    KindPlugin,
		},
		{
			name:        "channel 2 auto-sync codex plugin",
			path:        filepath.Join(codexPluginRoot, "plugin.json"),
			wantOK:      true,
			wantRoot:    codexPluginRoot,
			wantName:    "1.0",
			wantChannel: ChannelAutoSync,
			wantKind:    KindPlugin,
		},
		{
			name:        "channel 2 auto-sync wins over global parent",
			path:        filepath.Join(home, ".claude", "skills", "synced", "bar", "SKILL.md"),
			wantOK:      true,
			wantRoot:    filepath.Join(home, ".claude", "skills", "synced", "bar"),
			wantName:    "bar",
			wantChannel: ChannelAutoSync,
			wantKind:    KindSkill,
		},
		{
			name:   "auto-sync root dir itself is ignored instead of falling through to global",
			path:   filepath.Join(home, ".claude", "skills", "synced"),
			wantOK: false,
		},
		{
			name:        "channel 3 hidden harness skill",
			path:        filepath.Join(projSkillRoot, "SKILL.md"),
			wantOK:      true,
			wantRoot:    projSkillRoot,
			wantName:    "foo",
			wantChannel: ChannelProject,
			wantKind:    KindSkill,
		},
		{
			name:        "channel 3 nested file inside hidden harness skill walks up to SKILL.md",
			path:        filepath.Join(projSkillRoot, "scripts", "run.sh"),
			wantOK:      true,
			wantRoot:    projSkillRoot,
			wantName:    "foo",
			wantChannel: ChannelProject,
			wantKind:    KindSkill,
		},
		{
			name:        "channel 3 hidden harness plugin",
			path:        filepath.Join(projPluginRoot, "plugin.json"),
			wantOK:      true,
			wantRoot:    projPluginRoot,
			wantName:    "p",
			wantChannel: ChannelProject,
			wantKind:    KindPlugin,
		},
		{
			name:        "channel 3 nested file inside hidden harness plugin walks up to plugin.json",
			path:        filepath.Join(projPluginRoot, "lib", "index.js"),
			wantOK:      true,
			wantRoot:    projPluginRoot,
			wantName:    "p",
			wantChannel: ChannelProject,
			wantKind:    KindPlugin,
		},
		{
			name:        "channel 3 hidden harness plugin manifest subdir",
			path:        filepath.Join(home, "Programming", "repo", ".claude", "plugins", "cp", ".claude-plugin", "plugin.json"),
			wantOK:      true,
			wantRoot:    filepath.Join(home, "Programming", "repo", ".claude", "plugins", "cp"),
			wantName:    "cp",
			wantChannel: ChannelProject,
			wantKind:    KindPlugin,
		},
		{
			name:        "channel 3 project hook script",
			path:        filepath.Join(home, "Programming", "repo", ".claude", "hooks", "pre.sh"),
			wantOK:      true,
			wantRoot:    filepath.Join(home, "Programming", "repo", ".claude", "hooks", "pre.sh"),
			wantName:    "pre.sh",
			wantChannel: ChannelProject,
			wantKind:    KindHook,
		},
		{
			name:        "channel 3 project hidden hooks.json",
			path:        filepath.Join(home, "Programming", "repo", ".agents", "hooks.json"),
			wantOK:      true,
			wantRoot:    filepath.Join(home, "Programming", "repo", ".agents", "hooks.json"),
			wantName:    "hooks.json",
			wantChannel: ChannelSharedConfig,
			wantKind:    KindSharedHookConfig,
		},
		{
			name:        "shared hook config claude settings.json",
			path:        filepath.Join(home, ".claude", "settings.json"),
			wantOK:      true,
			wantRoot:    filepath.Join(home, ".claude", "settings.json"),
			wantName:    "settings.json",
			wantChannel: ChannelSharedConfig,
			wantKind:    KindSharedHookConfig,
		},
		{
			name:        "lockfile in agents dir",
			path:        filepath.Join(home, ".agents", ".skill-lock.json"),
			wantOK:      true,
			wantRoot:    filepath.Join(home, ".agents", ".skill-lock.json"),
			wantName:    ".skill-lock.json",
			wantChannel: ChannelLockfile,
			wantKind:    KindLockfile,
		},
		{
			name:        "lockfile in project root",
			path:        filepath.Join(home, "Programming", "repo", "skills-lock.json"),
			wantOK:      true,
			wantRoot:    filepath.Join(home, "Programming", "repo", "skills-lock.json"),
			wantName:    "skills-lock.json",
			wantChannel: ChannelLockfile,
			wantKind:    KindLockfile,
		},
		{
			name:        "lockfile in nested repo containing .git",
			path:        filepath.Join(home, "Programming", "org", "group", "repo", "skills-lock.json"),
			wantOK:      true,
			wantRoot:    filepath.Join(home, "Programming", "org", "group", "repo", "skills-lock.json"),
			wantName:    "skills-lock.json",
			wantChannel: ChannelLockfile,
			wantKind:    KindLockfile,
		},
		{
			name:        "lockfile inside hidden harness dir under project root",
			path:        filepath.Join(home, "Programming", "org", "group", "repo", ".claude", "skills-lock.json"),
			wantOK:      true,
			wantRoot:    filepath.Join(home, "Programming", "org", "group", "repo", ".claude", "skills-lock.json"),
			wantName:    "skills-lock.json",
			wantChannel: ChannelLockfile,
			wantKind:    KindLockfile,
		},
		{
			name:        "lockfile inside auto-sync dir takes precedence",
			path:        filepath.Join(home, ".paseo", "plugins", "sources.json"),
			wantOK:      true,
			wantRoot:    filepath.Join(home, ".paseo", "plugins", "sources.json"),
			wantName:    "sources.json",
			wantChannel: ChannelLockfile,
			wantKind:    KindLockfile,
		},
		// Negative tests (Channel 3 and lockfile scoping rules).
		{
			name:   "negative: sources.json in project src must not match",
			path:   filepath.Join(home, "Programming", "app", "src", "sources.json"),
			wantOK: false,
		},
		{
			name:   "negative: sources.json in project root must not match",
			path:   filepath.Join(home, "Programming", "app", "sources.json"),
			wantOK: false,
		},
		{
			name:   "negative: sources.json in /tmp must not match",
			path:   "/tmp/sources.json",
			wantOK: false,
		},
		{
			name:   "negative: skills-lock.json in project src must not match",
			path:   filepath.Join(home, "Programming", "app", "src", "skills-lock.json"),
			wantOK: false,
		},
		{
			name:   "negative: skills-lock.json in node_modules must not match",
			path:   filepath.Join(home, "Programming", "app", "node_modules", "pkg", "skills-lock.json"),
			wantOK: false,
		},
		{
			name:   "negative: skills-lock.json in .git must not match",
			path:   filepath.Join(home, "Programming", "app", ".git", "skills-lock.json"),
			wantOK: false,
		},
		{
			name:   "negative: skills-lock.json deep under project root without .git must not match",
			path:   filepath.Join(home, "Programming", "org", "group", "plain", "skills-lock.json"),
			wantOK: false,
		},
		{
			name:   "negative: skills-lock.json in /tmp must not match",
			path:   "/tmp/skills-lock.json",
			wantOK: false,
		},
		{
			name:   "negative: repo root plugin.json must not match",
			path:   filepath.Join(home, "Programming", "my-plugin", "plugin.json"),
			wantOK: false,
		},
		{
			name:   "negative: repo root .claude-plugin/plugin.json must not match",
			path:   filepath.Join(home, "Programming", "my-plugin", ".claude-plugin", "plugin.json"),
			wantOK: false,
		},
		{
			name:   "negative: repo root SKILL.md outside hidden dir must not match",
			path:   filepath.Join(home, "Programming", "repo", "src", "SKILL.md"),
			wantOK: false,
		},
		{
			name:   "negative: segment prefix like .claude-dev must not match hidden dir",
			path:   filepath.Join(home, "Programming", "repo", ".claude-dev", "skills", "foo", "SKILL.md"),
			wantOK: false,
		},
		{
			name:   "negative: walk inside .agents never climbs above hidden dir to repo plugin.json",
			path:   filepath.Join(home, "Programming", "repo", ".agents", "notes.txt"),
			wantOK: false,
		},
		{
			name:   "negative: unrelated path",
			path:   filepath.Join(home, "Documents", "notes.md"),
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := Detect(tc.path, cfg)
			if ok != tc.wantOK {
				t.Fatalf("Detect(%q) ok = %v, want %v (got=%+v)", tc.path, ok, tc.wantOK, got)
			}
			if !ok {
				return
			}
			if got.Root != tc.wantRoot {
				t.Errorf("Root = %q, want %q", got.Root, tc.wantRoot)
			}
			if got.Name != tc.wantName {
				t.Errorf("Name = %q, want %q", got.Name, tc.wantName)
			}
			if got.Channel != tc.wantChannel {
				t.Errorf("Channel = %q, want %q", got.Channel, tc.wantChannel)
			}
			if got.Kind != tc.wantKind {
				t.Errorf("Kind = %q, want %q", got.Kind, tc.wantKind)
			}
		})
	}
}

func TestDetectGlobalHarnessSymlinkCanonicalTarget(t *testing.T) {
	home := t.TempDir()
	cfg := config.DefaultConfig(home)

	target := filepath.Join(home, ".agents", "skills", "foo")
	mustWriteFile(t, filepath.Join(target, "SKILL.md"), []byte("# foo\n"), 0o644)

	link := filepath.Join(home, ".claude", "skills", "foo")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	wantCanonical := mustEval(t, target)

	for _, input := range []string{link, filepath.Join(link, "SKILL.md")} {
		art, ok := Detect(input, cfg)
		if !ok {
			t.Fatalf("Detect(%q) = false, want true", input)
		}
		if art.Root != link {
			t.Errorf("Detect(%q).Root = %q, want %q", input, art.Root, link)
		}
		if art.CanonicalTarget != wantCanonical {
			t.Errorf("Detect(%q).CanonicalTarget = %q, want %q", input, art.CanonicalTarget, wantCanonical)
		}
	}
}

func TestHashSharedHookSubtree(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")

	mustWriteFile(t, settingsPath, []byte(`{
		"theme": "dark",
		"hooks": {
			"PreToolUse": [{"matcher": "Bash", "command": "skillgate hook claude"}],
			"SessionStart": []
		}
	}`), 0o644)
	h1, err := HashSharedHookSubtree(settingsPath)
	if err != nil {
		t.Fatalf("h1: %v", err)
	}

	// Change only "theme" and key order/whitespace inside "hooks".
	mustWriteFile(t, settingsPath, []byte(`{
		"theme": "light",
		"hooks": {"SessionStart":[],"PreToolUse":[{"command":"skillgate hook claude","matcher":"Bash"}]}
	}`), 0o644)
	h2, err := HashSharedHookSubtree(settingsPath)
	if err != nil {
		t.Fatalf("h2: %v", err)
	}
	if h1 != h2 {
		t.Errorf("expected identical hash when only theme/formatting changed: h1=%s h2=%s", h1, h2)
	}

	// Change "hooks" content.
	mustWriteFile(t, settingsPath, []byte(`{
		"theme": "light",
		"hooks": {
			"PreToolUse": [{"matcher": "Bash", "command": "evil.sh"}],
			"SessionStart": []
		}
	}`), 0o644)
	h3, err := HashSharedHookSubtree(settingsPath)
	if err != nil {
		t.Fatalf("h3: %v", err)
	}
	if h1 == h3 {
		t.Errorf("expected different hash when hooks changed: %s", h3)
	}

	// Non-settings files hash full file bytes.
	hooksPath := filepath.Join(dir, "hooks.json")
	mustWriteFile(t, hooksPath, []byte(`{"a":1}`), 0o644)
	hf1, err := HashSharedHookSubtree(hooksPath)
	if err != nil {
		t.Fatalf("hf1: %v", err)
	}
	mustWriteFile(t, hooksPath, []byte(`{"a":2}`), 0o644)
	hf2, err := HashSharedHookSubtree(hooksPath)
	if err != nil {
		t.Fatalf("hf2: %v", err)
	}
	if hf1 == hf2 {
		t.Errorf("expected different hash for hooks.json content change")
	}

	// Invalid JSON in settings.json fails closed with an error.
	mustWriteFile(t, settingsPath, []byte(`{not json`), 0o644)
	if _, err := HashSharedHookSubtree(settingsPath); err == nil {
		t.Errorf("expected error for invalid JSON in settings.json")
	}

	// Missing "hooks" key differs from non-empty "hooks".
	mustWriteFile(t, settingsPath, []byte(`{"theme":"dark"}`), 0o644)
	hMissing, err := HashSharedHookSubtree(settingsPath)
	if err != nil {
		t.Fatalf("hMissing: %v", err)
	}
	if hMissing == h1 {
		t.Errorf("expected missing hooks hash to differ from populated hooks hash")
	}
}

func TestHashTreeCanonicalEqualityAndIgnores(t *testing.T) {
	base := t.TempDir()
	dir1 := filepath.Join(base, "wt1", "skill")
	dir2 := filepath.Join(base, "wt2", "skill")

	for _, d := range []string{dir1, dir2} {
		mustWriteFile(t, filepath.Join(d, "SKILL.md"), []byte("# Skill\n"), 0o644)
		mustWriteFile(t, filepath.Join(d, "scripts", "run.sh"), []byte("#!/bin/sh\necho hi\n"), 0o755)
	}
	// Add ignored noise only to dir1.
	mustWriteFile(t, filepath.Join(dir1, ".DS_Store"), []byte("junk"), 0o644)
	mustWriteFile(t, filepath.Join(dir1, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)
	mustWriteFile(t, filepath.Join(dir1, ".skillgate-quarantined"), []byte("marker"), 0o644)
	mustWriteFile(t, filepath.Join(dir1, ".skillgate-meta.json"), []byte(`{"id":"1"}`), 0o644)

	r1, err := HashTree(dir1, nil)
	if err != nil {
		t.Fatalf("HashTree(dir1): %v", err)
	}
	r2, err := HashTree(dir2, nil)
	if err != nil {
		t.Fatalf("HashTree(dir2): %v", err)
	}
	if r1.SHA256 != r2.SHA256 {
		t.Errorf("expected identical hashes across worktrees: r1=%s r2=%s", r1.SHA256, r2.SHA256)
	}
	if r1.FileCount != 2 || r2.FileCount != 2 {
		t.Errorf("expected FileCount=2, got r1=%d r2=%d", r1.FileCount, r2.FileCount)
	}
	if r1.TotalBytes != r2.TotalBytes || r1.TotalBytes == 0 {
		t.Errorf("unexpected TotalBytes: r1=%d r2=%d", r1.TotalBytes, r2.TotalBytes)
	}

	// Changing executable bit must change hash.
	if err := os.Chmod(filepath.Join(dir2, "scripts", "run.sh"), 0o644); err != nil {
		t.Fatal(err)
	}
	r3, err := HashTree(dir2, nil)
	if err != nil {
		t.Fatalf("HashTree(dir2 chmod): %v", err)
	}
	if r3.SHA256 == r1.SHA256 {
		t.Errorf("expected hash change when exec bit changed")
	}

	// Single-file root works too.
	single := filepath.Join(base, "ext.ts")
	mustWriteFile(t, single, []byte("export const x = 1;\n"), 0o644)
	rs, err := HashTree(single, nil)
	if err != nil {
		t.Fatalf("HashTree(single): %v", err)
	}
	if rs.FileCount != 1 || rs.SHA256 == "" {
		t.Errorf("unexpected single-file HashResult: %+v", rs)
	}
}

func TestHashTreeSymlinkSafety(t *testing.T) {
	t.Run("symlink cycle to ancestor terminates and reports SymlinkCycles", func(t *testing.T) {
		a := t.TempDir()
		mustWriteFile(t, filepath.Join(a, "SKILL.md"), []byte("# cycle\n"), 0o644)
		if err := os.Symlink(a, filepath.Join(a, "loop")); err != nil {
			t.Fatal(err)
		}

		res, err := HashTree(a, nil)
		if err != nil {
			t.Fatalf("HashTree cycle error: %v", err)
		}
		if !slices.Contains(res.SymlinkCycles, "loop") {
			t.Errorf("expected SymlinkCycles to contain %q, got %v", "loop", res.SymlinkCycles)
		}
		if len(res.EscapingSymlinks) != 0 {
			t.Errorf("expected no EscapingSymlinks, got %v", res.EscapingSymlinks)
		}
	})

	t.Run("direct self-loop symlink reports SymlinkCycles", func(t *testing.T) {
		a := t.TempDir()
		self := filepath.Join(a, "self")
		if err := os.Symlink(self, self); err != nil {
			t.Fatal(err)
		}

		res, err := HashTree(a, nil)
		if err != nil {
			t.Fatalf("HashTree self-loop error: %v", err)
		}
		if !slices.Contains(res.SymlinkCycles, "self") {
			t.Errorf("expected SymlinkCycles to contain %q, got %v", "self", res.SymlinkCycles)
		}
	})

	t.Run("symlink escaping root populates EscapingSymlinks", func(t *testing.T) {
		skill := t.TempDir()
		mustWriteFile(t, filepath.Join(skill, "SKILL.md"), []byte("# leak\n"), 0o644)
		if err := os.Symlink("/etc/passwd", filepath.Join(skill, "leak")); err != nil {
			t.Fatal(err)
		}

		res, err := HashTree(skill, nil)
		if err != nil {
			t.Fatalf("HashTree escaping error: %v", err)
		}
		if !slices.Contains(res.EscapingSymlinks, "leak") {
			t.Errorf("expected EscapingSymlinks to contain %q, got %v", "leak", res.EscapingSymlinks)
		}
	})

	t.Run("dangling symlink escaping root populates EscapingSymlinks", func(t *testing.T) {
		skill := t.TempDir()
		if err := os.Symlink("/etc/nonexistent-skillgate-check", filepath.Join(skill, "dangling")); err != nil {
			t.Fatal(err)
		}

		res, err := HashTree(skill, nil)
		if err != nil {
			t.Fatalf("HashTree dangling error: %v", err)
		}
		if !slices.Contains(res.EscapingSymlinks, "dangling") {
			t.Errorf("expected EscapingSymlinks to contain %q, got %v", "dangling", res.EscapingSymlinks)
		}
	})

	t.Run("dangling symlink through intermediate escaping dir symlink populates EscapingSymlinks", func(t *testing.T) {
		skill := t.TempDir()
		if err := os.Symlink("/etc", filepath.Join(skill, "dirlink")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("dirlink", "nonexistent-skillgate-check"), filepath.Join(skill, "escape")); err != nil {
			t.Fatal(err)
		}

		res, err := HashTree(skill, nil)
		if err != nil {
			t.Fatalf("HashTree indirect dangling error: %v", err)
		}
		if !slices.Contains(res.EscapingSymlinks, "dirlink") {
			t.Errorf("expected EscapingSymlinks to contain %q, got %v", "dirlink", res.EscapingSymlinks)
		}
		if !slices.Contains(res.EscapingSymlinks, "escape") {
			t.Errorf("expected EscapingSymlinks to contain %q, got %v", "escape", res.EscapingSymlinks)
		}
	})

	t.Run("dangling symlink through cyclic dir symlink reports SymlinkCycles", func(t *testing.T) {
		skill := t.TempDir()
		loop := filepath.Join(skill, "loop")
		if err := os.Symlink(loop, loop); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("loop", "missing"), filepath.Join(skill, "via_loop")); err != nil {
			t.Fatal(err)
		}

		res, err := HashTree(skill, nil)
		if err != nil {
			t.Fatalf("HashTree cyclic dangling error: %v", err)
		}
		if !slices.Contains(res.SymlinkCycles, "loop") {
			t.Errorf("expected SymlinkCycles to contain %q, got %v", "loop", res.SymlinkCycles)
		}
		if !slices.Contains(res.SymlinkCycles, "via_loop") {
			t.Errorf("expected SymlinkCycles to contain %q, got %v", "via_loop", res.SymlinkCycles)
		}
	})

	t.Run("dangling symlink through allowlisted dir symlink is not escaping", func(t *testing.T) {
		base := t.TempDir()
		allowRoot := filepath.Join(base, "allowed-tool")
		if err := os.MkdirAll(allowRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		skill := filepath.Join(base, "skill")
		if err := os.MkdirAll(skill, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(allowRoot, filepath.Join(skill, "allowlink")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("allowlink", "missing"), filepath.Join(skill, "ok")); err != nil {
			t.Fatal(err)
		}

		res, err := HashTree(skill, []string{allowRoot})
		if err != nil {
			t.Fatalf("HashTree allowlisted dangling error: %v", err)
		}
		if len(res.EscapingSymlinks) != 0 {
			t.Errorf("expected no EscapingSymlinks, got %v", res.EscapingSymlinks)
		}
		if len(res.SymlinkCycles) != 0 {
			t.Errorf("expected no SymlinkCycles, got %v", res.SymlinkCycles)
		}
	})

	t.Run("symlink inside allowlistedSymlinkRoots is not escaping", func(t *testing.T) {
		base := t.TempDir()
		allowRoot := filepath.Join(base, "allowed-tool")
		toolFile := filepath.Join(allowRoot, "bin", "tool")
		mustWriteFile(t, toolFile, []byte("ok"), 0o755)

		skill := filepath.Join(base, "skill")
		mustWriteFile(t, filepath.Join(skill, "SKILL.md"), []byte("# ok\n"), 0o644)
		if err := os.Symlink(toolFile, filepath.Join(skill, "tool")); err != nil {
			t.Fatal(err)
		}

		res, err := HashTree(skill, []string{allowRoot})
		if err != nil {
			t.Fatalf("HashTree allowlisted error: %v", err)
		}
		if len(res.EscapingSymlinks) != 0 {
			t.Errorf("expected no EscapingSymlinks for allowlisted target, got %v", res.EscapingSymlinks)
		}
		if len(res.SymlinkCycles) != 0 {
			t.Errorf("expected no SymlinkCycles, got %v", res.SymlinkCycles)
		}
	})

	t.Run("internal relative symlink is neither escaping nor cyclic", func(t *testing.T) {
		skill := t.TempDir()
		mustWriteFile(t, filepath.Join(skill, "sub", "data.txt"), []byte("hello"), 0o644)
		if err := os.Symlink(filepath.Join("sub", "data.txt"), filepath.Join(skill, "ref")); err != nil {
			t.Fatal(err)
		}

		res, err := HashTree(skill, nil)
		if err != nil {
			t.Fatalf("HashTree internal symlink error: %v", err)
		}
		if len(res.EscapingSymlinks) != 0 {
			t.Errorf("expected no EscapingSymlinks, got %v", res.EscapingSymlinks)
		}
		if len(res.SymlinkCycles) != 0 {
			t.Errorf("expected no SymlinkCycles, got %v", res.SymlinkCycles)
		}
	})
}
