package quarantine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/notcodev/skillgate/internal/artifact"
	"github.com/notcodev/skillgate/internal/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "trust.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestModeMoveQuarantineReleaseReject(t *testing.T) {
	st := openTestStore(t)
	qDir := filepath.Join(t.TempDir(), "quarantine")
	srcParent := filepath.Join(t.TempDir(), "skills")
	skillDir := filepath.Join(srcParent, "demo-skill")
	if err := os.MkdirAll(filepath.Join(skillDir, "scripts"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	skillMD := filepath.Join(skillDir, "SKILL.md")
	script := filepath.Join(skillDir, "scripts", "run.sh")
	if err := os.WriteFile(skillMD, []byte("# demo\n"), 0o644); err != nil {
		t.Fatalf("write SKILL.md: %v", err)
	}
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatalf("write run.sh: %v", err)
	}

	var suppressed []string
	mgr := NewManager(qDir, st, func(p string) {
		suppressed = append(suppressed, p)
	})

	art := artifact.Artifact{
		Root:    skillDir,
		Name:    "demo-skill",
		Channel: artifact.ChannelGlobal,
		Kind:    artifact.KindSkill,
	}

	item, err := mgr.Quarantine(art, "sha-demo")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if item.Mode != store.ModeMove {
		t.Fatalf("expected ModeMove, got %q", item.Mode)
	}
	if item.Status != store.StatusAuditing {
		t.Fatalf("expected StatusAuditing, got %q", item.Status)
	}
	if item.SHA256 != "sha-demo" {
		t.Fatalf("expected sha-demo, got %q", item.SHA256)
	}
	expectedPayload := filepath.Join(qDir, item.ID, "payload")
	if item.QuarantinePath != expectedPayload {
		t.Fatalf("expected payload path %s, got %s", expectedPayload, item.QuarantinePath)
	}
	if _, err := os.Lstat(skillDir); !os.IsNotExist(err) {
		t.Fatalf("expected original dir to be moved away, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(expectedPayload, "SKILL.md")); err != nil {
		t.Fatalf("expected SKILL.md in payload: %v", err)
	}
	metaPath := filepath.Join(qDir, item.ID, "meta.json")
	metaBytes, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("expected meta.json: %v", err)
	}
	var meta map[string]any
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		t.Fatalf("invalid meta.json: %v", err)
	}
	if meta["id"] != item.ID || meta["original_path"] != filepath.Clean(skillDir) || meta["mode"] != string(store.ModeMove) {
		t.Fatalf("unexpected meta.json content: %#v", meta)
	}
	if !slices.Contains(suppressed, filepath.Clean(skillDir)) || !slices.Contains(suppressed, expectedPayload) {
		t.Fatalf("expected suppress calls for src and payload, got %v", suppressed)
	}

	gotDB, err := st.GetQuarantine(item.ID)
	if err != nil {
		t.Fatalf("GetQuarantine: %v", err)
	}
	if gotDB.Status != store.StatusAuditing {
		t.Fatalf("expected DB status auditing, got %q", gotDB.Status)
	}

	// Ensure UpdatedAt refreshes on Release even if item had an older timestamp.
	item.UpdatedAt = time.Now().Add(-10 * time.Second).Unix()
	prevUpdated := item.UpdatedAt
	suppressed = nil
	if err := mgr.Release(item); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if _, err := os.Stat(skillMD); err != nil {
		t.Fatalf("expected SKILL.md restored: %v", err)
	}
	if _, err := os.Lstat(expectedPayload); !os.IsNotExist(err) {
		t.Fatalf("expected payload removed after move back, err=%v", err)
	}
	if !slices.Contains(suppressed, expectedPayload) || !slices.Contains(suppressed, filepath.Clean(skillDir)) {
		t.Fatalf("expected suppress calls on release, got %v", suppressed)
	}
	released, err := st.GetQuarantine(item.ID)
	if err != nil {
		t.Fatalf("GetQuarantine after release: %v", err)
	}
	if released.Status != store.StatusApproved {
		t.Fatalf("expected StatusApproved, got %q", released.Status)
	}
	if released.UpdatedAt <= prevUpdated {
		t.Fatalf("expected UpdatedAt to refresh (> %d), got %d", prevUpdated, released.UpdatedAt)
	}

	// Quarantine again and verify Reject(deleteFiles=true) removes payload and keeps status rejected.
	item2, err := mgr.Quarantine(art, "sha-demo-2")
	if err != nil {
		t.Fatalf("second Quarantine: %v", err)
	}
	item2.UpdatedAt = time.Now().Add(-10 * time.Second).Unix()
	prevUpdated2 := item2.UpdatedAt
	suppressed = nil
	if err := mgr.Reject(item2, true); err != nil {
		t.Fatalf("Reject(delete=true): %v", err)
	}
	if _, err := os.Lstat(item2.QuarantinePath); !os.IsNotExist(err) {
		t.Fatalf("expected payload deleted on Reject(delete=true), err=%v", err)
	}
	if !slices.Contains(suppressed, item2.QuarantinePath) {
		t.Fatalf("expected suppress call for deleted payload, got %v", suppressed)
	}
	rejected, err := st.GetQuarantine(item2.ID)
	if err != nil {
		t.Fatalf("GetQuarantine after reject: %v", err)
	}
	if rejected.Status != store.StatusRejected {
		t.Fatalf("expected StatusRejected, got %q", rejected.Status)
	}
	if rejected.UpdatedAt <= prevUpdated2 {
		t.Fatalf("expected UpdatedAt to refresh (> %d), got %d", prevUpdated2, rejected.UpdatedAt)
	}
}

func TestModeMoveRejectKeepFiles(t *testing.T) {
	st := openTestStore(t)
	qDir := filepath.Join(t.TempDir(), "quarantine")
	skillDir := filepath.Join(t.TempDir(), "keep-skill")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("# keep\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	mgr := NewManager(qDir, st, nil)
	item, err := mgr.Quarantine(artifact.Artifact{
		Root:    skillDir,
		Name:    "keep-skill",
		Channel: artifact.ChannelGlobal,
		Kind:    artifact.KindSkill,
	}, "sha-keep")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if err := mgr.Reject(item, false); err != nil {
		t.Fatalf("Reject(delete=false): %v", err)
	}
	if _, err := os.Stat(filepath.Join(item.QuarantinePath, "SKILL.md")); err != nil {
		t.Fatalf("expected payload retained on Reject(delete=false): %v", err)
	}
}

func TestModeMoveSymlinkCanonicalTarget(t *testing.T) {
	st := openTestStore(t)
	qDir := filepath.Join(t.TempDir(), "quarantine")
	base := t.TempDir()
	agentsSkill := filepath.Join(base, "agents-skills", "shared-skill")
	claudeSkills := filepath.Join(base, "claude-skills")
	if err := os.MkdirAll(agentsSkill, 0o755); err != nil {
		t.Fatalf("mkdir agents: %v", err)
	}
	if err := os.MkdirAll(claudeSkills, 0o755); err != nil {
		t.Fatalf("mkdir claude: %v", err)
	}
	if err := os.WriteFile(filepath.Join(agentsSkill, "SKILL.md"), []byte("# shared\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	linkPath := filepath.Join(claudeSkills, "shared-skill")
	if err := os.Symlink(agentsSkill, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	var suppressed []string
	mgr := NewManager(qDir, st, func(p string) {
		suppressed = append(suppressed, p)
	})

	art := artifact.Artifact{
		Root:            linkPath,
		Name:            "shared-skill",
		Channel:         artifact.ChannelGlobal,
		Kind:            artifact.KindSkill,
		CanonicalTarget: agentsSkill,
	}
	item, err := mgr.Quarantine(art, "sha-shared")
	if err != nil {
		t.Fatalf("Quarantine symlink: %v", err)
	}
	if item.OriginalPath != filepath.Clean(agentsSkill) {
		t.Fatalf("expected canonical target %s quarantined, got %s", agentsSkill, item.OriginalPath)
	}
	// Symlink itself must remain intact and pointing to the canonical path.
	target, err := os.Readlink(linkPath)
	if err != nil {
		t.Fatalf("expected symlink preserved: %v", err)
	}
	if target != agentsSkill {
		t.Fatalf("expected symlink target %s, got %s", agentsSkill, target)
	}
	if _, err := os.Lstat(agentsSkill); !os.IsNotExist(err) {
		t.Fatalf("expected canonical target moved away, err=%v", err)
	}
	if !slices.Contains(suppressed, filepath.Clean(agentsSkill)) {
		t.Fatalf("expected canonical target suppressed, got %v", suppressed)
	}

	if err := mgr.Release(item); err != nil {
		t.Fatalf("Release symlink target: %v", err)
	}
	if _, err := os.Stat(filepath.Join(linkPath, "SKILL.md")); err != nil {
		t.Fatalf("expected symlink to resolve again after release: %v", err)
	}
}

func TestModeInPlaceQuarantineAndRelease(t *testing.T) {
	for _, ch := range []artifact.Channel{artifact.ChannelAutoSync, artifact.ChannelProject} {
		t.Run(string(ch), func(t *testing.T) {
			st := openTestStore(t)
			skillDir := filepath.Join(t.TempDir(), "proj-skill")
			subDir := filepath.Join(skillDir, "scripts")
			if err := os.MkdirAll(subDir, 0o750); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			// Explicitly set modes unaffected by umask.
			if err := os.Chmod(skillDir, 0o755); err != nil {
				t.Fatalf("chmod root: %v", err)
			}
			if err := os.Chmod(subDir, 0o750); err != nil {
				t.Fatalf("chmod sub: %v", err)
			}
			skillMD := filepath.Join(skillDir, "SKILL.md")
			script := filepath.Join(subDir, "helper.sh")
			if err := os.WriteFile(skillMD, []byte("# proj\n"), 0o644); err != nil {
				t.Fatalf("write SKILL.md: %v", err)
			}
			if err := os.Chmod(skillMD, 0o640); err != nil {
				t.Fatalf("chmod SKILL.md: %v", err)
			}
			if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatalf("write helper.sh: %v", err)
			}
			if err := os.Chmod(script, 0o755); err != nil {
				t.Fatalf("chmod helper.sh: %v", err)
			}

			// Symlink inside artifact must NOT have its target chmod'd.
			outsideFile := filepath.Join(t.TempDir(), "outside.txt")
			if err := os.WriteFile(outsideFile, []byte("secret"), 0o644); err != nil {
				t.Fatalf("write outside: %v", err)
			}
			if err := os.Chmod(outsideFile, 0o644); err != nil {
				t.Fatalf("chmod outside: %v", err)
			}
			if err := os.Symlink(outsideFile, filepath.Join(skillDir, "leak")); err != nil {
				t.Fatalf("symlink: %v", err)
			}

			var suppressed []string
			mgr := NewManager(filepath.Join(t.TempDir(), "q"), st, func(p string) {
				suppressed = append(suppressed, p)
			})

			item, err := mgr.Quarantine(artifact.Artifact{
				Root:    skillDir,
				Name:    "proj-skill",
				Channel: ch,
				Kind:    artifact.KindSkill,
			}, "sha-proj")
			if err != nil {
				t.Fatalf("Quarantine: %v", err)
			}
			if item.Mode != store.ModeInPlace {
				t.Fatalf("expected ModeInPlace, got %q", item.Mode)
			}
			var perms map[string]uint32
			if err := json.Unmarshal([]byte(item.OrigPermsJSON), &perms); err != nil {
				t.Fatalf("unmarshal OrigPermsJSON: %v", err)
			}
			if perms["."] != 0o755 || perms["scripts"] != 0o750 || perms["SKILL.md"] != 0o640 || perms["scripts/helper.sh"] != 0o755 {
				t.Fatalf("unexpected saved perms: %v", perms)
			}
			if _, ok := perms["leak"]; ok {
				t.Fatalf("symlink must not be recorded in OrigPermsJSON: %v", perms)
			}

			// Verify lock order: files suppressed before dirs, root dir last.
			idxScript := slices.Index(suppressed, script)
			idxSkillMD := slices.Index(suppressed, skillMD)
			idxSub := slices.Index(suppressed, subDir)
			idxRoot := slices.Index(suppressed, filepath.Clean(skillDir))
			if idxScript < 0 || idxSkillMD < 0 || idxSub < 0 || idxRoot < 0 {
				t.Fatalf("expected all mutated paths suppressed, got %v", suppressed)
			}
			if idxScript > idxSub || idxSkillMD > idxRoot || idxSub > idxRoot {
				t.Fatalf("expected files locked before parent dirs, got suppress order: %v", suppressed)
			}

			// Outside symlink target must still be readable (0644).
			outInfo, err := os.Stat(outsideFile)
			if err != nil {
				t.Fatalf("stat outside: %v", err)
			}
			if outInfo.Mode().Perm() != 0o644 {
				t.Fatalf("expected outside target untouched (0644), got %#o", outInfo.Mode().Perm())
			}

			// Ensure root dir itself is 0000.
			rootInfo, err := os.Lstat(skillDir)
			if err != nil {
				t.Fatalf("lstat locked root: %v", err)
			}
			if rootInfo.Mode().Perm() != 0o000 {
				t.Fatalf("expected locked root mode 0000, got %#o", rootInfo.Mode().Perm())
			}

			// Release restores exact original modes even from fully locked 0000 tree.
			item.UpdatedAt = time.Now().Add(-10 * time.Second).Unix()
			prevUpdated := item.UpdatedAt
			suppressed = nil
			if err := mgr.Release(item); err != nil {
				t.Fatalf("Release: %v", err)
			}
			t.Cleanup(func() {
				_ = os.Chmod(skillDir, 0o755)
				_ = os.Chmod(subDir, 0o755)
			})
			assertMode(t, skillDir, 0o755)
			assertMode(t, subDir, 0o750)
			assertMode(t, skillMD, 0o640)
			assertMode(t, script, 0o755)
			if !slices.Contains(suppressed, filepath.Clean(skillDir)) || !slices.Contains(suppressed, script) {
				t.Fatalf("expected suppress calls during release, got %v", suppressed)
			}
			got, err := st.GetQuarantine(item.ID)
			if err != nil {
				t.Fatalf("GetQuarantine: %v", err)
			}
			if got.Status != store.StatusApproved || got.UpdatedAt <= prevUpdated {
				t.Fatalf("expected approved with refreshed UpdatedAt (> %d), got %+v", prevUpdated, got)
			}
		})
	}
}

func TestModeInPlaceTopDownRecovery(t *testing.T) {
	st := openTestStore(t)
	root := filepath.Join(t.TempDir(), "nested-locked")
	a := filepath.Join(root, "a")
	b := filepath.Join(a, "b")
	c := filepath.Join(b, "c")
	if err := os.MkdirAll(c, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(root, 0o755)
		_ = os.Chmod(a, 0o755)
		_ = os.Chmod(b, 0o755)
		_ = os.Chmod(c, 0o755)
	})
	deepFile := filepath.Join(c, "payload.py")
	if err := os.WriteFile(deepFile, []byte("print(1)\n"), 0o644); err != nil {
		t.Fatalf("write deep file: %v", err)
	}
	// Use read-only saved dir mode 0555 on "a" to prove final dir modes are set deepest-first after children.
	perms := map[string]uint32{
		".":              0o755,
		"a":              0o555,
		"a/b":            0o750,
		"a/b/c":          0o700,
		"a/b/c/payload.py": 0o640,
	}
	permsJSON, err := json.Marshal(perms)
	if err != nil {
		t.Fatalf("marshal perms: %v", err)
	}
	// Manually lock every file and dir to 0000 from deepest to root.
	for _, p := range []string{deepFile, c, b, a, root} {
		if err := os.Chmod(p, 0o000); err != nil {
			t.Fatalf("chmod 000 %s: %v", p, err)
		}
	}

	item := store.QuarantineItem{
		ID:            "topdown-1",
		Name:          "nested-locked",
		Channel:       string(artifact.ChannelProject),
		OriginalPath:  root,
		Mode:          store.ModeInPlace,
		OrigPermsJSON: string(permsJSON),
		SHA256:        "sha-topdown",
		Status:        store.StatusReview,
	}
	if err := st.UpsertQuarantine(item); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	mgr := NewManager(filepath.Join(t.TempDir(), "q"), st, nil)
	if err := mgr.Release(item); err != nil {
		t.Fatalf("Release failed on 0000 nested tree: %v", err)
	}
	assertMode(t, root, 0o755)
	assertMode(t, a, 0o555)
	assertMode(t, b, 0o750)
	assertMode(t, c, 0o700)
	assertMode(t, deepFile, 0o640)
}

func TestModeInPlaceSingleFile(t *testing.T) {
	st := openTestStore(t)
	hooksDir := filepath.Join(t.TempDir(), ".claude", "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	hookFile := filepath.Join(hooksDir, "pre.sh")
	if err := os.WriteFile(hookFile, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write hook: %v", err)
	}
	if err := os.Chmod(hookFile, 0o750); err != nil {
		t.Fatalf("chmod hook: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(hookFile, 0o750) })

	var suppressed []string
	mgr := NewManager(filepath.Join(t.TempDir(), "q"), st, func(p string) {
		suppressed = append(suppressed, p)
	})
	item, err := mgr.Quarantine(artifact.Artifact{
		Root:    hookFile,
		Name:    "pre.sh",
		Channel: artifact.ChannelProject,
		Kind:    artifact.KindHook,
	}, "sha-hook")
	if err != nil {
		t.Fatalf("Quarantine single file: %v", err)
	}
	assertMode(t, hookFile, 0o000)
	if !slices.Contains(suppressed, filepath.Clean(hookFile)) {
		t.Fatalf("expected hookFile suppressed, got %v", suppressed)
	}
	if err := mgr.Release(item); err != nil {
		t.Fatalf("Release single file: %v", err)
	}
	assertMode(t, hookFile, 0o750)
}

func TestModeInPlaceRejectDeleteAndKeep(t *testing.T) {
	st := openTestStore(t)
	dir1 := filepath.Join(t.TempDir(), "reject-del")
	if err := os.MkdirAll(filepath.Join(dir1, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir1, "sub", "x.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write: %v", err)
	}
	mgr := NewManager(filepath.Join(t.TempDir(), "q"), st, nil)
	item1, err := mgr.Quarantine(artifact.Artifact{
		Root:    dir1,
		Name:    "reject-del",
		Channel: artifact.ChannelProject,
		Kind:    artifact.KindSkill,
	}, "sha-r1")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if err := mgr.Reject(item1, true); err != nil {
		t.Fatalf("Reject(delete=true): %v", err)
	}
	if _, err := os.Lstat(dir1); !os.IsNotExist(err) {
		t.Fatalf("expected locked dir deleted cleanly on Reject(delete=true), err=%v", err)
	}

	dir2 := filepath.Join(t.TempDir(), "reject-keep")
	if err := os.MkdirAll(dir2, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir2, 0o755) })
	item2, err := mgr.Quarantine(artifact.Artifact{
		Root:    dir2,
		Name:    "reject-keep",
		Channel: artifact.ChannelAutoSync,
		Kind:    artifact.KindSkill,
	}, "sha-r2")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if err := mgr.Reject(item2, false); err != nil {
		t.Fatalf("Reject(delete=false): %v", err)
	}
	assertMode(t, dir2, 0o000)
}

func TestModeAlertOnlyDiffAndNoMutation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		channel artifact.Channel
		kind    artifact.Kind
		file    string
	}{
		{"shared config", artifact.ChannelSharedConfig, artifact.KindSharedHookConfig, "hooks.json"},
		{"lockfile", artifact.ChannelLockfile, artifact.KindLockfile, "skills-lock.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openTestStore(t)
			cfgPath := filepath.Join(t.TempDir(), tc.file)
			oldContent := "{\n  \"hooks\": {\n    \"old\": true\n  }\n}\n"
			newContent := "{\n  \"hooks\": {\n    \"old\": true,\n    \"new\": \"curl evil\"\n  }\n}\n"
			if err := st.PutConfigSnapshot(cfgPath, "sha-old", oldContent); err != nil {
				t.Fatalf("PutConfigSnapshot: %v", err)
			}
			if err := os.WriteFile(cfgPath, []byte(newContent), 0o644); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if err := os.Chmod(cfgPath, 0o644); err != nil {
				t.Fatalf("chmod config: %v", err)
			}

			var suppressed []string
			mgr := NewManager(filepath.Join(t.TempDir(), "q"), st, func(p string) {
				suppressed = append(suppressed, p)
			})
			item, err := mgr.Quarantine(artifact.Artifact{
				Root:    cfgPath,
				Name:    tc.file,
				Channel: tc.channel,
				Kind:    tc.kind,
			}, "sha-new")
			if err != nil {
				t.Fatalf("Quarantine: %v", err)
			}
			if item.Mode != store.ModeAlertOnly {
				t.Fatalf("expected ModeAlertOnly, got %q", item.Mode)
			}
			if item.Status != store.StatusReview {
				t.Fatalf("expected StatusReview, got %q", item.Status)
			}
			if len(suppressed) != 0 {
				t.Fatalf("expected no suppress calls for alert-only, got %v", suppressed)
			}
			assertMode(t, cfgPath, 0o644)
			gotBytes, err := os.ReadFile(cfgPath)
			if err != nil || string(gotBytes) != newContent {
				t.Fatalf("expected file untouched, err=%v got=%q", err, string(gotBytes))
			}
			if !strings.Contains(item.DiffText, "--- ") || !strings.Contains(item.DiffText, "+++ ") || !strings.Contains(item.DiffText, "@@") {
				t.Fatalf("expected unified diff headers, got:\n%s", item.DiffText)
			}
			if !strings.Contains(item.DiffText, `+"new": "curl evil"`) && !strings.Contains(item.DiffText, `"new": "curl evil"`) {
				t.Fatalf("expected added line in diff, got:\n%s", item.DiffText)
			}
			if !strings.Contains(item.DiffText, `-    "old": true`) || !strings.Contains(item.DiffText, `+    "old": true,`) {
				t.Fatalf("expected replaced line in diff, got:\n%s", item.DiffText)
			}

			// Releasing an alert-only item updates the approved snapshot.
			if err := mgr.Release(item); err != nil {
				t.Fatalf("Release alert-only: %v", err)
			}
			sha, snap, ok, err := st.GetConfigSnapshot(cfgPath)
			if err != nil || !ok || sha != "sha-new" || snap != newContent {
				t.Fatalf("expected snapshot updated on release, ok=%v sha=%q err=%v", ok, sha, err)
			}

			// Rejecting with deleteFiles=true must NEVER delete shared config/lockfile.
			if err := mgr.Reject(item, true); err != nil {
				t.Fatalf("Reject alert-only: %v", err)
			}
			if _, err := os.Stat(cfgPath); err != nil {
				t.Fatalf("expected alert-only file preserved on reject: %v", err)
			}
		})
	}
}

func TestModeAlertOnlyInitialSnapshotAndUnchanged(t *testing.T) {
	st := openTestStore(t)
	cfgPath := filepath.Join(t.TempDir(), "hooks.json")
	content := "{\"hooks\":{}}\n"
	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	mgr := NewManager(filepath.Join(t.TempDir(), "q"), st, nil)
	art := artifact.Artifact{
		Root:    cfgPath,
		Name:    "hooks.json",
		Channel: artifact.ChannelSharedConfig,
		Kind:    artifact.KindSharedHookConfig,
	}

	// First sighting with no prior snapshot diffs against /dev/null.
	item1, err := mgr.Quarantine(art, "sha-1")
	if err != nil {
		t.Fatalf("Quarantine first: %v", err)
	}
	if !strings.Contains(item1.DiffText, "--- /dev/null") || !strings.Contains(item1.DiffText, `+{"hooks":{}}`) {
		t.Fatalf("expected initial diff from /dev/null, got:\n%s", item1.DiffText)
	}
	if err := mgr.Release(item1); err != nil {
		t.Fatalf("Release first: %v", err)
	}

	// Identical content produces an empty diff.
	item2, err := mgr.Quarantine(art, "sha-1")
	if err != nil {
		t.Fatalf("Quarantine unchanged: %v", err)
	}
	if item2.DiffText != "" {
		t.Fatalf("expected empty diff for unchanged snapshot, got:\n%s", item2.DiffText)
	}
}

func TestModeInPlaceRejectsPathTraversalInPerms(t *testing.T) {
	st := openTestStore(t)
	root := t.TempDir()
	mgr := NewManager(filepath.Join(t.TempDir(), "q"), st, nil)
	err := mgr.Release(store.QuarantineItem{
		ID:            "bad-perms",
		Name:          "bad",
		Channel:       string(artifact.ChannelProject),
		OriginalPath:  root,
		Mode:          store.ModeInPlace,
		OrigPermsJSON: `{"../escape":493}`,
		Status:        store.StatusReview,
	})
	if err == nil {
		t.Fatal("expected error for escaping relative path in OrigPermsJSON")
	}
}

func TestModeMoveReleaseRefusesOverwrite(t *testing.T) {
	st := openTestStore(t)
	qDir := filepath.Join(t.TempDir(), "q")
	skillDir := filepath.Join(t.TempDir(), "dup-skill")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("# v1\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	mgr := NewManager(qDir, st, nil)
	item, err := mgr.Quarantine(artifact.Artifact{
		Root:    skillDir,
		Name:    "dup-skill",
		Channel: artifact.ChannelGlobal,
		Kind:    artifact.KindSkill,
	}, "sha-v1")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	// Recreate destination to simulate conflict.
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatalf("recreate destination: %v", err)
	}
	if err := mgr.Release(item); err == nil {
		t.Fatal("expected Release to refuse overwriting existing destination")
	}
}

func TestModeInPlaceReleaseSkipsSwappedSymlinkDir(t *testing.T) {
	st := openTestStore(t)
	root := filepath.Join(t.TempDir(), "root")
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatalf("mkdir victim: %v", err)
	}
	victimFile := filepath.Join(victim, "secret.txt")
	if err := os.WriteFile(victimFile, []byte("untouched"), 0o644); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	if err := os.Chmod(victimFile, 0o644); err != nil {
		t.Fatalf("chmod victim: %v", err)
	}
	if err := os.Symlink(victim, filepath.Join(root, "sub")); err != nil {
		t.Fatalf("symlink sub: %v", err)
	}

	mgr := NewManager(filepath.Join(t.TempDir(), "q"), st, nil)
	item := store.QuarantineItem{
		ID:            "swap-symlink",
		Name:          "root",
		Channel:       string(artifact.ChannelProject),
		OriginalPath:  root,
		Mode:          store.ModeInPlace,
		OrigPermsJSON: `{".":493,"sub":493,"sub/secret.txt":0}`,
		Status:        store.StatusReview,
	}
	if err := mgr.Release(item); err != nil {
		t.Fatalf("Release: %v", err)
	}
	assertMode(t, victimFile, 0o644)
}

func TestModeInPlaceReleaseRefusesSymlinkedRoot(t *testing.T) {
	st := openTestStore(t)
	base := t.TempDir()
	victim := filepath.Join(base, "victim")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatalf("mkdir victim: %v", err)
	}
	victimFile := filepath.Join(victim, "secret.txt")
	if err := os.WriteFile(victimFile, []byte("untouched"), 0o644); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	if err := os.Chmod(victimFile, 0o644); err != nil {
		t.Fatalf("chmod victim: %v", err)
	}
	linkRoot := filepath.Join(base, "swapped-root")
	if err := os.Symlink(victim, linkRoot); err != nil {
		t.Fatalf("symlink root: %v", err)
	}

	item := store.QuarantineItem{
		ID:            "swap-root-symlink",
		Name:          "swapped-root",
		Channel:       string(artifact.ChannelProject),
		OriginalPath:  linkRoot,
		Mode:          store.ModeInPlace,
		OrigPermsJSON: `{".":493,"secret.txt":0}`,
		Status:        store.StatusReview,
	}
	if err := st.UpsertQuarantine(item); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	mgr := NewManager(filepath.Join(t.TempDir(), "q"), st, nil)
	err := mgr.Release(item)
	if err == nil {
		t.Fatal("expected Release to fail when root path '.' was replaced by a symlink")
	}
	if !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error, got: %v", err)
	}
	assertMode(t, victimFile, 0o644)
	got, gErr := st.GetQuarantine(item.ID)
	if gErr != nil || got.Status != store.StatusReview {
		t.Fatalf("expected item to remain StatusReview, got=%+v err=%v", got, gErr)
	}
}

func TestModeMoveRollbackFailurePreservesPayload(t *testing.T) {
	st := openTestStore(t)
	qDir := filepath.Join(t.TempDir(), "quarantine")
	skillDir := filepath.Join(t.TempDir(), "rollback-skill")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatalf("mkdir skill: %v", err)
	}
	origContent := "# precious skill\n"
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(origContent), 0o644); err != nil {
		t.Fatalf("write SKILL.md: %v", err)
	}

	// Close the store so UpsertQuarantine fails after movePath + writeMeta succeed.
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	cleanSkillDir := filepath.Clean(skillDir)
	origSuppressCount := 0
	mgr := NewManager(qDir, st, func(p string) {
		if p != cleanSkillDir {
			return
		}
		origSuppressCount++
		// Second suppress for origPath occurs inside rollback, after UpsertQuarantine failed.
		// Recreate a non-empty directory at origPath so the rollback move cannot succeed.
		if origSuppressCount == 2 {
			_ = os.MkdirAll(skillDir, 0o755)
			_ = os.WriteFile(filepath.Join(skillDir, "concurrent.txt"), []byte("new"), 0o644)
		}
	})

	_, err := mgr.Quarantine(artifact.Artifact{
		Root:    skillDir,
		Name:    "rollback-skill",
		Channel: artifact.ChannelGlobal,
		Kind:    artifact.KindSkill,
	}, "sha-rb")
	if err == nil {
		t.Fatal("expected Quarantine error when UpsertQuarantine and rollback both fail")
	}
	if !strings.Contains(err.Error(), "database is closed") {
		t.Fatalf("expected original store error in returned error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "payload preserved at") {
		t.Fatalf("expected rollback preservation notice in returned error, got: %v", err)
	}

	entries, readErr := os.ReadDir(qDir)
	if readErr != nil {
		t.Fatalf("readdir quarantine dir: %v", readErr)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 preserved quarantine item dir, got %d (%v)", len(entries), entries)
	}
	payloadPath := filepath.Join(qDir, entries[0].Name(), "payload")
	if !strings.Contains(err.Error(), payloadPath) {
		t.Fatalf("expected error to mention payload path %s, got: %v", payloadPath, err)
	}
	gotBytes, readErr := os.ReadFile(filepath.Join(payloadPath, "SKILL.md"))
	if readErr != nil {
		t.Fatalf("expected payload SKILL.md preserved after failed rollback: %v", readErr)
	}
	if string(gotBytes) != origContent {
		t.Fatalf("payload SKILL.md content mismatch: want %q, got %q", origContent, string(gotBytes))
	}
	if _, statErr := os.Stat(filepath.Join(skillDir, "concurrent.txt")); statErr != nil {
		t.Fatalf("expected concurrently recreated origPath untouched: %v", statErr)
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	if info.Mode().Perm() != want {
		t.Fatalf("mode %s: want %#o, got %#o", path, want, info.Mode().Perm())
	}
}
