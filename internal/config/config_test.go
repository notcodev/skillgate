package config

import (
	"path/filepath"
	"testing"
)

func TestDefaultConfigAndRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	cfg := DefaultConfig(tmp)

	if cfg.StateDir != filepath.Join(tmp, ".skillgate") {
		t.Fatalf("unexpected StateDir: %s", cfg.StateDir)
	}
	if cfg.AuditorBackend != "claude" || cfg.AuditorModel != "sonnet" || cfg.AuditorFallback != "codex" {
		t.Fatalf("unexpected auditor defaults: %+v", cfg)
	}
	if cfg.AuditorTimeoutSec != 45 {
		t.Fatalf("expected 45s timeout, got %d", cfg.AuditorTimeoutSec)
	}

	expectedHooks := map[string]string{
		"agy":    filepath.Join(tmp, ".gemini", "config", "hooks.json"),
		"claude": filepath.Join(tmp, ".claude", "settings.json"),
		"codex":  filepath.Join(tmp, ".codex", "hooks.json"),
		"cursor": filepath.Join(tmp, ".cursor", "hooks.json"),
		"gemini": filepath.Join(tmp, ".gemini", "settings.json"),
	}
	for k, want := range expectedHooks {
		if got := cfg.HarnessHookPaths[k]; got != want {
			t.Fatalf("HarnessHookPaths[%q] = %q, want %q", k, got, want)
		}
	}

	cfgPath := filepath.Join(tmp, ".skillgate", "config.toml")
	if err := Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(loaded.GlobalSkillDirs) == 0 || len(loaded.AutoSyncDirs) == 0 || len(loaded.ProjectRoots) == 0 {
		t.Fatalf("missing default watched dirs after round-trip: %+v", loaded)
	}
	if len(loaded.SharedHookFiles) == 0 || len(loaded.LockfileNames) == 0 || len(loaded.AllowlistedSymlinkRoots) == 0 || len(loaded.AllowlistedDomains) == 0 {
		t.Fatalf("missing default lists after round-trip: %+v", loaded)
	}
	for k, want := range expectedHooks {
		if got := loaded.HarnessHookPaths[k]; got != want {
			t.Fatalf("loaded HarnessHookPaths[%q] = %q, want %q", k, got, want)
		}
	}
}

func TestDevAllowedProjects(t *testing.T) {
	tmp := t.TempDir()
	cfg := DefaultConfig(tmp)
	proj := filepath.Join(tmp, "Programming", "my-workspace")
	if cfg.IsDevAllowed(filepath.Join(proj, ".agents", "skills", "foo")) {
		t.Fatal("should not be dev-allowed before adding")
	}
	if err := cfg.AddDevAllowed(proj); err != nil {
		t.Fatal(err)
	}
	if !cfg.IsDevAllowed(filepath.Join(proj, ".agents", "skills", "foo")) {
		t.Fatal("expected child path to be dev-allowed")
	}
	if !cfg.IsDevAllowed(proj) {
		t.Fatal("expected project root itself to be dev-allowed")
	}
	if cfg.IsDevAllowed(filepath.Join(tmp, "Programming", "my-workspace-other", ".agents", "skills", "foo")) {
		t.Fatal("sibling prefix path must not be dev-allowed")
	}
	if err := cfg.AddDevAllowed(proj); err != nil {
		t.Fatal(err)
	}
	if len(cfg.DevAllowedProjects) != 1 {
		t.Fatalf("expected deduplicated DevAllowedProjects, got %d", len(cfg.DevAllowedProjects))
	}
	if err := cfg.RemoveDevAllowed(proj); err != nil {
		t.Fatal(err)
	}
	if cfg.IsDevAllowed(filepath.Join(proj, ".agents", "skills", "foo")) {
		t.Fatal("should not be dev-allowed after removal")
	}
}

func TestDevAllowedValidationAndLoadErrors(t *testing.T) {
	cfg := DefaultConfig(t.TempDir())
	if err := cfg.AddDevAllowed(""); err == nil {
		t.Fatal("expected error for empty project path in AddDevAllowed")
	}
	if err := cfg.RemoveDevAllowed(""); err == nil {
		t.Fatal("expected error for empty project path in RemoveDevAllowed")
	}
	if cfg.IsDevAllowed("") {
		t.Fatal("expected false for empty path in IsDevAllowed")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.toml")); err == nil {
		t.Fatal("expected error when loading missing config file")
	}
}
