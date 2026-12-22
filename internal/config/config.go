// Package config manages skillgate configuration defaults, TOML persistence, and dev-allowlist matching.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

// Config holds all runtime settings, watched paths, and policy allowlists for skillgate.
type Config struct {
	StateDir                string            `toml:"state_dir"`
	GlobalSkillDirs         []string          `toml:"global_skill_dirs"`
	AutoSyncDirs            []string          `toml:"auto_sync_dirs"`
	ProjectRoots            []string          `toml:"project_roots"`
	SharedHookFiles         []string          `toml:"shared_hook_files"`
	HarnessHookPaths        map[string]string `toml:"harness_hook_paths"`
	LockfileNames           []string          `toml:"lockfile_names"`
	AllowlistedSymlinkRoots []string          `toml:"allowlisted_symlink_roots"`
	AllowlistedDomains      []string          `toml:"allowlisted_domains"`
	DevAllowedProjects      []string          `toml:"dev_allowed_projects"`
	AuditorBackend             string            `toml:"auditor_backend"`
	AuditorModel               string            `toml:"auditor_model"`
	AuditorFallback            string            `toml:"auditor_fallback"`
	AuditorEndpoint            string            `toml:"auditor_endpoint"`
	AuditorTimeoutSec          int               `toml:"auditor_timeout_sec"`
	NotifyAutoRelease          bool              `toml:"notify_auto_release"`
	StrictMode                 bool              `toml:"strict_mode"`
	DisableForceApproveBlocked bool              `toml:"disable_force_approve_blocked"`
	AutoSyncMode               string            `toml:"auto_sync_mode"`
	RetentionDays              int               `toml:"retention_days"`
}

// DefaultConfig returns the default skillgate configuration anchored to homeDir.
func DefaultConfig(homeDir string) Config {
	home := filepath.Clean(homeDir)
	claudeSettings := filepath.Join(home, ".claude", "settings.json")
	geminiSettings := filepath.Join(home, ".gemini", "settings.json")
	agyHooks := filepath.Join(home, ".gemini", "config", "hooks.json")
	codexHooks := filepath.Join(home, ".codex", "hooks.json")
	cursorHooks := filepath.Join(home, ".cursor", "hooks.json")

	return Config{
		StateDir: filepath.Join(home, ".skillgate"),
		GlobalSkillDirs: []string{
			filepath.Join(home, ".agents", "skills"),
			filepath.Join(home, ".claude", "skills"),
			filepath.Join(home, ".gemini", "config", "skills"),
			filepath.Join(home, ".gemini", "config", "plugins"),
			filepath.Join(home, ".pi", "agent", "extensions"),
			filepath.Join(home, ".config", "amp", "plugins"),
			filepath.Join(home, ".config", "opencode", "plugins"),
		},
		AutoSyncDirs: []string{
			filepath.Join(home, ".claude", "skills", "synced"),
			filepath.Join(home, ".claude", "plugins", "synced"),
			filepath.Join(home, ".claude", "plugins", "marketplaces"),
			filepath.Join(home, ".codex", "skills"),
			filepath.Join(home, ".codex", "plugins", "cache"),
			filepath.Join(home, ".cursor", "skills-cursor"),
			filepath.Join(home, ".cursor", "plugins"),
			filepath.Join(home, ".paseo", "plugins"),
		},
		ProjectRoots: []string{
			filepath.Join(home, "Projects"),
			filepath.Join(home, "Developer"),
			filepath.Join(home, "Code"),
			filepath.Join(home, "Programming"),
			filepath.Join(home, "Sites"),
			filepath.Join(home, ".superset", "worktrees"),
		},
		SharedHookFiles: []string{
			claudeSettings,
			geminiSettings,
			agyHooks,
			codexHooks,
			cursorHooks,
			filepath.Join(home, ".mastracode", "hooks.json"),
			filepath.Join(home, ".vibe", "hooks.toml"),
		},
		HarnessHookPaths: map[string]string{
			"agy":    agyHooks,
			"claude": claudeSettings,
			"codex":  codexHooks,
			"cursor": cursorHooks,
			"gemini": geminiSettings,
		},
		LockfileNames: []string{
			".skill-lock.json",
			"skills-lock.json",
			"sources.json",
		},
		AllowlistedSymlinkRoots: []string{
			filepath.Join(home, ".agents", "skills"),
		},
		AllowlistedDomains: []string{
			"github.com",
			"api.github.com",
			"raw.githubusercontent.com",
			"api.anthropic.com",
			"api.openai.com",
			"chatgpt.com",
			"plugins.paseo.sh",
			"registry.npmjs.org",
			"opencode.ai",
			"code.claude.com",
			"localhost",
			"127.0.0.1",
		},
		DevAllowedProjects:         []string{},
		AuditorBackend:             "claude",
		AuditorModel:               "sonnet",
		AuditorFallback:            "codex",
		AuditorEndpoint:            "",
		AuditorTimeoutSec:          45,
		NotifyAutoRelease:          false,
		StrictMode:                 false,
		DisableForceApproveBlocked: false,
		AutoSyncMode:               "chmod",
		RetentionDays:              90,
	}
}

// Load reads and decodes a TOML configuration file from path.
func Load(path string) (Config, error) {
	var cfg Config
	if _, err := toml.DecodeFile(path, &cfg); err != nil {
		return Config{}, fmt.Errorf("load config %s: %w", path, err)
	}
	if cfg.HarnessHookPaths == nil {
		cfg.HarnessHookPaths = map[string]string{}
	}
	if strings.TrimSpace(cfg.AutoSyncMode) == "" {
		cfg.AutoSyncMode = "chmod"
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = 90
	}
	return cfg, nil
}

// Save atomically writes cfg as TOML to path, creating parent directories if needed.
func Save(path string, cfg Config) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir %s: %w", dir, err)
	}

	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(cfg); err != nil {
		return fmt.Errorf("encode config: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".config-*.toml.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		cleanup()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename config to %s: %w", path, err)
	}
	return nil
}

// IsDevAllowed reports whether path is equal to or inside any dev-allowed project directory.
func (c *Config) IsDevAllowed(path string) bool {
	normPath, err := normalizePath(path)
	if err != nil {
		return false
	}
	for _, proj := range c.DevAllowedProjects {
		normProj, err := normalizePath(proj)
		if err != nil {
			continue
		}
		if normPath == normProj {
			return true
		}
		prefix := normProj
		if !strings.HasSuffix(prefix, string(filepath.Separator)) {
			prefix += string(filepath.Separator)
		}
		if strings.HasPrefix(normPath, prefix) {
			return true
		}
	}
	return false
}

// AddDevAllowed registers projectPath in DevAllowedProjects if not already present.
func (c *Config) AddDevAllowed(projectPath string) error {
	norm, err := normalizePath(projectPath)
	if err != nil {
		return err
	}
	for _, existing := range c.DevAllowedProjects {
		normExisting, err := normalizePath(existing)
		if err == nil && normExisting == norm {
			return nil
		}
	}
	c.DevAllowedProjects = append(c.DevAllowedProjects, norm)
	return nil
}

// RemoveDevAllowed removes projectPath from DevAllowedProjects.
func (c *Config) RemoveDevAllowed(projectPath string) error {
	norm, err := normalizePath(projectPath)
	if err != nil {
		return err
	}
	filtered := make([]string, 0, len(c.DevAllowedProjects))
	for _, existing := range c.DevAllowedProjects {
		normExisting, err := normalizePath(existing)
		if err == nil && normExisting == norm {
			continue
		}
		filtered = append(filtered, existing)
	}
	c.DevAllowedProjects = filtered
	return nil
}

func normalizePath(p string) (string, error) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return "", errors.New("path cannot be empty")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("normalize path %q: %w", p, err)
	}
	return filepath.Clean(abs), nil
}
