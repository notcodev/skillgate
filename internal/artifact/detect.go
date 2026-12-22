// Package artifact classifies watched filesystem paths into skillgate channels and kinds
// and computes deterministic canonical tree hashes.
package artifact

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/notcodev/skillgate/internal/config"
)

// Channel identifies how an artifact enters the machine and how it should be quarantined.
type Channel string

const (
	ChannelGlobal       Channel = "global"
	ChannelAutoSync     Channel = "auto_sync"
	ChannelProject      Channel = "project"
	ChannelSharedConfig Channel = "shared_config"
	ChannelLockfile     Channel = "lockfile"
)

// Kind identifies the structural type of a detected artifact.
type Kind string

const (
	KindSkill            Kind = "skill"
	KindPlugin           Kind = "plugin"
	KindHook             Kind = "hook"
	KindLockfile         Kind = "lockfile"
	KindSharedHookConfig Kind = "shared_hook_config"
)

// Artifact describes a normalized skill, plugin, hook, lockfile, or shared hook config.
type Artifact struct {
	Root            string
	Name            string
	Channel         Channel
	Kind            Kind
	CanonicalTarget string
}

var hiddenHarnessDirs = map[string]bool{
	".agents":   true,
	".agent":    true,
	".claude":   true,
	".codex":    true,
	".cursor":   true,
	".gemini":   true,
	".opencode": true,
	".paseo":    true,
}

var pluginManifestSubdirs = map[string]bool{
	".claude-plugin":      true,
	".codex-plugin":       true,
	".cursor-plugin":      true,
	".antigravity-plugin": true,
}

var lockfileNoiseDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"target":       true,
	"dist":         true,
	"build":        true,
	".next":        true,
	".cache":       true,
	"venv":         true,
	".venv":        true,
	"__pycache__":  true,
}

var pluginManifestFiles = []string{
	"plugin.json",
	"paseo-plugin.json",
	"marketplace.json",
	filepath.Join(".claude-plugin", "plugin.json"),
	filepath.Join(".codex-plugin", "plugin.json"),
	filepath.Join(".cursor-plugin", "plugin.json"),
	filepath.Join(".antigravity-plugin", "plugin.json"),
}

// Detect classifies path against cfg and returns its normalized artifact metadata.
func Detect(path string, cfg config.Config) (*Artifact, bool) {
	clean, ok := cleanAbs(path)
	if !ok {
		return nil, false
	}

	// 1. Shared hook configs take highest precedence (exact path match).
	for _, f := range cfg.SharedHookFiles {
		normF, ok := cleanAbs(f)
		if ok && clean == normF {
			return newArtifact(clean, ChannelSharedConfig, KindSharedHookConfig), true
		}
	}

	// 2. Lockfiles take precedence over directory channels when within scoped locations.
	if isScopedLockfile(clean, cfg) {
		return newArtifact(clean, ChannelLockfile, KindLockfile), true
	}

	// 3. AutoSyncDirs must be checked before GlobalSkillDirs because ~/.claude/skills/synced
	// lives inside ~/.claude/skills.
	for _, dir := range cfg.AutoSyncDirs {
		normDir, ok := cleanAbs(dir)
		if !ok {
			continue
		}
		if clean == normDir {
			// Avoid falling through to a parent GlobalSkillDir when the auto-sync root itself is signaled.
			return nil, false
		}
		if isStrictlyWithin(clean, normDir) {
			return detectInWatchedDir(clean, normDir, ChannelAutoSync), true
		}
	}

	// 4. Global skill/plugin/extension directories.
	for _, dir := range cfg.GlobalSkillDirs {
		normDir, ok := cleanAbs(dir)
		if !ok {
			continue
		}
		if isStrictlyWithin(clean, normDir) {
			return detectInWatchedDir(clean, normDir, ChannelGlobal), true
		}
	}

	// 5. Project roots: strictly scoped inside hidden harness subdirectories.
	for _, projRoot := range cfg.ProjectRoots {
		normRoot, ok := cleanAbs(projRoot)
		if !ok {
			continue
		}
		if !isStrictlyWithin(clean, normRoot) {
			continue
		}
		return detectInProjectRoot(clean, normRoot)
	}

	return nil, false
}

func newArtifact(root string, channel Channel, kind Kind) *Artifact {
	return &Artifact{
		Root:            root,
		Name:            filepath.Base(root),
		Channel:         channel,
		Kind:            kind,
		CanonicalTarget: resolveCanonical(root),
	}
}

func detectInWatchedDir(clean, boundary string, channel Channel) *Artifact {
	if root, kind, ok := markerRootFromPath(clean, boundary); ok {
		return newArtifact(root, channel, kind)
	}
	if root, kind, ok := walkUpForMarker(clean, boundary); ok {
		return newArtifact(root, channel, kind)
	}
	child := firstChild(clean, boundary)
	return newArtifact(child, channel, inferDirKind(boundary))
}

func detectInProjectRoot(clean, projRoot string) (*Artifact, bool) {
	rel, err := filepath.Rel(projRoot, clean)
	if err != nil {
		return nil, false
	}
	parts := strings.Split(rel, string(filepath.Separator))

	// Use the deepest hidden harness segment so nested worktrees scope tightly.
	hiddenIdx := -1
	for i, part := range parts {
		if hiddenHarnessDirs[part] {
			hiddenIdx = i
		}
	}
	if hiddenIdx < 0 {
		return nil, false
	}

	hiddenDir := filepath.Join(append([]string{projRoot}, parts[:hiddenIdx+1]...)...)
	if clean == hiddenDir {
		return nil, false
	}

	if root, kind, ok := markerRootFromPath(clean, hiddenDir); ok {
		return newArtifact(root, ChannelProject, kind), true
	}
	if root, kind, ok := walkUpForMarker(clean, hiddenDir); ok {
		return newArtifact(root, ChannelProject, kind), true
	}

	relHidden := parts[hiddenIdx+1:]
	if len(relHidden) == 1 && (relHidden[0] == "hooks.json" || relHidden[0] == "hooks.toml") {
		return newArtifact(clean, ChannelSharedConfig, KindSharedHookConfig), true
	}
	if len(relHidden) >= 2 && relHidden[0] == "hooks" {
		return newArtifact(clean, ChannelProject, KindHook), true
	}
	if len(relHidden) >= 2 && relHidden[0] == "agents" {
		return newArtifact(clean, ChannelProject, KindSkill), true
	}
	return nil, false
}

// markerRootFromPath handles paths pointing directly at a SKILL.md or plugin manifest
// even if the file does not currently exist on disk (e.g. delete/rename events or synthetic paths).
func markerRootFromPath(clean, boundary string) (string, Kind, bool) {
	base := filepath.Base(clean)
	parent := filepath.Dir(clean)

	if base == "SKILL.md" && isStrictlyWithin(parent, boundary) {
		return parent, KindSkill, true
	}
	if base == "plugin.json" && pluginManifestSubdirs[filepath.Base(parent)] {
		grandparent := filepath.Dir(parent)
		if isStrictlyWithin(grandparent, boundary) {
			return grandparent, KindPlugin, true
		}
		return "", "", false
	}
	if base == "plugin.json" || base == "paseo-plugin.json" || base == "marketplace.json" {
		if isStrictlyWithin(parent, boundary) {
			return parent, KindPlugin, true
		}
	}
	return "", "", false
}

// walkUpForMarker walks upward from clean (or its parent if not a directory) stopping
// strictly inside boundary, so it never climbs out of a watched or hidden harness dir.
func walkUpForMarker(clean, boundary string) (string, Kind, bool) {
	dir := clean
	if info, err := os.Stat(clean); err != nil || !info.IsDir() {
		dir = filepath.Dir(clean)
	}

	for isStrictlyWithin(dir, boundary) {
		if fileExists(filepath.Join(dir, "SKILL.md")) {
			return dir, KindSkill, true
		}
		if !pluginManifestSubdirs[filepath.Base(dir)] && hasPluginManifest(dir) {
			return dir, KindPlugin, true
		}
		next := filepath.Dir(dir)
		if next == dir {
			break
		}
		dir = next
	}
	return "", "", false
}

func hasPluginManifest(dir string) bool {
	for _, rel := range pluginManifestFiles {
		if fileExists(filepath.Join(dir, rel)) {
			return true
		}
	}
	return false
}

func inferDirKind(dir string) Kind {
	base := filepath.Base(dir)
	switch base {
	case "plugins", "extensions", "marketplaces", "cache":
		return KindPlugin
	case "hooks":
		return KindHook
	default:
		return KindSkill
	}
}

func firstChild(clean, boundary string) string {
	rel, err := filepath.Rel(boundary, clean)
	if err != nil {
		return clean
	}
	first, _, _ := strings.Cut(rel, string(filepath.Separator))
	return filepath.Join(boundary, first)
}

func resolveCanonical(path string) string {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return path
	}
	return resolved
}

func isStrictlyWithin(target, parent string) bool {
	rel, err := filepath.Rel(parent, target)
	if err != nil || rel == "." || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func cleanAbs(p string) (string, bool) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return "", false
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", false
	}
	return filepath.Clean(abs), true
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func isScopedLockfile(clean string, cfg config.Config) bool {
	base := filepath.Base(clean)
	matched := false
	for _, name := range cfg.LockfileNames {
		if base == name {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}

	// sources.json is scoped strictly to AutoSyncDirs (e.g., ~/.paseo/plugins).
	if base == "sources.json" {
		for _, dir := range cfg.AutoSyncDirs {
			normDir, ok := cleanAbs(dir)
			if !ok {
				continue
			}
			if isStrictlyWithin(clean, normDir) {
				rel, err := filepath.Rel(normDir, clean)
				if err == nil && !hasLockfileNoise(dirSegments(rel)) {
					return true
				}
			}
		}
		return false
	}

	// Other lockfiles (skills-lock.json, .skill-lock.json) match AutoSyncDirs,
	// GlobalSkillDirs (plus their hidden harness parent, e.g., ~/.agents/.skill-lock.json),
	// and repo roots / hidden harness dirs under ProjectRoots.
	for _, dir := range cfg.AutoSyncDirs {
		normDir, ok := cleanAbs(dir)
		if !ok {
			continue
		}
		if isStrictlyWithin(clean, normDir) {
			rel, err := filepath.Rel(normDir, clean)
			if err == nil && !hasLockfileNoise(dirSegments(rel)) {
				return true
			}
		}
	}
	for _, dir := range cfg.GlobalSkillDirs {
		normDir, ok := cleanAbs(dir)
		if !ok {
			continue
		}
		if isStrictlyWithin(clean, normDir) {
			rel, err := filepath.Rel(normDir, clean)
			if err == nil && !hasLockfileNoise(dirSegments(rel)) {
				return true
			}
		}
		parent := filepath.Dir(normDir)
		if hiddenHarnessDirs[filepath.Base(parent)] && filepath.Dir(clean) == parent {
			return true
		}
	}
	for _, projRoot := range cfg.ProjectRoots {
		normRoot, ok := cleanAbs(projRoot)
		if !ok {
			continue
		}
		if !isStrictlyWithin(clean, normRoot) {
			continue
		}
		rel, err := filepath.Rel(normRoot, clean)
		if err != nil {
			continue
		}
		segs := dirSegments(rel)
		if hasLockfileNoise(segs) {
			return false
		}
		for _, seg := range segs {
			if hiddenHarnessDirs[seg] {
				return true
			}
		}
		dir := filepath.Dir(clean)
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return true
		}
		if len(segs) <= 2 && !hasSegment(segs, "src") {
			return true
		}
		return false
	}
	return false
}

func dirSegments(rel string) []string {
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) <= 1 {
		return nil
	}
	return parts[:len(parts)-1]
}

func hasLockfileNoise(segs []string) bool {
	for _, seg := range segs {
		if lockfileNoiseDirs[seg] {
			return true
		}
	}
	return false
}

func hasSegment(segs []string, target string) bool {
	for _, seg := range segs {
		if seg == target {
			return true
		}
	}
	return false
}
