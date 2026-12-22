package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/notcodev/skillgate/internal/config"
)

const (
	backupSuffix = ".skillgate.bak"
	agyHookName  = "skillgate"
)

// HarnessHookStatus reports whether skillgate hooks are installed for a harness config file.
type HarnessHookStatus struct {
	Harness      string   `json:"harness"`
	Path         string   `json:"path"`
	Exists       bool     `json:"exists"`
	Installed    bool     `json:"installed"`
	CommandPaths []string `json:"command_paths,omitempty"`
	Error        string   `json:"error,omitempty"`
}

type hookEventSpec struct {
	eventKey    string
	matcher     string
	timeout     int
	flat        bool // Cursor and Antigravity SessionStart use flat handler objects instead of nested {hooks: [...]}
	includeType bool // Include "type": "command" on flat entries (Antigravity SessionStart)
}

func hooksContainerKey(harness string) string {
	if harness == "agy" {
		return agyHookName
	}
	return "hooks"
}

type parsedConfig struct {
	harness  string
	path     string
	exists   bool
	mode     os.FileMode
	origData []byte
	root     map[string]any
}

// InstallAll non-destructively installs skillgate hooks into all configured harness config files.
// All existing configs are validated before any file is modified; malformed JSON aborts without touching disk.
func InstallAll(cfg config.Config, binPath string) ([]string, error) {
	if strings.TrimSpace(binPath) == "" {
		return nil, errors.New("skillgate binary path cannot be empty")
	}

	harnesses := sortedHarnesses(cfg.HarnessHookPaths)
	parsed := make([]parsedConfig, 0, len(harnesses))
	for _, h := range harnesses {
		pc, err := loadAndValidateConfig(h, cfg.HarnessHookPaths[h])
		if err != nil {
			return nil, err
		}
		parsed = append(parsed, pc)
	}

	var modified []string
	for _, pc := range parsed {
		hadAnySkillgate := hasAnySkillgate(pc.harness, pc.root)
		changed, err := mergeHarnessHooks(pc.harness, pc.root, binPath)
		if err != nil {
			return modified, fmt.Errorf("merge %s hooks (%s): %w", pc.harness, pc.path, err)
		}
		if !changed {
			continue
		}

		out, err := encodeJSON(pc.root)
		if err != nil {
			return modified, fmt.Errorf("encode %s config (%s): %w", pc.harness, pc.path, err)
		}

		// Preserve the pre-skillgate backup on initial install without clobbering it on upgrades or partial repairs.
		bakPath := pc.path + backupSuffix
		if pc.exists && !hadAnySkillgate {
			if _, statErr := os.Lstat(bakPath); errors.Is(statErr, os.ErrNotExist) {
				if err := writeFileAtomic(bakPath, pc.origData, pc.mode); err != nil {
					return modified, fmt.Errorf("write backup for %s: %w", pc.path, err)
				}
			}
		}
		if err := writeFileAtomic(pc.path, out, pc.mode); err != nil {
			return modified, fmt.Errorf("write %s config (%s): %w", pc.harness, pc.path, err)
		}
		modified = append(modified, pc.path)
	}
	return modified, nil
}

// UninstallAll removes only skillgate hook entries from configured harness config files,
// preserving all other top-level keys and third-party hooks.
func UninstallAll(cfg config.Config) ([]string, error) {
	harnesses := sortedHarnesses(cfg.HarnessHookPaths)
	var parsed []parsedConfig
	for _, h := range harnesses {
		path := cfg.HarnessHookPaths[h]
		pc, err := loadAndValidateConfig(h, path)
		if err != nil {
			return nil, err
		}
		if !pc.exists {
			continue
		}
		parsed = append(parsed, pc)
	}

	var modified []string
	for _, pc := range parsed {
		changed, err := removeHarnessHooks(pc.harness, pc.root)
		if err != nil {
			return modified, fmt.Errorf("uninstall %s hooks (%s): %w", pc.harness, pc.path, err)
		}
		if !changed {
			continue
		}

		out, err := encodeJSON(pc.root)
		if err != nil {
			return modified, fmt.Errorf("encode %s config (%s): %w", pc.harness, pc.path, err)
		}
		if err := writeFileAtomic(pc.path, out, pc.mode); err != nil {
			return modified, fmt.Errorf("write %s config (%s): %w", pc.harness, pc.path, err)
		}
		modified = append(modified, pc.path)
	}
	return modified, nil
}

// StatusAll inspects all configured harness hook files and reports installation status.
func StatusAll(cfg config.Config) ([]HarnessHookStatus, error) {
	harnesses := sortedHarnesses(cfg.HarnessHookPaths)
	statuses := make([]HarnessHookStatus, 0, len(harnesses))
	for _, h := range harnesses {
		path := cfg.HarnessHookPaths[h]
		st := HarnessHookStatus{Harness: h, Path: path}
		pc, err := loadAndValidateConfig(h, path)
		if err != nil {
			if info, statErr := os.Stat(path); statErr == nil && !info.IsDir() {
				st.Exists = true
			}
			st.Error = err.Error()
			statuses = append(statuses, st)
			continue
		}
		st.Exists = pc.exists
		if pc.exists {
			st.Installed = isHarnessInstalled(h, pc.root)
			st.CommandPaths = extractSkillgateBinPaths(h, pc.root)
		}
		statuses = append(statuses, st)
	}
	return statuses, nil
}

func harnessSpecs(harness string) ([]hookEventSpec, error) {
	switch harness {
	case "agy":
		return []hookEventSpec{
			{eventKey: "PreToolUse", matcher: "run_command|read_file|view_file|write_file|write_to_file|edit_file|replace_file_content|multi_replace_file_content", timeout: 15},
			{eventKey: "SessionStart", timeout: 5, flat: true, includeType: true},
		}, nil
	case "claude":
		return []hookEventSpec{
			{eventKey: "PreToolUse", matcher: "Bash|Read|Edit|Write|MultiEdit", timeout: 15},
			{eventKey: "SessionStart", timeout: 5},
		}, nil
	case "codex":
		return []hookEventSpec{
			{eventKey: "PreToolUse", matcher: "Bash|Read|Edit|Write|apply_patch", timeout: 15},
			{eventKey: "SessionStart", timeout: 5},
		}, nil
	case "cursor":
		return []hookEventSpec{
			{eventKey: "beforeShellExecution", flat: true},
			{eventKey: "sessionStart", flat: true},
		}, nil
	case "gemini":
		return []hookEventSpec{
			{eventKey: "SessionStart"},
			{eventKey: "BeforeAgent"},
		}, nil
	default:
		return nil, fmt.Errorf("unsupported harness %q", harness)
	}
}

func hookCommand(binPath, harness string) string {
	return shellQuote(binPath) + " hook " + harness
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func isSkillgateCommand(cmd, harness string) bool {
	words := splitShellWords(cmd)
	if len(words) < 3 {
		return false
	}
	if filepath.Base(words[0]) != "skillgate" || words[1] != "hook" {
		return false
	}
	return harness == "" || words[2] == harness
}

func loadAndValidateConfig(harness, path string) (parsedConfig, error) {
	specs, err := harnessSpecs(harness)
	if err != nil {
		return parsedConfig{}, err
	}
	if strings.TrimSpace(path) == "" {
		return parsedConfig{}, fmt.Errorf("empty hook config path for harness %q", harness)
	}

	pc := parsedConfig{
		harness: harness,
		path:    path,
		mode:    0o600,
		root:    make(map[string]any),
	}

	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return pc, nil
		}
		return parsedConfig{}, fmt.Errorf("stat %s config %s: %w", harness, path, err)
	}
	if info.IsDir() {
		return parsedConfig{}, fmt.Errorf("%s config path %s is a directory", harness, path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return parsedConfig{}, fmt.Errorf("read %s config %s: %w", harness, path, err)
	}
	pc.exists = true
	pc.mode = info.Mode().Perm()
	pc.origData = data

	root, err := decodeStrictObject(data)
	if err != nil {
		return parsedConfig{}, fmt.Errorf("invalid JSON in %s config %s: %w", harness, path, err)
	}
	pc.root = root

	containerKey := hooksContainerKey(harness)
	if rawHooks, ok := root[containerKey]; ok && rawHooks != nil {
		hooksObj, ok := rawHooks.(map[string]any)
		if !ok {
			return parsedConfig{}, fmt.Errorf("invalid %s field in %s config %s: expected JSON object", containerKey, harness, path)
		}
		for _, spec := range specs {
			if rawArr, exists := hooksObj[spec.eventKey]; exists && rawArr != nil {
				if _, ok := rawArr.([]any); !ok {
					return parsedConfig{}, fmt.Errorf("invalid %s.%s in %s config %s: expected JSON array", containerKey, spec.eventKey, harness, path)
				}
			}
		}
	}

	return pc, nil
}

func decodeStrictObject(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("unexpected trailing JSON value")
		}
		return nil, fmt.Errorf("trailing content: %w", err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("top-level JSON value must be an object")
	}
	return obj, nil
}

func mergeHarnessHooks(harness string, root map[string]any, binPath string) (bool, error) {
	specs, err := harnessSpecs(harness)
	if err != nil {
		return false, err
	}

	changed := false
	if harness == "cursor" {
		if _, hasVer := root["version"]; !hasVer {
			root["version"] = json.Number("1")
			changed = true
		}
	}

	containerKey := hooksContainerKey(harness)
	hooksObj := make(map[string]any)
	if rawHooks, ok := root[containerKey]; ok && rawHooks != nil {
		var okType bool
		hooksObj, okType = rawHooks.(map[string]any)
		if !okType {
			return false, fmt.Errorf("%s field is not an object", containerKey)
		}
	} else {
		root[containerKey] = hooksObj
		changed = true
	}
	if harness == "agy" {
		if en, ok := hooksObj["enabled"].(bool); ok && !en {
			hooksObj["enabled"] = true
			changed = true
		}
	}

	cmd := hookCommand(binPath, harness)
	for _, spec := range specs {
		var arr []any
		if rawArr, ok := hooksObj[spec.eventKey]; ok && rawArr != nil {
			var okType bool
			arr, okType = rawArr.([]any)
			if !okType {
				return false, fmt.Errorf("hooks.%s is not an array", spec.eventKey)
			}
		}

		desired := buildHookEntry(spec, cmd)
		updated, eventChanged := upsertHookEntry(arr, spec, harness, desired)
		if eventChanged {
			hooksObj[spec.eventKey] = updated
			changed = true
		}
	}
	return changed, nil
}

func buildHookEntry(spec hookEventSpec, cmd string) map[string]any {
	if spec.flat {
		entry := map[string]any{
			"command": cmd,
		}
		if spec.includeType {
			entry["type"] = "command"
		}
		if spec.timeout > 0 {
			entry["timeout"] = json.Number(fmt.Sprintf("%d", spec.timeout))
		}
		return entry
	}
	inner := map[string]any{
		"type":    "command",
		"command": cmd,
	}
	if spec.timeout > 0 {
		inner["timeout"] = json.Number(fmt.Sprintf("%d", spec.timeout))
	}
	entry := map[string]any{
		"hooks": []any{inner},
	}
	if spec.matcher != "" {
		entry["matcher"] = spec.matcher
	}
	return entry
}

func upsertHookEntry(arr []any, spec hookEventSpec, harness string, desired map[string]any) ([]any, bool) {
	desiredJSON, _ := json.Marshal(desired)
	foundExact := false
	changed := false
	out := make([]any, 0, len(arr)+1)

	for _, item := range arr {
		if entryMatchesHarness(item, spec, harness) {
			if !foundExact {
				curJSON, _ := json.Marshal(item)
				if bytes.Equal(curJSON, desiredJSON) {
					foundExact = true
					out = append(out, item)
					continue
				}
			}
			// Drop duplicate or stale skillgate entries while keeping third-party hooks untouched.
			if filtered, kept := stripSkillgateFromEntry(item, spec, harness); kept {
				out = append(out, filtered)
			}
			changed = true
			continue
		}
		out = append(out, item)
	}

	if !foundExact {
		out = append(out, desired)
		changed = true
	}
	return out, changed
}

func removeHarnessHooks(harness string, root map[string]any) (bool, error) {
	specs, err := harnessSpecs(harness)
	if err != nil {
		return false, err
	}
	containerKey := hooksContainerKey(harness)
	rawHooks, ok := root[containerKey]
	if !ok || rawHooks == nil {
		return false, nil
	}
	hooksObj, ok := rawHooks.(map[string]any)
	if !ok {
		return false, fmt.Errorf("%s field is not an object", containerKey)
	}

	changed := false
	for _, spec := range specs {
		rawArr, exists := hooksObj[spec.eventKey]
		if !exists || rawArr == nil {
			continue
		}
		arr, ok := rawArr.([]any)
		if !ok {
			return false, fmt.Errorf("%s.%s is not an array", containerKey, spec.eventKey)
		}

		out := make([]any, 0, len(arr))
		eventChanged := false
		for _, item := range arr {
			if entryMatchesHarness(item, spec, harness) {
				eventChanged = true
				if filtered, kept := stripSkillgateFromEntry(item, spec, harness); kept {
					out = append(out, filtered)
				}
				continue
			}
			out = append(out, item)
		}
		if eventChanged {
			changed = true
			if len(out) == 0 {
				delete(hooksObj, spec.eventKey)
			} else {
				hooksObj[spec.eventKey] = out
			}
		}
	}
	if harness == "agy" && changed {
		// Remove empty "skillgate" block (or one containing only an "enabled" flag).
		remainingEvents := 0
		for k := range hooksObj {
			if k != "enabled" {
				remainingEvents++
			}
		}
		if remainingEvents == 0 {
			delete(root, containerKey)
		}
	}
	return changed, nil
}

func hasAnySkillgate(harness string, root map[string]any) bool {
	specs, err := harnessSpecs(harness)
	if err != nil {
		return false
	}
	rawHooks, ok := root[hooksContainerKey(harness)]
	if !ok || rawHooks == nil {
		return false
	}
	hooksObj, ok := rawHooks.(map[string]any)
	if !ok {
		return false
	}
	for _, spec := range specs {
		rawArr, exists := hooksObj[spec.eventKey]
		if !exists || rawArr == nil {
			continue
		}
		arr, ok := rawArr.([]any)
		if !ok {
			continue
		}
		for _, item := range arr {
			if entryMatchesHarness(item, spec, harness) {
				return true
			}
		}
	}
	return false
}

func isHarnessInstalled(harness string, root map[string]any) bool {
	specs, err := harnessSpecs(harness)
	if err != nil {
		return false
	}
	rawHooks, ok := root[hooksContainerKey(harness)]
	if !ok || rawHooks == nil {
		return false
	}
	hooksObj, ok := rawHooks.(map[string]any)
	if !ok {
		return false
	}
	if harness == "agy" {
		if en, ok := hooksObj["enabled"].(bool); ok && !en {
			return false
		}
	}
	for _, spec := range specs {
		rawArr, exists := hooksObj[spec.eventKey]
		if !exists || rawArr == nil {
			return false
		}
		arr, ok := rawArr.([]any)
		if !ok {
			return false
		}
		found := false
		for _, item := range arr {
			if entryMatchesHarness(item, spec, harness) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func entryMatchesHarness(item any, spec hookEventSpec, harness string) bool {
	m, ok := item.(map[string]any)
	if !ok {
		return false
	}
	if spec.flat {
		cmd, _ := m["command"].(string)
		return isSkillgateCommand(cmd, harness)
	}
	rawInner, ok := m["hooks"].([]any)
	if !ok {
		return false
	}
	for _, h := range rawInner {
		hm, ok := h.(map[string]any)
		if !ok {
			continue
		}
		cmd, _ := hm["command"].(string)
		if isSkillgateCommand(cmd, harness) {
			return true
		}
	}
	return false
}

func stripSkillgateFromEntry(item any, spec hookEventSpec, harness string) (any, bool) {
	if spec.flat {
		return nil, false
	}
	m, ok := item.(map[string]any)
	if !ok {
		return item, true
	}
	rawInner, ok := m["hooks"].([]any)
	if !ok {
		return item, true
	}
	remaining := make([]any, 0, len(rawInner))
	for _, h := range rawInner {
		hm, ok := h.(map[string]any)
		if ok {
			if cmd, _ := hm["command"].(string); isSkillgateCommand(cmd, harness) {
				continue
			}
		}
		remaining = append(remaining, h)
	}
	if len(remaining) == 0 {
		return nil, false
	}
	cloned := make(map[string]any, len(m))
	for k, v := range m {
		cloned[k] = v
	}
	cloned["hooks"] = remaining
	return cloned, true
}

func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".skillgate-hooks-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename temp file to %s: %w", path, err)
	}
	return nil
}

func sortedHarnesses(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func extractSkillgateBinPaths(harness string, root map[string]any) []string {
	specs, err := harnessSpecs(harness)
	if err != nil {
		return nil
	}
	rawHooks, ok := root[hooksContainerKey(harness)]
	if !ok || rawHooks == nil {
		return nil
	}
	hooksObj, ok := rawHooks.(map[string]any)
	if !ok {
		return nil
	}

	seen := make(map[string]bool)
	var paths []string
	addFromCmd := func(cmd string) {
		if !isSkillgateCommand(cmd, harness) {
			return
		}
		words := splitShellWords(cmd)
		if len(words) > 0 && !seen[words[0]] {
			seen[words[0]] = true
			paths = append(paths, words[0])
		}
	}

	for _, spec := range specs {
		arr, ok := hooksObj[spec.eventKey].([]any)
		if !ok {
			continue
		}
		for _, item := range arr {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if spec.flat {
				if cmd, ok := m["command"].(string); ok {
					addFromCmd(cmd)
				}
				continue
			}
			if rawInner, ok := m["hooks"].([]any); ok {
				for _, h := range rawInner {
					if hm, ok := h.(map[string]any); ok {
						if cmd, ok := hm["command"].(string); ok {
							addFromCmd(cmd)
						}
					}
				}
			}
		}
	}
	slices.Sort(paths)
	return paths
}
