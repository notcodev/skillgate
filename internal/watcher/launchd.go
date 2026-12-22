package watcher

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// LaunchAgentLabel is the macOS launchd job label for the skillgate daemon.
const LaunchAgentLabel = "dev.notcodev.skillgate"

// runLaunchctl is swapped in unit tests so InstallLaunchAgent never mutates launchd.
var runLaunchctl = defaultRunLaunchctl

// RenderLaunchAgentPlist renders a valid macOS LaunchAgent XML plist that runs
// binPath daemon run on login and keeps it alive while logging to logPath.
func RenderLaunchAgentPlist(binPath, logPath string) string {
	escBin := escapeXMLText(binPath)
	escLog := escapeXMLText(logPath)
	escLabel := escapeXMLText(LaunchAgentLabel)

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>daemon</string>
		<string>run</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, escLabel, escBin, escLog, escLog)
}

// InstallLaunchAgent atomically writes the rendered LaunchAgent plist to plistPath,
// ensures logPath's parent directory exists, and loads the job via launchctl.
func InstallLaunchAgent(plistPath, binPath, logPath string) error {
	if plistPath == "" {
		return errors.New("plist path cannot be empty")
	}
	if binPath == "" {
		return errors.New("binary path cannot be empty")
	}
	if logPath == "" {
		return errors.New("log path cannot be empty")
	}

	plistDir := filepath.Dir(plistPath)
	if err := os.MkdirAll(plistDir, 0o755); err != nil {
		return fmt.Errorf("create launch agent dir %s: %w", plistDir, err)
	}
	logDir := filepath.Dir(logPath)
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		return fmt.Errorf("create log dir %s: %w", logDir, err)
	}

	content := []byte(RenderLaunchAgentPlist(binPath, logPath))
	if err := writeFileAtomic(plistPath, content, 0o644); err != nil {
		return fmt.Errorf("write launch agent plist %s: %w", plistPath, err)
	}

	domain := fmt.Sprintf("gui/%d", os.Getuid())
	serviceTarget := fmt.Sprintf("%s/%s", domain, LaunchAgentLabel)
	// Best-effort bootout so re-installing replaces an already loaded agent.
	_ = runLaunchctl("bootout", serviceTarget)
	if err := runLaunchctl("bootstrap", domain, plistPath); err != nil {
		return fmt.Errorf("bootstrap launch agent %s: %w", serviceTarget, err)
	}
	return nil
}

func defaultRunLaunchctl(args ...string) error {
	cmd := exec.Command("launchctl", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if len(out) > 0 {
			return fmt.Errorf("launchctl %v: %w: %s", args, err, bytes.TrimSpace(out))
		}
		return fmt.Errorf("launchctl %v: %w", args, err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".launchagent-*.plist.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func escapeXMLText(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}
