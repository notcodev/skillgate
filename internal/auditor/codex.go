package auditor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const defaultCodexBin = "codex"

type codexRunner struct {
	binPath string
	execCmd func(cmd *exec.Cmd) (stdout, stderr []byte, err error)
}

// NewCodexRunner returns an isolated read-only Runner backed by the local codex CLI.
func NewCodexRunner(binPath string) Runner {
	if binPath == "" {
		binPath = defaultCodexBin
	}
	return &codexRunner{
		binPath: binPath,
		execCmd: defaultExecCmd,
	}
}

func codexArgs(schemaPath string) []string {
	return []string{
		"exec",
		"-s", "read-only",
		"--ephemeral",
		"--skip-git-repo-check",
		"--output-schema", schemaPath,
		"--json",
	}
}

func (r *codexRunner) Audit(ctx context.Context, prompt, schemaJSON string) (string, error) {
	tmpDir, err := os.MkdirTemp("", "skillgate-codex-*")
	if err != nil {
		return "", fmt.Errorf("create temp dir for codex: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	schemaFile, err := os.CreateTemp("", "skillgate-schema-*.json")
	if err != nil {
		return "", fmt.Errorf("create temp schema file for codex: %w", err)
	}
	schemaPath := schemaFile.Name()
	defer os.Remove(schemaPath)

	if err := schemaFile.Chmod(0o600); err != nil {
		_ = schemaFile.Close()
		return "", fmt.Errorf("chmod temp schema file: %w", err)
	}
	if _, err := schemaFile.WriteString(schemaJSON); err != nil {
		_ = schemaFile.Close()
		return "", fmt.Errorf("write temp schema file: %w", err)
	}
	if err := schemaFile.Close(); err != nil {
		return "", fmt.Errorf("close temp schema file: %w", err)
	}

	cmd := exec.CommandContext(ctx, r.binPath, codexArgs(schemaPath)...)
	cmd.Dir = tmpDir
	cmd.Env = minimalEnv(tmpDir, "OPENAI_API_KEY", "CODEX_HOME")
	cmd.Stdin = strings.NewReader(prompt)

	execFn := r.execCmd
	if execFn == nil {
		execFn = defaultExecCmd
	}
	stdout, stderr, err := execFn(cmd)
	if err != nil {
		return "", formatExecError(r.binPath, err, stderr)
	}
	return string(stdout), nil
}
