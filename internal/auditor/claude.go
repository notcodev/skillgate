package auditor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const (
	defaultClaudeBin   = "claude"
	defaultClaudeModel = "sonnet"
)

type claudeRunner struct {
	binPath string
	model   string
	execCmd func(cmd *exec.Cmd) (stdout, stderr []byte, err error)
}

// NewClaudeRunner returns an isolated read-only Runner backed by the local claude CLI.
func NewClaudeRunner(binPath, model string) Runner {
	if binPath == "" {
		binPath = defaultClaudeBin
	}
	if model == "" {
		model = defaultClaudeModel
	}
	return &claudeRunner{
		binPath: binPath,
		model:   model,
		execCmd: defaultExecCmd,
	}
}

func claudeArgs(model, schemaJSON string) []string {
	return []string{
		"-p",
		"--tools", "",
		"--disable-slash-commands",
		"--strict-mcp-config",
		"--setting-sources", "",
		"--no-session-persistence",
		"--output-format", "json",
		"--json-schema", schemaJSON,
		"--model", model,
	}
}

func (r *claudeRunner) Audit(ctx context.Context, prompt, schemaJSON string) (string, error) {
	tmpDir, err := os.MkdirTemp("", "skillgate-claude-*")
	if err != nil {
		return "", fmt.Errorf("create temp dir for claude: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	cmd := exec.CommandContext(ctx, r.binPath, claudeArgs(r.model, schemaJSON)...)
	cmd.Dir = tmpDir
	cmd.Env = minimalEnv(tmpDir, "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CONFIG_DIR")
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
