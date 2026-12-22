package auditor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const defaultAgyBin = "agy"

type agyRunner struct {
	binPath string
	model   string
	execCmd func(cmd *exec.Cmd) (stdout, stderr []byte, err error)
}

// NewAgyRunner returns an isolated read-only Runner backed by the local agy (Antigravity CLI).
// When model is empty, agy uses its configured default model.
func NewAgyRunner(binPath, model string) Runner {
	if binPath == "" {
		binPath = defaultAgyBin
	}
	return &agyRunner{
		binPath: binPath,
		model:   strings.TrimSpace(model),
		execCmd: defaultExecCmd,
	}
}

func agyArgs(model, schemaJSON string) []string {
	args := []string{
		"--print",
		"--disable-slash-commands",
		"--mode", "plan",
		"--sandbox",
		"--no-server",
		"--output-format", "json",
		"--json-schema", schemaJSON,
	}
	if model != "" {
		args = append(args, "--model", model)
	}
	return args
}

func (r *agyRunner) Audit(ctx context.Context, prompt, schemaJSON string) (string, error) {
	tmpDir, err := os.MkdirTemp("", "skillgate-agy-*")
	if err != nil {
		return "", fmt.Errorf("create temp dir for agy: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	cmd := exec.CommandContext(ctx, r.binPath, agyArgs(r.model, schemaJSON)...)
	cmd.Dir = tmpDir
	cmd.Env = minimalEnv(tmpDir, "GOOGLE_API_KEY", "GEMINI_API_KEY", "ANTIGRAVITY_API_KEY")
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
