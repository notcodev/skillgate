package auditor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/notcodev/skillgate/internal/scanner"
)

const (
	defaultTimeout      = 45 * time.Second
	defaultWaitDelay    = 5 * time.Second
	maxStderrLogBytes   = 512
	maxOutputCaptureLen = 4 << 20 // 4 MiB

	verdictSchemaJSON = `{"type":"object","properties":{"verdict":{"type":"string","enum":["SAFE","REVIEW","BLOCKED"]},"summary":{"type":"string"},"capabilities":{"type":"array","items":{"type":"string"}},"concerns":{"type":"array","items":{"type":"string"}}},"required":["verdict","summary","capabilities","concerns"],"additionalProperties":false}`
)

// LLMVerdict captures the structured Stage 2 assessment returned by the LLM auditor.
type LLMVerdict struct {
	Verdict      scanner.Verdict `json:"verdict"`
	Summary      string          `json:"summary"`
	Capabilities []string        `json:"capabilities"`
	Concerns     []string        `json:"concerns"`
	RawError     string          `json:"raw_error,omitempty"`
}

// Runner executes a single isolated read-only LLM audit prompt against a JSON schema.
type Runner interface {
	Audit(ctx context.Context, prompt string, schemaJSON string) (string, error)
}

// Auditor orchestrates Stage 2 prompt isolation, primary/fallback execution,
// strict fail-closed JSON parsing, and verdict floor merging.
type Auditor struct {
	primary  Runner
	fallback Runner
	timeout  time.Duration
	maxBytes int
}

// New constructs an Auditor with a primary runner, optional fallback runner,
// and per-call timeout (defaulting to 45s when timeout <= 0).
func New(primary Runner, fallback Runner, timeout time.Duration) *Auditor {
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &Auditor{
		primary:  primary,
		fallback: fallback,
		timeout:  timeout,
		maxBytes: int(scanner.MaxAuditTextBytes),
	}
}

// AuditArtifact runs Stage 2 isolated LLM review on root (single prioritized pass
// or chunked multi-pass when fullAudit is true) and enforces
// MaxVerdict(scan.Floor, llm.Verdict) with strict fail-closed behavior.
func (a *Auditor) AuditArtifact(ctx context.Context, root string, scan scanner.ScanResult, fullAudit bool) (final scanner.Verdict, llm LLMVerdict) {
	floor := scan.Floor
	if floor == "" {
		floor = scanner.VerdictClean
	}

	var (
		prompts []string
		err     error
	)
	if fullAudit {
		prompts, err = BuildChunks(root, scan, a.maxBytes)
	} else {
		var prompt string
		prompt, _, _, err = BuildPrompt(root, scan, a.maxBytes)
		if err == nil {
			prompts = []string{prompt}
		}
	}
	if err != nil {
		llm = failClosedVerdict("failed to build Stage 2 audit prompt", err.Error())
		return scanner.MaxVerdict(floor, llm.Verdict), llm
	}

	merged := LLMVerdict{Verdict: scanner.VerdictClean}
	var (
		summaries []string
		rawErrors []string
	)
	for i, prompt := range prompts {
		v := a.runWithFallback(ctx, prompt)
		merged.Verdict = scanner.MaxVerdict(merged.Verdict, v.Verdict)
		if v.Summary != "" {
			if len(prompts) > 1 {
				summaries = append(summaries, fmt.Sprintf("[chunk %d/%d] %s", i+1, len(prompts), v.Summary))
			} else {
				summaries = append(summaries, v.Summary)
			}
		}
		for _, c := range v.Capabilities {
			if !slices.Contains(merged.Capabilities, c) {
				merged.Capabilities = append(merged.Capabilities, c)
			}
		}
		for _, c := range v.Concerns {
			if !slices.Contains(merged.Concerns, c) {
				merged.Concerns = append(merged.Concerns, c)
			}
		}
		if v.RawError != "" {
			rawErrors = append(rawErrors, v.RawError)
		}
	}
	merged.Summary = strings.Join(summaries, " | ")
	merged.RawError = strings.Join(rawErrors, "; ")

	final = scanner.MaxVerdict(floor, merged.Verdict)
	if final == "" {
		final = scanner.VerdictReview
	}
	return final, merged
}

// AuditPrompt runs Stage 2 isolated LLM review on a pre-built prompt and enforces
// MaxVerdict(floor, llm.Verdict) with strict fail-closed behavior.
// Callers use this when the underlying files are locked (e.g., ModeInPlace chmod 000)
// during the LLM call.
func (a *Auditor) AuditPrompt(ctx context.Context, prompt string, floor scanner.Verdict) (final scanner.Verdict, llm LLMVerdict) {
	if floor == "" {
		floor = scanner.VerdictClean
	}
	llm = a.runWithFallback(ctx, prompt)
	final = scanner.MaxVerdict(floor, llm.Verdict)
	if final == "" {
		final = scanner.VerdictReview
	}
	return final, llm
}

func (a *Auditor) runWithFallback(ctx context.Context, prompt string) LLMVerdict {
	if a.primary == nil && a.fallback == nil {
		return failClosedVerdict("LLM audit unavailable; held for manual review", "no LLM auditor runner configured")
	}

	var errs []string
	for _, entry := range []struct {
		name   string
		runner Runner
	}{
		{name: "primary", runner: a.primary},
		{name: "fallback", runner: a.fallback},
	} {
		if entry.runner == nil {
			continue
		}
		raw, err := callWithTimeout(ctx, a.timeout, entry.runner, prompt, verdictSchemaJSON)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s runner failed: %v", entry.name, err))
			continue
		}
		verdict, err := parseLLMVerdict(raw)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s output invalid: %v", entry.name, err))
			continue
		}
		return verdict
	}

	return failClosedVerdict("LLM audit failed; held for manual review", strings.Join(errs, "; "))
}

func callWithTimeout(ctx context.Context, timeout time.Duration, r Runner, prompt, schema string) (string, error) {
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return r.Audit(callCtx, prompt, schema)
}

func failClosedVerdict(summary, rawErr string) LLMVerdict {
	return LLMVerdict{
		Verdict:  scanner.VerdictReview,
		Summary:  summary,
		RawError: rawErr,
	}
}

type rawVerdictPayload struct {
	Verdict      *string  `json:"verdict"`
	Summary      string   `json:"summary"`
	Capabilities []string `json:"capabilities"`
	Concerns     []string `json:"concerns"`
}

func parseLLMVerdict(raw string) (LLMVerdict, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return LLMVerdict{}, errors.New("empty LLM output")
	}

	var obj map[string]json.RawMessage
	if err := decodeSingleJSON([]byte(trimmed), &obj); err == nil {
		return parseEnvelopeOrVerdict(obj, []byte(trimmed))
	}

	return parseCodexJSONL(trimmed)
}

func parseEnvelopeOrVerdict(obj map[string]json.RawMessage, full []byte) (LLMVerdict, error) {
	if rawErrFlag, ok := obj["is_error"]; ok {
		var isErr bool
		if err := json.Unmarshal(rawErrFlag, &isErr); err == nil && isErr {
			return LLMVerdict{}, errors.New("LLM envelope reported is_error=true")
		}
	}
	if rawErr, ok := obj["error"]; ok {
		errTrim := bytes.TrimSpace(rawErr)
		if len(errTrim) > 0 && !bytes.Equal(errTrim, []byte("null")) && !bytes.Equal(errTrim, []byte(`""`)) && !bytes.Equal(errTrim, []byte("false")) {
			return LLMVerdict{}, fmt.Errorf("LLM envelope reported error: %s", string(errTrim))
		}
	}

	for _, key := range []string{"structured_output", "result", "response", "text", "output"} {
		if val, ok := obj[key]; ok {
			valTrim := bytes.TrimSpace(val)
			if len(valTrim) > 0 && !bytes.Equal(valTrim, []byte("null")) {
				return parseNestedJSONPayload(valTrim)
			}
		}
	}

	return parseVerdictObject(full)
}

func parseNestedJSONPayload(data []byte) (LLMVerdict, error) {
	if len(data) > 0 && data[0] == '"' {
		var inner string
		if err := json.Unmarshal(data, &inner); err != nil {
			return LLMVerdict{}, fmt.Errorf("decode string payload: %w", err)
		}
		return parseVerdictObject([]byte(strings.TrimSpace(inner)))
	}
	return parseVerdictObject(data)
}

func parseCodexJSONL(text string) (LLMVerdict, error) {
	lines := strings.Split(text, "\n")
	var lastAgentText string

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev struct {
			Type string `json:"type"`
			Item struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"item"`
		}
		if err := decodeSingleJSON([]byte(line), &ev); err != nil {
			return LLMVerdict{}, fmt.Errorf("invalid JSON output: %w", err)
		}
		switch ev.Type {
		case "error", "turn.failed":
			return LLMVerdict{}, fmt.Errorf("codex event reported %s", ev.Type)
		case "item.completed":
			if ev.Item.Type == "agent_message" && strings.TrimSpace(ev.Item.Text) != "" {
				lastAgentText = strings.TrimSpace(ev.Item.Text)
			}
		}
	}

	if lastAgentText == "" {
		return LLMVerdict{}, errors.New("no verdict object or agent_message found in LLM output")
	}
	return parseVerdictObject([]byte(lastAgentText))
}

func parseVerdictObject(data []byte) (LLMVerdict, error) {
	var p rawVerdictPayload
	if err := decodeSingleJSON(data, &p); err != nil {
		return LLMVerdict{}, fmt.Errorf("decode verdict JSON: %w", err)
	}
	if p.Verdict == nil {
		return LLMVerdict{}, errors.New("missing verdict field")
	}

	var mapped scanner.Verdict
	switch *p.Verdict {
	case "SAFE":
		mapped = scanner.VerdictClean
	case "REVIEW":
		mapped = scanner.VerdictReview
	case "BLOCKED":
		mapped = scanner.VerdictBlocked
	default:
		return LLMVerdict{}, fmt.Errorf("invalid verdict value %q", *p.Verdict)
	}

	return LLMVerdict{
		Verdict:      mapped,
		Summary:      p.Summary,
		Capabilities: p.Capabilities,
		Concerns:     p.Concerns,
	}, nil
}

func decodeSingleJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.limit - l.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = l.buf.Write(p)
		} else {
			_, _ = l.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) Bytes() []byte {
	return l.buf.Bytes()
}

func defaultExecCmd(cmd *exec.Cmd) ([]byte, []byte, error) {
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = defaultWaitDelay
	}
	stdout := &limitedBuffer{limit: maxOutputCaptureLen}
	stderr := &limitedBuffer{limit: maxOutputCaptureLen}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func minimalEnv(tmpDir string, extraKeys ...string) []string {
	allowed := []string{
		"HOME",
		"PATH",
		"USER",
		"LOGNAME",
		"LANG",
		"LC_ALL",
		"LC_CTYPE",
		"XDG_CONFIG_HOME",
		"XDG_DATA_HOME",
		"XDG_CACHE_HOME",
		"SSL_CERT_FILE",
		"SSL_CERT_DIR",
	}
	allowed = append(allowed, extraKeys...)

	env := make([]string, 0, len(allowed)+1)
	seen := make(map[string]bool, len(allowed))
	for _, key := range allowed {
		if seen[key] {
			continue
		}
		seen[key] = true
		if val, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+val)
		}
	}
	env = append(env, "TMPDIR="+tmpDir)
	return env
}

func formatExecError(bin string, err error, stderr []byte) error {
	msg := strings.TrimSpace(string(stderr))
	if len(msg) > maxStderrLogBytes {
		msg = msg[:maxStderrLogBytes] + "..."
	}
	if msg != "" {
		return fmt.Errorf("%s failed: %w (stderr: %s)", bin, err, msg)
	}
	return fmt.Errorf("%s failed: %w", bin, err)
}
