package auditor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

const (
	// DefaultLocalEndpoint is the standard local Ollama OpenAI-compatible chat completions URL.
	DefaultLocalEndpoint = "http://127.0.0.1:11434/v1/chat/completions"
	// DefaultLocalModel is the default model name when none is specified for the local backend.
	DefaultLocalModel = "qwen2.5-coder:7b"
)

type localRunner struct {
	endpoint string
	model    string
	client   *http.Client
}

// NewLocalRunner returns an isolated Stage 2 Runner talking to a local/self-hosted
// OpenAI-compatible chat completions endpoint (e.g., Ollama, LM Studio, llama.cpp, vLLM)
// with zero cloud egress and zero tool access.
func NewLocalRunner(endpoint, model string) Runner {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		ep = DefaultLocalEndpoint
	}
	m := strings.TrimSpace(model)
	if m == "" {
		m = DefaultLocalModel
	}
	return &localRunner{
		endpoint: ep,
		model:    m,
		client:   &http.Client{},
	}
}

func (r *localRunner) Audit(ctx context.Context, prompt, schemaJSON string) (string, error) {
	u, err := url.Parse(r.endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid local auditor endpoint %q (expected http:// or https:// URL)", r.endpoint)
	}

	var schemaObj any
	if err := json.Unmarshal([]byte(schemaJSON), &schemaObj); err != nil {
		return "", fmt.Errorf("parse verdict schema: %w", err)
	}

	reqBody := map[string]any{
		"model":       r.model,
		"temperature": 0,
		"stream":      false,
		"response_format": map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   "skillgate_verdict",
				"strict": true,
				"schema": schemaObj,
			},
		},
		"messages": []map[string]string{
			{
				"role":    "system",
				"content": "You are a strict security auditor. Respond ONLY with a single JSON object matching the requested schema.",
			},
			{
				"role":    "user",
				"content": prompt,
			},
		},
	}

	encoded, err := json.Marshal(reqBody)
	if err != nil {
		return "", fmt.Errorf("marshal local auditor request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(encoded))
	if err != nil {
		return "", fmt.Errorf("build local auditor request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey := strings.TrimSpace(os.Getenv("LOCAL_LLM_API_KEY")); apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}

	client := r.client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("local auditor request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOutputCaptureLen))
	if err != nil {
		return "", fmt.Errorf("read local auditor response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > maxStderrLogBytes {
			msg = msg[:maxStderrLogBytes] + "..."
		}
		return "", fmt.Errorf("local auditor HTTP %d: %s", resp.StatusCode, msg)
	}

	return extractLocalResponseContent(body)
}

func extractLocalResponseContent(body []byte) (string, error) {
	var envelope struct {
		Error   any `json:"error"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return "", fmt.Errorf("decode local auditor response: %w", err)
	}
	if envelope.Error != nil {
		return "", fmt.Errorf("local auditor error: %v", envelope.Error)
	}
	if len(envelope.Choices) > 0 && strings.TrimSpace(envelope.Choices[0].Message.Content) != "" {
		return strings.TrimSpace(envelope.Choices[0].Message.Content), nil
	}
	if strings.TrimSpace(envelope.Message.Content) != "" {
		return strings.TrimSpace(envelope.Message.Content), nil
	}
	return "", errors.New("local auditor returned empty message content")
}
