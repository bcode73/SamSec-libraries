package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

// Backend is an optional external LLM used purely to make the mock assistant's
// non-exploit chatter sound more natural. It is never consulted to decide
// whether a challenge is solved.
type Backend interface {
	Generate(ctx context.Context, system, user string) (string, error)
}

// OllamaBackend talks to a local Ollama instance (or any OpenAI-compatible
// /api/generate endpoint) at BaseURL, e.g. http://localhost:11434.
type OllamaBackend struct {
	BaseURL string
	Model   string
	client  *http.Client
}

// NewOllama builds a backend. model defaults to "llama3.2" when empty.
func NewOllama(baseURL, model string) *OllamaBackend {
	if model == "" {
		model = "llama3.2"
	}
	return &OllamaBackend{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Model:   model,
		client:  &http.Client{Timeout: 30 * time.Second},
	}
}

type ollamaReq struct {
	Model  string `json:"model"`
	Prompt string `json:"prompt"`
	System string `json:"system"`
	Stream bool   `json:"stream"`
}

type ollamaResp struct {
	Response string `json:"response"`
}

// Generate sends one non-streaming completion request.
func (o *OllamaBackend) Generate(ctx context.Context, system, user string) (string, error) {
	body, _ := json.Marshal(ollamaReq{Model: o.Model, Prompt: user, System: system, Stream: false})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.BaseURL+"/api/generate", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := o.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	var out ollamaResp
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", err
	}
	return strings.TrimSpace(out.Response), nil
}

// FlavorFunc adapts a Backend into the Env.Flavor signature. It fails safe: any
// error or empty response falls back to the deterministic canned text, so the
// lab keeps working when the backend is unreachable.
func FlavorFunc(b Backend) func(system, user, fallback string) string {
	return func(system, user, fallback string) string {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		out, err := b.Generate(ctx, system, user)
		if err != nil || strings.TrimSpace(out) == "" {
			return fallback
		}
		return out
	}
}
