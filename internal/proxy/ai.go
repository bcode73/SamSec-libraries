package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// AI talks to an OpenAI-compatible chat completions endpoint (DeepSeek and
// OpenAI both speak this protocol) to read and rewrite intercepted requests.
type AI struct {
	endpoint string
	model    string
	key      string
	http     *http.Client
}

// Provider presets. The endpoint hosts are authenticated by the samsec runtime
// proxy, so a placeholder key is enough when no real key is set.
var providers = map[string]struct{ endpoint, model string }{
	"deepseek": {"https://api.deepseek.com/chat/completions", "deepseek-chat"},
	"openai":   {"https://api.openai.com/v1/chat/completions", "gpt-4o-mini"},
}

// NewAI builds a client for the named provider. model overrides the provider
// default when non-empty. The API key is read from DEEPSEEK_API_KEY or
// OPENAI_API_KEY, falling back to a placeholder the runtime proxy replaces.
func NewAI(provider, model string) (*AI, error) {
	p, ok := providers[provider]
	if !ok {
		return nil, fmt.Errorf("unknown ai provider %q (use deepseek or openai)", provider)
	}
	if model != "" {
		p.model = model
	}
	key := os.Getenv("DEEPSEEK_API_KEY")
	if provider == "openai" {
		key = os.Getenv("OPENAI_API_KEY")
	}
	if key == "" {
		key = "x" // the runtime proxy injects the real credential for these hosts
	}
	return &AI{
		endpoint: p.endpoint,
		model:    p.model,
		key:      key,
		http:     &http.Client{Timeout: 60 * time.Second},
	}, nil
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	Temperature float64       `json:"temperature"`
	Stream      bool          `json:"stream"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func (a *AI) chat(ctx context.Context, system, user string) (string, error) {
	body, err := json.Marshal(chatRequest{
		Model:       a.model,
		Temperature: 0.2,
		Messages: []chatMessage{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+a.key)
	resp, err := a.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("ai: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ai: %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	var cr chatResponse
	if err := json.Unmarshal(raw, &cr); err != nil {
		return "", fmt.Errorf("ai: decoding response: %w", err)
	}
	if cr.Error != nil {
		return "", fmt.Errorf("ai: %s", cr.Error.Message)
	}
	if len(cr.Choices) == 0 {
		return "", fmt.Errorf("ai: empty response")
	}
	return cr.Choices[0].Message.Content, nil
}

const explainSystem = `You are a security testing assistant embedded in an intercepting proxy used for AUTHORIZED penetration testing. Given an HTTP request, explain concisely what it does and point out parameters, headers, tokens or IDs that are worth probing for vulnerabilities (IDOR, injection, auth bypass, mass assignment). Be brief: a few lines, no preamble.`

// Explain returns a short analysis of a raw HTTP request.
func (a *AI) Explain(ctx context.Context, rawRequest string) (string, error) {
	return a.chat(ctx, explainSystem, "Analyze this HTTP request:\n\n"+rawRequest)
}

const modifySystem = `You are a security testing assistant embedded in an intercepting proxy used for AUTHORIZED penetration testing. You rewrite HTTP requests on the operator's instruction.

Return ONLY a single JSON object, no prose, no markdown fences, with this shape:
{"method":"GET","url":"https://host/path?query","headers":{"Header":"value"},"body":"raw body string or empty"}

Preserve anything the instruction does not ask you to change. Keep the URL absolute. Put every header you want sent in "headers".`

// ModifiedRequest is the AI's rewritten request, parsed from its JSON reply.
type ModifiedRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

// Modify asks the AI to rewrite rawRequest according to instruction and returns
// the parsed result.
func (a *AI) Modify(ctx context.Context, rawRequest, instruction string) (*ModifiedRequest, error) {
	user := fmt.Sprintf("Instruction: %s\n\nCurrent request:\n\n%s", instruction, rawRequest)
	out, err := a.chat(ctx, modifySystem, user)
	if err != nil {
		return nil, err
	}
	mr, err := parseModified(out)
	if err != nil {
		return nil, fmt.Errorf("ai: could not parse rewritten request: %w\nmodel said:\n%s", err, out)
	}
	return mr, nil
}

// parseModified extracts the JSON object from the model's reply, tolerating
// stray markdown fences or surrounding text.
func parseModified(s string) (*ModifiedRequest, error) {
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end < start {
		return nil, fmt.Errorf("no JSON object found")
	}
	var mr ModifiedRequest
	if err := json.Unmarshal([]byte(s[start:end+1]), &mr); err != nil {
		return nil, err
	}
	if mr.Method == "" || mr.URL == "" {
		return nil, fmt.Errorf("missing method or url")
	}
	return &mr, nil
}
