package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Provider is one AI backend. Every provider in the registry speaks the
// OpenAI-compatible chat completions protocol (a POST to Endpoint with a Bearer
// key and a messages array), so one client code path serves all of them.
type Provider struct {
	Name         string // short id used on the command line, e.g. "openai"
	Label        string // human name shown in the picker
	Endpoint     string // full chat-completions URL
	DefaultModel string
	KeyEnv       string // environment variable checked for a key
	KeysURL      string // where to get a key
}

// Providers is the ordered list shown by the picker. Models move quickly;
// override any default with --ai-model.
var Providers = []Provider{
	{"deepseek", "DeepSeek", "https://api.deepseek.com/chat/completions", "deepseek-chat", "DEEPSEEK_API_KEY", "https://platform.deepseek.com/api_keys"},
	{"openai", "OpenAI", "https://api.openai.com/v1/chat/completions", "gpt-4o", "OPENAI_API_KEY", "https://platform.openai.com/api-keys"},
	{"anthropic", "Anthropic (Claude)", "https://api.anthropic.com/v1/chat/completions", "claude-3-5-haiku-latest", "ANTHROPIC_API_KEY", "https://console.anthropic.com/settings/keys"},
	{"gemini", "Google Gemini", "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions", "gemini-2.0-flash", "GEMINI_API_KEY", "https://aistudio.google.com/app/apikey"},
	{"groq", "Groq", "https://api.groq.com/openai/v1/chat/completions", "llama-3.3-70b-versatile", "GROQ_API_KEY", "https://console.groq.com/keys"},
	{"mistral", "Mistral", "https://api.mistral.ai/v1/chat/completions", "mistral-small-latest", "MISTRAL_API_KEY", "https://console.mistral.ai/api-keys"},
	{"openrouter", "OpenRouter", "https://openrouter.ai/api/v1/chat/completions", "openai/gpt-4o-mini", "OPENROUTER_API_KEY", "https://openrouter.ai/keys"},
	{"together", "Together AI", "https://api.together.xyz/v1/chat/completions", "meta-llama/Llama-3.3-70B-Instruct-Turbo", "TOGETHER_API_KEY", "https://api.together.xyz/settings/api-keys"},
	{"xai", "xAI (Grok)", "https://api.x.ai/v1/chat/completions", "grok-2-latest", "XAI_API_KEY", "https://console.x.ai"},
	{"perplexity", "Perplexity", "https://api.perplexity.ai/chat/completions", "sonar", "PERPLEXITY_API_KEY", "https://www.perplexity.ai/settings/api"},
}

// ProviderByName returns the provider with the given short id.
func ProviderByName(name string) (Provider, bool) {
	for _, p := range Providers {
		if p.Name == name {
			return p, true
		}
	}
	return Provider{}, false
}

// AIConfig is the saved AI choice written to ~/.samsec/ai.json.
type AIConfig struct {
	Provider string `json:"provider"`
	Model    string `json:"model,omitempty"`
	Key      string `json:"key"`
}

// AIConfigPath is the location of the saved AI configuration.
func AIConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".samsec", "ai.json")
	}
	return filepath.Join(home, ".samsec", "ai.json")
}

// LoadAIConfig reads the saved AI configuration, returning (nil, nil) when none
// is set yet.
func LoadAIConfig() (*AIConfig, error) {
	b, err := os.ReadFile(AIConfigPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var c AIConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("ai config: %w", err)
	}
	return &c, nil
}

// SaveAIConfig writes the AI configuration with owner-only permissions, since it
// holds an API key.
func SaveAIConfig(c *AIConfig) error {
	path := AIConfigPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// AI talks to an OpenAI-compatible chat completions endpoint to read and rewrite
// intercepted requests.
type AI struct {
	provider Provider
	model    string
	key      string
	http     *http.Client
}

// NewAIFrom builds a client for a provider by id. model overrides the default
// when non-empty. key is the API key; when empty, the provider's environment
// variable is used, falling back to a placeholder the samsec runtime proxy
// replaces for its own hosts.
func NewAIFrom(providerName, model, key string) (*AI, error) {
	p, ok := ProviderByName(providerName)
	if !ok {
		return nil, fmt.Errorf("unknown ai provider %q (run: samsec ai)", providerName)
	}
	if model == "" {
		model = p.DefaultModel
	}
	if key == "" {
		key = os.Getenv(p.KeyEnv)
	}
	if key == "" {
		key = "x" // runtime proxy injects the real credential for supported hosts
	}
	return &AI{
		provider: p,
		model:    model,
		key:      key,
		http:     &http.Client{Timeout: 60 * time.Second},
	}, nil
}

// NewAI keeps the older two-argument constructor working (env or placeholder
// key).
func NewAI(providerName, model string) (*AI, error) {
	return NewAIFrom(providerName, model, "")
}

// Label returns a short description of the configured model.
func (a *AI) Label() string { return a.provider.Label + " / " + a.model }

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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.provider.Endpoint, bytes.NewReader(body))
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

// Ping makes a tiny request to confirm the key and endpoint work.
func (a *AI) Ping(ctx context.Context) error {
	_, err := a.chat(ctx, "You are a test endpoint.", "Reply with the word ok.")
	return err
}

const explainSystem = `You are a security testing assistant embedded in an intercepting proxy used for AUTHORIZED penetration testing. Given an HTTP request, explain concisely what it does and point out parameters, headers, tokens or IDs that are worth probing for vulnerabilities (IDOR, injection, auth bypass, mass assignment). Be brief: a few lines, no preamble.`

// Explain returns a short analysis of a raw HTTP request.
func (a *AI) Explain(ctx context.Context, rawRequest string) (string, error) {
	return a.chat(ctx, explainSystem, "Analyze this HTTP request:\n\n"+rawRequest)
}

const modifySystem = `You are a security testing assistant embedded in an intercepting proxy used for AUTHORIZED penetration testing. You rewrite HTTP requests on the operator's instruction.

Return ONLY a single JSON object, no prose, no markdown fences, with this shape:
{"method":"GET","url":"https://host/path?query","headers":{"Header":"value"},"body":"raw body string or empty"}

Preserve anything the instruction does not ask you to change. Keep the URL absolute. Keep the exact scheme and host from the current request unless the instruction explicitly says to change them; never replace the host with a placeholder such as "host" or "example.com". Put every header you want sent in "headers".`

// ModifiedRequest is the AI's rewritten request, parsed from its JSON reply.
type ModifiedRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

// Modify asks the AI to rewrite rawRequest according to instruction.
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
