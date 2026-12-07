package cli

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/bcode73/SamSec-libraries/internal/proxy"
	"github.com/bcode73/SamSec-libraries/internal/scope"
	"github.com/spf13/cobra"
)

var (
	proxyPort       int
	proxyCADir      string
	proxyExportCA   string
	proxyIntercept  bool
	proxyAI         bool
	proxyAIProvider string
	proxyAIModel    string
	proxyHistory    string
	proxyAuthorize  bool
	proxyNote       string
	proxyRespCapKB  int
)

var proxyCmd = &cobra.Command{
	Use:   "proxy",
	Short: "Intercepting HTTP/HTTPS proxy with history, live edit and AI rewrite",
	Long: `proxy runs a man-in-the-middle proxy for authorized web and API testing.
It records every request and response, and in intercept mode it pauses each
in-scope request so you can forward, drop, hand-edit or ask an AI to rewrite it
before it reaches the target.

Point your browser or client at it (default http://127.0.0.1:8080). To see
HTTPS traffic, export the proxy CA and trust it on the machine under test:

  samsec proxy --export-ca samsec-ca.pem

Then import samsec-ca.pem into the browser or system trust store.

Passive recording needs no authorization. Editing or AI-rewriting a request
changes what the target receives, so those actions require --authorize (add
--note "engagement name" to stamp the history). Every modified request is marked
in the history. Use --scope to limit interception to in-scope hosts; anything
out of scope is passed through untouched.

AI rewrite (--ai) sends the intercepted request to an AI model with your
instruction and applies the request it returns, for you to review before
forwarding. The first time, samsec lists the supported providers and asks you to
pick one and paste your key; run "samsec ai" to set this up ahead of time, or
pass --ai-provider to use a provider's environment variable.

Run this only against systems you own or have written permission to test.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		caDir := proxyCADir
		if caDir == "" {
			caDir = defaultCADir()
		}
		ca, err := proxy.LoadOrCreateCA(caDir)
		if err != nil {
			return err
		}

		if proxyExportCA != "" {
			if err := os.WriteFile(proxyExportCA, ca.CertPEM(), 0o644); err != nil {
				return fmt.Errorf("writing CA cert: %w", err)
			}
			fmt.Printf("CA certificate written: %s\n", proxyExportCA)
			fmt.Println("import it into the browser or system trust store of the machine under test,")
			fmt.Println("then run samsec proxy and point that machine's proxy at this one.")
			return nil
		}

		authorized := proxyAuthorize

		var sc *scope.Scope
		if optScope != "" {
			sc, err = scope.Load(optScope)
			if err != nil {
				return err
			}
		}

		var ai *proxy.AI
		if proxyAI {
			ai, err = resolveAI(cmd, proxyAIProvider, proxyAIModel, true)
			if err != nil {
				return err
			}
		}

		hist, err := proxy.OpenHistory(proxyHistory)
		if err != nil {
			return err
		}
		defer hist.Close()

		srv := &proxy.Server{
			CA:       ca,
			Hist:     hist,
			Scope:    sc,
			AI:       ai,
			Insecure: optInsecure,
			RespCap:  int64(proxyRespCapKB) << 10,
			Logf: func(format string, a ...any) {
				fmt.Fprintf(os.Stderr, "  "+format+"\n", a...)
			},
		}
		if proxyIntercept {
			srv.Interceptor = &console{
				in:         bufio.NewReader(os.Stdin),
				authorized: authorized,
				aiOn:       proxyAI,
			}
		}

		addr := fmt.Sprintf("127.0.0.1:%d", proxyPort)
		fmt.Printf("samsec proxy listening on http://%s\n", addr)
		fmt.Printf("CA directory: %s   (export with --export-ca)\n", caDir)
		if proxyHistory != "" {
			fmt.Printf("history: %s\n", proxyHistory)
		}
		if sc != nil {
			fmt.Println("scope: limiting interception to in-scope hosts")
		}
		if proxyIntercept {
			if authorized {
				fmt.Printf("intercept: ON, modifications authorized by: %q\n", noteOr(proxyNote))
			} else {
				fmt.Println("intercept: ON (view only; pass --authorize to enable edit and AI rewrite)")
			}
			if proxyAI && ai != nil {
				fmt.Printf("ai: %s\n", ai.Label())
			}
		} else {
			fmt.Println("mode: passive recording (add --intercept to pause and edit requests)")
		}
		fmt.Println("press Ctrl-C to stop")
		return srv.ListenAndServe(addr)
	},
}

// console is the interactive interceptor. Its methods run one at a time because
// the server serializes interception, so reading from stdin here is safe.
type console struct {
	in         *bufio.Reader
	authorized bool
	aiOn       bool
}

func (c *console) Intercept(f *proxy.Flow) proxy.Action {
	for {
		fmt.Println("\n" + strings.Repeat("─", 60))
		fmt.Print(proxy.RawRequest(f.Method, f.URL, f.Header, f.Body))
		fmt.Println("\n" + strings.Repeat("─", 60))

		opts := "[f]orward  [d]rop  [e]dit"
		if c.aiOn {
			opts += "  [a]i"
		}
		fmt.Printf("%s > ", opts)
		line, err := c.in.ReadString('\n')
		if err != nil {
			return proxy.ActionForward // stdin closed: stop pausing, let traffic flow
		}
		switch strings.TrimSpace(strings.ToLower(line)) {
		case "", "f":
			return proxy.ActionForward
		case "d":
			return proxy.ActionDrop
		case "e":
			if !c.authorized {
				fmt.Println("editing needs --authorize")
				continue
			}
			if err := editFlow(f); err != nil {
				fmt.Println("edit cancelled:", err)
			}
		case "a":
			if !c.aiOn {
				fmt.Println("AI is off; start with --ai")
				continue
			}
			if !c.authorized {
				fmt.Println("AI rewrite needs --authorize")
				continue
			}
			c.aiRewrite(f)
		default:
			fmt.Println("unknown choice")
		}
	}
}

func (c *console) aiRewrite(f *proxy.Flow) {
	fmt.Print("instruction for the AI (e.g. \"add a SQLi payload to the id param\") > ")
	instr, err := c.in.ReadString('\n')
	if err != nil {
		return
	}
	instr = strings.TrimSpace(instr)
	if instr == "" {
		fmt.Println("no instruction given")
		return
	}
	raw := proxy.RawRequest(f.Method, f.URL, f.Header, f.Body)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	fmt.Println("asking the model...")
	mr, err := f.AI.Modify(ctx, raw, instr)
	if err != nil {
		fmt.Println("ai error:", err)
		return
	}
	f.Method = mr.Method
	f.URL = mr.URL
	if mr.Headers != nil {
		h := http.Header{}
		for k, v := range mr.Headers {
			h.Set(k, v)
		}
		f.Header = h
	}
	f.Body = []byte(mr.Body)
	fmt.Println("request rewritten by AI (review above, then forward or edit)")
}

// editFlow opens the raw request in $EDITOR and parses the result back into f.
func editFlow(f *proxy.Flow) error {
	tmp, err := os.CreateTemp("", "samsec-req-*.http")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	tmp.WriteString(proxy.RawRequest(f.Method, f.URL, f.Header, f.Body))
	tmp.Close()

	editor := os.Getenv("EDITOR")
	if editor == "" {
		for _, e := range []string{"nano", "vi", "vim"} {
			if _, err := exec.LookPath(e); err == nil {
				editor = e
				break
			}
		}
	}
	if editor == "" {
		return fmt.Errorf("no editor found; set $EDITOR")
	}
	cmd := exec.Command(editor, tmp.Name())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return err
	}
	edited, err := os.ReadFile(tmp.Name())
	if err != nil {
		return err
	}
	method, url, header, body, err := parseRawRequest(string(edited))
	if err != nil {
		return err
	}
	f.Method, f.URL, f.Header, f.Body = method, url, header, body
	return nil
}

// parseRawRequest reads the "METHOD URL", header lines and body produced by
// RawRequest back into parts.
func parseRawRequest(text string) (method, url string, header http.Header, body []byte, err error) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	head, rest, _ := strings.Cut(text, "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return "", "", nil, nil, fmt.Errorf("empty request line")
	}
	parts := strings.Fields(lines[0])
	if len(parts) < 2 {
		return "", "", nil, nil, fmt.Errorf("first line must be 'METHOD URL'")
	}
	method, url = parts[0], parts[1]
	header = http.Header{}
	for _, l := range lines[1:] {
		if strings.TrimSpace(l) == "" {
			continue
		}
		name, value, ok := strings.Cut(l, ":")
		if !ok {
			return "", "", nil, nil, fmt.Errorf("bad header line: %q", l)
		}
		header.Add(strings.TrimSpace(name), strings.TrimSpace(value))
	}
	return method, url, header, []byte(rest), nil
}

func defaultCADir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".samsec"
	}
	return filepath.Join(home, ".samsec", "ca")
}

func init() {
	proxyCmd.Flags().IntVar(&proxyPort, "port", 8080, "port to listen on (binds to 127.0.0.1)")
	proxyCmd.Flags().StringVar(&proxyCADir, "ca-dir", "", "directory for the proxy CA (default ~/.samsec/ca)")
	proxyCmd.Flags().StringVar(&proxyExportCA, "export-ca", "", "write the CA certificate to this file and exit")
	proxyCmd.Flags().BoolVar(&proxyIntercept, "intercept", false, "pause each in-scope request to forward, drop, edit or rewrite")
	proxyCmd.Flags().BoolVar(&proxyAI, "ai", false, "enable AI request rewriting during intercept")
	proxyCmd.Flags().StringVar(&proxyAIProvider, "ai-provider", "deepseek", "AI provider: deepseek or openai")
	proxyCmd.Flags().StringVar(&proxyAIModel, "ai-model", "", "AI model override (default per provider)")
	proxyCmd.Flags().StringVar(&proxyHistory, "history", "samsec-proxy-history.jsonl", "file to record traffic to, empty to disable")
	proxyCmd.Flags().BoolVar(&proxyAuthorize, "authorize", false, "allow editing and AI-rewriting intercepted requests")
	proxyCmd.Flags().StringVar(&proxyNote, "note", "", "authorization note recorded in the history")
	proxyCmd.Flags().IntVar(&proxyRespCapKB, "resp-cap", 256, "KB of each response body kept in history")
	rootCmd.AddCommand(proxyCmd)
}
