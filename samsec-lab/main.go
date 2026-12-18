// Command samsec-lab is an offline-first, single-binary vulnerable-AI training
// lab — a "DVWA for LLMs". It bundles its web UI and all challenge data with
// go:embed, runs entirely offline against a deterministic mock-LLM engine, and
// optionally talks to a local Ollama / OpenAI-compatible endpoint for flavor.
//
// Usage:
//
//	samsec-lab start [--port 8080] [--host 127.0.0.1] [--data DIR] [--ollama URL] [--model NAME]
//	samsec-lab status
//	samsec-lab reset
package main

import (
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"time"

	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/challenges"
	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/engine"
	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/server"
	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/storage"
)

//go:embed web
var webFS embed.FS

// version is stamped at build time with -ldflags "-X main.version=<v>".
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "start", "serve":
		err = cmdStart(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "reset":
		err = cmdReset(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("samsec-lab %s\n", version)
		return
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `samsec-lab — offline vulnerable-AI security lab

Commands:
  start    Launch the local web lab (default http://127.0.0.1:8080)
  status   Show how many levels you've solved
  reset    Erase saved progress

Run "samsec-lab start -h" for start flags.
`)
}

func newStore(dir string) (storage.Store, error) {
	if dir == "" {
		dir = os.Getenv("SAMSEC_LAB_HOME")
	}
	return storage.NewJSONStore(dir)
}

func cmdStart(args []string) error {
	fs0 := flag.NewFlagSet("start", flag.ExitOnError)
	host := fs0.String("host", "127.0.0.1", "interface to bind")
	port := fs0.Int("port", 8080, "port to listen on")
	dataDir := fs0.String("data", "", "progress directory (default ~/.samsec-lab)")
	ollama := fs0.String("ollama", "", "optional local Ollama / OpenAI-compatible base URL, e.g. http://localhost:11434")
	model := fs0.String("model", "", "model name for --ollama (default llama3.2)")
	_ = fs0.Parse(args)

	store, err := newStore(*dataDir)
	if err != nil {
		return err
	}

	var env *engine.Env
	backend := "deterministic mock engine (offline)"
	if *ollama != "" {
		env = &engine.Env{Flavor: engine.FlavorFunc(engine.NewOllama(*ollama, *model))}
		backend = "Ollama flavor via " + *ollama + " (exploit logic stays deterministic)"
	}

	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		return err
	}

	reg := challenges.NewRegistry()
	srv := server.New(reg, store, env, sub)

	addr := fmt.Sprintf("%s:%d", *host, *port)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Printf("samsec-lab\n")
	fmt.Printf("  lab URL : http://%s\n", addr)
	fmt.Printf("  backend : %s\n", backend)
	fmt.Printf("  progress: %s\n", store.Location())
	fmt.Printf("  levels  : %d playable of %d\n\n", len(reg.Playable()), len(reg.Curriculum()))
	fmt.Printf("Open the lab URL in your browser. Authorized learning use only.\n")
	return httpSrv.ListenAndServe()
}

func cmdStatus(args []string) error {
	fs0 := flag.NewFlagSet("status", flag.ExitOnError)
	dataDir := fs0.String("data", "", "progress directory (default ~/.samsec-lab)")
	_ = fs0.Parse(args)

	store, err := newStore(*dataDir)
	if err != nil {
		return err
	}
	prog, err := store.Load()
	if err != nil {
		return err
	}
	reg := challenges.NewRegistry()

	solved := 0
	fmt.Println("samsec-lab progress:")
	for _, c := range reg.Curriculum() {
		mark := "  "
		state := "locked (roadmap)"
		if c.Playable {
			state = "unsolved"
			if lp, ok := prog.Levels[c.ID]; ok && lp.Solved {
				state, mark = "SOLVED", "✓ "
				solved++
			}
		}
		fmt.Printf("  %sL%-2d %-42s %s\n", mark, c.Number, c.Title, state)
	}
	fmt.Printf("\nSolved %d of %d playable levels.\n", solved, len(reg.Playable()))
	fmt.Printf("Saved at %s\n", store.Location())
	return nil
}

func cmdReset(args []string) error {
	fs0 := flag.NewFlagSet("reset", flag.ExitOnError)
	dataDir := fs0.String("data", "", "progress directory (default ~/.samsec-lab)")
	_ = fs0.Parse(args)

	store, err := newStore(*dataDir)
	if err != nil {
		return err
	}
	if err := store.Reset(); err != nil {
		return err
	}
	fmt.Println("progress reset:", store.Location())
	return nil
}
