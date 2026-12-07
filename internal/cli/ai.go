package cli

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/bcode73/SamSec-libraries/internal/proxy"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var (
	aiList  bool
	aiShow  bool
	aiClear bool
)

var aiCmd = &cobra.Command{
	Use:   "ai",
	Short: "Choose an AI provider and save your API key for proxy and repeat",
	Long: `ai sets up the AI backend used by "samsec proxy --ai" and "samsec repeat --ai".
It lists the supported providers, you pick one by number and paste your API key,
and the choice is saved to ~/.samsec/ai.json (readable only by you).

  samsec ai           pick a provider and enter your key
  samsec ai --list    list providers without changing anything
  samsec ai --show    show the saved provider (key masked)
  samsec ai --clear   remove the saved configuration

You can also skip this and set a provider's environment variable (for example
OPENAI_API_KEY) with "--ai-provider openai".`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if aiList {
			printProviders()
			return nil
		}
		if aiShow {
			cfg, err := proxy.LoadAIConfig()
			if err != nil {
				return err
			}
			if cfg == nil {
				fmt.Println("no AI configured yet; run: samsec ai")
				return nil
			}
			p, _ := proxy.ProviderByName(cfg.Provider)
			model := cfg.Model
			if model == "" {
				model = p.DefaultModel
			}
			fmt.Printf("provider: %s\nmodel:    %s\nkey:      %s\nfile:     %s\n",
				p.Label, model, maskKey(cfg.Key), proxy.AIConfigPath())
			return nil
		}
		if aiClear {
			if err := os.Remove(proxy.AIConfigPath()); err != nil && !os.IsNotExist(err) {
				return err
			}
			fmt.Println("AI configuration cleared")
			return nil
		}
		_, err := setupAI(bufio.NewReader(os.Stdin))
		return err
	},
}

func printProviders() {
	fmt.Println("Supported AI providers:")
	for i, p := range proxy.Providers {
		fmt.Printf("  %2d. %-20s key: %s\n", i+1, p.Label, p.KeysURL)
	}
}

// setupAI runs the interactive picker, prompts for the key, saves the config and
// returns a ready client.
func setupAI(in *bufio.Reader) (*proxy.AI, error) {
	printProviders()
	fmt.Printf("\nchoose a provider by number [default 1 = %s] > ", proxy.Providers[0].Label)
	line, err := in.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("no choice given")
	}
	choice := strings.TrimSpace(line)
	n := 1 // Enter accepts the default (DeepSeek)
	if choice != "" {
		n, err = strconv.Atoi(choice)
		if err != nil || n < 1 || n > len(proxy.Providers) {
			return nil, fmt.Errorf("enter a number between 1 and %d", len(proxy.Providers))
		}
	}
	p := proxy.Providers[n-1]

	fmt.Printf("get a key at %s\n", p.KeysURL)
	key, err := readKey(fmt.Sprintf("paste your %s API key > ", p.Label), in)
	if err != nil {
		return nil, err
	}
	if key == "" {
		return nil, fmt.Errorf("no key entered")
	}

	fmt.Printf("model [%s] > ", p.DefaultModel)
	modelLine, _ := in.ReadString('\n')
	model := strings.TrimSpace(modelLine)

	cfg := &proxy.AIConfig{Provider: p.Name, Model: model, Key: key}
	if err := proxy.SaveAIConfig(cfg); err != nil {
		return nil, err
	}
	fmt.Printf("saved to %s\n", proxy.AIConfigPath())

	ai, err := proxy.NewAIFrom(cfg.Provider, cfg.Model, cfg.Key)
	if err != nil {
		return nil, err
	}
	fmt.Print("testing the key... ")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := ai.Ping(ctx); err != nil {
		fmt.Println("warning:", err)
		fmt.Println("(saved anyway; fix the key with: samsec ai)")
	} else {
		fmt.Println("ok")
	}
	return ai, nil
}

// resolveAI builds the AI client for proxy and repeat. When the user passed
// --ai-provider explicitly it is used directly (key from its environment
// variable); otherwise the saved config is used, and if none exists and
// prompting is allowed the picker runs.
func resolveAI(cmd *cobra.Command, flagProvider, flagModel string, allowPrompt bool) (*proxy.AI, error) {
	if cmd.Flags().Changed("ai-provider") {
		return proxy.NewAIFrom(flagProvider, flagModel, "")
	}
	cfg, err := proxy.LoadAIConfig()
	if err != nil {
		return nil, err
	}
	if cfg != nil {
		model := cfg.Model
		if flagModel != "" {
			model = flagModel
		}
		return proxy.NewAIFrom(cfg.Provider, model, cfg.Key)
	}
	if !allowPrompt {
		return nil, fmt.Errorf("no AI configured; run: samsec ai")
	}
	fmt.Println("no AI configured yet, let's set one up.")
	return setupAI(bufio.NewReader(os.Stdin))
}

// readKey reads a secret from the terminal without echoing it when possible,
// falling back to a visible read when stdin is not a terminal.
func readKey(prompt string, in *bufio.Reader) (string, error) {
	fmt.Print(prompt)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Println()
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	line, err := in.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func maskKey(k string) string {
	if len(k) <= 8 {
		return "****"
	}
	return k[:4] + strings.Repeat("*", len(k)-8) + k[len(k)-4:]
}

func init() {
	aiCmd.Flags().BoolVar(&aiList, "list", false, "list supported AI providers and exit")
	aiCmd.Flags().BoolVar(&aiShow, "show", false, "show the saved AI configuration")
	aiCmd.Flags().BoolVar(&aiClear, "clear", false, "remove the saved AI configuration")
	rootCmd.AddCommand(aiCmd)
}
