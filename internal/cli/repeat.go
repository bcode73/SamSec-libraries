package cli

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/bcode73/SamSec-libraries/internal/engine"
	"github.com/bcode73/SamSec-libraries/internal/proxy"
	"github.com/spf13/cobra"
)

var (
	repeatHistory  string
	repeatIndex    int
	repeatList     bool
	repeatAI       string
	repeatProvider string
	repeatModel    string
	repeatEdit     bool
	repeatAuth     string
)

var repeatCmd = &cobra.Command{
	Use:   "repeat",
	Short: "Replay and modify a request captured by the proxy",
	Long: `repeat takes a request recorded by samsec proxy and sends it again, so you
can tweak one request and watch the response change. It is the repeater to the
proxy's history.

List what was captured:

  samsec repeat --list

Replay entry 12 as-is:

  samsec repeat --index 12

Rewrite it with the AI before sending, or edit it by hand:

  samsec repeat --index 12 --ai "change the id to 1001" --authorize "SOW-9"
  samsec repeat --index 12 --edit --authorize "SOW-9"

Editing or AI-rewriting changes what the target receives, so both require
--authorize. Run this only against systems you are authorized to test.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		txns, err := proxy.LoadHistory(repeatHistory)
		if err != nil {
			return err
		}
		if len(txns) == 0 {
			return fmt.Errorf("no transactions in %s", repeatHistory)
		}

		if repeatList {
			for _, t := range txns {
				flag := " "
				if t.Modified {
					flag = "*"
				}
				fmt.Printf("%s %4d  %-6s %d  %s\n", flag, t.Index, t.Method, t.Status, t.URL)
			}
			return nil
		}

		var picked *proxy.Txn
		for _, t := range txns {
			if t.Index == repeatIndex {
				picked = t
				break
			}
		}
		if picked == nil {
			return fmt.Errorf("no entry with index %d (use --list)", repeatIndex)
		}

		flow := &proxy.Flow{
			Method: picked.Method,
			URL:    picked.URL,
			Header: picked.ReqHdr.Clone(),
			Body:   picked.ReqBody,
			Host:   picked.Host,
		}
		if flow.Header == nil {
			flow.Header = http.Header{}
		}

		modifying := repeatEdit || repeatAI != ""
		if modifying && repeatAuth == "" {
			return fmt.Errorf("editing or AI-rewriting requires --authorize with your authorization note")
		}

		if repeatAI != "" {
			ai, err := resolveAI(cmd, repeatProvider, repeatModel, true)
			if err != nil {
				return err
			}
			raw := proxy.RawRequest(flow.Method, flow.URL, flow.Header, flow.Body)
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			mr, err := ai.Modify(ctx, raw, repeatAI)
			if err != nil {
				return err
			}
			flow.Method, flow.URL = mr.Method, mr.URL
			if mr.Headers != nil {
				h := http.Header{}
				for k, v := range mr.Headers {
					h.Set(k, v)
				}
				flow.Header = h
			}
			flow.Body = []byte(mr.Body)
		}

		if repeatEdit {
			if err := editFlow(flow); err != nil {
				return err
			}
		}

		fmt.Println(proxy.RawRequest(flow.Method, flow.URL, flow.Header, flow.Body))
		fmt.Println("--- sending ---")

		opts, err := engineOptions()
		if err != nil {
			return err
		}
		client, err := engine.New(opts)
		if err != nil {
			return err
		}
		defer client.Close()

		req, err := http.NewRequest(flow.Method, flow.URL, bytes.NewReader(flow.Body))
		if err != nil {
			return err
		}
		for k, vs := range flow.Header {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		fmt.Printf("%s  (%d bytes)\n", resp.Status, len(resp.Body))
		for k, vs := range resp.Header {
			for _, v := range vs {
				fmt.Printf("%s: %s\n", k, v)
			}
		}
		fmt.Println()
		os.Stdout.Write(resp.Body)
		fmt.Println()
		return nil
	},
}

func init() {
	repeatCmd.Flags().StringVar(&repeatHistory, "history", "samsec-proxy-history.jsonl", "proxy history file to read from")
	repeatCmd.Flags().IntVar(&repeatIndex, "index", -1, "index of the transaction to replay (see --list)")
	repeatCmd.Flags().BoolVar(&repeatList, "list", false, "list captured transactions and exit")
	repeatCmd.Flags().StringVar(&repeatAI, "ai", "", "instruction to rewrite the request with the AI before sending")
	repeatCmd.Flags().StringVar(&repeatProvider, "ai-provider", "deepseek", "AI provider: deepseek or openai")
	repeatCmd.Flags().StringVar(&repeatModel, "ai-model", "", "AI model override (default per provider)")
	repeatCmd.Flags().BoolVar(&repeatEdit, "edit", false, "open the request in $EDITOR before sending")
	repeatCmd.Flags().StringVar(&repeatAuth, "authorize", "", "authorization note; required to edit or AI-rewrite")
	repeatCmd.Flags().Lookup("authorize").NoOptDefVal = "authorized (no note given)"
	rootCmd.AddCommand(repeatCmd)
}
