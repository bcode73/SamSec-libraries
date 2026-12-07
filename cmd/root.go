package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var (
	verbose bool
	threads int
)

var rootCmd = &cobra.Command{
	Use:   "samsec",
	Short: "Reconnaissance toolkit for authorized security testing",
	Long: `samsec runs external reconnaissance against a target and turns the
results into a report you can hand to a client.

  samsec report    example.com     graded external posture report
  samsec recon     example.com     DNS, subdomains and open ports
  samsec enum      example.com     subdomain enumeration
  samsec scan      10.0.0.5        port scan and service fingerprint
  samsec audit     example.com     HTTP header and TLS review
  samsec takeover  example.com     subdomain takeover check
  samsec secrets   ./path          find leaked credentials in files

Run samsec only against systems you own or have written permission to test.`,
	SilenceUsage: true,
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "verbose output")
	rootCmd.PersistentFlags().IntVarP(&threads, "threads", "t", 100, "number of concurrent workers")
}
