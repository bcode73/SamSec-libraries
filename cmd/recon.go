package cmd

import (
	"fmt"
	"net"
	"time"

	"github.com/spf13/cobra"
)

var reconCmd = &cobra.Command{
	Use:   "recon <domain>",
	Short: "Print DNS records, subdomains and open ports for a domain",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		domain := args[0]
		fmt.Printf("=== recon: %s ===\n\n", domain)

		fmt.Println("[dns records]")
		if ips, err := net.LookupHost(domain); err == nil {
			for _, ip := range ips {
				fmt.Printf("  A/AAAA   %s\n", ip)
			}
		}
		if mx, err := net.LookupMX(domain); err == nil {
			for _, m := range mx {
				fmt.Printf("  MX       %s (pref %d)\n", m.Host, m.Pref)
			}
		}
		if ns, err := net.LookupNS(domain); err == nil {
			for _, n := range ns {
				fmt.Printf("  NS       %s\n", n.Host)
			}
		}
		if txt, err := net.LookupTXT(domain); err == nil {
			for _, t := range txt {
				fmt.Printf("  TXT      %s\n", truncate(t, 60))
			}
		}

		fmt.Println("\n[subdomains]")
		subs := enumSubdomains(domain, defaultSubs)
		for _, s := range subs {
			fmt.Printf("  %-36s %s\n", s.Name, s.Addrs)
		}
		if len(subs) == 0 {
			fmt.Println("  (none resolved)")
		}

		fmt.Println("\n[ports]")
		ports := scanHost(domain, topPorts, 1500*time.Millisecond)
		for _, p := range ports {
			fmt.Printf("  %-6d %-12s %s\n", p.Port, p.Service, p.Banner)
		}
		if len(ports) == 0 {
			fmt.Println("  (no open top ports)")
		}

		fmt.Println("\n=== done ===")
		return nil
	},
}

func init() {
	rootCmd.AddCommand(reconCmd)
}
