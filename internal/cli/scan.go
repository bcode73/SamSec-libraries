package cli

import (
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/spf13/cobra"
)

var (
	scanPorts   string
	scanTimeout int
)

// commonServices labels a port when no banner comes back on connect.
var commonServices = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios",
	143: "imap", 443: "https", 445: "smb", 993: "imaps", 995: "pop3s",
	1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp",
	5432: "postgres", 5900: "vnc", 6379: "redis", 8080: "http-alt",
	8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb",
}

var scanCmd = &cobra.Command{
	Use:   "scan <host>",
	Short: "Port scan a host and fingerprint open services",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		host := args[0]
		ports, err := parsePorts(scanPorts)
		if err != nil {
			return err
		}
		fmt.Printf("scanning %s (%d ports, %d workers)\n", host, len(ports), threads)

		results := scanHost(host, ports, time.Duration(scanTimeout)*time.Millisecond)
		if len(results) == 0 {
			fmt.Println("no open ports found")
			return nil
		}
		fmt.Printf("\n%-8s %-14s %s\n", "PORT", "SERVICE", "BANNER")
		for _, r := range results {
			fmt.Printf("%-8d %-14s %s\n", r.Port, r.Service, r.Banner)
		}
		return nil
	},
}

type portResult struct {
	Port    int
	Service string
	Banner  string
}

func scanHost(host string, ports []int, timeout time.Duration) []portResult {
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []portResult
		sem     = make(chan struct{}, threads)
	)
	for _, p := range ports {
		wg.Add(1)
		sem <- struct{}{}
		go func(port int) {
			defer wg.Done()
			defer func() { <-sem }()

			addr := net.JoinHostPort(host, fmt.Sprint(port))
			conn, err := net.DialTimeout("tcp", addr, timeout)
			if err != nil {
				return
			}
			defer conn.Close()

			service := commonServices[port]
			if service == "" {
				service = "unknown"
			}
			mu.Lock()
			results = append(results, portResult{Port: port, Service: service, Banner: grabBanner(conn, timeout)})
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Port < results[j].Port })
	return results
}

func grabBanner(conn net.Conn, timeout time.Duration) string {
	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ""
	}
	out := make([]byte, 0, n)
	for _, b := range buf[:n] {
		if b == '\n' || b == '\r' {
			break
		}
		if b >= 32 && b < 127 {
			out = append(out, b)
		}
	}
	return string(out)
}

func init() {
	scanCmd.Flags().StringVarP(&scanPorts, "ports", "p", "top", "ports to scan: 'top', a range like '1-1024', or a list like '22,80,443'")
	scanCmd.Flags().IntVar(&scanTimeout, "timeout", 1500, "per-port connect timeout in milliseconds")
	rootCmd.AddCommand(scanCmd)
}
