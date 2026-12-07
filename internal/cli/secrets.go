package cli

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
)

type secretRule struct {
	Name string
	Re   *regexp.Regexp
}

var secretRules = []secretRule{
	{"AWS Access Key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"AWS Secret Key", regexp.MustCompile(`(?i)aws_secret.{0,20}['"][0-9a-zA-Z/+]{40}['"]`)},
	{"GitHub Token", regexp.MustCompile(`gh[pousr]_[0-9A-Za-z]{36}`)},
	{"Slack Token", regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`)},
	{"Google API Key", regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`)},
	{"Stripe Key", regexp.MustCompile(`sk_live_[0-9a-zA-Z]{24}`)},
	{"Private Key", regexp.MustCompile(`-----BEGIN (RSA|EC|OPENSSH|DSA|PGP) PRIVATE KEY-----`)},
	{"JWT", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
	{"Generic API Key", regexp.MustCompile(`(?i)(api[_-]?key|secret|passwd|password|token)['"\s:=]{1,4}['"][0-9a-zA-Z\-_!@#$%^&*]{12,}['"]`)},
}

// skipDirs are directories that hold dependencies or build output, where a match
// is almost always third-party noise rather than a leaked secret.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true,
}

const maxScanBytes = 5 << 20

var secretsCmd = &cobra.Command{
	Use:   "secrets <path>",
	Short: "Scan files for leaked credentials",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		root := args[0]
		var hits int
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if info, err := d.Info(); err != nil || info.Size() > maxScanBytes {
				return nil
			}
			hits += scanFile(path)
			return nil
		})
		if err != nil {
			return err
		}
		fmt.Printf("\nscan complete: %d potential secret(s) found\n", hits)
		return nil
	},
}

func scanFile(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()

	var hits, line int
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line++
		text := sc.Text()
		for _, rule := range secretRules {
			if m := rule.Re.FindString(text); m != "" {
				fmt.Printf("[%s] %s:%d\n    %s\n", rule.Name, path, line, redact(m))
				hits++
			}
		}
	}
	return hits
}

// redact masks the body of a match so findings can be shared without leaking the
// secret itself, while keeping enough of the ends to locate it in the file.
func redact(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 10 {
		return s[:2] + "****"
	}
	return s[:4] + strings.Repeat("*", 6) + s[len(s)-4:]
}

func init() {
	rootCmd.AddCommand(secretsCmd)
}
