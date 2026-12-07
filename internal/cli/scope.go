package cli

import (
	"fmt"

	"github.com/bcode73/SamSec-libraries/internal/scope"
	"github.com/spf13/cobra"
)

var scopeCmd = &cobra.Command{
	Use:   "scope [target...]",
	Short: "Check targets against a scope file before an engagement",
	Long: `scope reports whether each target is in scope according to the file given
with --scope. Use it to sanity-check an engagement's authorized targets, and as
the guard that every other command applies when --scope is set.

  samsec scope --scope engagement.txt api.acme.com 10.0.0.5

Targets come from the arguments or standard input.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if optScope == "" {
			return fmt.Errorf("--scope is required for the scope command")
		}
		sc, err := scope.Load(optScope)
		if err != nil {
			return err
		}
		targets, err := readTargets(args)
		if err != nil {
			return err
		}
		if len(targets) == 0 {
			return fmt.Errorf("no targets given on the command line or stdin")
		}
		for _, t := range targets {
			state := "OUT"
			if sc.Allowed(t) {
				state = "IN"
			}
			fmt.Printf("%-4s %s\n", state, t)
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(scopeCmd)
}
