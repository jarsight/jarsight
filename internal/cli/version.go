package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func versionText(info BuildInfo) string {
	return fmt.Sprintf("jarsight version %s\ncommit: %s\nbuilt: %s\n", info.Version, info.Commit, info.Date)
}

func newVersionCommand(info BuildInfo) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprint(cmd.OutOrStdout(), versionText(info))
			return err
		},
	}
}
