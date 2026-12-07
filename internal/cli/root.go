// Package cli implements the jarsight command-line interface.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/spf13/cobra"
)

// BuildInfo describes the running binary. It is filled in at link time.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

// ExitError requests a specific process exit code without printing an error.
// It is returned when a scan succeeds but --exit-code asks to fail the run.
type ExitError struct {
	Code int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("exit status %d", e.Code)
}

// NewRootCommand builds the jarsight command tree.
func NewRootCommand(info BuildInfo) *cobra.Command {
	root := &cobra.Command{
		Use:   "jarsight",
		Short: "Security scanner for mobile apps: see what's inside the jar",
		Long: `Jarsight is a security scanner for mobile applications.

It inspects an Android APK and reports its library inventory, known
vulnerabilities, manifest misconfigurations, hard-coded secrets and
embedded trackers.`,
		Version:       info.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate(versionText(info))

	root.AddCommand(newScanCommand(info))
	root.AddCommand(newDBCommand(info))
	root.AddCommand(newVersionCommand(info))
	return root
}

// Execute runs the command tree with the given arguments and returns the
// process exit code. Errors are written to stderr.
func Execute(info BuildInfo, args []string, stdout, stderr io.Writer) int {
	root := NewRootCommand(info)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	// Ctrl-C cancels network requests and ends the scan cleanly.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	err := root.ExecuteContext(ctx)
	if err == nil {
		return 0
	}
	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		return exitErr.Code
	}
	fmt.Fprintf(stderr, "Error: %v\n", err)
	return 1
}
