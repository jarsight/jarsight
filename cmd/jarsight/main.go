// Command jarsight is a security scanner for mobile applications.
package main

import (
	"os"

	"github.com/jarsight/jarsight/internal/cli"
)

// Build metadata, injected at link time via -ldflags.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	info := cli.BuildInfo{Version: version, Commit: commit, Date: date}
	os.Exit(cli.Execute(info, os.Args[1:], os.Stdout, os.Stderr))
}
