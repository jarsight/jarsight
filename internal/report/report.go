// Package report renders scan results in the supported output formats.
package report

import (
	"fmt"
	"io"

	"github.com/jarsight/jarsight/internal/finding"
)

// Formats implemented by Write.
const (
	FormatTable     = "table"
	FormatJSON      = "json"
	FormatSARIF     = "sarif"
	FormatCycloneDX = "cyclonedx"
)

// Options configures a report.
type Options struct {
	// MinSeverity drops findings below this level. Components, warnings
	// and notices are always reported.
	MinSeverity finding.Severity
	// ToolVersion is the jarsight version that produced the result.
	ToolVersion string
	// Color enables ANSI colors in the table format.
	Color bool
	// ListComponents lists every component in the table format; by
	// default the table only counts them. Other formats always include
	// them.
	ListComponents bool
	// ShowWarnings lists the scan warnings in the table format; by default
	// the table only counts them. Other formats always include them.
	ShowWarnings bool
}

// Write renders res in the given format.
func Write(w io.Writer, format string, res *finding.Result, opts Options) error {
	switch format {
	case FormatTable:
		return writeTable(w, res, opts)
	case FormatJSON:
		return writeJSON(w, res, opts)
	case FormatSARIF:
		return writeSARIF(w, res, opts)
	case FormatCycloneDX:
		return writeCycloneDX(w, res, opts)
	}
	return fmt.Errorf("report format %q is not implemented yet", format)
}

// Supported reports whether Write implements format.
func Supported(format string) bool {
	switch format {
	case FormatTable, FormatJSON, FormatSARIF, FormatCycloneDX:
		return true
	}
	return false
}
