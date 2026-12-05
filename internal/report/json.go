package report

import (
	"encoding/json"
	"io"

	"github.com/jarsight/jarsight/internal/finding"
)

// SchemaVersion is the version of the JSON report format. It changes when
// a field is removed or its meaning changes; new fields may be added
// without changing it.
const SchemaVersion = 1

type jsonTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type jsonReport struct {
	SchemaVersion int                 `json:"schemaVersion"`
	Tool          jsonTool            `json:"tool"`
	Target        finding.Target      `json:"target"`
	Components    []finding.Component `json:"components"`
	Findings      []finding.Finding   `json:"findings"`
	Warnings      []finding.Warning   `json:"warnings"`
	Notices       []string            `json:"notices"`
}

func writeJSON(w io.Writer, res *finding.Result, opts Options) error {
	r := jsonReport{
		SchemaVersion: SchemaVersion,
		Tool:          jsonTool{Name: "jarsight", Version: opts.ToolVersion},
		Target:        res.Target,
		Components:    nonNil(res.Components),
		Findings:      nonNil(res.Filter(opts.MinSeverity)),
		Warnings:      nonNil(res.Warnings),
		Notices:       nonNil(res.Notices),
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// nonNil makes empty lists encode as [] rather than null.
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
