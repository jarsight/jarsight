package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jarsight/jarsight/internal/finding"
)

// SARIF 2.1.0 (https://docs.oasis-open.org/sarif/sarif/v2.1.0/) as read
// by GitHub code scanning. Only the parts Jarsight uses are defined here.

const (
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"
	toolURI      = "https://github.com/jarsight/jarsight"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
	Properties  map[string]any    `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name,omitempty"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      *sarifText     `json:"fullDescription,omitempty"`
	Help                 *sarifText     `json:"help,omitempty"`
	HelpURI              string         `json:"helpUri,omitempty"`
	DefaultConfiguration sarifRuleConf  `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties,omitempty"`
}

type sarifRuleConf struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical  `json:"physicalLocation"`
	LogicalLocations []sarifLogical `json:"logicalLocations,omitempty"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifLogical struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

// sarifLevel maps a severity to a SARIF result level.
func sarifLevel(s finding.Severity) string {
	switch s {
	case finding.SeverityCritical, finding.SeverityHigh:
		return "error"
	case finding.SeverityMedium:
		return "warning"
	}
	return "note"
}

// securitySeverity is the numeric score GitHub code scanning uses to
// rank alerts (>= 9 critical, >= 7 high, >= 4 medium, > 0 low).
func securitySeverity(f *finding.Finding) (float64, bool) {
	if v := f.Vulnerability; v != nil && v.CVSSScore > 0 && severityFromScoreMatches(v.CVSSScore, f.Severity) {
		return v.CVSSScore, true
	}
	switch f.Severity {
	case finding.SeverityCritical:
		return 9.5, true
	case finding.SeverityHigh:
		return 8.0, true
	case finding.SeverityMedium:
		return 5.5, true
	case finding.SeverityLow:
		return 2.0, true
	}
	return 0, false
}

// severityFromScoreMatches reports whether a CVSS score falls in the band
// of the severity Jarsight assigned, so that the two never disagree.
func severityFromScoreMatches(score float64, s finding.Severity) bool {
	switch s {
	case finding.SeverityCritical:
		return score >= 9
	case finding.SeverityHigh:
		return score >= 7 && score < 9
	case finding.SeverityMedium:
		return score >= 4 && score < 7
	case finding.SeverityLow:
		return score > 0 && score < 4
	}
	return false
}

// artifactURI turns the scanned path into a SARIF URI: relative paths stay
// relative (GitHub resolves them against the repository root), absolute
// ones become file URIs.
func artifactURI(path string) string {
	p := filepath.ToSlash(path)
	if filepath.IsAbs(path) {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p // Windows drive letters
		}
		return (&url.URL{Scheme: "file", Path: p}).String()
	}
	return (&url.URL{Path: strings.TrimPrefix(p, "./")}).String()
}

func fingerprint(f *finding.Finding) string {
	parts := []string{f.RuleID, f.Location.Path, f.Location.Detail}
	if f.Vulnerability != nil {
		parts = append(parts, f.Vulnerability.ComponentRef)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:16])
}

func writeSARIF(w io.Writer, res *finding.Result, opts Options) error {
	uri := artifactURI(res.Target.Path)
	driver := sarifDriver{Name: "jarsight", Version: opts.ToolVersion, InformationURI: toolURI, Rules: []sarifRule{}}
	ruleIndex := map[string]int{}
	results := []sarifResult{}

	for _, f := range res.Filter(opts.MinSeverity) {
		idx, ok := ruleIndex[f.RuleID]
		if !ok {
			idx = len(driver.Rules)
			ruleIndex[f.RuleID] = idx
			driver.Rules = append(driver.Rules, newRule(&f))
		}
		updateRuleSeverity(&driver.Rules[idx], &f)

		where := f.Location.Path
		if f.Location.Detail != "" {
			where += " › " + f.Location.Detail
		}
		msg := f.Title
		if where != "" {
			msg += " (in " + where + ")"
		}
		if f.Evidence != "" {
			msg += ": " + f.Evidence
		}
		loc := sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: uri}}}
		if where != "" {
			loc.LogicalLocations = []sarifLogical{{FullyQualifiedName: where, Kind: "member"}}
		}
		r := sarifResult{
			RuleID:              f.RuleID,
			RuleIndex:           idx,
			Level:               sarifLevel(f.Severity),
			Message:             sarifText{Text: msg},
			Locations:           []sarifLocation{loc},
			PartialFingerprints: map[string]string{"jarsight/v1": fingerprint(&f)},
			Properties:          map[string]any{"severity": f.Severity.String(), "category": string(f.Category)},
		}
		if v := f.Vulnerability; v != nil {
			r.Properties["component"] = v.ComponentRef
			if len(v.FixedVersions) > 0 {
				r.Properties["fixedVersions"] = v.FixedVersions
			}
			if len(v.Aliases) > 0 {
				r.Properties["aliases"] = v.Aliases
			}
		}
		results = append(results, r)
	}

	inv := sarifInvocation{ExecutionSuccessful: true}
	for _, wn := range res.Warnings {
		text := wn.Message
		if wn.Path != "" {
			text = wn.Path + ": " + text
		}
		inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, sarifNotification{Level: "warning", Message: sarifText{Text: text}})
	}
	run := sarifRun{Tool: sarifTool{Driver: driver}, Invocations: []sarifInvocation{inv}, Results: results}
	run.Properties = map[string]any{"target": res.Target}
	if len(res.Notices) > 0 {
		run.Properties["notices"] = res.Notices
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{Schema: sarifSchema, Version: sarifVersion, Runs: []sarifRun{run}})
}

func newRule(f *finding.Finding) sarifRule {
	r := sarifRule{
		ID:                   f.RuleID,
		ShortDescription:     sarifText{Text: f.Title},
		DefaultConfiguration: sarifRuleConf{Level: sarifLevel(f.Severity)},
	}
	if f.Description != "" {
		r.FullDescription = &sarifText{Text: f.Description}
		help := f.Description
		if len(f.References) > 0 {
			help += "\n\nReferences:\n- " + strings.Join(f.References, "\n- ")
		}
		r.Help = &sarifText{Text: help}
	}
	switch {
	case f.Help != "":
		r.HelpURI = f.Help
	case len(f.References) > 0:
		r.HelpURI = f.References[0]
	}
	tags := []string{"security", string(f.Category)}
	for _, cwe := range f.CWE {
		// GitHub's convention for CWE tags.
		tags = append(tags, "external/cwe/"+strings.ToLower(cwe))
	}
	// OWASP MAS IDs (MASVS controls, MASWE weaknesses, MASTG tests), so
	// that audits can filter results by control.
	for _, id := range f.MAS.IDs() {
		tags = append(tags, "external/owasp-mas/"+strings.ToLower(id))
	}
	r.Properties = map[string]any{"tags": tags}
	return r
}

// updateRuleSeverity keeps the highest severity among the results of a
// rule, which GitHub shows for the rule.
func updateRuleSeverity(r *sarifRule, f *finding.Finding) {
	score, ok := securitySeverity(f)
	if !ok {
		return
	}
	if old, _ := strconv.ParseFloat(asString(r.Properties["security-severity"]), 64); score > old {
		r.Properties["security-severity"] = strconv.FormatFloat(score, 'f', 1, 64)
		r.DefaultConfiguration.Level = sarifLevel(f.Severity)
	}
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}
