package report

import (
	"crypto/rand"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/jarsight/jarsight/internal/finding"
)

// now and newSerial are replaced in tests for reproducible output.
var (
	now       = time.Now
	newSerial = randomSerial
)

const appRef = "app"

// writeCycloneDX writes a CycloneDX 1.6 JSON SBOM: the scanned app as the
// metadata component, the detected components, and the known
// vulnerabilities (at or above the severity threshold) that affect them.
// Manifest, secret and tracker findings are not part of an SBOM.
func writeCycloneDX(w io.Writer, res *finding.Result, opts Options) error {
	bom := cdx.NewBOM()
	bom.SerialNumber = newSerial()
	bom.Metadata = &cdx.Metadata{
		Timestamp: now().UTC().Format(time.RFC3339),
		Tools: &cdx.ToolsChoice{Components: &[]cdx.Component{{
			Type: cdx.ComponentTypeApplication, Name: "jarsight", Version: opts.ToolVersion,
			ExternalReferences: &[]cdx.ExternalReference{{Type: cdx.ERTypeWebsite, URL: toolURI}},
		}}},
		Component: appComponent(&res.Target),
	}
	if len(res.Notices) > 0 {
		props := make([]cdx.Property, 0, len(res.Notices))
		for _, n := range res.Notices {
			props = append(props, cdx.Property{Name: "jarsight:notice", Value: n})
		}
		bom.Metadata.Properties = &props
	}

	comps, refs := components(res.Components)
	bom.Components = &comps
	bom.Dependencies = &[]cdx.Dependency{{Ref: appRef, Dependencies: &refs}}
	// Static detection cannot prove the inventory is complete.
	bom.Compositions = &[]cdx.Composition{{
		Aggregate:  cdx.CompositionAggregateIncomplete,
		Assemblies: &[]cdx.BOMReference{appRef},
	}}
	if vulns := vulnerabilities(res.Filter(opts.MinSeverity), refByPURL(comps)); len(vulns) > 0 {
		bom.Vulnerabilities = &vulns
	}

	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	return enc.EncodeVersion(bom, cdx.SpecVersion1_6)
}

func randomSerial() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40 // version 4
	b[8] = b[8]&0x3f | 0x80 // RFC 4122 variant
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func appComponent(t *finding.Target) *cdx.Component {
	c := &cdx.Component{
		BOMRef:  appRef,
		Type:    cdx.ComponentTypeApplication,
		Name:    t.PackageName,
		Version: t.VersionName,
	}
	if c.Name == "" {
		c.Name = filepath.Base(t.Path)
	}
	if t.SHA256 != "" {
		c.Hashes = &[]cdx.Hash{{Algorithm: cdx.HashAlgoSHA256, Value: t.SHA256}}
	}
	var props []cdx.Property
	add := func(name, value string) {
		if value != "" && value != "0" {
			props = append(props, cdx.Property{Name: "jarsight:android:" + name, Value: value})
		}
	}
	add("packageFormat", t.Format)
	add("versionCode", t.VersionCode)
	add("minSdk", strconv.Itoa(t.MinSDK))
	add("targetSdk", strconv.Itoa(t.TargetSDK))
	for _, f := range t.Frameworks {
		add("framework", f.Name)
	}
	if s := t.Signing; s != nil {
		for _, scheme := range s.Schemes {
			add("signatureScheme", scheme)
		}
		for _, c := range s.Certificates {
			add("signingCertificateSha256", c.SHA256)
		}
	}
	if m := t.Mapping; m != nil {
		add("mappingId", m.ID)
		add("mappingVerified", strconv.FormatBool(m.Verified))
	}
	if len(props) > 0 {
		c.Properties = &props
	}
	return c
}

var techniques = map[string]cdx.EvidenceIdentityTechnique{
	"meta-inf-version": cdx.EvidenceIdentityTechniqueManifestAnalysis,
	"properties":       cdx.EvidenceIdentityTechniqueManifestAnalysis,
	"dex-string":       cdx.EvidenceIdentityTechniqueBinaryAnalysis,
	"native-string":    cdx.EvidenceIdentityTechniqueBinaryAnalysis,
	"js-filename":      cdx.EvidenceIdentityTechniqueFilename,
	"js-content":       cdx.EvidenceIdentityTechniqueSourceCodeAnalysis,
	"cordova-plugins":  cdx.EvidenceIdentityTechniqueManifestAnalysis,
}

var confidences = map[finding.Confidence]float32{
	finding.ConfidenceHigh:   0.9,
	finding.ConfidenceMedium: 0.7,
	finding.ConfidenceLow:    0.3,
}

// components converts the inventory and returns the BOM references.
func components(in []finding.Component) ([]cdx.Component, []string) {
	out := make([]cdx.Component, 0, len(in))
	refs := make([]string, 0, len(in))
	used := map[string]int{}
	for _, c := range in {
		ref := c.PURL
		if ref == "" {
			ref = c.Name
		}
		if n := used[ref]; n > 0 {
			ref = fmt.Sprintf("%s#%d", ref, n)
		}
		used[ref]++
		cc := cdx.Component{
			BOMRef:     ref,
			Type:       cdx.ComponentTypeLibrary,
			Group:      c.Group,
			Name:       c.Name,
			Version:    c.Version,
			PackageURL: c.PURL,
			CPE:        c.CPE,
		}
		if ev := evidence(c.Evidence); ev != nil {
			cc.Evidence = ev
		}
		out = append(out, cc)
		refs = append(refs, ref)
	}
	return out, refs
}

func evidence(evs []finding.Evidence) *cdx.Evidence {
	if len(evs) == 0 {
		return nil
	}
	var occ []cdx.EvidenceOccurrence
	var methods []cdx.EvidenceIdentityMethod
	var best float32
	for _, e := range evs {
		if !slices.ContainsFunc(occ, func(o cdx.EvidenceOccurrence) bool { return o.Location == e.Path }) {
			occ = append(occ, cdx.EvidenceOccurrence{Location: e.Path})
		}
		conf := confidences[e.Confidence]
		best = max(best, conf)
		tech, ok := techniques[e.Method]
		if !ok {
			tech = cdx.EvidenceIdentityTechniqueOther
		}
		methods = append(methods, cdx.EvidenceIdentityMethod{Technique: tech, Confidence: &conf, Value: e.Method + ": " + e.Path})
	}
	return &cdx.Evidence{
		Identity: &cdx.EvidenceIdentityChoice{Identities: &[]cdx.EvidenceIdentity{{
			Field: cdx.EvidenceIdentityFieldTypePURL, Confidence: &best, Methods: &methods,
		}}},
		Occurrences: &occ,
	}
}

func refByPURL(comps []cdx.Component) map[string]string {
	m := map[string]string{}
	for _, c := range comps {
		if c.PackageURL != "" {
			if _, dup := m[c.PackageURL]; !dup {
				m[c.PackageURL] = c.BOMRef
			}
		}
	}
	return m
}

var cdxSeverity = map[finding.Severity]cdx.Severity{
	finding.SeverityCritical: cdx.SeverityCritical,
	finding.SeverityHigh:     cdx.SeverityHigh,
	finding.SeverityMedium:   cdx.SeverityMedium,
	finding.SeverityLow:      cdx.SeverityLow,
	finding.SeverityUnknown:  cdx.SeverityUnknown,
}

// vulnerabilities groups vulnerability findings by ID, one entry per
// advisory with every affected component.
func vulnerabilities(findings []finding.Finding, refs map[string]string) []cdx.Vulnerability {
	var out []cdx.Vulnerability
	index := map[string]int{}
	for _, f := range findings {
		v := f.Vulnerability
		if f.Category != finding.CategoryVulnerability || v == nil {
			continue
		}
		ref, ok := refs[v.ComponentRef]
		if !ok {
			continue
		}
		if i, seen := index[v.ID]; seen {
			affects := append(*out[i].Affects, cdx.Affects{Ref: ref})
			out[i].Affects = &affects
			continue
		}
		index[v.ID] = len(out)
		out = append(out, newVulnerability(&f, ref))
	}
	return out
}

func newVulnerability(f *finding.Finding, ref string) cdx.Vulnerability {
	v := f.Vulnerability
	cv := cdx.Vulnerability{
		BOMRef:      v.ID,
		ID:          v.ID,
		Source:      &cdx.Source{Name: "OSV", URL: "https://osv.dev/vulnerability/" + v.ID},
		Description: f.Title,
		Detail:      f.Description,
		Affects:     &[]cdx.Affects{{Ref: ref}},
	}
	rating := cdx.VulnerabilityRating{Severity: cdxSeverity[f.Severity]}
	if v.CVSSVector != "" {
		score := v.CVSSScore
		rating.Score, rating.Vector = &score, v.CVSSVector
		rating.Method = cdx.ScoringMethodCVSSv3
		if strings.HasPrefix(v.CVSSVector, "CVSS:3.1/") {
			rating.Method = cdx.ScoringMethodCVSSv31
		}
	}
	cv.Ratings = &[]cdx.VulnerabilityRating{rating}

	var cwes []int
	for _, c := range f.CWE {
		if n, err := strconv.Atoi(strings.TrimPrefix(c, "CWE-")); err == nil {
			cwes = append(cwes, n)
		}
	}
	if len(cwes) > 0 {
		cv.CWEs = &cwes
	}
	if len(v.Aliases) > 0 {
		aliases := make([]cdx.VulnerabilityReference, 0, len(v.Aliases))
		for _, a := range v.Aliases {
			src := &cdx.Source{Name: "OSV", URL: "https://osv.dev/vulnerability/" + a}
			if strings.HasPrefix(a, "CVE-") {
				src = &cdx.Source{Name: "NVD", URL: "https://nvd.nist.gov/vuln/detail/" + a}
			}
			aliases = append(aliases, cdx.VulnerabilityReference{ID: a, Source: src})
		}
		cv.References = &aliases
	}
	if len(f.References) > 0 {
		adv := make([]cdx.Advisory, 0, len(f.References))
		for _, u := range f.References {
			adv = append(adv, cdx.Advisory{URL: u})
		}
		cv.Advisories = &adv
	}
	if len(v.FixedVersions) > 0 {
		cv.Recommendation = "Upgrade to " + strings.Join(v.FixedVersions, " or ") + " or later."
	}
	return cv
}
