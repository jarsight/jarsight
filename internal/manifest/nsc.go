package manifest

import (
	"fmt"
	"strings"

	"github.com/jarsight/jarsight/internal/android"
	"github.com/jarsight/jarsight/internal/android/axml"
)

// Certificates is a <certificates> trust anchor.
type Certificates struct {
	// Src is "system", "user", or a raw resource reference such as
	// "@0x7f120000".
	Src          string
	OverridePins bool
}

// Domain is a <domain> of a domain-config.
type Domain struct {
	Name              string
	IncludeSubdomains bool
}

// DomainConfig is a <base-config>, <domain-config> or <debug-overrides>.
// Nested domain-configs are flattened, inheriting unset values from their
// parent, as Android does.
type DomainConfig struct {
	Domains []Domain
	// CleartextPermitted is the explicit cleartextTrafficPermitted value,
	// or nil if unset (inherited or default).
	CleartextPermitted *bool
	// TrustAnchors is nil when no <trust-anchors> element applies.
	TrustAnchors []Certificates
	Line         uint32
}

// TrustsUser reports whether user-installed CAs are among the trust
// anchors, and whether pinning is overridden for them.
func (c *DomainConfig) TrustsUser() (trusts, overridePins bool) {
	for _, a := range c.TrustAnchors {
		if a.Src == "user" {
			trusts = true
			overridePins = overridePins || a.OverridePins
		}
	}
	return trusts, overridePins
}

// NetworkSecurityConfig is a parsed network security configuration file.
type NetworkSecurityConfig struct {
	// Base is the <base-config>, or nil.
	Base *DomainConfig
	// Domains holds every <domain-config>, flattened.
	Domains []DomainConfig
	// DebugOverrides is the <debug-overrides>, or nil. It only applies when
	// the app is debuggable.
	DebugOverrides *DomainConfig
}

// parseNSC decodes a network security configuration. Its attributes have
// no resource IDs: Android's parser reads them by name.
func parseNSC(doc *axml.Document) *NetworkSecurityConfig {
	nsc := &NetworkSecurityConfig{}
	for _, el := range doc.Root.Children {
		switch el.Name {
		case "base-config":
			if nsc.Base == nil {
				c := parseDomainConfig(el, nil)
				nsc.Base = &c
			}
		case "domain-config":
			nsc.Domains = append(nsc.Domains, flattenDomainConfigs(el, nil)...)
		case "debug-overrides":
			if nsc.DebugOverrides == nil {
				c := parseDomainConfig(el, nil)
				nsc.DebugOverrides = &c
			}
		}
	}
	return nsc
}

// flattenDomainConfigs returns el and its nested domain-configs, each
// inheriting unset values from its parent.
func flattenDomainConfigs(el *axml.Element, parent *DomainConfig) []DomainConfig {
	c := parseDomainConfig(el, parent)
	out := []DomainConfig{c}
	for _, child := range el.ChildrenNamed("domain-config") {
		out = append(out, flattenDomainConfigs(child, &c)...)
	}
	return out
}

func parseDomainConfig(el *axml.Element, parent *DomainConfig) DomainConfig {
	c := DomainConfig{Line: el.Line, CleartextPermitted: nscBool(el, "cleartextTrafficPermitted")}
	if parent != nil {
		if c.CleartextPermitted == nil {
			c.CleartextPermitted = parent.CleartextPermitted
		}
		c.TrustAnchors = parent.TrustAnchors
	}
	for _, d := range el.ChildrenNamed("domain") {
		inc := nscBool(d, "includeSubdomains")
		c.Domains = append(c.Domains, Domain{Name: d.Text, IncludeSubdomains: inc != nil && *inc})
	}
	for _, ta := range el.ChildrenNamed("trust-anchors") {
		c.TrustAnchors = []Certificates{}
		for _, cert := range ta.ChildrenNamed("certificates") {
			src := ""
			if a, ok := cert.AttrByName("", "src"); ok {
				src = a.Value.Str
				if a.Value.IsReference() {
					src = fmt.Sprintf("@0x%08x", a.Value.Data)
				}
			}
			op := nscBool(cert, "overridePins")
			c.TrustAnchors = append(c.TrustAnchors, Certificates{Src: src, OverridePins: op != nil && *op})
		}
	}
	return c
}

func nscBool(el *axml.Element, name string) *bool {
	a, ok := el.AttrByName("", name)
	if !ok {
		return nil
	}
	b, ok := valueBool(a.Value)
	if !ok {
		return nil
	}
	return &b
}

// defaultCleartext returns whether cleartext traffic is permitted when
// nothing says otherwise, for the given target SDK.
func defaultCleartext(targetSDK int) bool {
	return targetSDK < APIPie
}

// defaultTrustsUser returns whether user CAs are trusted when nothing says
// otherwise, for the given target SDK.
func defaultTrustsUser(targetSDK int) bool {
	return targetSDK < APINougat
}

// CleartextPermitted reports whether Android lets the app send cleartext
// (HTTP) traffic to host, following the network security configuration
// as Android does: the most specific matching domain-config, then the
// base-config, then the platform default for the target SDK. Without a
// configuration, android:usesCleartextTraffic decides. If the
// configuration could not be read, it answers true: nothing proves the
// traffic is blocked.
func (r *Result) CleartextPermitted(host string) bool {
	m := r.Manifest
	if m == nil {
		return true
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if m.Application.NetworkSecurityConfig.Type == android.TypeNull {
		if v := m.Application.UsesCleartextTraffic; v != nil {
			return *v
		}
		return defaultCleartext(m.TargetSDK)
	}
	nsc := r.NSC
	if nsc == nil {
		return true
	}
	best, bestLen := (*DomainConfig)(nil), -1
	for i := range nsc.Domains {
		for _, d := range nsc.Domains[i].Domains {
			name := strings.ToLower(strings.TrimSpace(d.Name))
			match := host == name || (d.IncludeSubdomains && strings.HasSuffix(host, "."+name))
			if match && len(name) > bestLen {
				best, bestLen = &nsc.Domains[i], len(name)
			}
		}
	}
	if best != nil && best.CleartextPermitted != nil {
		return *best.CleartextPermitted
	}
	if nsc.Base != nil && nsc.Base.CleartextPermitted != nil {
		return *nsc.Base.CleartextPermitted
	}
	return defaultCleartext(m.TargetSDK)
}
