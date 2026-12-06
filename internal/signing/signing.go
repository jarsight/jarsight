// Package signing reads the signatures of an APK (schemes v1, v2, v3 and
// v3.1), describes the signers' certificates and checks them for weak or
// debug signing. It does not verify signatures: use apksigner for that.
package signing

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
)

// Rule identifiers. They are stable: never renumber or reuse them.
const (
	RuleDebugCertificate = "JRS-SIGN-001"
	RuleV1Only           = "JRS-SIGN-002"
	RuleWeakKey          = "JRS-SIGN-003"
	RuleWeakDigest       = "JRS-SIGN-004"
	RuleExpired          = "JRS-SIGN-005"
)

const (
	schemesDoc = "https://source.android.com/docs/security/features/apksigning"
	signingDoc = "https://developer.android.com/studio/publish/app-signing"
)

// now is replaced in tests.
var now = time.Now

// Result is the outcome of the signature analysis.
type Result struct {
	// Signing is nil when the package has no readable signature.
	Signing  *finding.Signing
	Findings []finding.Finding
	Warnings []finding.Warning
}

type signer struct {
	cert    *certificate
	schemes []string
	path    string // where the certificate was read
}

// Analyze reads the package's signatures and checks them.
func Analyze(pkg *apk.Package) *Result {
	res := &Result{}
	warn := func(path, format string, args ...any) {
		res.Warnings = append(res.Warnings, finding.Warning{Path: path, Message: fmt.Sprintf(format, args...)})
	}

	var schemes []string
	var signers []*signer
	addCert := func(c *certificate, scheme, path string) {
		fp := c.fingerprint()
		for _, s := range signers {
			if s.cert.fingerprint() == fp {
				if !slices.Contains(s.schemes, scheme) {
					s.schemes = append(s.schemes, scheme)
				}
				return
			}
		}
		signers = append(signers, &signer{cert: c, schemes: []string{scheme}, path: path})
	}

	v1, errs := readV1(pkg)
	for _, err := range errs {
		warn("", "%v", err)
	}
	var v1Digests []string
	if len(v1) > 0 {
		schemes = append(schemes, "v1")
		for _, s := range v1 {
			addCert(s.certs[0], "v1", s.path)
			v1Digests = append(v1Digests, s.digests...)
		}
	}

	pairs, err := pkg.SigningBlock()
	if err != nil && !errors.Is(err, apk.ErrNoSigningBlock) {
		warn("", "cannot read the APK Signing Block: %v", err)
	}
	for _, scheme := range []struct {
		id   uint32
		name string
	}{{idV2, "v2"}, {idV3, "v3"}, {idV31, "v3.1"}} {
		i := slices.IndexFunc(pairs, func(p apk.SigningBlockPair) bool { return p.ID == scheme.id })
		if i < 0 {
			continue
		}
		schemes = append(schemes, scheme.name)
		certs, err := schemeCertificates(pairs[i].Value)
		if err != nil {
			warn("", "cannot read the %s signature: %v", scheme.name, err)
		}
		for _, c := range certs {
			addCert(c, scheme.name, "APK Signing Block")
		}
	}

	if len(schemes) == 0 {
		warn("", "the APK is not signed; Android refuses to install unsigned apps")
		return res
	}
	res.Signing = &finding.Signing{Schemes: schemes}
	for _, s := range signers {
		res.Signing.Certificates = append(res.Signing.Certificates, finding.Certificate{
			Subject:      s.cert.subject.String(),
			SHA256:       s.cert.fingerprint(),
			NotBefore:    s.cert.notBefore.UTC(),
			NotAfter:     s.cert.notAfter.UTC(),
			KeyAlgorithm: s.cert.keyAlgorithm,
			KeyBits:      s.cert.keyBits,
			Schemes:      s.schemes,
		})
	}
	c := checker{schemes: schemes, signers: signers, v1Digests: v1Digests}
	res.Findings = c.run()
	return res
}

type checker struct {
	schemes   []string
	signers   []*signer
	v1Digests []string
	out       []finding.Finding
}

func (c *checker) add(f finding.Finding, s *signer) {
	f.Category = finding.CategorySigning
	if s != nil {
		f.Location = finding.Location{Path: s.path, Detail: "certificate " + short(s.cert.subject.String())}
	} else {
		f.Location = finding.Location{Path: "APK signature"}
	}
	c.out = append(c.out, f)
}

func (c *checker) run() []finding.Finding {
	for _, s := range c.signers {
		c.debug(s)
		c.weakKey(s)
		c.expired(s)
	}
	c.v1Only()
	return c.out
}

func (c *checker) v1OnlySigned() bool {
	return len(c.schemes) == 1 && c.schemes[0] == "v1"
}

func (c *checker) debug(s *signer) {
	if !s.cert.isDebug() {
		return
	}
	c.add(finding.Finding{
		RuleID:   RuleDebugCertificate,
		Severity: finding.SeverityMedium,
		Title:    "APK signed with the Android debug certificate",
		Description: "The app is signed with the key the Android SDK generates for debug builds, kept with a " +
			"well-known password on the developer's machine. It is a debug build, or a release signed with " +
			"the wrong key: updates signed with that key would be accepted as genuine. Sign releases with a " +
			"dedicated release key.",
		Evidence:   s.cert.subject.String(),
		References: []string{signingDoc},
	}, s)
}

// minKeyBits is the minimum size accepted for RSA and DSA keys.
const minKeyBits = 2048

func (c *checker) weakKey(s *signer) {
	alg, bits := s.cert.keyAlgorithm, s.cert.keyBits
	var sev finding.Severity
	switch {
	case (alg == "RSA" || alg == "DSA") && bits > 0 && bits < 1024:
		sev = finding.SeverityHigh
	case (alg == "RSA" || alg == "DSA") && bits > 0 && bits < minKeyBits:
		sev = finding.SeverityMedium
	case alg == "EC" && bits > 0 && bits < 224:
		sev = finding.SeverityHigh
	default:
		return
	}
	c.add(finding.Finding{
		RuleID:   RuleWeakKey,
		Severity: sev,
		Title:    fmt.Sprintf("APK signed with a weak %d-bit %s key", bits, alg),
		Description: "The signing key is shorter than current recommendations (2048 bits for RSA and DSA). " +
			"Whoever can factor or break it can sign updates that Android accepts as genuine. The key cannot " +
			"simply be replaced: rotate it with APK signature scheme v3 (key rotation) or Play App Signing.",
		Evidence:   fmt.Sprintf("%s %d bits", alg, bits),
		CWE:        []string{"CWE-326"},
		References: []string{schemesDoc},
	}, s)
}

func (c *checker) expired(s *signer) {
	if s.cert.notAfter.IsZero() || !s.cert.notAfter.Before(now()) {
		return
	}
	c.add(finding.Finding{
		RuleID:   RuleExpired,
		Severity: finding.SeverityLow,
		Title:    "Signing certificate has expired",
		Description: "The certificate's validity ended. Android still installs and updates the app, since " +
			"it does not check certificate dates, but Google Play rejects new apps whose certificate expires " +
			"before 2033, and an expired certificate often means an old, unmaintained key.",
		Evidence:   "not after " + s.cert.notAfter.UTC().Format(time.DateOnly),
		References: []string{signingDoc},
	}, s)
}

func (c *checker) v1Only() {
	if !c.v1OnlySigned() {
		return
	}
	c.add(finding.Finding{
		RuleID:   RuleV1Only,
		Severity: finding.SeverityMedium,
		Title:    "APK signed only with the v1 (JAR) scheme",
		Description: "Without a v2 or later signature, only the archive entries are signed, not the whole " +
			"file. On Android 5.0 to 8.0 without the December 2017 patch, code can be prepended to the APK " +
			"without breaking the signature (Janus, CVE-2017-13156). Apps targeting Android 11 or later must " +
			"also be signed with v2. Sign with schemes v2 and v3.",
		Evidence:   "schemes: v1",
		CWE:        []string{"CWE-347"},
		References: []string{schemesDoc, "https://nvd.nist.gov/vuln/detail/CVE-2017-13156"},
	}, nil)
	var weak []string
	for _, d := range c.v1Digests {
		if (d == "MD5" || d == "SHA-1") && !slices.Contains(weak, d) {
			weak = append(weak, d)
		}
	}
	if len(weak) == 0 {
		return
	}
	sev := finding.SeverityLow
	if slices.Contains(weak, "MD5") {
		sev = finding.SeverityMedium
	}
	c.add(finding.Finding{
		RuleID:   RuleWeakDigest,
		Severity: sev,
		Title:    "v1 signature uses a weak digest (" + strings.Join(weak, ", ") + ")",
		Description: "The only signature of the APK uses a broken hash function, which weakens the protection " +
			"against tampering. Sign with schemes v2 and v3, which use SHA-256 or stronger.",
		Evidence:   "digest: " + strings.Join(weak, ", "),
		CWE:        []string{"CWE-328"},
		References: []string{schemesDoc},
	}, nil)
}

// maxSubject caps the certificate subject quoted in locations.
const maxSubject = 80

func short(s string) string {
	if len(s) <= maxSubject {
		return s
	}
	return strings.ToValidUTF8(s[:maxSubject], "") + "…"
}
