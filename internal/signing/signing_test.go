package signing

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/rules/rulestest"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

var testNow = time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

func TestMain(m *testing.M) {
	now = func() time.Time { return testNow }
	m.Run()
}

type certOpts struct {
	cn       string
	rsaBits  int // 0: EC P-256
	notAfter time.Time
	serial   int64
}

var keyCache = map[int]any{}

func makeCert(t *testing.T, o certOpts) []byte {
	t.Helper()
	key, ok := keyCache[o.rsaBits]
	if !ok {
		var err error
		if o.rsaBits == 0 {
			key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		} else {
			key, err = rsa.GenerateKey(rand.Reader, o.rsaBits) //nolint:gosec // weak keys are what the tests are about
		}
		if err != nil {
			t.Fatal(err)
		}
		keyCache[o.rsaBits] = key
	}
	if o.notAfter.IsZero() {
		o.notAfter = testNow.AddDate(30, 0, 0)
	}
	if o.serial == 0 {
		o.serial = 1
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(o.serial),
		Subject:      pkix.Name{CommonName: o.cn, Organization: []string{"Example"}, Country: []string{"US"}},
		NotBefore:    testNow.AddDate(-5, 0, 0),
		NotAfter:     o.notAfter,
	}
	var pub any
	switch k := key.(type) {
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// pkcs7 builds a v1 signature block: SignedData with the certificate and
// one signer using the given digest OID. The signature itself is fake.
func pkcs7(t *testing.T, cert []byte, digest asn1.ObjectIdentifier) []byte {
	t.Helper()
	sd := signedData{
		Version:          1,
		DigestAlgorithms: asn1.RawValue{FullBytes: mustMarshal(t, []pkix.AlgorithmIdentifier{{Algorithm: digest}}, "set")},
		ContentInfo:      contentInfo{ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}},
		Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: cert},
		SignerInfos: []signerInfo{{
			Version:            1,
			IssuerAndSerial:    asn1.RawValue{FullBytes: mustMarshal(t, struct{ A int }{1}, "")},
			DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: digest},
			SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}},
			Signature:          []byte("fake"),
		}},
	}
	inner := mustMarshal(t, sd, "")
	return mustMarshal(t, contentInfo{
		ContentType: oidSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner},
	}, "")
}

func mustMarshal(t *testing.T, v any, params string) []byte {
	t.Helper()
	b, err := asn1.MarshalWithParams(v, params)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func lp(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = binary.LittleEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

// schemeBlock builds a v2/v3 scheme value with one signer per certificate.
func schemeBlock(certs ...[]byte) []byte {
	var signers [][]byte
	for _, c := range certs {
		signedData := lp(lp(), lp(c), lp())
		signers = append(signers, lp(signedData, lp(), []byte("pubkey")))
	}
	return lp(lp(signers...))
}

var (
	oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidMD5    = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 5}
)

func analyze(t *testing.T, a *apkgen.APK) *Result {
	t.Helper()
	pkg, err := apk.Open(a.WriteFile(t), apk.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pkg.Close() })
	res := Analyze(pkg)
	rulestest.Check(t, res.Findings)
	return res
}

func TestAnalyze(t *testing.T) {
	good := makeCert(t, certOpts{cn: "Release"})
	debug := makeCert(t, certOpts{cn: "Android Debug"})
	weak := makeCert(t, certOpts{cn: "Old", rsaBits: 1024})
	expired := makeCert(t, certOpts{cn: "Expired", notAfter: testNow.AddDate(-1, 0, 0)})
	// crypto/x509 refuses to create (or parse) negative serial numbers,
	// which old Android certificates have: encode 0x0180 and flip it to
	// 0x8180, a minimally encoded negative number.
	negative := makeCert(t, certOpts{cn: "Negative serial", serial: 0x0180})
	i := bytes.Index(negative, []byte{0x02, 0x02, 0x01, 0x80})
	if i < 0 {
		t.Fatal("serial not found")
	}
	negative[i+2] = 0x81
	if _, err := x509.ParseCertificate(negative); err == nil {
		t.Fatal("crypto/x509 accepts the negative serial: the test no longer proves anything")
	}

	tests := []struct {
		name    string
		apk     func() *apkgen.APK
		schemes []string
		rules   []string
	}{
		{"v1+v2+v3", func() *apkgen.APK {
			return apkgen.New().Add("META-INF/CERT.RSA", pkcs7(t, good, oidSHA256)).
				SigningBlock(idV2, schemeBlock(good)).SigningBlock(idV3, schemeBlock(good))
		}, []string{"v1", "v2", "v3"}, nil},
		{"v2 only", func() *apkgen.APK {
			return apkgen.New().SigningBlock(idV2, schemeBlock(good)).SigningBlock(0x42726577, make([]byte, 64))
		}, []string{"v2"}, nil},
		{"debug", func() *apkgen.APK { return apkgen.New().SigningBlock(idV2, schemeBlock(debug)) },
			[]string{"v2"}, []string{RuleDebugCertificate}},
		{"v1 only, SHA-256", func() *apkgen.APK { return apkgen.New().Add("META-INF/CERT.RSA", pkcs7(t, good, oidSHA256)) },
			[]string{"v1"}, []string{RuleV1Only}},
		{"v1 only, SHA-1", func() *apkgen.APK { return apkgen.New().Add("META-INF/KEY.EC", pkcs7(t, good, oidSHA1)) },
			[]string{"v1"}, []string{RuleV1Only, RuleWeakDigest}},
		{"weak digest ignored with v2", func() *apkgen.APK {
			return apkgen.New().Add("META-INF/CERT.RSA", pkcs7(t, good, oidMD5)).SigningBlock(idV2, schemeBlock(good))
		}, []string{"v1", "v2"}, nil},
		{"weak key", func() *apkgen.APK { return apkgen.New().SigningBlock(idV3, schemeBlock(weak)) },
			[]string{"v3"}, []string{RuleWeakKey}},
		{"expired", func() *apkgen.APK { return apkgen.New().SigningBlock(idV31, schemeBlock(expired)) },
			[]string{"v3.1"}, []string{RuleExpired}},
		{"negative serial", func() *apkgen.APK { return apkgen.New().SigningBlock(idV2, schemeBlock(negative)) },
			[]string{"v2"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := analyze(t, tt.apk())
			if len(res.Warnings) != 0 {
				t.Errorf("warnings: %v", res.Warnings)
			}
			if res.Signing == nil || !slices.Equal(res.Signing.Schemes, tt.schemes) {
				t.Fatalf("signing = %+v", res.Signing)
			}
			if len(res.Signing.Certificates) != 1 || len(res.Signing.Certificates[0].SHA256) != 64 {
				t.Errorf("certificates = %+v", res.Signing.Certificates)
			}
			var rules []string
			for _, f := range res.Findings {
				rules = append(rules, f.RuleID)
				if f.Category != finding.CategorySigning || f.Title == "" || f.Location.Path == "" {
					t.Errorf("finding = %+v", f)
				}
			}
			slices.Sort(rules)
			if !slices.Equal(rules, tt.rules) {
				t.Errorf("rules = %v, want %v", rules, tt.rules)
			}
		})
	}
}

func TestCertificateDetails(t *testing.T) {
	der := makeCert(t, certOpts{cn: "Release", rsaBits: 2048})
	other := makeCert(t, certOpts{cn: "Rotated"})
	res := analyze(t, apkgen.New().Add("META-INF/CERT.RSA", pkcs7(t, der, oidSHA256)).
		SigningBlock(idV2, schemeBlock(der)).SigningBlock(idV3, schemeBlock(other)))
	certs := res.Signing.Certificates
	if len(certs) != 2 {
		t.Fatalf("certificates = %+v", certs)
	}
	c := certs[0]
	if c.KeyAlgorithm != "RSA" || c.KeyBits != 2048 || !strings.Contains(c.Subject, "CN=Release") ||
		!slices.Equal(c.Schemes, []string{"v1", "v2"}) || !c.NotAfter.After(testNow) {
		t.Errorf("certificate = %+v", c)
	}
	if certs[1].KeyAlgorithm != "EC" || certs[1].KeyBits != 256 || !slices.Equal(certs[1].Schemes, []string{"v3"}) {
		t.Errorf("rotated = %+v", certs[1])
	}
}

func TestUnsignedAndBroken(t *testing.T) {
	tests := []struct {
		name string
		apk  *apkgen.APK
		warn string
	}{
		{"unsigned", apkgen.New().Add("classes.dex", []byte("x")), "not signed"},
		{"broken v1", apkgen.New().Add("META-INF/CERT.RSA", []byte("junk")), "cannot parse v1 signature"},
		{"broken v2", apkgen.New().SigningBlock(idV2, []byte{9, 9}), "cannot read the v2 signature"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := analyze(t, tt.apk)
			if !slices.ContainsFunc(res.Warnings, func(w finding.Warning) bool { return strings.Contains(w.Message, tt.warn) }) {
				t.Errorf("warnings = %v", res.Warnings)
			}
			if len(res.Findings) != 0 {
				t.Errorf("findings = %v", res.Findings)
			}
		})
	}
}

func TestSchemeCertificatesRejects(t *testing.T) {
	good := makeCert(t, certOpts{cn: "x"})
	tests := map[string][]byte{
		"empty":          {},
		"no signers":     lp(lp()),
		"length overrun": {0xff, 0, 0, 0},
		"trailing":       append(schemeBlock(good), 1),
		"no certificate": lp(lp(lp(lp(lp(), lp(), lp())))),
		"bad cert":       lp(lp(lp(lp(lp(), lp([]byte("junk")), lp())))),
	}
	for name, b := range tests {
		if _, err := schemeCertificates(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestIsV1SignatureFile(t *testing.T) {
	for name, want := range map[string]bool{
		"META-INF/CERT.RSA": true, "META-INF/key.ec": true, "META-INF/A.DSA": true,
		"META-INF/CERT.SF": false, "META-INF/x/CERT.RSA": false, "assets/CERT.RSA": false,
	} {
		if got := isV1SignatureFile(name); got != want {
			t.Errorf("%s = %v", name, got)
		}
	}
}
