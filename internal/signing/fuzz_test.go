package signing

import (
	"testing"
)

// The signature parsers read attacker-controlled bytes: they must never
// panic or hang, whatever the input.

func FuzzParsePKCS7(f *testing.F) {
	f.Add([]byte{0x30, 0x03, 0x06, 0x01, 0x00})
	f.Add([]byte("junk"))
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = parsePKCS7(b)
	})
}

func FuzzSchemeCertificates(f *testing.F) {
	f.Add(lp(lp(lp(lp(lp(), lp([]byte("cert")), lp())))))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = schemeCertificates(b)
	})
}

func FuzzParseCertificate(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(_ *testing.T, b []byte) {
		if c, err := parseCertificate(b); err == nil {
			_ = c.fingerprint()
			_ = c.subject.String()
		}
	})
}
