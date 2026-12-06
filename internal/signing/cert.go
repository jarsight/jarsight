package signing

import (
	"crypto/dsa" //nolint:staticcheck // old Android apps are still signed with DSA keys
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"time"
)

// certificate holds the fields of an X.509 certificate that the checks
// need. It is parsed with encoding/asn1 rather than crypto/x509, which
// rejects certificates that Android accepts, such as negative serial
// numbers, common in old self-signed app certificates.
type certificate struct {
	der          []byte
	subject      pkix.Name
	notBefore    time.Time
	notAfter     time.Time
	keyAlgorithm string
	keyBits      int
}

type asn1Certificate struct {
	TBS       asn1TBS
	Algorithm pkix.AlgorithmIdentifier
	Signature asn1.BitString
}

type asn1TBS struct {
	Version   int `asn1:"optional,explicit,default:0,tag:0"`
	Serial    *big.Int
	Algorithm pkix.AlgorithmIdentifier
	Issuer    asn1.RawValue
	Validity  struct{ NotBefore, NotAfter time.Time }
	Subject   asn1.RawValue
	PublicKey asn1.RawValue
}

func parseCertificate(der []byte) (*certificate, error) {
	var c asn1Certificate
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		return nil, err
	}
	var rdn pkix.RDNSequence
	if _, err := asn1.Unmarshal(c.TBS.Subject.FullBytes, &rdn); err != nil {
		return nil, err
	}
	cert := &certificate{
		der:       der,
		notBefore: c.TBS.Validity.NotBefore,
		notAfter:  c.TBS.Validity.NotAfter,
	}
	cert.subject.FillFromRDNSequence(&rdn)
	cert.keyAlgorithm, cert.keyBits = keyInfo(c.TBS.PublicKey.FullBytes)
	return cert, nil
}

// keyInfo returns the public key algorithm and size, or "unknown".
func keyInfo(spki []byte) (string, int) {
	key, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		var info struct {
			Algorithm pkix.AlgorithmIdentifier
			Key       asn1.BitString
		}
		if _, err := asn1.Unmarshal(spki, &info); err == nil && info.Algorithm.Algorithm.Equal(oidDSA) {
			return "DSA", 0
		}
		return "unknown", 0
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *dsa.PublicKey:
		return "DSA", k.P.BitLen()
	case *ecdsa.PublicKey:
		return "EC", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	}
	return "unknown", 0
}

var oidDSA = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}

func (c *certificate) fingerprint() string {
	sum := sha256.Sum256(c.der)
	return hex.EncodeToString(sum[:])
}

// isDebug reports whether the certificate is the one the Android SDK
// generates for debug builds (CN=Android Debug, O=Android, C=US).
func (c *certificate) isDebug() bool {
	return c.subject.CommonName == "Android Debug"
}

var errNoCertificate = errors.New("no certificate")
