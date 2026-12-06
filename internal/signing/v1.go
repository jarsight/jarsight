package signing

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/jarsight/jarsight/internal/apk"
)

// v1 (JAR) signatures: a PKCS#7 SignedData block in META-INF/*.RSA, *.DSA
// or *.EC, holding the signer's certificate.

var oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

// Digest algorithms used by v1 signers.
var digestNames = map[string]string{
	"1.2.840.113549.2.5":     "MD5",
	"1.3.14.3.2.26":          "SHA-1",
	"2.16.840.1.101.3.4.2.4": "SHA-224",
	"2.16.840.1.101.3.4.2.1": "SHA-256",
	"2.16.840.1.101.3.4.2.2": "SHA-384",
	"2.16.840.1.101.3.4.2.3": "SHA-512",
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type signedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	ContentInfo      contentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      []signerInfo  `asn1:"set"`
}

type signerInfo struct {
	Version            int
	IssuerAndSerial    asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	AuthAttributes     asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnauthAttributes   asn1.RawValue `asn1:"optional,tag:1"`
}

// v1Signature is a parsed META-INF signature block.
type v1Signature struct {
	path    string
	certs   []*certificate
	digests []string // digest algorithm names of the signers
}

// isV1SignatureFile reports whether name is a JAR signature block.
func isV1SignatureFile(name string) bool {
	dir, base := path.Split(name)
	if dir != "META-INF/" {
		return false
	}
	ext := strings.ToUpper(path.Ext(base))
	return ext == ".RSA" || ext == ".DSA" || ext == ".EC"
}

func readV1(pkg *apk.Package) ([]v1Signature, []error) {
	var sigs []v1Signature
	var errs []error
	for _, e := range pkg.Match(isV1SignatureFile) {
		data, err := pkg.ReadFile(e.Name)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", e.Name, err))
			continue
		}
		sig, err := parsePKCS7(data)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: cannot parse v1 signature: %w", e.Name, err))
			continue
		}
		sig.path = e.Name
		sigs = append(sigs, sig)
	}
	return sigs, errs
}

func parsePKCS7(data []byte) (v1Signature, error) {
	var sig v1Signature
	var ci contentInfo
	if _, err := asn1.Unmarshal(data, &ci); err != nil {
		return sig, err
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return sig, fmt.Errorf("content type %v is not SignedData", ci.ContentType)
	}
	var sd signedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return sig, err
	}
	for rest := sd.Certificates.Bytes; len(rest) > 0; {
		var raw asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &raw); err != nil {
			return sig, err
		}
		cert, err := parseCertificate(raw.FullBytes)
		if err != nil {
			return sig, fmt.Errorf("certificate: %w", err)
		}
		sig.certs = append(sig.certs, cert)
	}
	if len(sig.certs) == 0 {
		return sig, errNoCertificate
	}
	if len(sd.SignerInfos) == 0 {
		return sig, errors.New("no signer")
	}
	for _, si := range sd.SignerInfos {
		name, ok := digestNames[si.DigestAlgorithm.Algorithm.String()]
		if !ok {
			name = si.DigestAlgorithm.Algorithm.String()
		}
		sig.digests = append(sig.digests, name)
	}
	return sig, nil
}
