package signing

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// IDs of the APK Signing Block pairs for each scheme.
const (
	idV2  = 0x7109871a
	idV3  = 0xf05368c0
	idV31 = 0x1b93ad61
)

// maxSigners caps the signers read from one scheme block.
const maxSigners = 16

// lengthPrefixed splits a sequence of uint32 length-prefixed values, the
// encoding used throughout the v2/v3 blocks.
func lengthPrefixed(b []byte) ([][]byte, error) {
	var out [][]byte
	for len(b) > 0 {
		v, rest, err := next(b)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		b = rest
	}
	return out, nil
}

func next(b []byte) (value, rest []byte, err error) {
	if len(b) < 4 {
		return nil, nil, errors.New("truncated length")
	}
	n := binary.LittleEndian.Uint32(b)
	if int64(n) > int64(len(b)-4) {
		return nil, nil, fmt.Errorf("length %d exceeds the %d bytes left", n, len(b)-4)
	}
	return b[4 : 4+n], b[4+n:], nil
}

// schemeCertificates returns the certificates of every signer in a v2 or
// v3 scheme block. Both start each signer with the same "signed data"
// layout: digests, then certificates.
func schemeCertificates(value []byte) ([]*certificate, error) {
	seq, rest, err := next(value)
	if err != nil {
		return nil, fmt.Errorf("signers: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("trailing data after signers")
	}
	signers, err := lengthPrefixed(seq)
	if err != nil {
		return nil, fmt.Errorf("signers: %w", err)
	}
	if len(signers) == 0 {
		return nil, errors.New("no signer")
	}
	var certs []*certificate
	for i, signer := range signers {
		if i == maxSigners {
			break
		}
		signedData, _, err := next(signer)
		if err != nil {
			return nil, fmt.Errorf("signer %d: signed data: %w", i+1, err)
		}
		_, afterDigests, err := next(signedData)
		if err != nil {
			return nil, fmt.Errorf("signer %d: digests: %w", i+1, err)
		}
		certSeq, _, err := next(afterDigests)
		if err != nil {
			return nil, fmt.Errorf("signer %d: certificates: %w", i+1, err)
		}
		ders, err := lengthPrefixed(certSeq)
		if err != nil {
			return nil, fmt.Errorf("signer %d: certificates: %w", i+1, err)
		}
		if len(ders) == 0 {
			return nil, fmt.Errorf("signer %d: %w", i+1, errNoCertificate)
		}
		// The first certificate is the signer's; others are its chain.
		cert, err := parseCertificate(ders[0])
		if err != nil {
			return nil, fmt.Errorf("signer %d: certificate: %w", i+1, err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}
