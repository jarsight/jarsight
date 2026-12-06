package apk

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// APK Signing Block, used by signature schemes v2 and later:
// https://source.android.com/docs/security/features/apksigning/v2#apk-signing-block
const (
	sigBlockMagic = "APK Sig Block 42"
	// maxSigBlock caps the block size read; real blocks are a few KiB to
	// a few hundred KiB (padding, source stamps).
	maxSigBlock = 64 << 20
	eocdMinSize = 22
	eocdMaxScan = eocdMinSize + 0xffff
)

// ErrNoSigningBlock is returned when the package has no APK Signing Block,
// i.e. it is signed only with the v1 (JAR) scheme, or not at all.
var ErrNoSigningBlock = errors.New("no APK Signing Block")

// SigningBlockPair is an ID-value pair of the APK Signing Block.
type SigningBlockPair struct {
	ID    uint32
	Value []byte
}

// SigningBlock returns the ID-value pairs of the APK Signing Block, which
// sits right before the ZIP central directory. It does not verify any
// signature.
func (p *Package) SigningBlock() ([]SigningBlockPair, error) {
	cdOffset, err := p.centralDirectoryOffset()
	if err != nil {
		return nil, err
	}
	if cdOffset < 32 {
		return nil, ErrNoSigningBlock
	}
	var footer [24]byte
	if _, err := p.file.ReadAt(footer[:], cdOffset-24); err != nil {
		return nil, fmt.Errorf("read signing block footer: %w", err)
	}
	if string(footer[8:]) != sigBlockMagic {
		return nil, ErrNoSigningBlock
	}
	size := binary.LittleEndian.Uint64(footer[:8])
	if size < 24 || size > maxSigBlock || int64(size)+8 > cdOffset {
		return nil, fmt.Errorf("APK Signing Block: invalid size %d", size)
	}
	block := make([]byte, size+8)
	if _, err := p.file.ReadAt(block, cdOffset-int64(size)-8); err != nil {
		return nil, fmt.Errorf("read APK Signing Block: %w", err)
	}
	if binary.LittleEndian.Uint64(block[:8]) != size {
		return nil, errors.New("APK Signing Block: header and footer sizes differ")
	}
	return parseSigningPairs(block[8 : len(block)-24])
}

func parseSigningPairs(b []byte) ([]SigningBlockPair, error) {
	var pairs []SigningBlockPair
	for len(b) > 0 {
		if len(b) < 12 {
			return pairs, errors.New("APK Signing Block: truncated pair")
		}
		n := binary.LittleEndian.Uint64(b[:8])
		if n < 4 || n > uint64(len(b)-8) { //nolint:gosec // len(b) >= 12 here
			return pairs, fmt.Errorf("APK Signing Block: invalid pair length %d", n)
		}
		pairs = append(pairs, SigningBlockPair{
			ID:    binary.LittleEndian.Uint32(b[8:12]),
			Value: b[12 : 8+n],
		})
		b = b[8+n:]
	}
	return pairs, nil
}

// centralDirectoryOffset reads the offset of the central directory from
// the End of Central Directory record.
func (p *Package) centralDirectoryOffset() (int64, error) {
	n := min(int64(eocdMaxScan), p.Size)
	tail := make([]byte, n)
	if _, err := p.file.ReadAt(tail, p.Size-n); err != nil && !errors.Is(err, io.EOF) {
		return 0, fmt.Errorf("read end of central directory: %w", err)
	}
	for i := len(tail) - eocdMinSize; i >= 0; i-- {
		if !bytes.Equal(tail[i:i+4], []byte("PK\x05\x06")) {
			continue
		}
		// The comment length must reach exactly the end of the file.
		if int(binary.LittleEndian.Uint16(tail[i+20:i+22])) != len(tail)-i-eocdMinSize {
			continue
		}
		off := binary.LittleEndian.Uint32(tail[i+16 : i+20])
		if off == 0xffffffff {
			return 0, errors.New("ZIP64 archives are not supported for signature reading")
		}
		return int64(off), nil
	}
	return 0, errors.New("end of central directory not found")
}
