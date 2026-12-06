// Package apk opens Android application packages (APK files) safely.
//
// APKs are ZIP archives and must be treated as hostile input: they can be
// zip bombs, contain path-traversal names or duplicate entries, or carry
// tampered headers meant to break analysis tools. This package never
// extracts anything to disk; it reads entries into memory under explicit
// size limits and records anomalies as warnings instead of failing the scan.
package apk

import (
	"archive/zip"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// ManifestPath is the location of the binary manifest inside an APK.
const ManifestPath = "AndroidManifest.xml"

// maxPrealloc caps the memory reserved up front from an entry's declared
// size, which is attacker-controlled.
const maxPrealloc = 16 << 20

// ErrLimitExceeded is returned when reading an entry would exceed a limit.
var ErrLimitExceeded = errors.New("size limit exceeded")

// ErrNotAPK is returned when the file is not a readable ZIP archive.
var ErrNotAPK = errors.New("not a valid APK (ZIP) file")

// Limits bounds the resources used while reading a package.
type Limits struct {
	// MaxEntries is the maximum number of entries in the archive.
	MaxEntries int
	// MaxEntrySize is the maximum uncompressed size of a single entry read.
	MaxEntrySize int64
	// MaxTotalRead is the maximum number of uncompressed bytes read across
	// all entries during the lifetime of the Package. Concurrent reads may
	// overshoot it by at most MaxEntrySize per reader.
	MaxTotalRead int64
}

// DefaultLimits are generous enough for large real-world apps and still
// stop decompression bombs.
var DefaultLimits = Limits{
	MaxEntries:   100_000,
	MaxEntrySize: 512 << 20, // 512 MiB
	MaxTotalRead: 4 << 30,   // 4 GiB
}

// Warning records an anomaly found in the archive. Anomalies do not stop
// the scan but may indicate tampering or evasion attempts.
type Warning struct {
	Entry   string `json:"entry,omitempty"`
	Message string `json:"message"`
}

// Entry is a file inside the package.
type Entry struct {
	// Name is the entry name exactly as stored in the central directory.
	Name string
	// Size is the uncompressed size declared in the central directory.
	// It is not trusted when reading.
	Size uint64
	// CompressedSize is the compressed size declared in the central directory.
	CompressedSize uint64
	// Method is the declared compression method.
	Method uint16

	file *zip.File
	pkg  *Package
}

// NativeLib is a shared library under lib/<abi>/.
type NativeLib struct {
	*Entry
	// ABI is the directory name, e.g. "arm64-v8a".
	ABI string
}

// Package is an opened APK.
type Package struct {
	// Path is the path the package was opened from.
	Path string
	// SHA256 is the hex-encoded SHA-256 digest of the whole file.
	SHA256 string
	// Size is the size of the file in bytes.
	Size int64

	mu       sync.Mutex
	warnings []Warning

	limits  Limits
	file    io.ReaderAt
	closer  io.Closer // nil for packages read from memory and bundle modules
	entries []*Entry
	byName  map[string]*Entry
	// read counts the bytes decompressed, shared by an app bundle and the
	// views of its modules so that MaxTotalRead bounds the whole file.
	read *atomic.Int64

	// Proto is true when the compiled XML files and the resource table
	// are in aapt2's protobuf format: in the modules of an app bundle.
	Proto bool
	// origin maps the entry names of a bundle module view to the names
	// in the bundle; nil otherwise.
	origin map[string]string
	// classes maps obfuscated class names back to the original ones.
	classes ClassMapper
}

// Open opens the APK at path with the given limits. A zero field in limits
// takes the value from DefaultLimits. The caller must Close the package.
func Open(path string, limits Limits) (*Package, error) {
	f, err := os.Open(path) // #nosec G304 -- the user chooses the file to scan
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	p, err := newPackage(f, info.Size(), path, limits)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	p.closer = f
	return p, nil
}

func newPackage(f io.ReaderAt, fileSize int64, path string, limits Limits) (*Package, error) {
	limits.MaxEntries = cmp.Or(limits.MaxEntries, DefaultLimits.MaxEntries)
	limits.MaxEntrySize = cmp.Or(limits.MaxEntrySize, DefaultLimits.MaxEntrySize)
	limits.MaxTotalRead = cmp.Or(limits.MaxTotalRead, DefaultLimits.MaxTotalRead)

	h := sha256.New()
	size, err := io.Copy(h, io.NewSectionReader(f, 0, fileSize))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	zr, err := zip.NewReader(f, size)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return nil, fmt.Errorf("%w: %w", ErrNotAPK, err)
	}
	if len(zr.File) > limits.MaxEntries {
		return nil, fmt.Errorf("%w: %d entries (limit %d)", ErrLimitExceeded, len(zr.File), limits.MaxEntries)
	}

	p := &Package{
		Path:   path,
		SHA256: hex.EncodeToString(h.Sum(nil)),
		Size:   size,
		limits: limits,
		file:   f,
		byName: make(map[string]*Entry, len(zr.File)),
		read:   new(atomic.Int64),
	}
	for _, zf := range zr.File {
		e := &Entry{
			Name:           zf.Name,
			Size:           zf.UncompressedSize64,
			CompressedSize: zf.CompressedSize64,
			Method:         zf.Method,
			file:           zf,
			pkg:            p,
		}
		if reason := unsafeName(zf.Name); reason != "" {
			p.warn(zf.Name, "suspicious entry name: "+reason)
		}
		if zf.Flags&0x1 != 0 {
			p.warn(zf.Name, "entry is flagged as encrypted (Android ignores this flag; possible anti-analysis trick)")
		}
		if _, dup := p.byName[zf.Name]; dup {
			// Android refuses to install packages with duplicate entries;
			// keep the first one and report the anomaly.
			p.warn(zf.Name, "duplicate entry name; only the first occurrence is analyzed")
			continue
		}
		p.byName[zf.Name] = e
		p.entries = append(p.entries, e)
	}
	return p, nil
}

// Close releases the underlying file.
func (p *Package) Close() error {
	if p.closer == nil {
		return nil
	}
	return p.closer.Close()
}

func (p *Package) warn(entry, msg string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.warnings = append(p.warnings, Warning{Entry: entry, Message: msg})
}

// Warnings returns the anomalies found so far while opening and reading.
// It is safe to call concurrently with Read.
func (p *Package) Warnings() []Warning {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.warnings)
}

// unsafeName reports why an entry name could be dangerous if extracted or
// confusing for tools, or "" if it looks fine.
func unsafeName(name string) string {
	switch {
	case name == "":
		return "empty name"
	case strings.ContainsRune(name, 0):
		return "contains a NUL byte"
	case strings.Contains(name, `\`):
		return "contains a backslash"
	case strings.HasPrefix(name, "/"):
		return "absolute path"
	case slices.Contains(strings.Split(name, "/"), ".."):
		return "path traversal (..)"
	}
	return ""
}

// Entries returns the entries in central-directory order, without duplicates.
func (p *Package) Entries() []*Entry {
	return p.entries
}

// Lookup returns the entry with the exact given name.
func (p *Package) Lookup(name string) (*Entry, bool) {
	e, ok := p.byName[name]
	return e, ok
}

// ReadFile reads the entry with the given name. It returns an error
// wrapping fs.ErrNotExist if there is no such entry.
func (p *Package) ReadFile(name string) ([]byte, error) {
	e, ok := p.byName[name]
	if !ok {
		return nil, fmt.Errorf("%s: %w", name, fs.ErrNotExist)
	}
	return e.Read()
}

// dexName matches classes.dex and classesN.dex with N >= 2; Android does
// not load classes1.dex nor names with leading zeros.
var dexName = regexp.MustCompile(`^classes([2-9]|[1-9][0-9]+)?\.dex$`)

// DEXFiles returns the DEX files Android loads: classes.dex, classes2.dex,
// classes3.dex... at the root of the archive, in loading order.
func (p *Package) DEXFiles() []*Entry {
	type numbered struct {
		n int
		e *Entry
	}
	var found []numbered
	for _, e := range p.entries {
		m := dexName.FindStringSubmatch(e.Name)
		if m == nil {
			continue
		}
		n := 1
		if m[1] != "" {
			var err error
			if n, err = strconv.Atoi(m[1]); err != nil {
				continue
			}
		}
		found = append(found, numbered{n, e})
	}
	slices.SortFunc(found, func(a, b numbered) int { return cmp.Compare(a.n, b.n) })
	out := make([]*Entry, len(found))
	for i, f := range found {
		out[i] = f.e
	}
	return out
}

// NativeLibs returns the shared libraries under lib/<abi>/, sorted by name.
func (p *Package) NativeLibs() []NativeLib {
	var out []NativeLib
	for _, e := range p.entries {
		parts := strings.Split(e.Name, "/")
		if len(parts) == 3 && parts[0] == "lib" && parts[1] != "" && strings.HasSuffix(parts[2], ".so") && len(parts[2]) > 3 {
			out = append(out, NativeLib{Entry: e, ABI: parts[1]})
		}
	}
	slices.SortFunc(out, func(a, b NativeLib) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// Match returns the entries whose name satisfies fn, in archive order.
func (p *Package) Match(fn func(name string) bool) []*Entry {
	var out []*Entry
	for _, e := range p.entries {
		if fn(e.Name) {
			out = append(out, e)
		}
	}
	return out
}

// IsDir reports whether the entry is a directory.
func (e *Entry) IsDir() bool {
	return strings.HasSuffix(e.Name, "/")
}

// Read decompresses the entry into memory. The declared sizes are not
// trusted: decompression stops as soon as a limit is reached.
//
// Entries with an unknown compression method whose compressed and
// uncompressed sizes match are read as stored, as Android does; this
// defeats a known anti-analysis trick.
func (e *Entry) Read() ([]byte, error) {
	p := e.pkg
	rc, err := e.file.Open()
	if errors.Is(err, zip.ErrAlgorithm) && e.CompressedSize == e.Size {
		p.warn(e.Name, fmt.Sprintf("unknown compression method %d; read as stored", e.Method))
		return e.readRawStored()
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", e.Name, err)
	}
	defer rc.Close()
	return e.readLimited(rc)
}

func (e *Entry) readRawStored() ([]byte, error) {
	r, err := e.file.OpenRaw()
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", e.Name, err)
	}
	data, err := e.readLimited(r)
	if err != nil {
		return nil, err
	}
	if crc32.ChecksumIEEE(data) != e.file.CRC32 {
		return nil, fmt.Errorf("read %s: %w", e.Name, zip.ErrChecksum)
	}
	return data, nil
}

// CopyTo decompresses the entry into w under the same limits as Read,
// without holding it in memory, e.g. to spill an APK nested in a bundle
// to a temporary file.
func (e *Entry) CopyTo(w io.Writer) (int64, error) {
	p := e.pkg
	rc, err := e.file.Open()
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", e.Name, err)
	}
	defer rc.Close()
	limit := max(0, min(p.limits.MaxEntrySize, p.limits.MaxTotalRead-p.read.Load()))
	n, err := io.Copy(w, io.LimitReader(rc, limit+1))
	p.read.Add(n)
	if err != nil {
		return n, fmt.Errorf("read %s: %w", e.Name, err)
	}
	if n > limit {
		return n, fmt.Errorf("read %s: %w: more than %d bytes", e.Name, ErrLimitExceeded, limit)
	}
	return n, nil
}

func (e *Entry) readLimited(r io.Reader) ([]byte, error) {
	p := e.pkg
	limit := max(0, min(p.limits.MaxEntrySize, p.limits.MaxTotalRead-p.read.Load()))
	var buf bytes.Buffer
	buf.Grow(int(min(e.Size, maxPrealloc, uint64(limit)))) // #nosec G115 -- bounded by maxPrealloc
	n, err := io.Copy(&buf, io.LimitReader(r, limit+1))
	p.read.Add(n)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", e.Name, err)
	}
	if n > limit {
		return nil, fmt.Errorf("read %s: %w: more than %d bytes", e.Name, ErrLimitExceeded, limit)
	}
	return buf.Bytes(), nil
}
