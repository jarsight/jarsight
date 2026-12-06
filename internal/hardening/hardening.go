// Package hardening checks the native libraries of a package (lib/<abi>/
// *.so) for the exploit mitigations a compiler and linker can add, as
// checksec does: non-executable stack and data, position-independent code,
// read-only relocations and stack canaries.
//
// _FORTIFY_SOURCE is not checked: with Android's libc, a fortified library
// often calls no __*_chk function at all, because the checks are resolved
// at compile time, so their absence proves nothing.
//
// Findings are grouped by rule: one finding lists every library that
// lacks a mitigation, so that an app with many libraries built the same
// way does not flood the report.
package hardening

import (
	"bytes"
	"debug/elf"
	"fmt"
	"slices"
	"strings"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
)

// Rule identifiers. They are stable: never renumber or reuse them.
const (
	RuleExecStack = "JRS-NATIVE-001"
	RuleWXSegment = "JRS-NATIVE-002"
	RuleTextRel   = "JRS-NATIVE-003"
	RuleNoRELRO   = "JRS-NATIVE-004"
	RuleNoCanary  = "JRS-NATIVE-005"
)

// maxListed is how many libraries a finding names before "and N more".
const maxListed = 8

// rule describes one check.
type rule struct {
	id          string
	severity    finding.Severity
	title       string
	description string
	cwe         []string
}

var rules = []rule{
	{RuleExecStack, finding.SeverityMedium, "Native libraries with an executable stack",
		"The PT_GNU_STACK program header marks the stack executable, so code injected into a stack buffer can run. " +
			"Build without -z execstack and check for assembly files without a .note.GNU-stack section.",
		[]string{"CWE-119"}},
	{RuleWXSegment, finding.SeverityMedium, "Native libraries with writable and executable segments",
		"A loadable segment is both writable and executable, so injected code can be written and then run. " +
			"Keep code and data in separate segments (the linker's default).",
		[]string{"CWE-119"}},
	{RuleTextRel, finding.SeverityMedium, "Native libraries with text relocations",
		"The library needs its code to be patched when it is loaded (DT_TEXTREL): it is not position independent, " +
			"and its code pages become writable. Android 6.0 and later refuse to load it for apps targeting API 23 or " +
			"later. Build with -fPIC.",
		[]string{"CWE-119"}},
	{RuleNoRELRO, finding.SeverityLow, "Native libraries without RELRO",
		"There is no PT_GNU_RELRO segment, so the relocation tables (GOT) stay writable after loading and a memory " +
			"corruption bug can redirect calls through them. Link with -z relro (Android resolves symbols at load " +
			"time, so this gives full RELRO).",
		[]string{"CWE-119"}},
	{RuleNoCanary, finding.SeverityLow, "Native libraries without stack canaries",
		"The library calls C buffer functions (memcpy, strcpy, sprintf...) but never __stack_chk_fail: it was built " +
			"without -fstack-protector-strong, so stack buffer overflows are not detected. Libraries written in Go, " +
			"Rust or Dart, and the NDK's own C++ runtime, are not reported.",
		[]string{"CWE-121"}},
}

// toolchainLibs are runtime libraries shipped by the Android NDK, which app
// developers copy as they are and cannot rebuild.
var toolchainLibs = map[string]bool{
	"libc++_shared.so": true,
}

// bufferFuncs are libc functions that copy into buffers: a C library that
// calls them benefits from stack canaries.
var bufferFuncs = map[string]bool{
	"memcpy": true, "memmove": true, "memset": true,
	"strcpy": true, "strncpy": true, "strcat": true, "strncat": true, "stpcpy": true,
	"sprintf": true, "vsprintf": true, "snprintf": true, "vsnprintf": true,
	"gets": true, "fgets": true, "read": true, "recv": true,
}

// Checker accumulates the results of the libraries of one package. It is
// not safe for concurrent use.
type Checker struct {
	// libs maps a rule ID to the libraries that fail it, in order.
	libs     map[string][]string
	warnings []finding.Warning
	checked  int
}

// NewChecker returns an empty Checker.
func NewChecker() *Checker {
	return &Checker{libs: map[string][]string{}}
}

// Check inspects one library. Files that are not ELF (some apps store
// other data under lib/) are skipped.
func (c *Checker) Check(lib apk.NativeLib, data []byte) {
	if !bytes.HasPrefix(data, []byte(elf.ELFMAG)) {
		return
	}
	defer func() {
		// debug/elf is not hardened against every malformed input.
		if r := recover(); r != nil {
			c.warn(lib.Name, fmt.Sprintf("cannot read ELF file: %v", r))
		}
	}()
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		c.warn(lib.Name, fmt.Sprintf("cannot read ELF file: %v", err))
		return
	}
	defer f.Close()
	if f.Type != elf.ET_DYN {
		return
	}
	c.checked++
	name := lib.Name[strings.LastIndex(lib.Name, "/")+1:]
	for _, id := range inspect(f, data, toolchainLibs[name]) {
		c.libs[id] = append(c.libs[id], lib.Name)
	}
}

func (c *Checker) warn(path, msg string) {
	c.warnings = append(c.warnings, finding.Warning{Path: path, Message: msg})
}

// Result returns one finding per failed rule, and the warnings.
func (c *Checker) Result() ([]finding.Finding, []finding.Warning) {
	var out []finding.Finding
	for _, r := range rules {
		paths := c.libs[r.id]
		if len(paths) == 0 {
			continue
		}
		out = append(out, finding.Finding{
			RuleID:      r.id,
			Category:    finding.CategoryNative,
			Severity:    r.severity,
			Title:       r.title,
			Description: fmt.Sprintf("%s: %s. %s", count(len(libNames(paths))), list(paths), r.description),
			Location:    finding.Location{Path: paths[0], Detail: fmt.Sprintf("%d of %d native libraries", len(paths), c.checked)},
			Evidence:    evidence(r.id),
			CWE:         r.cwe,
			References:  []string{"https://developer.android.com/ndk/guides/abis", "https://github.com/slimm609/checksec"},
		})
	}
	return out, c.warnings
}

// inspect returns the rules the library fails. Only the mitigations that
// the build of the library itself controls are checked for toolchain
// libraries.
func inspect(f *elf.File, data []byte, toolchain bool) []string {
	var failed []string
	var relro, gnuStack, execStack, wx bool
	for _, p := range f.Progs {
		switch p.Type {
		case elf.PT_GNU_STACK:
			gnuStack = true
			execStack = p.Flags&elf.PF_X != 0
		case elf.PT_GNU_RELRO:
			relro = true
		case elf.PT_LOAD:
			if p.Flags&elf.PF_W != 0 && p.Flags&elf.PF_X != 0 {
				wx = true
			}
		}
	}
	if gnuStack && execStack {
		failed = append(failed, RuleExecStack)
	}
	if wx {
		failed = append(failed, RuleWXSegment)
	}
	if hasTextRel(f) {
		failed = append(failed, RuleTextRel)
	}
	if !relro && hasRelocations(f) {
		failed = append(failed, RuleNoRELRO)
	}

	if toolchain || memorySafe(f, data) {
		return failed
	}
	syms, err := f.DynamicSymbols()
	if err != nil {
		return failed
	}
	var canary, buffers bool
	for _, s := range syms {
		name, _, _ := strings.Cut(s.Name, "@")
		switch {
		case name == "__stack_chk_fail" || name == "__stack_chk_guard":
			canary = true
		case s.Section == elf.SHN_UNDEF && bufferFuncs[name]:
			buffers = true
		}
	}
	if buffers && !canary {
		failed = append(failed, RuleNoCanary)
	}
	return failed
}

// dtRELR is DT_RELR (relative relocations in a compact format), which
// debug/elf does not name.
const dtRELR elf.DynTag = 36

// hasRelocations reports whether the dynamic linker relocates anything in
// the library; without relocations, RELRO protects nothing.
func hasRelocations(f *elf.File) bool {
	for _, tag := range []elf.DynTag{elf.DT_RELA, elf.DT_REL, elf.DT_JMPREL, dtRELR} {
		if v, err := f.DynValue(tag); err == nil && len(v) > 0 {
			return true
		}
	}
	return false
}

func hasTextRel(f *elf.File) bool {
	if v, err := f.DynValue(elf.DT_TEXTREL); err == nil && len(v) > 0 {
		return true
	}
	if v, err := f.DynValue(elf.DT_FLAGS); err == nil {
		for _, flags := range v {
			if flags&uint64(elf.DF_TEXTREL) != 0 {
				return true
			}
		}
	}
	return false
}

// memorySafe reports libraries built from Go, Rust or Dart, which do not
// use stack canaries or _FORTIFY_SOURCE and do not need them.
func memorySafe(f *elf.File, data []byte) bool {
	for _, name := range []string{".note.go.buildid", ".go.buildinfo", ".gopclntab"} {
		if f.Section(name) != nil {
			return true
		}
	}
	// Rust's standard library embeds paths to its sources in panic messages.
	if bytes.Contains(data, []byte("/rustc/")) {
		return true
	}
	// Flutter's libapp.so is a Dart AOT snapshot.
	if syms, err := f.DynamicSymbols(); err == nil {
		for _, s := range syms {
			if strings.HasPrefix(s.Name, "_kDartVmSnapshot") || s.Name == "rust_eh_personality" {
				return true
			}
		}
	}
	return false
}

func evidence(id string) string {
	switch id {
	case RuleExecStack:
		return "PT_GNU_STACK flags RWE"
	case RuleWXSegment:
		return "PT_LOAD flags RWE"
	case RuleTextRel:
		return "DT_TEXTREL"
	case RuleNoRELRO:
		return "no PT_GNU_RELRO"
	case RuleNoCanary:
		return "no __stack_chk_fail"
	}
	return ""
}

// libNames returns the distinct library file names of the paths.
func libNames(paths []string) []string {
	var names []string
	for _, p := range paths {
		n := p[strings.LastIndex(p, "/")+1:]
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names
}

// list names the libraries with their ABIs: "libfoo.so (arm64-v8a,
// x86_64), libbar.so (arm64-v8a)".
func list(paths []string) string {
	abis := map[string][]string{}
	var names []string
	for _, p := range paths {
		parts := strings.Split(p, "/")
		name, abi := parts[len(parts)-1], ""
		if len(parts) >= 2 {
			abi = parts[len(parts)-2]
		}
		if _, ok := abis[name]; !ok {
			names = append(names, name)
		}
		abis[name] = append(abis[name], abi)
	}
	var out []string
	for _, n := range names[:min(len(names), maxListed)] {
		out = append(out, fmt.Sprintf("%s (%s)", n, strings.Join(abis[n], ", ")))
	}
	s := strings.Join(out, ", ")
	if len(names) > maxListed {
		s += fmt.Sprintf(" and %d more", len(names)-maxListed)
	}
	return s
}

func count(n int) string {
	if n == 1 {
		return "1 library"
	}
	return fmt.Sprintf("%d libraries", n)
}
