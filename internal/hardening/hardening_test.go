package hardening

import (
	"debug/elf"
	"slices"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/rules/rulestest"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

type so = apkgen.ELF

// secure is a hardened C library.
var secure = so{Imports: []string{"memcpy", "__stack_chk_fail"}}

func lib(name string) apk.NativeLib {
	return apk.NativeLib{Entry: &apk.Entry{Name: name}, ABI: strings.Split(name, "/")[1]}
}

func TestInspect(t *testing.T) {
	tests := []struct {
		name string
		lib  so
		path string
		want []string
	}{
		{"hardened", secure, "", nil},
		{"executable stack", so{ExecStack: true, Imports: secure.Imports}, "", []string{RuleExecStack}},
		{"no GNU_STACK header", so{NoGNUStack: true, Imports: secure.Imports}, "", nil},
		{"writable and executable segment", so{WX: true, Imports: secure.Imports}, "", []string{RuleWXSegment}},
		{"text relocations", so{TextRel: true, Imports: secure.Imports}, "", []string{RuleTextRel}},
		{"no RELRO", so{NoRELRO: true, Imports: secure.Imports}, "", []string{RuleNoRELRO}},
		{"no RELRO, nothing to relocate", so{NoRELRO: true, NoRelocs: true, Imports: secure.Imports}, "", nil},
		{"no canary", so{Imports: []string{"strcpy", "malloc"}}, "", []string{RuleNoCanary}},
		{"versioned symbol", so{Imports: []string{"memcpy@LIBC"}}, "", []string{RuleNoCanary}},
		{"no buffer functions", so{Imports: []string{"malloc", "free"}}, "", nil},
		{"Go library", so{Imports: []string{"memcpy"}, Sections: []string{".note.go.buildid"}}, "", nil},
		{"Rust library", so{Imports: []string{"memcpy"}, Data: "/rustc/90b35a6239c3d8bdabc530a6a0816f7ff89a0aaf/library/core/src/panicking.rs"}, "", nil},
		{"Dart snapshot", so{Imports: []string{"memcpy", "_kDartVmSnapshotData"}}, "", nil},
		{"NDK C++ runtime", so{Imports: []string{"memcpy"}}, "lib/arm64-v8a/libc++_shared.so", nil},
		{"NDK C++ runtime, still checked for RELRO", so{NoRELRO: true, Imports: []string{"memcpy"}}, "lib/arm64-v8a/libc++_shared.so", []string{RuleNoRELRO}},
		{"everything wrong", so{ExecStack: true, WX: true, TextRel: true, NoRELRO: true, Imports: []string{"sprintf"}}, "",
			[]string{RuleExecStack, RuleWXSegment, RuleTextRel, RuleNoRELRO, RuleNoCanary}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := cmpOr(tt.path, "lib/arm64-v8a/libfoo.so")
			c := NewChecker()
			c.Check(lib(path), tt.lib.Bytes())
			fs, ws := c.Result()
			rulestest.Check(t, fs)
			if len(ws) > 0 {
				t.Fatalf("warnings: %v", ws)
			}
			var got []string
			for _, f := range fs {
				got = append(got, f.RuleID)
				if f.Category != finding.CategoryNative || f.Location.Path != path {
					t.Errorf("finding %s: category %q, path %q", f.RuleID, f.Category, f.Location.Path)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func TestSkipped(t *testing.T) {
	c := NewChecker()
	c.Check(lib("lib/arm64-v8a/libdata.so"), []byte("PK\x03\x04 not an ELF file"))
	c.Check(lib("lib/arm64-v8a/libexe.so"), so{Type: elf.ET_EXEC, ExecStack: true}.Bytes())
	fs, ws := c.Result()
	if len(fs) != 0 || len(ws) != 0 {
		t.Errorf("findings %v, warnings %v", fs, ws)
	}

	c.Check(lib("lib/arm64-v8a/libbad.so"), []byte(elf.ELFMAG+"\x02\x01\x01 truncated"))
	if _, ws := c.Result(); len(ws) != 1 || !strings.Contains(ws[0].Message, "cannot read ELF") {
		t.Errorf("warnings = %v", ws)
	}
}

// One finding per rule lists every library, grouped by name with its ABIs.
func TestGrouping(t *testing.T) {
	c := NewChecker()
	bad := so{Imports: []string{"strcpy"}}.Bytes()
	for _, p := range []string{
		"lib/arm64-v8a/liba.so", "lib/x86_64/liba.so", "lib/arm64-v8a/libb.so",
		"lib/arm64-v8a/libc.so", "lib/arm64-v8a/libd.so", "lib/arm64-v8a/libe.so", "lib/arm64-v8a/libf.so",
		"lib/arm64-v8a/libg.so", "lib/arm64-v8a/libh.so", "lib/arm64-v8a/libi.so", "lib/arm64-v8a/libj.so",
	} {
		c.Check(lib(p), bad)
	}
	c.Check(lib("lib/arm64-v8a/libok.so"), secure.Bytes())
	fs, _ := c.Result()
	if len(fs) != 1 {
		t.Fatalf("findings = %v", fs)
	}
	f := fs[0]
	for _, want := range []string{"10 libraries: liba.so (arm64-v8a, x86_64), libb.so (arm64-v8a)", "and 2 more"} {
		if !strings.Contains(f.Description, want) {
			t.Errorf("description lacks %q: %s", want, f.Description)
		}
	}
	if f.Location.Path != "lib/arm64-v8a/liba.so" || f.Location.Detail != "11 of 12 native libraries" {
		t.Errorf("location = %+v", f.Location)
	}
}

// The checker must never panic or hang on hostile input.
func FuzzCheck(f *testing.F) {
	f.Add(secure.Bytes())
	f.Add(so{ExecStack: true, WX: true, TextRel: true, Imports: []string{"strcpy"}}.Bytes())
	f.Fuzz(func(_ *testing.T, data []byte) {
		c := NewChecker()
		c.Check(lib("lib/arm64-v8a/libfuzz.so"), data)
		_, _ = c.Result()
	})
}
