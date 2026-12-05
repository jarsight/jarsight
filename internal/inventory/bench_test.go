package inventory

import (
	"fmt"
	"testing"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

// BenchmarkCollect measures a package with a large DEX (300k strings) and a
// 50 MiB native library.
func BenchmarkCollect(b *testing.B) {
	strs := make([]string, 0, 300_000)
	for i := range 300_000 {
		strs = append(strs, fmt.Sprintf("Lcom/example/pkg%d/Class%d;", i%500, i))
	}
	strs = append(strs, "okhttp/4.12.0")
	native := make([]byte, 0, 50<<20)
	for len(native) < 50<<20 {
		native = append(native, "\x00some_symbol_name_1.2.3\x00\x01\x02\x03binary"...)
	}
	native = append(native, "\x00OpenSSL 3.0.13 30 Jan 2024\x00"...)

	path := apkgen.New().
		DEX("classes.dex", strs...).
		AddStored("lib/arm64-v8a/libbig.so", native).
		WriteFile(b)

	b.ResetTimer()
	for b.Loop() {
		pkg, err := apk.Open(path, apk.Limits{})
		if err != nil {
			b.Fatal(err)
		}
		res := Collect(pkg)
		_ = pkg.Close()
		if len(res.Components) != 2 {
			b.Fatalf("components = %v", purls(res.Components))
		}
	}
}
