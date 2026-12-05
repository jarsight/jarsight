package secrets

import (
	"fmt"
	"testing"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

// BenchmarkScan measures a package with a large DEX (300k strings), a
// 50 MiB native library and a 5 MiB JavaScript bundle.
func BenchmarkScan(b *testing.B) {
	strs := make([]string, 0, 300_000)
	for i := range 300_000 {
		strs = append(strs, fmt.Sprintf("Lcom/example/pkg%d/Class%d;", i%500, i))
	}
	native := make([]byte, 0, 50<<20)
	for len(native) < 50<<20 {
		native = append(native, "\x00some_symbol_name_1.2.3\x00\x01\x02\x03binary"...)
	}
	bundle := make([]byte, 0, 5<<20)
	for len(bundle) < 5<<20 {
		bundle = append(bundle, `var a=function(e){return e.map(function(t){return t.id})};`...)
	}
	path := apkgen.New().
		DEX("classes.dex", strs...).
		AddStored("lib/arm64-v8a/libbig.so", native).
		Add("assets/index.android.bundle", bundle).
		WriteFile(b)

	b.ResetTimer()
	for b.Loop() {
		pkg, err := apk.Open(path, apk.Limits{})
		if err != nil {
			b.Fatal(err)
		}
		_ = Scan(pkg)
		_ = pkg.Close()
	}
}
