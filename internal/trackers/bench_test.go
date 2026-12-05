package trackers

import (
	"fmt"
	"testing"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

// BenchmarkScan measures a large app: 150k classes in three DEX files,
// with deep package names and a few trackers.
func BenchmarkScan(b *testing.B) {
	a := apkgen.New()
	for f := range 3 {
		classes := make([]string, 0, 50_000)
		for i := range 50_000 {
			classes = append(classes, fmt.Sprintf("com.example.feature%d.sub%d.impl.Class%d$Inner", i%300, i%7, i))
		}
		classes = append(classes, "com.appsflyer.AppsFlyerLib", "com.google.firebase.analytics.FirebaseAnalytics")
		name := "classes.dex"
		if f > 0 {
			name = fmt.Sprintf("classes%d.dex", f+1)
		}
		a.Classes(name, classes...)
	}
	path := a.WriteFile(b)
	b.ResetTimer()
	for b.Loop() {
		pkg, err := apk.Open(path, apk.Limits{})
		if err != nil {
			b.Fatal(err)
		}
		if res := Scan(pkg); len(res.Detections) < 2 {
			b.Fatalf("detections: %v", res.Detections)
		}
		_ = pkg.Close()
	}
}
