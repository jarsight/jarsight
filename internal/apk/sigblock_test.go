package apk

import (
	"errors"
	"slices"
	"testing"

	"github.com/jarsight/jarsight/internal/testutil/apkgen"
)

func TestSigningBlock(t *testing.T) {
	a := apkgen.New().Add("classes.dex", []byte("dex")).
		SigningBlock(0x7109871a, []byte("v2")).
		SigningBlock(0x42726577, make([]byte, 100))
	p, err := Open(a.WriteFile(t), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	pairs, err := p.SigningBlock()
	if err != nil {
		t.Fatal(err)
	}
	if len(pairs) != 2 || pairs[0].ID != 0x7109871a || string(pairs[0].Value) != "v2" || len(pairs[1].Value) != 100 {
		t.Errorf("pairs = %+v", pairs)
	}
	// The archive is still readable.
	if b, err := p.ReadFile("classes.dex"); err != nil || string(b) != "dex" {
		t.Errorf("entry = %q, %v", b, err)
	}
}

func TestNoSigningBlock(t *testing.T) {
	p, err := Open(apkgen.New().Add("a", []byte("x")).WriteFile(t), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := p.SigningBlock(); !errors.Is(err, ErrNoSigningBlock) {
		t.Errorf("err = %v", err)
	}
}

func TestParseSigningPairs(t *testing.T) {
	tests := map[string][]byte{
		"truncated":        {1, 2, 3},
		"length too big":   {0xff, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4},
		"length too small": {2, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4},
	}
	for name, b := range tests {
		if _, err := parseSigningPairs(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := []byte{5, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 'x'}
	if pairs, err := parseSigningPairs(ok); err != nil || !slices.Equal(pairs[0].Value, []byte("x")) {
		t.Errorf("pairs = %+v, %v", pairs, err)
	}
}

func FuzzParseSigningPairs(f *testing.F) {
	f.Add([]byte{5, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 'x'})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 2, 3, 4})
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = parseSigningPairs(b)
	})
}
