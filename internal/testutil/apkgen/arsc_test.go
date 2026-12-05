package apkgen

import (
	"bytes"
	"testing"

	"github.com/shogo82148/androidbinary"
)

// TestTableWithAndroidbinary decodes the generated table with an
// independent implementation. androidbinary does not support sparse type
// chunks, so only the dense layout is checked here; the sparse layout is
// covered by Jarsight's own arsc parser tests.
func TestTableWithAndroidbinary(t *testing.T) {
	for _, utf8 := range []bool{false, true} {
		tbl := NewTable("com.example.app")
		nsc := tbl.Add("xml", "network_security_config", StrValue("res/xml/network_security_config.xml"))
		appName := tbl.Add("string", "app_name", StrValue("Ejemplo ñandú"))
		tbl.Set("string", "app_name", "es", StrValue("Ejemplo (es)"))
		debug := tbl.Add("bool", "debug", BoolValue(true))
		release := tbl.Add("bool", "release", BoolValue(false))
		code := tbl.Add("integer", "code", IntValue(42))
		ref := tbl.Add("string", "alias", RefValue(appName))
		onlyES := tbl.Set("string", "only_es", "es", StrValue("solo"))

		if nsc != 0x7f010000 || appName != 0x7f020000 || ref != 0x7f020001 || debug != 0x7f030000 {
			t.Fatalf("unexpected IDs: %#x %#x %#x %#x", nsc, appName, ref, debug)
		}

		f, err := androidbinary.NewTableFile(bytes.NewReader(tbl.Encode(TableOptions{UTF8: utf8})))
		if err != nil {
			t.Fatalf("utf8=%v: androidbinary could not decode: %v", utf8, err)
		}
		es := &androidbinary.ResTableConfig{Language: [2]uint8{'e', 's'}}
		// With a nil config androidbinary picks the most specific match;
		// asking for a locale absent from the table selects the default.
		def := &androidbinary.ResTableConfig{Language: [2]uint8{'e', 'n'}}
		tests := []struct {
			id     uint32
			config *androidbinary.ResTableConfig
			want   any
		}{
			{nsc, def, "res/xml/network_security_config.xml"},
			{appName, def, "Ejemplo ñandú"},
			{appName, es, "Ejemplo (es)"},
			{debug, def, true},
			{release, def, false},
			{code, def, uint32(42)},
			{ref, def, appName},
			{onlyES, es, "solo"},
		}
		for _, tt := range tests {
			got, err := f.GetResource(androidbinary.ResID(tt.id), tt.config)
			if err != nil || got != tt.want {
				t.Errorf("utf8=%v: GetResource(%#x) = %v (%T), %v; want %v", utf8, tt.id, got, got, err, tt.want)
			}
		}
	}
}
