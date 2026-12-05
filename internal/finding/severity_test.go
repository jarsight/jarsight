package finding

import "testing"

func TestParseSeverity(t *testing.T) {
	tests := []struct {
		in      string
		want    Severity
		wantErr bool
	}{
		{"CRITICAL", SeverityCritical, false},
		{"high", SeverityHigh, false},
		{" Medium ", SeverityMedium, false},
		{"low", SeverityLow, false},
		{"unknown", SeverityUnknown, false},
		{"severe", SeverityUnknown, true},
		{"", SeverityUnknown, true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseSeverity(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseSeverity(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("ParseSeverity(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestSeverityTextRoundTrip(t *testing.T) {
	for _, sev := range AllSeverities() {
		b, err := sev.MarshalText()
		if err != nil {
			t.Fatalf("MarshalText(%v): %v", sev, err)
		}
		var got Severity
		if err := got.UnmarshalText(b); err != nil {
			t.Fatalf("UnmarshalText(%q): %v", b, err)
		}
		if got != sev {
			t.Errorf("round trip %v -> %q -> %v", sev, b, got)
		}
	}
	if _, err := Severity(42).MarshalText(); err == nil {
		t.Error("MarshalText(42) succeeded, want error")
	}
}

func TestSeverityOrder(t *testing.T) {
	all := AllSeverities()
	for i := 1; i < len(all); i++ {
		if all[i-1] >= all[i] {
			t.Errorf("%v should be less severe than %v", all[i-1], all[i])
		}
	}
}

func TestSeverityString(t *testing.T) {
	tests := []struct {
		s    Severity
		want string
	}{
		{SeverityUnknown, "UNKNOWN"},
		{SeverityCritical, "CRITICAL"},
		{Severity(99), "Severity(99)"},
	}
	for _, tt := range tests {
		if got := tt.s.String(); got != tt.want {
			t.Errorf("Severity(%d).String() = %q, want %q", int(tt.s), got, tt.want)
		}
	}
}
