package textscan

import (
	"slices"
	"testing"
)

func TestPrintableRuns(t *testing.T) {
	tests := []struct {
		name   string
		in     string
		minLen int
		want   []string
	}{
		{"mixed", "\x00abc\x00abcd\x01\x02hello world\tok\xffend!", 4, []string{"abcd", "hello world\tok", "end!"}},
		{"empty", "", 4, nil},
		{"all printable", "abcdef", 4, []string{"abcdef"}},
		{"newline splits", "line one\nline two", 4, []string{"line one", "line two"}},
		{"min length", "ab\x00abc", 3, []string{"abc"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			PrintableRuns([]byte(tt.in), tt.minLen, func(b []byte) { got = append(got, string(b)) })
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTextRuns(t *testing.T) {
	var got []string
	TextRuns([]byte("\x00-----BEGIN X-----\r\nMIIE\nend\x00ab\x01line\n"), 4, func(b []byte) { got = append(got, string(b)) })
	if want := []string{"-----BEGIN X-----\r\nMIIE\nend", "line\n"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
