// Package textscan extracts text from binary data.
package textscan

// PrintableRuns calls fn for every run of at least minLen printable ASCII
// bytes (like strings(1)); tab counts as printable. The slice is only valid
// during the call.
func PrintableRuns(data []byte, minLen int, fn func([]byte)) {
	runs(data, minLen, false, fn)
}

// TextRuns is PrintableRuns with line breaks (\n, \r) counted as
// printable too, so that multi-line text such as a PEM block stays in one
// run.
func TextRuns(data []byte, minLen int, fn func([]byte)) {
	runs(data, minLen, true, fn)
}

func runs(data []byte, minLen int, lines bool, fn func([]byte)) {
	start := -1
	for i, b := range data {
		if b >= 0x20 && b < 0x7F || b == '\t' || lines && (b == '\n' || b == '\r') {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= minLen {
			fn(data[start:i])
		}
		start = -1
	}
	if start >= 0 && len(data)-start >= minLen {
		fn(data[start:])
	}
}
