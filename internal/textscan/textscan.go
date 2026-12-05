// Package textscan extracts text from binary data.
package textscan

// PrintableRuns calls fn for every run of at least minLen printable ASCII
// bytes (like strings(1)); tab counts as printable. The slice is only valid
// during the call.
func PrintableRuns(data []byte, minLen int, fn func([]byte)) {
	start := -1
	for i, b := range data {
		if b >= 0x20 && b < 0x7F || b == '\t' {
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
