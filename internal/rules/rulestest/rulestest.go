// Package rulestest lets analyzer tests check their findings against the
// rule catalog, so that the documentation never lists a severity a rule
// does not report, or misses one it does.
package rulestest

import (
	"testing"

	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/rules"
)

// Check fails the test for findings whose rule or severity is not
// documented in internal/rules.
func Check(tb testing.TB, fs []finding.Finding) {
	tb.Helper()
	for i := range fs {
		if err := rules.Check(&fs[i]); err != nil {
			tb.Error(err)
		}
	}
}
