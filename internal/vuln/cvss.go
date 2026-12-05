package vuln

import (
	"errors"
	"math"
	"strings"

	"github.com/jarsight/jarsight/internal/finding"
)

// cvss3Weights are the base metric weights of CVSS v3.0 and v3.1
// (https://www.first.org/cvss/v3.1/specification-document, section 7.4).
var cvss3Weights = map[string]map[string]float64{
	"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
	"AC": {"L": 0.77, "H": 0.44},
	"UI": {"N": 0.85, "R": 0.62},
	"C":  {"H": 0.56, "L": 0.22, "N": 0},
	"I":  {"H": 0.56, "L": 0.22, "N": 0},
	"A":  {"H": 0.56, "L": 0.22, "N": 0},
}

// cvss3BaseScore computes the base score of a CVSS v3.x vector such as
// "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".
func cvss3BaseScore(vector string) (float64, error) {
	parts := strings.Split(vector, "/")
	if len(parts) == 0 || (parts[0] != "CVSS:3.0" && parts[0] != "CVSS:3.1") {
		return 0, errors.New("not a CVSS v3 vector")
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok {
			return 0, errors.New("malformed CVSS metric " + p)
		}
		m[k] = v
	}
	w := map[string]float64{}
	for metric, values := range cvss3Weights {
		v, ok := values[m[metric]]
		if !ok {
			return 0, errors.New("missing or invalid CVSS metric " + metric)
		}
		w[metric] = v
	}
	changed := false
	switch m["S"] {
	case "U":
	case "C":
		changed = true
	default:
		return 0, errors.New("missing or invalid CVSS metric S")
	}
	var pr float64
	switch m["PR"] {
	case "N":
		pr = 0.85
	case "L":
		pr = 0.62
		if changed {
			pr = 0.68
		}
	case "H":
		pr = 0.27
		if changed {
			pr = 0.5
		}
	default:
		return 0, errors.New("missing or invalid CVSS metric PR")
	}

	iss := 1 - (1-w["C"])*(1-w["I"])*(1-w["A"])
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	exploitability := 8.22 * w["AV"] * w["AC"] * pr * w["UI"]
	if impact <= 0 {
		return 0, nil
	}
	if changed {
		return roundUp(math.Min(1.08*(impact+exploitability), 10)), nil
	}
	return roundUp(math.Min(impact+exploitability, 10)), nil
}

// roundUp is the Roundup function of CVSS v3.1 (Appendix A), which avoids
// floating point artifacts.
func roundUp(x float64) float64 {
	i := int64(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return (math.Floor(float64(i)/10000) + 1) / 10
}

// severityFromScore maps a CVSS score to its qualitative rating.
func severityFromScore(s float64) finding.Severity {
	switch {
	case s >= 9:
		return finding.SeverityCritical
	case s >= 7:
		return finding.SeverityHigh
	case s >= 4:
		return finding.SeverityMedium
	case s > 0:
		return finding.SeverityLow
	}
	return finding.SeverityUnknown
}
