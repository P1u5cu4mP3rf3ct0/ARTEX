// Package cvss parses a CVSS v3.0/v3.1 base vector and computes its base score
// and severity rating deterministically, so the platform never relies on a
// model's arithmetic. The vector string itself is stored verbatim; this only
// derives the number and rating shown and sorted on. Temporal/environmental
// metrics are ignored (base score only).
package cvss

import (
	"math"
	"strings"
)

// Score is the computed base score and its qualitative rating.
type Score struct {
	Base     float64 `json:"base"`
	Severity string  `json:"severity"` // none|low|medium|high|critical
}

var weights = map[string]map[string]float64{
	"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
	"AC": {"L": 0.77, "H": 0.44},
	"UI": {"N": 0.85, "R": 0.62},
	"C":  {"H": 0.56, "L": 0.22, "N": 0},
	"I":  {"H": 0.56, "L": 0.22, "N": 0},
	"A":  {"H": 0.56, "L": 0.22, "N": 0},
}

// Rating maps a base score to its qualitative severity (FIRST CVSS v3 bands).
func Rating(base float64) string {
	switch {
	case base <= 0:
		return "none"
	case base < 4.0:
		return "low"
	case base < 7.0:
		return "medium"
	case base < 9.0:
		return "high"
	default:
		return "critical"
	}
}

// Parse computes the base score of a CVSS v3.0/v3.1 vector. ok is false when the
// string is not a v3 vector or is missing a required base metric.
func Parse(vector string) (Score, bool) {
	v := strings.TrimSpace(vector)
	up := strings.ToUpper(v)
	if !strings.HasPrefix(up, "CVSS:3.0/") && !strings.HasPrefix(up, "CVSS:3.1/") {
		return Score{}, false
	}
	m := map[string]string{}
	for _, part := range strings.Split(up, "/")[1:] {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) == 2 {
			m[kv[0]] = kv[1]
		}
	}
	for _, k := range []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"} {
		if m[k] == "" {
			return Score{}, false
		}
	}
	scopeChanged := m["S"] == "C"
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if scopeChanged {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	av, ok1 := weights["AV"][m["AV"]]
	ac, ok2 := weights["AC"][m["AC"]]
	ui, ok3 := weights["UI"][m["UI"]]
	prW, ok4 := pr[m["PR"]]
	c, ok5 := weights["C"][m["C"]]
	i, ok6 := weights["I"][m["I"]]
	a, ok7 := weights["A"][m["A"]]
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) {
		return Score{}, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	var base float64
	if impact > 0 {
		expl := 8.22 * av * ac * prW * ui
		raw := impact + expl
		if scopeChanged {
			raw = 1.08 * raw
		}
		base = roundUp1(math.Min(raw, 10))
	}
	return Score{Base: base, Severity: Rating(base)}, true
}

// roundUp1 is the CVSS v3.1 "roundup" to one decimal: round toward the next
// tenth unless the value is already an exact tenth.
func roundUp1(x float64) float64 {
	i := int(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return (math.Floor(float64(i)/10000) + 1) / 10
}
