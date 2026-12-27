package report

import (
	"fmt"
	"strings"
)

// classificationLine renders a one-line CVSS / CWE / ATT&CK summary for a finding,
// or "" when none is set. Kept in one place so every export (report, per-finding
// Markdown, SARIF notes) reads the same.
func classificationLine(cvssScore float64, cvssVector, cwe string, attack []string) string {
	var parts []string
	if cvssScore > 0 || cvssVector != "" {
		if cvssVector != "" {
			parts = append(parts, fmt.Sprintf("**CVSS**: %.1f (`%s`)", cvssScore, cvssVector))
		} else {
			parts = append(parts, fmt.Sprintf("**CVSS**: %.1f", cvssScore))
		}
	}
	if cwe != "" {
		parts = append(parts, "**CWE**: "+cwe)
	}
	if len(attack) > 0 {
		parts = append(parts, "**ATT&CK**: "+strings.Join(attack, ", "))
	}
	return strings.Join(parts, " · ")
}
