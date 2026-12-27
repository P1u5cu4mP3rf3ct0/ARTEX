package report

import (
	"fmt"
	"sort"
	"strings"
)

// Brand carries the client-facing identity for a deliverable report: who it is
// for and who produced it, plus an accent color and optional logo. All optional;
// sensible defaults apply.
type Brand struct {
	OrgName    string `json:"org_name"`    // the assessor (e.g. "Caixa Ontinyent Security")
	ClientName string `json:"client_name"` // who the engagement is for
	Accent     string `json:"accent"`      // hex accent color, e.g. #4f46e5
	LogoURL    string `json:"logo_url"`    // optional logo (URL or data URI)
}

func (b Brand) accent() string {
	a := strings.TrimSpace(b.Accent)
	if a == "" {
		return "#4f46e5"
	}
	return a
}

// ExecSummary is the deterministic, data-driven executive summary: no model
// narrative, so the same findings always yield the same summary.
type ExecSummary struct {
	Total       int
	BySeverity  map[string]int // critical|high|medium|low
	MaxCVSS     float64
	MaxCVSSName string
	Techniques  []string // unique ATT&CK ids seen
	Top         []findingView
	Posture     string // one-paragraph narrative, templated from the numbers
	Injections  int    // prompt-injection attempts flagged by the platform (optional)
	DetSeen     int    // findings the blue team detected or logged (purple team, optional)
	DetChecked  int    // findings with a detection verdict (optional)
}

var severityOrder = []string{"critical", "high", "medium", "low"}

// Summary computes the executive summary from a report Input (parses + dedupes
// the findings the same way Markdown does, so counts agree across formats).
func Summary(in Input) ExecSummary {
	views := make([]findingView, 0, len(in.Findings))
	for _, n := range in.Findings {
		views = append(views, parseFinding(n))
	}
	views = dedupeViews(views)
	return summaryFromViews(views, in)
}

func summaryFromViews(views []findingView, in Input) ExecSummary {
	s := ExecSummary{Total: len(views), BySeverity: map[string]int{}, Injections: in.InjectionAttempts, DetSeen: in.DetectionsSeen, DetChecked: in.DetectionsChecked}
	techSet := map[string]bool{}
	for _, f := range views {
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		if _, ok := sevRank[sev]; !ok || sev == "" {
			sev = "low"
		}
		s.BySeverity[sev]++
		if f.CVSSScore > s.MaxCVSS {
			s.MaxCVSS, s.MaxCVSSName = f.CVSSScore, nz(f.Name, f.VulnClass)
		}
		for _, t := range f.ATTACK {
			techSet[t] = true
		}
	}
	for t := range techSet {
		s.Techniques = append(s.Techniques, t)
	}
	sort.Strings(s.Techniques)

	ranked := append([]findingView(nil), views...)
	sort.SliceStable(ranked, func(i, j int) bool {
		if sevRank[ranked[i].Severity] != sevRank[ranked[j].Severity] {
			return sevRank[ranked[i].Severity] < sevRank[ranked[j].Severity]
		}
		return ranked[i].CVSSScore > ranked[j].CVSSScore
	})
	if len(ranked) > 5 {
		ranked = ranked[:5]
	}
	s.Top = ranked
	s.Posture = posture(s)
	return s
}

// posture renders a deterministic one-paragraph risk narrative from the counts.
func posture(s ExecSummary) string {
	if s.Total == 0 {
		return "No vulnerabilities were confirmed during this assessment. This reflects the testing performed and its scope, not a guarantee that none exist."
	}
	crit, high := s.BySeverity["critical"], s.BySeverity["high"]
	var level string
	switch {
	case crit > 0:
		level = "critical"
	case high > 0:
		level = "high"
	case s.BySeverity["medium"] > 0:
		level = "moderate"
	default:
		level = "low"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "The assessment confirmed %s %s across the tested scope, with an overall risk rating of %s. ",
		plural(s.Total, "finding", "findings"), countPhrase(s), level)
	if crit+high > 0 {
		fmt.Fprintf(&b, "%s require prompt remediation. ", plural(crit+high, "issue", "issues"))
	}
	if s.MaxCVSS > 0 {
		fmt.Fprintf(&b, "The highest-scoring issue is \"%s\" (CVSS %.1f). ", s.MaxCVSSName, s.MaxCVSS)
	}
	if s.DetChecked > 0 {
		fmt.Fprintf(&b, "Of the findings checked against the blue team's telemetry, %d of %d were visible to defenders. ", s.DetSeen, s.DetChecked)
	}
	if s.Injections > 0 {
		fmt.Fprintf(&b, "The platform flagged and neutralized %s during testing. ", plural(s.Injections, "prompt-injection attempt from target content", "prompt-injection attempts from target content"))
	}
	return strings.TrimSpace(b.String())
}

func countPhrase(s ExecSummary) string {
	var parts []string
	for _, sev := range severityOrder {
		if n := s.BySeverity[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}
