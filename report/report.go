// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/redact"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	// Optional deliverable metadata — used by the HTML report, ignored by SARIF.
	Brand             Brand
	Scope             string // target/scope description for the cover page
	InjectionAttempts int    // prompt-injection attempts flagged by the platform
	DetectionsSeen    int    // findings the blue team detected or logged (purple team)
	DetectionsChecked int    // findings with a detection verdict
}

type findingView struct {
	VulnClass  string
	Name       string
	Severity   string
	Summary    string
	PoC        string
	CVSSVector string
	CVSSScore  float64
	CWE        string
	ATTACK     []string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass  string   `json:"vulnclass"`
		Name       string   `json:"name"`
		Severity   string   `json:"severity"`
		Summary    string   `json:"summary"`
		CVSSVector string   `json:"cvss_vector"`
		CVSSScore  float64  `json:"cvss_score"`
		CWE        string   `json:"cwe"`
		ATTACK     []string `json:"attack"`
		Evidence   struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	// Enmascara secretos (tokens, contraseñas, claves) antes de que el hallazgo
	// llegue a cualquier informe exportable.
	return findingView{p.VulnClass, p.Name, p.Severity, redact.Scrub(p.Summary), redact.Scrub(p.Evidence.PoC), p.CVSSVector, p.CVSSScore, p.CWE, p.ATTACK}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	// Deduplicar antes de contar y listar: un engagement largo repite hallazgos.
	views := make([]findingView, 0, len(in.Findings))
	for _, n := range in.Findings {
		views = append(views, parseFinding(n))
	}
	views = dedupeViews(views)
	fmt.Fprintf(&b, "# Penetration Test Report \u2014 %s\n\n", nz(in.Title, "Untitled task"))
	fmt.Fprintf(&b, "- **Task goal**: %s\n", nz(in.Goal, "(unspecified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	sum := summaryFromViews(views, in)
	fmt.Fprintf(&b, "## Executive summary\n\n%s\n\n", sum.Posture)
	fmt.Fprintf(&b, "- Confirmed findings: **%d**", len(views))
	if parts := severityBreakdown(sum); parts != "" {
		fmt.Fprintf(&b, " (%s)", parts)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString("、")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if len(views) == 0 {
		b.WriteString("_No findings confirmed this time._\n\n")
	} else {
		fs := append([]findingView(nil), views...)
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Uncategorized")))
			if line := classificationLine(f.CVSSScore, f.CVSSVector, f.CWE, f.ATTACK); line != "" {
				fmt.Fprintf(&b, "%s\n\n", line)
			}
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / Evidence:**\n\n```\n%s\n```\n\n", f.PoC)
			}
		}
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

// severityBreakdown renders "2 critical, 3 high" from a summary, in severity order.
func severityBreakdown(s ExecSummary) string {
	var parts []string
	for _, sev := range severityOrder {
		if n := s.BySeverity[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	return strings.Join(parts, ", ")
}
