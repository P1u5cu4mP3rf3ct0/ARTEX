package report

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// DeltaStatus is a finding's state between two runs.
type DeltaStatus string

const (
	DeltaNew        DeltaStatus = "new"        // present now, absent in the baseline
	DeltaPersisting DeltaStatus = "persisting" // present in both
	DeltaFixed      DeltaStatus = "fixed"      // present in the baseline, gone now
)

// DeltaItem is one finding's movement between runs.
type DeltaItem struct {
	Status    DeltaStatus `json:"status"`
	Key       string      `json:"key"`
	Name      string      `json:"name"`
	VulnClass string      `json:"vuln_class"`
	Severity  string      `json:"severity"`
	CVSSScore float64     `json:"cvss_score"`
}

// DeltaReport is a retest comparison: what changed between a baseline run and the
// current one.
type DeltaReport struct {
	GeneratedAt time.Time   `json:"generated_at"`
	New         []DeltaItem `json:"new"`
	Persisting  []DeltaItem `json:"persisting"`
	Fixed       []DeltaItem `json:"fixed"`
	Counts      struct {
		New, Persisting, Fixed int
	} `json:"counts"`
}

var wsRe = regexp.MustCompile(`\s+`)

// findingKey is the stable identity used to match a finding across runs: its
// vulnerability class plus its normalized name. Deliberately tolerant of
// whitespace/case so re-runs match, but not so loose that distinct issues merge.
func findingKey(f findingView) string {
	name := strings.ToLower(strings.TrimSpace(wsRe.ReplaceAllString(f.Name, " ")))
	vc := strings.ToLower(strings.TrimSpace(f.VulnClass))
	return vc + "|" + name
}

func toItem(status DeltaStatus, f findingView) DeltaItem {
	return DeltaItem{Status: status, Key: findingKey(f), Name: nz(f.Name, f.VulnClass), VulnClass: f.VulnClass, Severity: f.Severity, CVSSScore: f.CVSSScore}
}

// Delta compares a baseline run against the current run and classifies each
// finding as new, persisting, or fixed.
func Delta(baseline, current Input) DeltaReport {
	base := dedupeViews(parseAll(baseline.Findings))
	cur := dedupeViews(parseAll(current.Findings))

	baseByKey := map[string]findingView{}
	for _, f := range base {
		baseByKey[findingKey(f)] = f
	}
	curByKey := map[string]findingView{}
	for _, f := range cur {
		curByKey[findingKey(f)] = f
	}

	rep := DeltaReport{GeneratedAt: time.Now()}
	for _, f := range cur {
		if _, ok := baseByKey[findingKey(f)]; ok {
			rep.Persisting = append(rep.Persisting, toItem(DeltaPersisting, f))
		} else {
			rep.New = append(rep.New, toItem(DeltaNew, f))
		}
	}
	for _, f := range base {
		if _, ok := curByKey[findingKey(f)]; !ok {
			rep.Fixed = append(rep.Fixed, toItem(DeltaFixed, f))
		}
	}
	sortItems(rep.New)
	sortItems(rep.Persisting)
	sortItems(rep.Fixed)
	rep.Counts.New = len(rep.New)
	rep.Counts.Persisting = len(rep.Persisting)
	rep.Counts.Fixed = len(rep.Fixed)
	return rep
}

func parseAll(nodes []*db.Node) []findingView {
	out := make([]findingView, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, parseFinding(n))
	}
	return out
}

func sortItems(items []DeltaItem) {
	sort.SliceStable(items, func(i, j int) bool {
		if sevRank[items[i].Severity] != sevRank[items[j].Severity] {
			return sevRank[items[i].Severity] < sevRank[items[j].Severity]
		}
		return items[i].Name < items[j].Name
	})
}

// DeltaMarkdown renders a retest comparison as Markdown.
func DeltaMarkdown(rep DeltaReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Retest comparison\n\n")
	fmt.Fprintf(&b, "- **Fixed**: %d\n- **Still present**: %d\n- **New**: %d\n\n", rep.Counts.Fixed, rep.Counts.Persisting, rep.Counts.New)
	section := func(title string, items []DeltaItem) {
		fmt.Fprintf(&b, "## %s (%d)\n\n", title, len(items))
		if len(items) == 0 {
			b.WriteString("_None._\n\n")
			return
		}
		for _, it := range items {
			cvss := ""
			if it.CVSSScore > 0 {
				cvss = fmt.Sprintf(" — CVSS %.1f", it.CVSSScore)
			}
			fmt.Fprintf(&b, "- [%s] %s%s\n", strings.ToUpper(nz(it.Severity, "info")), it.Name, cvss)
		}
		b.WriteString("\n")
	}
	section("Fixed", rep.Fixed)
	section("Still present", rep.Persisting)
	section("New", rep.New)
	return b.String()
}
