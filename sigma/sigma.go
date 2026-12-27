// Package sigma turns a finding into a suggested Sigma detection rule — the
// "close the loop" half of purple teaming: once we know the blue team missed an
// action, hand them a starting rule to catch it next time. The output is a
// scaffold keyed on the target host and tagged with the finding's ATT&CK
// techniques; an analyst still tightens the selection with the real indicator.
package sigma

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
)

// Input is what a rule is built from. Only Title and Host are strictly needed;
// the rest sharpen the result.
type Input struct {
	FindingID  int64
	Title      string
	Summary    string
	Host       string   // target host/IP the activity concerns
	VulnClass  string   // e.g. sqli, idor — used in the description/name
	Severity   string   // critical|high|medium|low -> Sigma level
	Techniques []string // ATT&CK ids, e.g. T1190
}

var levelBySeverity = map[string]string{
	"critical": "critical",
	"high":     "high",
	"medium":   "medium",
	"low":      "low",
}

// Generate renders a Sigma rule as YAML. It is deterministic: the same finding
// yields the same rule id, so regenerating does not churn the id.
func Generate(in Input) string {
	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = "Suspected exploitation activity"
	}
	level := levelBySeverity[strings.ToLower(in.Severity)]
	if level == "" {
		level = "medium"
	}
	host := strings.TrimSpace(in.Host)

	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }

	w("title: %s\n", yamlScalar(sigmaTitle(title, in.VulnClass)))
	w("id: %s\n", deterministicUUID(in))
	w("status: experimental\n")
	w("description: %s\n", yamlScalar(sigmaDescription(in)))
	if len(in.Techniques) > 0 {
		w("references:\n")
		for _, t := range normalizeTechniques(in.Techniques) {
			w("    - https://attack.mitre.org/techniques/%s/\n", strings.ReplaceAll(t, ".", "/"))
		}
	}
	// A web-pentest platform's activity is most visible in proxy/web logs; this is
	// the honest default logsource. The analyst retargets it if the finding lives
	// elsewhere (auth, process, etc.).
	w("logsource:\n")
	w("    category: proxy\n")
	w("detection:\n")
	if host != "" {
		w("    selection:\n")
		w("        c-uri-host|contains: %s\n", yamlScalar(host))
		w("    # TODO: narrow with the real indicator (payload, URI path, user-agent) from the finding evidence.\n")
		w("    condition: selection\n")
	} else {
		w("    # TODO: no target host resolved; define the selection from the finding evidence.\n")
		w("    selection:\n")
		w("        c-uri|contains: 'REPLACE-WITH-INDICATOR'\n")
		w("    condition: selection\n")
	}
	w("falsepositives:\n")
	w("    - Legitimate access to the same host; tune before enabling.\n")
	w("level: %s\n", level)
	if tags := attackTags(in.Techniques); len(tags) > 0 {
		w("tags:\n")
		for _, t := range tags {
			w("    - %s\n", t)
		}
	}
	return b.String()
}

func sigmaTitle(title, vulnClass string) string {
	vc := strings.TrimSpace(vulnClass)
	if vc != "" && !strings.Contains(strings.ToLower(title), strings.ToLower(vc)) {
		return fmt.Sprintf("%s (%s)", title, strings.ToUpper(vc))
	}
	return title
}

func sigmaDescription(in Input) string {
	parts := []string{"Auto-suggested from ARTEX finding"}
	if in.FindingID > 0 {
		parts[0] = fmt.Sprintf("Auto-suggested from ARTEX finding #%d", in.FindingID)
	}
	if s := strings.TrimSpace(in.Summary); s != "" {
		parts = append(parts, firstSentence(s, 160))
	}
	return strings.Join(parts, ": ")
}

// attackTags turns technique ids into Sigma attack tags (attack.t1190). Sub-
// techniques keep their dotted form (attack.t1190.001).
func attackTags(techs []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, t := range normalizeTechniques(techs) {
		tag := "attack." + strings.ToLower(t)
		if !seen[tag] {
			seen[tag] = true
			out = append(out, tag)
		}
	}
	return out
}

var techRe = regexp.MustCompile(`(?i)^T\d{4}(\.\d{3})?$`)

func normalizeTechniques(techs []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, t := range techs {
		t = strings.ToUpper(strings.TrimSpace(t))
		if techRe.MatchString(t) && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func firstSentence(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if i := strings.IndexAny(s, ".!?"); i > 0 && i < max {
		return s[:i+1]
	}
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

// yamlScalar quotes a scalar when it could be misread as YAML (contains :, #,
// quotes, leading/trailing space, or special indicators). Single quotes with
// doubling are the safe form.
func yamlScalar(s string) string {
	if s == "" {
		return "''"
	}
	needsQuote := strings.ContainsAny(s, ":#'\"{}[],&*?|<>=!%@`") ||
		strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") ||
		strings.HasPrefix(s, "-")
	if !needsQuote {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// deterministicUUID derives a stable RFC-4122-shaped v5-style id from the
// finding, so regenerating the rule keeps the same id.
func deterministicUUID(in Input) string {
	seed := fmt.Sprintf("artex-sigma|%d|%s|%s", in.FindingID, strings.ToLower(in.Host), strings.Join(normalizeTechniques(in.Techniques), ","))
	h := sha256.Sum256([]byte(seed))
	var u [16]byte
	copy(u[:], h[:16])
	u[6] = (u[6] & 0x0f) | 0x50 // version 5
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}
