package sigma

import (
	"strings"
	"testing"
)

func TestGenerateHasCoreFieldsAndAttackTags(t *testing.T) {
	out := Generate(Input{
		FindingID:  42,
		Title:      "Blind SQL injection in login",
		Summary:    "Time-based blind SQLi on the username parameter. Confirmed with sleep payloads.",
		Host:       "victim.example",
		VulnClass:  "sqli",
		Severity:   "high",
		Techniques: []string{"T1190", "t1190", "T1505.003"},
	})

	for _, want := range []string{
		"title: ",
		"id: ",
		"status: experimental",
		"logsource:",
		"category: proxy",
		"c-uri-host|contains: victim.example",
		"condition: selection",
		"level: high",
		"attack.t1190",
		"attack.t1505.003",
		"https://attack.mitre.org/techniques/T1505/003/",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rule missing %q\n---\n%s", want, out)
		}
	}
	// Dedup: T1190 and t1190 collapse to one tag.
	if n := strings.Count(out, "attack.t1190\n"); n != 1 {
		t.Errorf("expected exactly one attack.t1190 tag, got %d", n)
	}
	// VulnClass folded into the title.
	if !strings.Contains(out, "(SQLI)") {
		t.Errorf("expected vuln class in title:\n%s", out)
	}
}

func TestGenerateDeterministicID(t *testing.T) {
	in := Input{FindingID: 7, Host: "a.example", Techniques: []string{"T1190"}}
	if Generate(in) != Generate(in) {
		t.Fatal("same finding must yield an identical rule (stable id)")
	}
	other := Generate(Input{FindingID: 8, Host: "a.example", Techniques: []string{"T1190"}})
	if idLine(t, Generate(in)) == idLine(t, other) {
		t.Fatal("different findings must get different rule ids")
	}
}

func TestGenerateNoHostLeavesPlaceholder(t *testing.T) {
	out := Generate(Input{FindingID: 1, Title: "x", Severity: "low"})
	if !strings.Contains(out, "REPLACE-WITH-INDICATOR") {
		t.Errorf("no-host rule should carry an indicator placeholder:\n%s", out)
	}
	if !strings.Contains(out, "level: low") {
		t.Errorf("level should map from severity:\n%s", out)
	}
}

func TestYamlScalarQuotesRisky(t *testing.T) {
	out := Generate(Input{FindingID: 1, Title: "has: a colon # and hash", Host: "h", Severity: "medium"})
	if !strings.Contains(out, "title: 'has: a colon # and hash'") {
		t.Errorf("risky title should be single-quoted:\n%s", out)
	}
}

func idLine(t *testing.T, rule string) string {
	t.Helper()
	for _, ln := range strings.Split(rule, "\n") {
		if strings.HasPrefix(ln, "id: ") {
			return ln
		}
	}
	t.Fatal("no id line")
	return ""
}
