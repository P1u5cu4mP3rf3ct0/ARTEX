package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func fnode(vulnclass, name, severity, summary string, cvss float64, attack []string) *db.Node {
	p, _ := json.Marshal(map[string]any{
		"vulnclass": vulnclass, "name": name, "severity": severity, "summary": summary,
		"cvss_score": cvss, "attack": attack,
	})
	return &db.Node{Payload: p}
}

func sampleInput() Input {
	return Input{
		Title:       "Acme Corp external assessment",
		Goal:        "Test the public perimeter",
		Scope:       "acme.example",
		GeneratedAt: time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC),
		Findings: []*db.Node{
			fnode("sqli", "Blind SQLi in login", "critical", "Time-based blind SQLi.", 9.8, []string{"T1190"}),
			fnode("idor", "IDOR on /orders", "high", "Access to other users' orders.", 7.5, []string{"T1190"}),
			fnode("xss", "Reflected XSS", "medium", "Reflected XSS on search.", 6.1, nil),
		},
		Brand:             Brand{OrgName: "Blue Team", ClientName: "Acme Corp", Accent: "#0a7"},
		InjectionAttempts: 2,
		DetectionsSeen:    1,
		DetectionsChecked: 3,
	}
}

func TestSummaryCountsAndPosture(t *testing.T) {
	s := Summary(sampleInput())
	if s.Total != 3 || s.BySeverity["critical"] != 1 || s.BySeverity["high"] != 1 || s.BySeverity["medium"] != 1 {
		t.Fatalf("bad counts: %+v", s.BySeverity)
	}
	if s.MaxCVSS != 9.8 {
		t.Fatalf("maxCVSS=%v", s.MaxCVSS)
	}
	if len(s.Techniques) != 1 || s.Techniques[0] != "T1190" {
		t.Fatalf("techniques=%v", s.Techniques)
	}
	for _, want := range []string{"critical", "CVSS 9.8", "1 of 3 were visible", "prompt-injection"} {
		if !strings.Contains(s.Posture, want) {
			t.Errorf("posture missing %q: %s", want, s.Posture)
		}
	}
}

func TestHTMLIsSelfContainedAndEscapes(t *testing.T) {
	in := sampleInput()
	in.Findings = append(in.Findings, fnode("xss", "<script>alert(1)</script>", "low", "x", 0, nil))
	out := HTML(in)
	for _, want := range []string{"<!DOCTYPE html>", "Executive summary", "Acme Corp", "Blind SQLi", "@page", "CVSS 9.8"} {
		if !strings.Contains(out, want) {
			t.Errorf("html missing %q", want)
		}
	}
	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Error("finding name not HTML-escaped")
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Error("expected escaped finding name")
	}
}
