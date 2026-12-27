package report

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestDeltaClassifies(t *testing.T) {
	baseline := Input{Findings: []*db.Node{
		fnode("sqli", "Blind SQLi in login", "critical", "x", 9.8, nil),
		fnode("idor", "IDOR on orders", "high", "x", 7.5, nil),
	}}
	current := Input{Findings: []*db.Node{
		fnode("idor", "idor on orders ", "high", "x", 7.5, nil), // same key (case/space tolerant)
		fnode("xss", "Reflected XSS", "medium", "x", 6.1, nil),
	}}
	rep := Delta(baseline, current)
	if rep.Counts.Fixed != 1 || rep.Fixed[0].VulnClass != "sqli" {
		t.Fatalf("fixed wrong: %+v", rep.Fixed)
	}
	if rep.Counts.Persisting != 1 || rep.Persisting[0].VulnClass != "idor" {
		t.Fatalf("persisting wrong: %+v", rep.Persisting)
	}
	if rep.Counts.New != 1 || rep.New[0].VulnClass != "xss" {
		t.Fatalf("new wrong: %+v", rep.New)
	}
}
