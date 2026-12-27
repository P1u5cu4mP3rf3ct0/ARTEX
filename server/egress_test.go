package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestEgressDecision(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	m := &Manager{pg: pg}

	// No allowlist, no block rule: everything is allowed (unchanged behavior).
	if d := m.egressDecision("anything.example", "", "http://anything.example/"); !d.Allowed {
		t.Fatalf("default policy must allow all: %+v", d)
	}

	// An allowlist contains the host to its subdomains, never a look-alike.
	if err := pg.SetSetting(settingEgressAllowlist, "target.example\n10.0.0.0/24"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingEgressAllowlist) })
	m.InvalidateEgress()
	for host, want := range map[string]bool{
		"target.example":              true,  // apex
		"api.target.example":          true,  // subdomain
		"deep.api.target.example":     true,  // nested subdomain
		"target.example.attacker.tld": false, // look-alike suffix trick
		"nottarget.example":           false, // sharing a label is not a subdomain
		"other.example":               false,
	} {
		if d := m.egressDecision(host, "", "http://"+host+"/"); d.Allowed != want {
			t.Errorf("allowlist host %q allowed=%v, want %v", host, d.Allowed, want)
		}
	}
	// CIDR entry matches by IP membership.
	for ip, want := range map[string]bool{"10.0.0.7": true, "10.0.1.7": false} {
		if d := m.egressDecision(ip, ip, "http://"+ip+"/"); d.Allowed != want {
			t.Errorf("allowlist ip %q allowed=%v, want %v", ip, d.Allowed, want)
		}
	}

	// A global block rule wins even over an allowlisted host.
	rule, err := pg.CreateAssetInterceptRule("fuzzy_domain", "blocked.target.example", "no prod", true)
	if err != nil {
		t.Fatalf("seed block rule: %v", err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asset_intercept_rules WHERE id=$1`, rule.ID) })
	m.InvalidateEgress()
	if d := m.egressDecision("blocked.target.example", "", "http://blocked.target.example/"); d.Allowed {
		t.Error("global block rule must override the allowlist")
	}
}
