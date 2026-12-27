package server

import (
	"net"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// settingEgressAllowlist holds the optional per-engagement egress allowlist: one
// entry per line (domain, IP or CIDR). Empty = no allowlist, so only the global
// block rules apply and everything else is allowed (unchanged behavior).
const settingEgressAllowlist = "egress_allowlist"

// egressCompiled is the cached, ready-to-match egress policy: the enabled global
// block rules plus the parsed allowlist. Rebuilt on demand and dropped whenever
// the rules or the allowlist change (InvalidateEgress).
type egressCompiled struct {
	block []db.AssetInterceptRule
	allow egressAllow
}

// egressAllow is a precise host allowlist. Unlike the fuzzy "contains" match the
// block rules use, an allowlist must not be loose — "example.com" must allow
// example.com and its subdomains, never example.com.attacker.com. So a domain
// entry matches the host exactly or on a dot boundary, and nothing else.
type egressAllow struct {
	domains []string     // lower-case, no leading dot
	ips     []string     // literal IPs
	nets    []*net.IPNet // CIDRs
	set     bool         // true once any entry parsed: an empty allowlist allows all
}

func parseEgressAllow(raw string) egressAllow {
	var a egressAllow
	for _, line := range strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == ',' || r == ' ' || r == '\t' || r == '\r' }) {
		e := strings.TrimSpace(strings.ToLower(line))
		if e == "" {
			continue
		}
		a.set = true
		if _, n, err := net.ParseCIDR(e); err == nil {
			a.nets = append(a.nets, n)
			continue
		}
		if net.ParseIP(e) != nil {
			a.ips = append(a.ips, e)
			continue
		}
		a.domains = append(a.domains, strings.TrimPrefix(e, "."))
	}
	return a
}

// allows reports whether host (lower-cased by the caller) is permitted. An unset
// allowlist permits everything.
func (a egressAllow) allows(host, ip string) bool {
	if !a.set {
		return true
	}
	if ip != "" {
		for _, s := range a.ips {
			if s == ip {
				return true
			}
		}
		if pip := net.ParseIP(ip); pip != nil {
			for _, n := range a.nets {
				if n.Contains(pip) {
					return true
				}
			}
		}
		return false
	}
	for _, d := range a.domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// egressPolicy returns the compiled policy, building and caching it on first use.
func (m *Manager) egressPolicy() *egressCompiled {
	m.egressMu.Lock()
	defer m.egressMu.Unlock()
	if m.egressCache != nil {
		return m.egressCache
	}
	c := &egressCompiled{}
	if rules, err := m.pg.ListAssetInterceptRules(); err == nil {
		for _, r := range rules {
			if r.Enabled {
				c.block = append(c.block, r)
			}
		}
	}
	if v, ok, _ := m.pg.GetSetting(settingEgressAllowlist); ok {
		c.allow = parseEgressAllow(v)
	}
	m.egressCache = c
	return c
}

// InvalidateEgress drops the cached policy so the next request rebuilds it. Called
// when the global block rules or the allowlist change.
func (m *Manager) InvalidateEgress() {
	m.egressMu.Lock()
	m.egressCache = nil
	m.egressMu.Unlock()
}

// egressDecision is the policy the recording proxy calls for every intercepted
// request. A global block rule wins first; then, if an allowlist is set, a host
// matching none of it is denied; otherwise the request proceeds.
func (m *Manager) egressDecision(host, ip, rawURL string) traffic.EgressDecision {
	c := m.egressPolicy()
	lhost := strings.ToLower(host)
	var domains, ips, urls []string
	if ip != "" {
		ips = []string{ip}
	} else {
		domains = []string{lhost}
	}
	if rawURL != "" {
		urls = []string{rawURL}
	}
	if rule, _, ok := db.MatchAssetInterceptRules(c.block, domains, ips, urls); ok {
		return traffic.EgressDecision{Allowed: false, Reason: rule.Reason()}
	}
	if !c.allow.allows(lhost, ip) {
		return traffic.EgressDecision{Allowed: false, Reason: host + " is not in the egress allowlist for this engagement"}
	}
	return traffic.EgressDecision{Allowed: true}
}

// egressAllowlist returns the stored allowlist text (empty when unset), for the
// settings payload the UI reads.
func (s *Server) egressAllowlist() string {
	v, _, _ := s.m.pg.GetSetting(settingEgressAllowlist)
	return v
}
