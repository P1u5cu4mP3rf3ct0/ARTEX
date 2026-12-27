package traffic

import (
	"net"
	"net/http"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// EgressDecision is the verdict of the egress policy for one request. Allowed
// false blocks the request at the proxy before it reaches the target; Reason is
// shown to the agent (without a target address) so it treats the block as a
// platform control, not a target-side defense to evade.
type EgressDecision struct {
	Allowed bool
	Reason  string
}

// egressFn decides whether a request to host (and its ip, when host is a literal
// IP) / full url may leave. It is injected by the server, which owns the scope
// rules; keeping it a closure keeps this package free of the DB-side scope
// queries and makes the proxy testable with a fake policy.
type egressFn func(host, ip, rawURL string) EgressDecision

// SetEgressPolicy installs (or clears, with nil) the egress policy the recording
// proxy enforces on every intercepted request. Hot-swappable: the server rebuilds
// and re-sets it when the scope rules or the allowlist change. Nil = allow all
// (the default, unchanged behavior).
func (t *Traffic) SetEgressPolicy(fn func(host, ip, rawURL string) EgressDecision) {
	if fn == nil {
		t.egress.Store(nil)
		return
	}
	f := egressFn(fn)
	t.egress.Store(&f)
}

// egressBlock evaluates the policy for a flow's request. It returns a non-nil 403
// response to short-circuit when the request is out of scope, or nil to let it
// proceed. A nil policy (none set) always proceeds.
func (t *Traffic) egressBlock(f *mproxy.Flow) *mproxy.Response {
	p := t.egress.Load()
	if p == nil || f == nil || f.Request == nil || f.Request.URL == nil {
		return nil
	}
	host := f.Request.URL.Hostname()
	if host == "" {
		return nil
	}
	ip := ""
	if net.ParseIP(host) != nil {
		ip = host
	}
	dec := (*p)(host, ip, f.Request.URL.String())
	if dec.Allowed {
		return nil
	}
	reason := strings.TrimSpace(dec.Reason)
	if reason == "" {
		reason = "target is out of the authorized scope"
	}
	// Host only in the log line — never the full URL, whose path/query can carry
	// secrets. The block is a scope decision, so one line is enough.
	egressLog(host, reason)
	body := "ARTEX egress policy blocked this request: " + reason +
		".\nThis is a platform scope control, not a target defense; do not try to bypass it. Operate only within the authorized scope."
	h := http.Header{}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	return &mproxy.Response{StatusCode: 403, Header: h, Body: []byte(body)}
}
