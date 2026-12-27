package traffic

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// egressBlock is the proxy-side decision. With a policy set, an out-of-scope
// request must be short-circuited with a 403; an in-scope one must pass (nil).
func TestEgressBlockShortCircuits(t *testing.T) {
	tr, _ := openTraffic(t)
	if got := tr.egressBlock(newFlow("in.example.com", "GET", "/", nil, nil)); got != nil {
		t.Fatal("no policy set must never block")
	}
	tr.SetEgressPolicy(func(host, ip, rawURL string) EgressDecision {
		return EgressDecision{Allowed: host == "in.example.com", Reason: "out of scope"}
	})
	if got := tr.egressBlock(newFlow("in.example.com", "GET", "/", nil, nil)); got != nil {
		t.Fatalf("in-scope host was blocked: %+v", got)
	}
	blocked := tr.egressBlock(newFlow("evil.attacker.tld", "GET", "/x", nil, nil))
	if blocked == nil || blocked.StatusCode != 403 || !strings.Contains(string(blocked.Body), "out of scope") {
		t.Fatalf("out-of-scope host not blocked with 403: %+v", blocked)
	}
	// Clearing the policy restores allow-all.
	tr.SetEgressPolicy(nil)
	if got := tr.egressBlock(newFlow("evil.attacker.tld", "GET", "/", nil, nil)); got != nil {
		t.Fatal("cleared policy still blocked")
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

// End-to-end over plain HTTP through the live proxy: the block must happen at the
// network boundary, so a real client request to an out-of-scope host gets the 403
// and the target is never reached; an in-scope request passes through.
func TestEgressPolicyBlocksThroughLiveProxy(t *testing.T) {
	reached := make(chan string, 4)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached <- r.Host
		w.WriteHeader(200)
		io.WriteString(w, "target reached")
	}))
	defer target.Close()
	targetHost := strings.TrimPrefix(target.URL, "http://") // 127.0.0.1:PORT

	addr := freePort(t)
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.SetEgressPolicy(func(host, ip, rawURL string) EgressDecision {
		return EgressDecision{Allowed: strings.Contains(targetHost, host+":") || host+":"+portOf(targetHost) == targetHost, Reason: host + " out of scope"}
	})
	go tr.Start()
	waitDial(t, addr)

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}

	// In scope: reaches the target, 200.
	resp, err := client.Get(target.URL + "/ok")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "target reached" {
		t.Fatalf("in-scope request did not reach target: %d %q", resp.StatusCode, body)
	}
	select {
	case <-reached:
	case <-time.After(time.Second):
		t.Fatal("in-scope request never hit the target")
	}

	// Out of scope: a request whose Host is a different name must be refused by the
	// proxy with a 403 and must never touch the target server.
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://blocked.example:%s/secret?token=abc", portOf(targetHost)), nil)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || !strings.Contains(string(body), "egress policy blocked") {
		t.Fatalf("out-of-scope request not blocked: %d %q", resp.StatusCode, body)
	}
	select {
	case h := <-reached:
		t.Fatalf("blocked request still reached a server: %s", h)
	case <-time.After(300 * time.Millisecond):
	}
}

func portOf(hostport string) string {
	_, p, _ := net.SplitHostPort(hostport)
	return p
}

func waitDial(t *testing.T, addr string) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("proxy never came up on %s", addr)
}
