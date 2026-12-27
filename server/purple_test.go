package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/purple"
)

// fakeSplunk returns a Splunk export stream with `events` result rows.
func fakeSplunk(t *testing.T, events int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < events; i++ {
			fmt.Fprintln(w, `{"preview":false,"result":{"_time":"2026-01-02T15:0`+fmt.Sprint(i%9)+`:00Z"}}`)
		}
		fmt.Fprintln(w, `{"lastrow":true}`)
	}))
}

func seedFindingWithHost(t *testing.T, pg *db.DB, host string) int64 {
	t.Helper()
	aid, err := pg.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: host})
	if err != nil {
		t.Fatal(err)
	}
	fid, err := pg.AddFinding(0, 0, "xss", "detect me", "high", "summary", "proof", "worker",
		[]int64{aid}, db.FindingClass{ATTACK: []string{"T1190"}})
	if err != nil {
		t.Fatal(err)
	}
	return fid
}

func TestRunDetectionCheckClassifies(t *testing.T) {
	pg := newTestPG(t)
	s := &Server{m: &Manager{pg: pg}}

	fid := seedFindingWithHost(t, pg, "victim.example")
	f, err := pg.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}

	// No SIEM configured -> inconclusive.
	if fd := purple.CheckFinding(context.Background(), pg, f); fd.Status != db.DetectionInconclusive {
		t.Fatalf("no-config: status=%s want inconclusive", fd.Status)
	}

	// Events present, no alert search -> logged.
	events := fakeSplunk(t, 3)
	defer events.Close()
	saveSIEM(t, s, purple.SIEMConfig{URL: events.URL, EventSearch: "index=* {host}"})
	fd := purple.CheckFinding(context.Background(), pg, f)
	if fd.Status != db.DetectionLogged {
		t.Fatalf("events: status=%s want logged (note=%s)", fd.Status, fd.Note)
	}
	if fd.DetectedAt == nil {
		t.Fatal("logged detection should carry an earliest event time")
	}

	// Alert search hits -> detected takes precedence over logged.
	saveSIEM(t, s, purple.SIEMConfig{URL: events.URL, AlertSearch: "index=notable {host}", EventSearch: "index=* {host}"})
	if fd := purple.CheckFinding(context.Background(), pg, f); fd.Status != db.DetectionDetected {
		t.Fatalf("alert: status=%s want detected", fd.Status)
	}

	// No events -> not_detected.
	empty := fakeSplunk(t, 0)
	defer empty.Close()
	saveSIEM(t, s, purple.SIEMConfig{URL: empty.URL, EventSearch: "index=* {host}"})
	if fd := purple.CheckFinding(context.Background(), pg, f); fd.Status != db.DetectionNotDetected {
		t.Fatalf("empty: status=%s want not_detected", fd.Status)
	}
}

func TestSIEMConfigTokenMaskedAndPreserved(t *testing.T) {
	pg := newTestPG(t)
	s := &Server{m: &Manager{pg: pg}}

	// Save with a token.
	body, _ := json.Marshal(purple.SIEMConfig{URL: "https://splunk:8089", Token: "secret-tok"})
	req := httptest.NewRequest("PUT", "/api/purple/siem", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	s.putSIEMConfig(rec, req)
	if rec.Code != 200 {
		t.Fatalf("put: %d %s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	json.Unmarshal(rec.Body.Bytes(), &got)
	if got["token_set"] != true {
		t.Fatal("token_set should be true after saving a token")
	}
	if _, leaked := got["token"]; leaked {
		t.Fatal("GET must never return the token value")
	}

	// Re-save with an empty token: the stored one is preserved, still usable.
	body2, _ := json.Marshal(purple.SIEMConfig{URL: "https://splunk:8089", EventSearch: "x"})
	req2 := httptest.NewRequest("PUT", "/api/purple/siem", strings.NewReader(string(body2)))
	s.putSIEMConfig(httptest.NewRecorder(), req2)
	if tok := purple.LoadSIEMConfig(pg).Token; tok != "secret-tok" {
		t.Fatalf("token not preserved on empty update: %q", tok)
	}
}

func TestPurpleCoverageAggregates(t *testing.T) {
	pg := newTestPG(t)
	s := &Server{m: &Manager{pg: pg}}

	fid := seedFindingWithHost(t, pg, "cov.example")
	if _, err := pg.AddFindingDetection(db.FindingDetection{
		FindingID: fid, Status: db.DetectionDetected, Source: "manual"}); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.purpleCoverage(rec, httptest.NewRequest("GET", "/api/purple/coverage", nil))
	if rec.Code != 200 {
		t.Fatalf("coverage: %d %s", rec.Code, rec.Body.String())
	}
	var cov PurpleCoverage
	if err := json.Unmarshal(rec.Body.Bytes(), &cov); err != nil {
		t.Fatal(err)
	}
	if cov.TotalFindings < 1 || cov.ByStatus["detected"] < 1 {
		t.Fatalf("coverage totals wrong: %+v", cov)
	}
	var found bool
	for _, tc := range cov.Techniques {
		if tc.Technique == "T1190" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected T1190 in technique coverage, got %+v", cov.Techniques)
	}
}

func saveSIEM(t *testing.T, s *Server, c purple.SIEMConfig) {
	t.Helper()
	raw, _ := json.Marshal(c)
	if err := s.m.pg.SetSetting(purple.SettingSIEMConfig, string(raw)); err != nil {
		t.Fatal(err)
	}
}

func newTestPG(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	return pg
}

func TestSuggestFindingSigmaEndpoint(t *testing.T) {
	pg := newTestPG(t)
	s := &Server{m: &Manager{pg: pg}}
	fid := seedFindingWithHost(t, pg, "sigma.example")

	req := httptest.NewRequest("GET", "/api/exploration/findings/0/sigma", nil)
	req.SetPathValue("id", fmt.Sprint(fid))
	rec := httptest.NewRecorder()
	s.suggestFindingSigma(rec, req)
	if rec.Code != 200 {
		t.Fatalf("sigma: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Sigma string `json:"sigma"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"title:", "sigma.example", "attack.t1190", "logsource:"} {
		if !strings.Contains(out.Sigma, want) {
			t.Errorf("generated rule missing %q:\n%s", want, out.Sigma)
		}
	}
}
