package siem

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSplunkSearchCountsResultsAndEarliest(t *testing.T) {
	var gotAuth, gotSearch string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotSearch = string(b)
		// Splunk export: one JSON object per line; preview + metadata rows ignored.
		fmt.Fprintln(w, `{"preview":true,"result":{"_time":"2026-01-02T10:00:00Z"}}`)
		fmt.Fprintln(w, `{"preview":false,"result":{"_time":"2026-01-02T15:05:00Z"}}`)
		fmt.Fprintln(w, `{"preview":false,"result":{"_time":"2026-01-02T15:04:30Z"}}`)
		fmt.Fprintln(w, `{"lastrow":true}`)
	}))
	defer srv.Close()

	sp := NewSplunk(Config{URL: srv.URL, Token: "tok"})
	h, err := sp.Search(context.Background(), "index=main host=t", time.Now().Add(-time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if h.Count != 2 {
		t.Fatalf("count=%d, want 2 (preview and metadata rows excluded)", h.Count)
	}
	if !h.HasTime || !h.First.Equal(time.Date(2026, 1, 2, 15, 4, 30, 0, time.UTC)) {
		t.Fatalf("earliest=%v hasTime=%v", h.First, h.HasTime)
	}
	if gotAuth != "Bearer tok" {
		t.Fatalf("auth header=%q", gotAuth)
	}
	if !strings.Contains(gotSearch, "search+index%3Dmain") {
		t.Fatalf("search not sent with a leading 'search ': %q", gotSearch)
	}
}

func TestSplunkSearchHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer srv.Close()
	if _, err := NewSplunk(Config{URL: srv.URL}).Search(context.Background(), "x", time.Now(), time.Now()); err == nil {
		t.Fatal("expected an error on HTTP 401")
	}
}
