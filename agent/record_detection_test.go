package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// capRecorder captures the detection the tool records.
type capRecorder struct{ got *db.FindingDetection }

func (capRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, nil
}
func (c *capRecorder) RecordDetection(_ context.Context, fd db.FindingDetection) (int64, error) {
	c.got = &fd
	return 7, nil
}

func TestRecordDetectionTool(t *testing.T) {
	rec := &capRecorder{}
	ts := NewToolSet(nil, "worker")
	ts.SetFindingRecorder(rec)
	tool := ts.recordDetection()

	// Happy path: valid status + a detection time → stored, latency left for the store.
	res, err := tool.Call(context.Background(), json.RawMessage(`{"finding_id":"42","status":"detected","detected_at":"2026-01-02T15:04:05Z","sigma":"title: t","query":"index=main"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("unexpected: err=%v res=%q", err, res.Flatten())
	}
	if rec.got == nil || rec.got.FindingID != 42 || rec.got.Status != "detected" || rec.got.Source != "agent" || rec.got.DetectedAt == nil || rec.got.Sigma != "title: t" {
		t.Fatalf("detection not recorded as expected: %+v", rec.got)
	}

	// Invalid status is rejected without recording.
	rec.got = nil
	if res, _ := tool.Call(context.Background(), json.RawMessage(`{"finding_id":"42","status":"maybe"}`), nil); !res.IsError || rec.got != nil {
		t.Fatal("invalid status should be rejected")
	}
	// Bad finding id is rejected.
	if res, _ := tool.Call(context.Background(), json.RawMessage(`{"finding_id":"0","status":"logged"}`), nil); !res.IsError {
		t.Fatal("finding_id 0 should be rejected")
	}
}
