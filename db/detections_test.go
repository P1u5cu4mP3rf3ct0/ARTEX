package db

import (
	"testing"
	"time"
)

func TestFindingDetectionsRoundTrip(t *testing.T) {
	d, err := Open("")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	fid, err := d.AddFinding(0, 0, "sqli", "SQLi", "high", "s", "e", "w", nil, FindingClass{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, fid) })
	if !ValidDetectionStatus("detected") || ValidDetectionStatus("bogus") {
		t.Fatal("status validation")
	}
	when := time.Now()
	lat := int64(4200)
	if _, err := d.AddFindingDetection(FindingDetection{FindingID: fid, Status: "logged", Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFindingDetection(FindingDetection{FindingID: fid, Status: "detected", Source: "splunk", DetectedAt: &when, LatencyMs: &lat, Query: "index=main", Sigma: "title: x"}); err != nil {
		t.Fatal(err)
	}
	list, err := d.ListFindingDetections(fid)
	if err != nil || len(list) != 2 {
		t.Fatalf("list=%d err=%v", len(list), err)
	}
	if list[0].Status != "detected" || list[0].Source != "splunk" || list[0].LatencyMs == nil || *list[0].LatencyMs != 4200 {
		t.Fatalf("newest detection wrong: %+v", list[0])
	}
	latest, err := d.LatestDetections([]int64{fid})
	if err != nil || latest[fid].Status != "detected" {
		t.Fatalf("latest=%+v err=%v", latest, err)
	}
}
