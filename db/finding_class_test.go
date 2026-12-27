package db

import (
	"reflect"
	"testing"
)

func TestClassifyFindingNormalizes(t *testing.T) {
	c := ClassifyFinding("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cwe 89", []string{"t1190", "T1190", "bad", "T1059.001"})
	if c.CVSSScore != 9.8 {
		t.Errorf("score = %.1f, want 9.8", c.CVSSScore)
	}
	if c.CWE != "CWE-89" {
		t.Errorf("cwe = %q, want CWE-89", c.CWE)
	}
	if !reflect.DeepEqual(c.ATTACK, []string{"T1190", "T1059.001"}) {
		t.Errorf("attack = %v, want [T1190 T1059.001] (upper, deduped, invalid dropped)", c.ATTACK)
	}
	// An unrecognized vector is kept verbatim with score 0, not discarded.
	c = ClassifyFinding("CVSS:4.0/AV:N", "", nil)
	if c.CVSSVector != "CVSS:4.0/AV:N" || c.CVSSScore != 0 {
		t.Errorf("unknown vector handling: %+v", c)
	}
}

func TestFindingClassRoundTrip(t *testing.T) {
	d, err := Open("")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	class := ClassifyFinding("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-89", []string{"T1190"})
	id, err := d.AddFinding(0, 0, "sqli", "SQLi", "high", "sum", "ev", "worker", nil, class)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, id) })
	got, err := d.GetFinding(id)
	if err != nil || got == nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if got.CVSSScore != 9.8 || got.CVSSVector == "" || got.CWE != "CWE-89" || len(got.ATTACK) != 1 || got.ATTACK[0] != "T1190" {
		t.Fatalf("classification did not round-trip: %+v", got)
	}
	// It also comes back through the list path.
	list, err := d.ListFindings(100)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range list {
		if f.ID == id {
			if f.CVSSScore != 9.8 || f.CWE != "CWE-89" {
				t.Fatalf("list path lost classification: %+v", f)
			}
			return
		}
	}
	t.Fatal("finding missing from list")
}
