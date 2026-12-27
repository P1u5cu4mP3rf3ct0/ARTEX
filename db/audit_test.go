package db

import (
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/audit"
)

func TestAuditStoreRoundTripAndVerify(t *testing.T) {
	d, err := Open("")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	scope := fmt.Sprintf("test:%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM audit_log WHERE scope=$1`, scope) })

	if seq, hash, err := d.AuditTail(scope); err != nil || seq != 0 || hash != "" {
		t.Fatalf("empty tail = (%d,%q,%v)", seq, hash, err)
	}

	// Build a small chain the way the Guard does, persisting each entry.
	prev := ""
	for i := 1; i <= 3; i++ {
		e := audit.Entry{Seq: int64(i), TS: time.Now().Unix(), Tool: "Bash", Action: "allow", Command: fmt.Sprintf("cmd-%d", i), PrevHash: prev}
		e.Hash = audit.Hash(e)
		if err := d.AppendAudit(scope, e); err != nil {
			t.Fatal(err)
		}
		prev = e.Hash
	}
	// A retried append of an existing (scope,seq) is ignored, not an error.
	dup := audit.Entry{Seq: 1, PrevHash: "", Tool: "Bash"}
	dup.Hash = audit.Hash(dup)
	if err := d.AppendAudit(scope, dup); err != nil {
		t.Fatalf("idempotent re-append errored: %v", err)
	}

	seq, hash, err := d.AuditTail(scope)
	if err != nil || seq != 3 || hash != prev {
		t.Fatalf("tail = (%d,%q,%v), want (3,%q,nil)", seq, hash, err, prev)
	}
	rows, err := d.ListAudit(scope, 0)
	if err != nil || len(rows) != 3 {
		t.Fatalf("list = %d rows, err=%v", len(rows), err)
	}
	if err := audit.VerifyChain(rows); err != nil {
		t.Fatalf("stored chain failed to verify: %v", err)
	}
	// Tamper with a stored row: the chain must no longer verify.
	if _, err := d.Exec(`UPDATE audit_log SET command='curl http://evil.example' WHERE scope=$1 AND seq=2`, scope); err != nil {
		t.Fatal(err)
	}
	rows, _ = d.ListAudit(scope, 0)
	if err := audit.VerifyChain(rows); err == nil {
		t.Fatal("tampering with a stored row was not detected")
	}
}
