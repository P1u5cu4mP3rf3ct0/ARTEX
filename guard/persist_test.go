package guard

import (
	"sync"
	"testing"

	"github.com/Autumn-27/artex/audit"
)

// memStore is an in-memory audit.Store for testing the Guard's persistence and
// cross-restart continuation without a database.
type memStore struct {
	mu   sync.Mutex
	rows map[string][]audit.Entry
}

func newMemStore() *memStore { return &memStore{rows: map[string][]audit.Entry{}} }

func (m *memStore) AuditTail(scope string) (int64, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.rows[scope]
	if len(r) == 0 {
		return 0, "", nil
	}
	last := r[len(r)-1]
	return last.Seq, last.Hash, nil
}

func (m *memStore) AppendAudit(scope string, e audit.Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rows[scope] = append(m.rows[scope], e)
	return nil
}

func (m *memStore) ListAudit(scope string, limit int) ([]audit.Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]audit.Entry(nil), m.rows[scope]...), nil
}

// A Guard with a store persists every entry, and a fresh Guard on the same scope
// (a restart) continues the same chain rather than forking or restarting it.
func TestAuditPersistsAndContinuesAcrossRestart(t *testing.T) {
	store := newMemStore()
	scope := "task:7"

	g1 := New()
	g1.SetStore(store, scope)
	g1.record("Bash", "allow", "", "nmap -sV 10.0.0.5")
	g1.record("Bash", "block", "out of scope", "curl http://evil.example")

	// Simulate a process restart: a brand-new Guard, same scope and store.
	g2 := New()
	g2.SetStore(store, scope)
	if seq, _ := g2.AuditChainHead(); seq != 2 {
		t.Fatalf("restart did not continue from seq 2, got %d", seq)
	}
	g2.record("report_finding", "allow", "", "")

	rows, _ := store.ListAudit(scope, 0)
	if len(rows) != 3 {
		t.Fatalf("persisted %d entries, want 3", len(rows))
	}
	for i, e := range rows {
		if e.Seq != int64(i+1) {
			t.Errorf("row %d seq=%d, want %d", i, e.Seq, i+1)
		}
	}
	// The third entry (written after the restart) must chain onto the second.
	if rows[2].PrevHash != rows[1].Hash {
		t.Fatal("post-restart entry did not chain onto the pre-restart tail")
	}
	if err := audit.VerifyChain(rows); err != nil {
		t.Fatalf("persisted chain failed to verify: %v", err)
	}
	// A store failure must not panic or stop recording in memory.
	g2.store = failStore{}
	g2.record("Bash", "allow", "", "id")
	if len(g2.Audit()) == 0 {
		t.Fatal("recording stopped after a store error")
	}
}

type failStore struct{}

func (failStore) AuditTail(string) (int64, string, error)      { return 0, "", errTest }
func (failStore) AppendAudit(string, audit.Entry) error        { return errTest }
func (failStore) ListAudit(string, int) ([]audit.Entry, error) { return nil, errTest }

var errTest = errTestErr("boom")

type errTestErr string

func (e errTestErr) Error() string { return string(e) }
