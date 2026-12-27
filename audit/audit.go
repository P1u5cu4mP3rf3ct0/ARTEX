// Package audit holds the tamper-evident audit entry and its hash chain. It is a
// leaf package (no other ARTEX imports) so both guard (which produces entries)
// and db (which persists them) can share the type without an import cycle.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// Entry records one gated tool call. Entries form a hash chain: Hash covers the
// entry's fields AND the previous entry's Hash (PrevHash), so altering, deleting,
// inserting or reordering any retained row breaks the chain (see VerifyChain).
type Entry struct {
	Seq      int64  `json:"seq"`
	TS       int64  `json:"ts"`
	Tool     string `json:"tool"`
	Action   string `json:"action"` // allow|block
	Reason   string `json:"reason,omitempty"`
	Command  string `json:"command,omitempty"`
	PrevHash string `json:"prev_hash,omitempty"`
	Hash     string `json:"hash"`
}

// Hash computes the SHA-256 (hex) of an entry over its fields and PrevHash, with a
// deterministic serialization order. The Hash field itself is not part of the
// input (it is the result).
func Hash(e Entry) string {
	payload := struct {
		Seq      int64  `json:"seq"`
		TS       int64  `json:"ts"`
		Tool     string `json:"tool"`
		Action   string `json:"action"`
		Reason   string `json:"reason"`
		Command  string `json:"command"`
		PrevHash string `json:"prev_hash"`
	}{e.Seq, e.TS, e.Tool, e.Action, e.Reason, e.Command, e.PrevHash}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// VerifyChain recomputes the chain over entries (oldest first) and reports the
// first break. nil means the window is intact. The first entry is verified only
// by its own hash: its PrevHash may point at an entry outside the window (e.g. a
// trimmed in-memory tail, or a paginated DB read).
func VerifyChain(entries []Entry) error {
	for i, e := range entries {
		if Hash(e) != e.Hash {
			return fmt.Errorf("audit tampered: hash mismatch at seq %d", e.Seq)
		}
		if i > 0 && e.PrevHash != entries[i-1].Hash {
			return fmt.Errorf("audit tampered: chain broken between seq %d and seq %d", entries[i-1].Seq, e.Seq)
		}
	}
	return nil
}

// Store persists an append-only audit chain, keyed by scope (e.g. "task:42"). It
// is implemented by the db package; guard holds it as an interface so guard never
// imports db.
type Store interface {
	// AuditTail returns the highest seq and its hash for a scope, so a new Guard
	// continues the chain across restarts. (0, "", nil) when the scope is empty.
	AuditTail(scope string) (seq int64, lastHash string, err error)
	// AppendAudit persists one entry. Idempotent on (scope, seq).
	AppendAudit(scope string, e Entry) error
	// ListAudit returns a scope's entries oldest-first (limit<=0 = all).
	ListAudit(scope string, limit int) ([]Entry, error)
}
