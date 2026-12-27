package db

import (
	"database/sql"

	"github.com/Autumn-27/artex/audit"
)

// AuditTail returns the highest seq and its hash for a scope, so a Guard can
// continue the persisted chain across restarts. (0, "", nil) when none exist.
func (d *DB) AuditTail(scope string) (int64, string, error) {
	var seq int64
	var hash string
	err := d.QueryRow(`SELECT seq, hash FROM audit_log WHERE scope=$1 ORDER BY seq DESC LIMIT 1`, scope).Scan(&seq, &hash)
	if err == sql.ErrNoRows {
		return 0, "", nil
	}
	return seq, hash, err
}

// AppendAudit persists one audit entry. Idempotent on (scope, seq): a retried
// append of an already-stored entry is ignored rather than erroring.
func (d *DB) AppendAudit(scope string, e audit.Entry) error {
	_, err := d.Exec(`INSERT INTO audit_log(scope, seq, ts, tool, action, reason, command, prev_hash, hash)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (scope, seq) DO NOTHING`,
		scope, e.Seq, e.TS, e.Tool, e.Action, e.Reason, e.Command, e.PrevHash, e.Hash)
	return err
}

// ListAudit returns a scope's entries oldest-first (ascending seq). limit<=0
// returns the whole chain, which VerifyChain needs to check it end to end.
func (d *DB) ListAudit(scope string, limit int) ([]audit.Entry, error) {
	q := `SELECT seq, ts, tool, action, reason, command, prev_hash, hash FROM audit_log WHERE scope=$1 ORDER BY seq ASC`
	args := []any{scope}
	if limit > 0 {
		q += ` LIMIT $2`
		args = append(args, limit)
	}
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []audit.Entry
	for rows.Next() {
		var e audit.Entry
		if err := rows.Scan(&e.Seq, &e.TS, &e.Tool, &e.Action, &e.Reason, &e.Command, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
