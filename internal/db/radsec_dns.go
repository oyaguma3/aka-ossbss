package db

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// DNS の名前を確かめた結果（v1.5.1。移行 0012）。
const (
	DNSKindEdge = "edge"
	DNSKindSlot = "slot"

	// DNSOK は台帳のエッジの公開のアドレスと同じ。DNSMissing は名前が引けない。DNSMismatch は別のアドレス。
	// DNSUnknown は確かめられなかった（DNS に届かない）。
	DNSOK       = "ok"
	DNSMissing  = "missing"
	DNSMismatch = "mismatch"
	DNSUnknown  = "unknown"
)

// DNSPendingFor は、登録する名前になってから「登録待ち」として扱う時間（この間の未登録は警告に数えない）。
const DNSPendingFor = 30 * time.Minute

// DNSCheck は DNS に登録する名前 1 つを確かめた結果。
type DNSCheck struct {
	Name   string
	Kind   string
	State  string
	Detail string
	// CheckedAt は確かめた時刻、Since は今の状態になった時刻、CreatedAt は初めて確かめた時刻。
	CheckedAt, Since, CreatedAt time.Time
}

// Pending は登録待ちか（登録する名前になって間もない未登録）。
func (c DNSCheck) Pending(now time.Time) bool {
	return c.State == DNSMissing && now.Sub(c.CreatedAt) < DNSPendingFor
}

// Problem は警告に数えるか（登録待ちでない未登録と、食い違い）。
func (c DNSCheck) Problem(now time.Time) bool {
	return c.State == DNSMismatch || (c.State == DNSMissing && !c.Pending(now))
}

// DNSChecks は確かめた結果を名前の順に返す。
func (d *DB) DNSChecks(ctx context.Context) ([]DNSCheck, error) {
	rows, err := d.Pool.Query(ctx, `SELECT name, kind, state, detail, checked_at, since, created_at FROM radsec_dns ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("dns checks: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (DNSCheck, error) {
		var c DNSCheck
		err := row.Scan(&c.Name, &c.Kind, &c.State, &c.Detail, &c.CheckedAt, &c.Since, &c.CreatedAt)
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("dns checks: %w", err)
	}
	return out, nil
}

// ReplaceDNSChecks は確かめた結果を入れ替える。checks にある名前は書き（状態が変わらなければ Since を保つ。CreatedAt は初めてのときだけ入れる）、
// checks にない名前の行は消す。checks の Name・Kind・State・Detail・CheckedAt を使う。
func (d *DB) ReplaceDNSChecks(ctx context.Context, checks []DNSCheck) error {
	names := make([]string, len(checks))
	kinds := make([]string, len(checks))
	states := make([]string, len(checks))
	details := make([]string, len(checks))
	at := make([]time.Time, len(checks))
	for i, c := range checks {
		names[i], kinds[i], states[i], details[i], at[i] = c.Name, c.Kind, c.State, c.Detail, c.CheckedAt
	}
	tx, err := d.Pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("replace dns checks: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM radsec_dns WHERE name <> ALL($1)`, names); err != nil {
		return fmt.Errorf("replace dns checks: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO radsec_dns (name, kind, state, detail, checked_at, since, created_at)
		SELECT n, k, s, dt, a, a, a FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::timestamptz[]) AS v(n, k, s, dt, a)
		ON CONFLICT (name) DO UPDATE SET kind = EXCLUDED.kind, detail = EXCLUDED.detail, checked_at = EXCLUDED.checked_at,
			since = CASE WHEN radsec_dns.state = EXCLUDED.state THEN radsec_dns.since ELSE EXCLUDED.checked_at END,
			state = EXCLUDED.state`, names, kinds, states, details, at); err != nil {
		return fmt.Errorf("replace dns checks: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("replace dns checks: %w", err)
	}
	return nil
}
