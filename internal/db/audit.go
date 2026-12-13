package db

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"strings"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
)

// AuditEntry は aka-ossbss の監査ログの 1 件（設計概要 §14）。Detail に秘密の値（Ki / OPc、共有シークレット）を入れてはならない。
type AuditEntry struct {
	ActorEmail string
	ActorRole  authz.Role
	// TenantID は対象のテナント（0 はテナントなし。DB には NULL で入れる）。
	TenantID int64
	Action   string
	Target   string
	Detail   map[string]any
	TraceID  string
	Remote   string
	// JobID は一括投入のジョブ（段階 3-2。画面の操作では空）。
	JobID string
}

// InsertAudit は監査ログを 1 件書き込み、番号と時刻を返す。
func (d *DB) InsertAudit(ctx context.Context, e AuditEntry) (int64, time.Time, error) {
	detail := []byte("{}")
	if len(e.Detail) > 0 {
		b, err := json.Marshal(e.Detail, json.Deterministic(true))
		if err != nil {
			return 0, time.Time{}, fmt.Errorf("insert audit: encode detail: %w", err)
		}
		detail = b
	}
	var tenant *int64
	if e.TenantID != 0 {
		tenant = &e.TenantID
	}
	var id int64
	var at time.Time
	err := d.Pool.QueryRow(ctx, `
		INSERT INTO audit_log (actor_email, actor_role, tenant_id, action, target, detail, trace_id, remote, job_id)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9) RETURNING id, time`,
		e.ActorEmail, string(e.ActorRole), tenant, e.Action, e.Target, string(detail), e.TraceID, e.Remote, e.JobID).Scan(&id, &at)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("insert audit: %w", err)
	}
	return id, at, nil
}

// AuditRecord は監査ログの 1 件（読み出し）。
type AuditRecord struct {
	ID         int64
	Time       time.Time
	ActorEmail string
	ActorRole  authz.Role
	// TenantID は対象のテナント（0 はテナントなし）。
	TenantID int64
	Action   string
	Target   string
	Detail   map[string]any
	TraceID  string
	Remote   string
	JobID    string
}

// AuditQuery は監査ログの読み出しの条件（画面仕様 §11）。
type AuditQuery struct {
	// AllTenants ならすべて、NoTenant ならテナントなし、どちらでもなければ TenantID のもの。
	AllTenants, NoTenant bool
	TenantID             int64
	// Action が空でなければ、その操作だけ。ExcludeActions の操作は出さない。
	Action         string
	ExcludeActions []string
	// From・To がゼロ値でなければ、その時刻から（From を含む）・その時刻の前まで（To を含まない）のものだけ。
	From, To time.Time
	// Actor が空でなければ、操作者のメールアドレスにその文字列を含むものだけ（大文字と小文字を区別しない）。
	Actor string
}

// ListAudit は監査ログを新しい順（ID の降順）に、続きの位置 s から返す（s.Pos が 0 なら最新から）。
// 一覧の順で「後ろ」は古い側なので、s.Back でなければ s.Pos より古いものを、s.Back なら新しいものを読む。
func (d *DB) ListAudit(ctx context.Context, q AuditQuery, s Seek[int64]) ([]AuditRecord, error) {
	var where []string
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	switch {
	case q.NoTenant:
		where = append(where, "tenant_id IS NULL")
	case !q.AllTenants:
		add("tenant_id = $%d", q.TenantID)
	}
	if len(q.ExcludeActions) > 0 {
		add("action <> ALL($%d)", q.ExcludeActions)
	}
	if q.Action != "" {
		add("action = $%d", q.Action)
	}
	if !q.From.IsZero() {
		add("time >= $%d", q.From)
	}
	if !q.To.IsZero() {
		add("time < $%d", q.To)
	}
	if q.Actor != "" {
		add("actor_email ILIKE $%d", likeContains(q.Actor))
	}
	if s.Pos != 0 {
		add("id "+s.cmp(true)+" $%d", s.Pos)
	}
	sql := "SELECT id, time, actor_email, actor_role, tenant_id, action, target, detail, trace_id, remote, job_id FROM audit_log"
	if len(where) > 0 {
		sql += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, s.Limit)
	sql += fmt.Sprintf(" ORDER BY id %s LIMIT $%d", s.order(true), len(args))
	rows, err := d.Pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("list audit: %w", err)
	}
	defer rows.Close()
	var out []AuditRecord
	for rows.Next() {
		var r AuditRecord
		var tenant *int64
		var detail []byte
		if err := rows.Scan(&r.ID, &r.Time, &r.ActorEmail, &r.ActorRole, &tenant, &r.Action, &r.Target, &detail, &r.TraceID, &r.Remote, &r.JobID); err != nil {
			return nil, fmt.Errorf("list audit: %w", err)
		}
		if tenant != nil {
			r.TenantID = *tenant
		}
		if err := json.Unmarshal(detail, &r.Detail); err != nil {
			return nil, fmt.Errorf("list audit: decode detail of %d: %w", r.ID, err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list audit: %w", err)
	}
	return arrange(s, out), nil
}
