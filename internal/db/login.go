package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ログインの内蔵（設計概要 §5.6・§5.9）のセッションと途中の状態。時刻は呼び出し側が渡す（期限の判定を時計の差し替えで試せるように）。

// セッションの種類と、何で確かめたか（login_sessions の kind・method の値）。
const (
	// SessionFull はログインの完了で作る完全なセッション。
	SessionFull = "full"
	// SessionEnroll は招待から入った、資格情報の登録だけができるセッション。
	SessionEnroll = "enroll"

	MethodPasswordTOTP = "password_totp"
	MethodPasskey      = "passkey"
	MethodInvite       = "invite"
)

// MaxLoginSessions は 1 人が同時に持てる完全なセッションの数（LG6）。超える分は、最後の操作の古いものから消す。
const MaxLoginSessions = 10

// LoginSession は顧客の入口のセッション。
type LoginSession struct {
	ID        int64
	AccountID int64
	Kind      string
	Method    string
	CreatedAt time.Time
	// VerifiedAt は直近の本人確認の時刻、LastSeenAt は最後の操作の時刻、ExpiresAt は絶対の期限。
	VerifiedAt time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
	Remote     string
	UserAgent  string
}

// LoginSessionCreate は作るセッション。TokenHash はクッキーの値の SHA-256。
type LoginSessionCreate struct {
	TokenHash []byte
	AccountID int64
	Kind      string
	Method    string
	Now       time.Time
	ExpiresAt time.Time
	Remote    string
	UserAgent string
}

// maxUserAgent は保存するブラウザーの名乗りの長さの上限（文字）。
const maxUserAgent = 255

// CreateLoginSession はセッションを作り、その ID と、数の上限で消した古いセッションの数を返す。
// 完全なセッションは 1 人 MaxLoginSessions 個まで、招待のセッションは 1 人 1 個（前のものを消す）。
// アカウントがなければ ErrNotFound。
func (d *DB) CreateLoginSession(ctx context.Context, c LoginSessionCreate) (id, dropped int64, err error) {
	err = pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		id, dropped, err = createLoginSession(ctx, tx, c)
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("create login session: %w", err)
	}
	return id, dropped, err
}

// createLoginSession は、トランザクションの中でセッションを作る（CreateLoginSession、招待の使用、ログインの完了が使う）。
func createLoginSession(ctx context.Context, tx pgx.Tx, c LoginSessionCreate) (id, dropped int64, err error) {
	ua := []rune(c.UserAgent)
	if len(ua) > maxUserAgent {
		ua = ua[:maxUserAgent]
	}
	// 同じ利用者の同時のログインで数え間違えないよう、アカウントの行を取ってから数える。
	var one int
	if err := tx.QueryRow(ctx, "SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE", c.AccountID).Scan(&one); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, 0, ErrNotFound
		}
		return 0, 0, err
	}
	keep := MaxLoginSessions - 1
	if c.Kind == SessionEnroll {
		keep = 0
	}
	tag, err := tx.Exec(ctx, `DELETE FROM login_sessions WHERE id IN (
		SELECT id FROM login_sessions WHERE account_id = $1 AND kind = $2 ORDER BY last_seen_at DESC, id DESC OFFSET $3)`,
		c.AccountID, c.Kind, keep)
	if err != nil {
		return 0, 0, err
	}
	dropped = tag.RowsAffected()
	err = tx.QueryRow(ctx, `INSERT INTO login_sessions
		(token_hash, account_id, kind, method, created_at, verified_at, last_seen_at, expires_at, remote, user_agent)
		VALUES ($1, $2, $3, $4, $5, $5, $5, $6, $7, $8) RETURNING id`,
		c.TokenHash, c.AccountID, c.Kind, c.Method, c.Now, c.ExpiresAt, c.Remote, string(ua)).Scan(&id)
	return id, dropped, err
}

// LoginSessionByToken は、クッキーの値の SHA-256 からセッションと、その持ち主のアカウント（テナントの名前つき）を返す。
// なければ ErrNotFound。期限と、アカウントの役割・無効は呼び出し側が調べる。
func (d *DB) LoginSessionByToken(ctx context.Context, tokenHash []byte) (LoginSession, Account, error) {
	var s LoginSession
	var a Account
	var tenantID *int64
	var tenantName *string
	err := d.Pool.QueryRow(ctx, `
		SELECT s.id, s.account_id, s.kind, s.method, s.created_at, s.verified_at, s.last_seen_at, s.expires_at, s.remote, s.user_agent,
		       a.id, a.email, a.role, a.tenant_id, t.name, a.disabled, a.created_at, a.created_by
		FROM login_sessions s JOIN accounts a ON a.id = s.account_id LEFT JOIN tenants t ON t.id = a.tenant_id
		WHERE s.token_hash = $1`, tokenHash).
		Scan(&s.ID, &s.AccountID, &s.Kind, &s.Method, &s.CreatedAt, &s.VerifiedAt, &s.LastSeenAt, &s.ExpiresAt, &s.Remote, &s.UserAgent,
			&a.ID, &a.Email, &a.Role, &tenantID, &tenantName, &a.Disabled, &a.CreatedAt, &a.CreatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return LoginSession{}, Account{}, ErrNotFound
	}
	if err != nil {
		return LoginSession{}, Account{}, fmt.Errorf("login session by token: %w", err)
	}
	if tenantID != nil {
		a.TenantID = *tenantID
	}
	if tenantName != nil {
		a.TenantName = *tenantName
	}
	return s, a, nil
}

// TouchLoginSession はセッションの最後の操作の時刻を now に進める（戻さない）。
func (d *DB) TouchLoginSession(ctx context.Context, id int64, now time.Time) error {
	if _, err := d.Pool.Exec(ctx, "UPDATE login_sessions SET last_seen_at = $2 WHERE id = $1 AND last_seen_at < $2", id, now); err != nil {
		return fmt.Errorf("touch login session: %w", err)
	}
	return nil
}

// DeleteLoginSession はセッションを消す（ログアウト、期限切れ）。既になくても誤りにしない。
func (d *DB) DeleteLoginSession(ctx context.Context, id int64) error {
	if _, err := d.Pool.Exec(ctx, "DELETE FROM login_sessions WHERE id = $1", id); err != nil {
		return fmt.Errorf("delete login session: %w", err)
	}
	return nil
}

// dropLogin は、アカウントのセッションと途中の状態を全部消す（無効化、入口をまたぐ役割の変更。設計概要 §5.6）。
func dropLogin(ctx context.Context, tx pgx.Tx, accountID int64) error {
	if _, err := tx.Exec(ctx, "DELETE FROM login_sessions WHERE account_id = $1", accountID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "DELETE FROM login_flows WHERE account_id = $1", accountID)
	return err
}

// dropCredentials は、アカウントの資格情報（パスワード＋確認コード、パスキー）を消し、使っていない招待を取り消す
// （入口をまたぐ役割の変更。設計概要 §5.4）。
func dropCredentials(ctx context.Context, tx pgx.Tx, accountID int64) error {
	if _, err := tx.Exec(ctx, "DELETE FROM account_passwords WHERE account_id = $1", accountID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM account_passkeys WHERE account_id = $1", accountID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "UPDATE invites SET revoked_at = now() WHERE account_id = $1 AND used_at IS NULL AND revoked_at IS NULL", accountID)
	return err
}

// 途中の状態の種類（login_flows の kind の値）。
const (
	FlowTOTP            = "totp"
	FlowPasskeyLogin    = "passkey_login"
	FlowPasskeyRegister = "passkey_register"
	FlowTOTPEnroll      = "totp_enroll"
	FlowReauth          = "reauth"
)

// LoginFlow はログイン・登録・再確認の途中の状態。Data は種類ごとの中身（JSON）。
type LoginFlow struct {
	Kind string
	// AccountID は対象のアカウント（利用者名なしのパスキーのログインでは 0）。
	AccountID int64
	Data      []byte
	CreatedAt time.Time
	ExpiresAt time.Time
}

// PutLoginFlow は途中の状態を置く。tokenHash はクッキーの値の SHA-256。
func (d *DB) PutLoginFlow(ctx context.Context, tokenHash []byte, f LoginFlow) error {
	data := f.Data
	if len(data) == 0 {
		data = []byte("{}")
	}
	_, err := d.Pool.Exec(ctx, `INSERT INTO login_flows (token_hash, kind, account_id, data, created_at, expires_at)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6)`, tokenHash, f.Kind, tenantArg(f.AccountID), string(data), f.CreatedAt, f.ExpiresAt)
	if err != nil {
		return fmt.Errorf("put login flow: %w", err)
	}
	return nil
}

// TakeLoginFlow は途中の状態を取り出して消す（1 回限り）。なければ ErrNotFound。
// 種類が kind と違う・期限が切れているときも、行は消したうえで ErrNotFound を返す（同じ値を二度使わせない）。
func (d *DB) TakeLoginFlow(ctx context.Context, tokenHash []byte, kind string, now time.Time) (LoginFlow, error) {
	var f LoginFlow
	var accountID *int64
	var data string
	err := d.Pool.QueryRow(ctx, `DELETE FROM login_flows WHERE token_hash = $1
		RETURNING kind, account_id, data::text, created_at, expires_at`, tokenHash).
		Scan(&f.Kind, &accountID, &data, &f.CreatedAt, &f.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return LoginFlow{}, ErrNotFound
	}
	if err != nil {
		return LoginFlow{}, fmt.Errorf("take login flow: %w", err)
	}
	if f.Kind != kind || !now.Before(f.ExpiresAt) {
		return LoginFlow{}, ErrNotFound
	}
	if accountID != nil {
		f.AccountID = *accountID
	}
	f.Data = []byte(data)
	return f, nil
}

// 試行の記録と、明けた締め出し・期限の切れた招待を残す日数（設計概要 §5.8・§5.9）。
const loginRecordDays = 30

// LoginSweep は SweepLogin が消した数。
type LoginSweep struct {
	Sessions, Flows, Attempts, Locks, Invites int64
}

// Total は消した行の総数。
func (s LoginSweep) Total() int64 { return s.Sessions + s.Flows + s.Attempts + s.Locks + s.Invites }

// SweepLogin は、期限の切れたセッション（絶対の期限が now より前、または最後の操作が idleBefore より前）と途中の状態、
// 30 日より古い試行の記録・明けた締め出し・期限の切れた招待を消し、消した数を返す（定期の処理 login-sweep）。
func (d *DB) SweepLogin(ctx context.Context, now, idleBefore time.Time) (LoginSweep, error) {
	var s LoginSweep
	old := now.AddDate(0, 0, -loginRecordDays)
	for _, t := range []struct {
		count *int64
		sql   string
		args  []any
	}{
		{&s.Sessions, "DELETE FROM login_sessions WHERE expires_at <= $1 OR last_seen_at <= $2", []any{now, idleBefore}},
		{&s.Flows, "DELETE FROM login_flows WHERE expires_at <= $1", []any{now}},
		{&s.Attempts, "DELETE FROM login_attempts WHERE time < $1", []any{old}},
		{&s.Locks, "DELETE FROM login_locks WHERE until < $1", []any{old}},
		{&s.Invites, "DELETE FROM invites WHERE expires_at < $1", []any{old}},
	} {
		tag, err := d.Pool.Exec(ctx, t.sql, t.args...)
		if err != nil {
			return s, fmt.Errorf("sweep login: %w", err)
		}
		*t.count = tag.RowsAffected()
	}
	return s, nil
}
