package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ログインの内蔵の手順 ④（設計概要 §5.6・§5.7）: 再確認、自分の画面での資格情報の変更、セッションの一覧と打ち切り、
// 管理者の画面のログインの状態と締め出しの解除。

// ErrLastMethod は、最後のログインの方式を消そうとしたこと（LG13）。
var ErrLastMethod = errors.New("the last login method cannot be removed")

// ---- 再確認（設計概要 §5.6。LG12） ----

// markVerified は、トランザクションの中で、セッション sessionID（持ち主が accountID の完全なセッション）の直近の本人確認の時刻を now にし、
// トークンを tokenHash（新しいトークンの SHA-256）に替える（再認証でトークンを替え、前のトークンを使えなくする。OWASP ASVS 7.2.4）。
func markVerified(ctx context.Context, tx pgx.Tx, accountID, sessionID int64, tokenHash []byte, now time.Time) error {
	tag, err := tx.Exec(ctx, "UPDATE login_sessions SET verified_at = $3, token_hash = $5 WHERE id = $1 AND account_id = $2 AND kind = $4",
		sessionID, accountID, now, SessionFull, tokenHash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// PasswordReauth は、パスワード＋確認コードでの再確認を記録する。確認コードの時間の枠を進め（進まなければ ErrReplay）、
// 今のセッションの直近の本人確認の時刻を更新してトークンを tokenHash に替える。資格情報かセッションがなければ ErrNotFound。
func (d *DB) PasswordReauth(ctx context.Context, accountID, sessionID, step int64, tokenHash []byte, now time.Time) error {
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		var last int64
		if err := tx.QueryRow(ctx, "SELECT totp_last_step FROM account_passwords WHERE account_id = $1 FOR UPDATE", accountID).Scan(&last); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if step <= last {
			return ErrReplay
		}
		if _, err := tx.Exec(ctx, "UPDATE account_passwords SET totp_last_step = $2 WHERE account_id = $1", accountID, step); err != nil {
			return err
		}
		return markVerified(ctx, tx, accountID, sessionID, tokenHash, now)
	})
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrReplay):
		return err
	case err != nil:
		return fmt.Errorf("password reauth: %w", err)
	}
	return nil
}

// PasskeyReauth は、パスキーでの再確認を記録する。ログインと同じく署名カウンター・旗・最後に使った時刻を書き戻し
// （複製の疑いは印を付けて返す）、今のセッションの直近の本人確認の時刻を更新してトークンを tokenHash に替える。
// パスキーかセッションがなければ ErrNotFound。
func (d *DB) PasskeyReauth(ctx context.Context, accountID, sessionID int64, tokenHash []byte, u PasskeyUse, now time.Time) (*PasskeyClone, error) {
	var clone *PasskeyClone
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		var err error
		if clone, err = usePasskey(ctx, tx, accountID, u, now); err != nil {
			return err
		}
		return markVerified(ctx, tx, accountID, sessionID, tokenHash, now)
	})
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, err
	case err != nil:
		return nil, fmt.Errorf("passkey reauth: %w", err)
	}
	return clone, nil
}

// ---- 資格情報の変更（自分の画面。設計概要 §5.7。LG15） ----

// dropOtherSessions は、トランザクションの中で、アカウントのセッションのうち keep 以外を消し、消した数を返す
// （資格情報の変更で、変えた本人の今のセッションだけを残す。LG6・SD8。keep が 0 なら全部消す）。
func dropOtherSessions(ctx context.Context, tx pgx.Tx, accountID, keep int64) (int64, error) {
	tag, err := tx.Exec(ctx, "DELETE FROM login_sessions WHERE account_id = $1 AND id <> $2", accountID, keep)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// lockAccount は、トランザクションの中でアカウントの行を取る（同じ利用者の資格情報の変更を順にする）。なければ ErrNotFound。
func lockAccount(ctx context.Context, tx pgx.Tx, accountID int64) error {
	var one int
	if err := tx.QueryRow(ctx, "SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE", accountID).Scan(&one); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	return nil
}

// ChangePassword はパスワードを変え、keep 以外のセッションを消して、消した数を返す。確認コードはそのまま。
// パスワード＋確認コードを持っていなければ ErrNotFound。
func (d *DB) ChangePassword(ctx context.Context, accountID int64, hash string, keep int64, now time.Time) (int64, error) {
	var n int64
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE account_passwords SET password_hash = $2, password_changed_at = $3 WHERE account_id = $1", accountID, hash, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		n, err = dropOtherSessions(ctx, tx, accountID, keep)
		return err
	})
	switch {
	case errors.Is(err, ErrNotFound):
		return 0, err
	case err != nil:
		return 0, fmt.Errorf("change password: %w", err)
	}
	return n, nil
}

// TOTPReplace は、付け直す確認コード。Step は確かめに使った符号の時間の枠（その符号を使用済みにする）。
type TOTPReplace struct {
	AccountID int64
	Sealed    []byte
	KEKID     string
	Step      int64
	Keep      int64
	Now       time.Time
}

// ReplaceTOTP は確認コードの秘密の値を入れ替え、Keep 以外のセッションを消して、消した数を返す。
// パスワード＋確認コードを持っていなければ ErrNotFound。
func (d *DB) ReplaceTOTP(ctx context.Context, t TOTPReplace) (int64, error) {
	var n int64
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE account_passwords SET totp_sealed = $2, totp_kek_id = $3, totp_last_step = $4, totp_changed_at = $5
			WHERE account_id = $1`, t.AccountID, t.Sealed, t.KEKID, t.Step, t.Now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		n, err = dropOtherSessions(ctx, tx, t.AccountID, t.Keep)
		return err
	})
	switch {
	case errors.Is(err, ErrNotFound):
		return 0, err
	case err != nil:
		return 0, fmt.Errorf("replace totp: %w", err)
	}
	return n, nil
}

// AddPassword は、パスキーだけの利用者が自分の画面からパスワード＋確認コードを足す（セッションは消さない。LI4-3）。
// 既に持っていれば ErrConflict、アカウントがなければ ErrNotFound。
func (d *DB) AddPassword(ctx context.Context, p PasswordSet) error {
	_, err := d.Pool.Exec(ctx, `INSERT INTO account_passwords
		(account_id, password_hash, totp_sealed, totp_kek_id, totp_last_step, password_changed_at, totp_changed_at)
		VALUES ($1, $2, $3, $4, $5, $6, $6)`, p.AccountID, p.Hash, p.TOTPSealed, p.TOTPKEKID, p.TOTPStep, p.Now)
	switch {
	case pgErrorCode(err) == pgUniqueViolation:
		return ErrConflict
	case pgErrorCode(err) == pgForeignKeyViolation:
		return ErrNotFound
	case err != nil:
		return fmt.Errorf("add password: %w", err)
	}
	return nil
}

// RemovePassword はパスワード＋確認コードを消し、keep 以外のセッションを消して、消した数を返す。
// パスキーがなければ（最後の方式）ErrLastMethod、パスワード＋確認コードを持っていなければ ErrNotFound。
func (d *DB) RemovePassword(ctx context.Context, accountID, keep int64) (int64, error) {
	var n int64
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		if err := lockAccount(ctx, tx, accountID); err != nil {
			return err
		}
		var passkeys int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM account_passkeys WHERE account_id = $1", accountID).Scan(&passkeys); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "DELETE FROM account_passwords WHERE account_id = $1", accountID)
		switch {
		case err != nil:
			return err
		case tag.RowsAffected() == 0:
			return ErrNotFound
		case passkeys == 0:
			return ErrLastMethod
		}
		n, err = dropOtherSessions(ctx, tx, accountID, keep)
		return err
	})
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrLastMethod):
		return 0, err
	case err != nil:
		return 0, fmt.Errorf("remove password: %w", err)
	}
	return n, nil
}

// RenamePasskey はパスキーの名前を変える。アカウントのパスキーでなければ ErrNotFound。
func (d *DB) RenamePasskey(ctx context.Context, accountID, passkeyID int64, name string) error {
	tag, err := d.Pool.Exec(ctx, "UPDATE account_passkeys SET name = $3 WHERE id = $1 AND account_id = $2", passkeyID, accountID, name)
	if err != nil {
		return fmt.Errorf("rename passkey: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RemovePasskey はパスキーを消し、消したパスキーと、keep 以外の消したセッションの数を返す。
// 最後の方式（ほかにパスキーもパスワード＋確認コードもない）なら ErrLastMethod、アカウントのパスキーでなければ ErrNotFound。
func (d *DB) RemovePasskey(ctx context.Context, accountID, passkeyID, keep int64) (Passkey, int64, error) {
	var p Passkey
	var n int64
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		if err := lockAccount(ctx, tx, accountID); err != nil {
			return err
		}
		var others int
		var hasPassword bool
		if err := tx.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM account_passkeys WHERE account_id = $1 AND id <> $2),
			EXISTS (SELECT 1 FROM account_passwords WHERE account_id = $1)`, accountID, passkeyID).Scan(&others, &hasPassword); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "DELETE FROM account_passkeys WHERE id = $1 AND account_id = $2 RETURNING "+passkeyColumns, passkeyID, accountID)
		if err != nil {
			return err
		}
		removed, err := pgx.CollectRows(rows, scanPasskey)
		switch {
		case err != nil:
			return err
		case len(removed) == 0:
			return ErrNotFound
		case others == 0 && !hasPassword:
			return ErrLastMethod
		}
		p = removed[0]
		n, err = dropOtherSessions(ctx, tx, accountID, keep)
		return err
	})
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrLastMethod):
		return Passkey{}, 0, err
	case err != nil:
		return Passkey{}, 0, fmt.Errorf("remove passkey: %w", err)
	}
	return p, n, nil
}

// ---- セッションの一覧と打ち切り ----

// LoginSessions は、アカウントの完全なセッションを、最後の操作の新しい順に返す。
func (d *DB) LoginSessions(ctx context.Context, accountID int64) ([]LoginSession, error) {
	rows, err := d.Pool.Query(ctx, `SELECT id, account_id, kind, method, created_at, verified_at, last_seen_at, expires_at, remote, user_agent
		FROM login_sessions WHERE account_id = $1 AND kind = $2 ORDER BY last_seen_at DESC, id DESC`, accountID, SessionFull)
	if err != nil {
		return nil, fmt.Errorf("login sessions: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (LoginSession, error) {
		var s LoginSession
		err := row.Scan(&s.ID, &s.AccountID, &s.Kind, &s.Method, &s.CreatedAt, &s.VerifiedAt, &s.LastSeenAt, &s.ExpiresAt, &s.Remote, &s.UserAgent)
		return s, err
	})
	if err != nil {
		return nil, fmt.Errorf("login sessions: %w", err)
	}
	return list, nil
}

// RevokeLoginSession は、アカウントのセッションを 1 つ消す。なければ ErrNotFound。
func (d *DB) RevokeLoginSession(ctx context.Context, accountID, sessionID int64) error {
	tag, err := d.Pool.Exec(ctx, "DELETE FROM login_sessions WHERE id = $1 AND account_id = $2", sessionID, accountID)
	if err != nil {
		return fmt.Errorf("revoke login session: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RevokeOtherSessions は、アカウントのセッションのうち keep 以外（keep が 0 なら全部）を消し、消した数を返す。
func (d *DB) RevokeOtherSessions(ctx context.Context, accountID, keep int64) (int64, error) {
	var n int64
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		var err error
		n, err = dropOtherSessions(ctx, tx, accountID, keep)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("revoke login sessions: %w", err)
	}
	return n, nil
}

// ---- 管理者の画面（設計概要 §5.7。LG16） ----

// LoginStatus は、テナントの利用者のログインの状態（管理者の画面に出す）。
type LoginStatus struct {
	HasPassword bool
	Passkeys    int
	// CloneSuspected は、複製の疑いの印のあるパスキーの数。
	CloneSuspected  int
	LastLoginAt     *time.Time
	LastLoginMethod string
	// InviteExpiresAt は使っていない・取り消していない最新の招待の期限（なければ nil）。
	InviteExpiresAt *time.Time
	// LockedUntil は、今効いている利用者（メールアドレス）の締め出しの明ける時刻（なければ nil）。
	LockedUntil *time.Time
	// Sessions は完全なセッションの数。
	Sessions int
}

// LoginStatuses は、アカウント ids のログインの状態を返す（now の時点）。
func (d *DB) LoginStatuses(ctx context.Context, ids []int64, now time.Time) (map[int64]LoginStatus, error) {
	out := make(map[int64]LoginStatus, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := d.Pool.Query(ctx, `SELECT a.id,
		EXISTS (SELECT 1 FROM account_passwords p WHERE p.account_id = a.id),
		(SELECT count(*) FROM account_passkeys k WHERE k.account_id = a.id),
		(SELECT count(*) FROM account_passkeys k WHERE k.account_id = a.id AND k.clone_suspected_at IS NOT NULL),
		a.last_login_at, COALESCE(a.last_login_method, ''),
		(SELECT max(i.expires_at) FROM invites i WHERE i.account_id = a.id AND i.used_at IS NULL AND i.revoked_at IS NULL),
		(SELECT max(l.until) FROM login_locks l WHERE l.unit = 'email' AND l.subject = a.email AND l.until > $2 AND l.released_at IS NULL),
		(SELECT count(*) FROM login_sessions s WHERE s.account_id = a.id AND s.kind = 'full')
		FROM accounts a WHERE a.id = ANY($1)`, ids, now)
	if err != nil {
		return nil, fmt.Errorf("login statuses: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var s LoginStatus
		if err := rows.Scan(&id, &s.HasPassword, &s.Passkeys, &s.CloneSuspected, &s.LastLoginAt, &s.LastLoginMethod, &s.InviteExpiresAt,
			&s.LockedUntil, &s.Sessions); err != nil {
			return nil, fmt.Errorf("login statuses: %w", err)
		}
		out[id] = s
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("login statuses: %w", err)
	}
	return out, nil
}

// LoginLock は、今効いている締め出し。
type LoginLock struct {
	Unit     string
	Subject  string
	LockedAt time.Time
	Until    time.Time
}

// ActiveLocks は、now の時点で効いている単位 unit（email か remote）の締め出しを、明ける時刻の遅い順に返す。
func (d *DB) ActiveLocks(ctx context.Context, unit string, now time.Time) ([]LoginLock, error) {
	rows, err := d.Pool.Query(ctx, `SELECT unit, subject, locked_at, until FROM login_locks
		WHERE unit = $1 AND until > $2 AND released_at IS NULL ORDER BY until DESC, id DESC`, unit, now)
	if err != nil {
		return nil, fmt.Errorf("active locks: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (LoginLock, error) {
		var l LoginLock
		err := row.Scan(&l.Unit, &l.Subject, &l.LockedAt, &l.Until)
		return l, err
	})
	if err != nil {
		return nil, fmt.Errorf("active locks: %w", err)
	}
	return list, nil
}

// ReleaseLock は、単位 unit の subject の今効いている締め出しを解除し、解除した数を返す（解除の後は、その時刻より後の失敗だけを数える）。
func (d *DB) ReleaseLock(ctx context.Context, unit, subject, by string, now time.Time) (int64, error) {
	tag, err := d.Pool.Exec(ctx, `UPDATE login_locks SET released_at = $3, released_by = $4
		WHERE unit = $1 AND subject = $2 AND until > $3 AND released_at IS NULL`, unit, subject, now, by)
	if err != nil {
		return 0, fmt.Errorf("release lock: %w", err)
	}
	return tag.RowsAffected(), nil
}
