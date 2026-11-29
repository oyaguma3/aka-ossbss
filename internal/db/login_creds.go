package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
)

// ログインの内蔵の手順 ②（設計概要 §5.3〜§5.5・§5.9）: 招待、パスワード＋確認コード、試行の記録と締め出し。

// ---- 招待 ----

// Invite は招待（リンクのトークンは持たない）。
type Invite struct {
	ID        int64
	AccountID int64
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    *time.Time
	RevokedAt *time.Time
}

// Usable は、now の時点でまだ使えるか（使っていない、取り消されていない、期限の内）。
func (i Invite) Usable(now time.Time) bool {
	return i.UsedAt == nil && i.RevokedAt == nil && now.Before(i.ExpiresAt)
}

// InviteIssue は出す招待。TokenHash はリンクのトークンの SHA-256。
type InviteIssue struct {
	AccountID int64
	TokenHash []byte
	By        string
	Now       time.Time
	ExpiresAt time.Time
}

// LoginReset は、招待を出すときに消したもの（監査ログに残す）。
type LoginReset struct {
	// HadPassword は、パスワード＋確認コードを持っていたか。Passkeys は消したパスキーの数、Sessions は消したセッションの数、
	// Invites は取り消した前の招待の数。
	HadPassword bool
	Passkeys    int64
	Sessions    int64
	Invites     int64
}

// IssueInvite は招待を出す。同じトランザクションで、その利用者の資格情報・セッション・途中の状態を消し、前の招待を取り消す
// （「招待をやり直す」。新しいアカウントでは消すものがないだけ。設計概要 §5.4。LG4）。
// アカウントがなければ ErrNotFound、テナントの利用者（A・B）でなければ ErrConflict。
func (d *DB) IssueInvite(ctx context.Context, i InviteIssue) (LoginReset, error) {
	var res LoginReset
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		var role authz.Role
		if err := tx.QueryRow(ctx, "SELECT role FROM accounts WHERE id = $1 FOR UPDATE", i.AccountID).Scan(&role); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if !role.TenantScoped() {
			return ErrConflict
		}
		tag, err := tx.Exec(ctx, "DELETE FROM account_passwords WHERE account_id = $1", i.AccountID)
		if err != nil {
			return err
		}
		res.HadPassword = tag.RowsAffected() > 0
		if tag, err = tx.Exec(ctx, "DELETE FROM account_passkeys WHERE account_id = $1", i.AccountID); err != nil {
			return err
		}
		res.Passkeys = tag.RowsAffected()
		if tag, err = tx.Exec(ctx, "DELETE FROM login_sessions WHERE account_id = $1", i.AccountID); err != nil {
			return err
		}
		res.Sessions = tag.RowsAffected()
		if _, err = tx.Exec(ctx, "DELETE FROM login_flows WHERE account_id = $1", i.AccountID); err != nil {
			return err
		}
		if tag, err = tx.Exec(ctx, "UPDATE invites SET revoked_at = $2 WHERE account_id = $1 AND used_at IS NULL AND revoked_at IS NULL",
			i.AccountID, i.Now); err != nil {
			return err
		}
		res.Invites = tag.RowsAffected()
		_, err = tx.Exec(ctx, "INSERT INTO invites (account_id, token_hash, created_by, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)",
			i.AccountID, i.TokenHash, i.By, i.Now, i.ExpiresAt)
		return err
	})
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrConflict):
		return LoginReset{}, err
	case err != nil:
		return LoginReset{}, fmt.Errorf("issue invite: %w", err)
	}
	return res, nil
}

// inviteSelect は、招待とその相手のアカウント（テナントの名前つき）を読む SELECT。scanInvite で読む。
const inviteSelect = `
	SELECT i.id, i.account_id, i.created_by, i.created_at, i.expires_at, i.used_at, i.revoked_at,
	       a.id, a.email, a.role, a.tenant_id, t.name, a.disabled, a.created_at, a.created_by
	FROM invites i JOIN accounts a ON a.id = i.account_id LEFT JOIN tenants t ON t.id = a.tenant_id
	WHERE i.token_hash = $1`

func scanInvite(row pgx.Row) (Invite, Account, error) {
	var i Invite
	var a Account
	var tenantID *int64
	var tenantName *string
	if err := row.Scan(&i.ID, &i.AccountID, &i.CreatedBy, &i.CreatedAt, &i.ExpiresAt, &i.UsedAt, &i.RevokedAt,
		&a.ID, &a.Email, &a.Role, &tenantID, &tenantName, &a.Disabled, &a.CreatedAt, &a.CreatedBy); err != nil {
		return Invite{}, Account{}, err
	}
	if tenantID != nil {
		a.TenantID = *tenantID
	}
	if tenantName != nil {
		a.TenantName = *tenantName
	}
	return i, a, nil
}

// InviteByToken は、リンクのトークンの SHA-256 から招待と相手のアカウントを返す（確認の画面。使用済みにはしない）。
// なければ ErrNotFound。まだ使えるかは呼び出し側が確かめる（Invite.Usable と、アカウントの役割・無効）。
func (d *DB) InviteByToken(ctx context.Context, tokenHash []byte) (Invite, Account, error) {
	i, a, err := scanInvite(d.Pool.QueryRow(ctx, inviteSelect, tokenHash))
	if errors.Is(err, pgx.ErrNoRows) {
		return Invite{}, Account{}, ErrNotFound
	}
	if err != nil {
		return Invite{}, Account{}, fmt.Errorf("invite by token: %w", err)
	}
	return i, a, nil
}

// UseInvite は招待を使用済みにし、同じトランザクションで、資格情報の登録だけができる招待のセッション s を作る
// （設計概要 §5.4。1 回限り）。s.AccountID は見ずに、招待の相手のアカウントで作る。
// 招待がない・使えない（使用済み、取り消し、期限切れ、相手が無効・テナントの利用者でない）ときは、どれも ErrNotFound。
func (d *DB) UseInvite(ctx context.Context, tokenHash []byte, s LoginSessionCreate) (Account, error) {
	var a Account
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		var i Invite
		var err error
		if i, a, err = scanInvite(tx.QueryRow(ctx, inviteSelect+" FOR UPDATE OF i", tokenHash)); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if !i.Usable(s.Now) || a.Disabled || !a.Role.TenantScoped() {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, "UPDATE invites SET used_at = $2, used_remote = $3 WHERE id = $1", i.ID, s.Now, s.Remote); err != nil {
			return err
		}
		s.AccountID, s.Kind, s.Method = a.ID, SessionEnroll, MethodInvite
		_, _, err = createLoginSession(ctx, tx, s)
		return err
	})
	if errors.Is(err, ErrNotFound) {
		return Account{}, ErrNotFound
	}
	if err != nil {
		return Account{}, fmt.Errorf("use invite: %w", err)
	}
	return a, nil
}

// ---- パスワード＋確認コード ----

// PasswordCred は、利用者のパスワードと確認コード。
type PasswordCred struct {
	// Hash はパスワードのハッシュ（argon2id の PHC の形式）。
	Hash string
	// TOTPSealed は確認コードの秘密の値を KEK で暗号化したもの、TOTPKEKID はその KEK の識別子。
	TOTPSealed []byte
	TOTPKEKID  string
	// TOTPLastStep は最後に通した時間の枠。
	TOTPLastStep int64
}

const passwordSelect = `
	SELECT a.id, a.email, a.role, a.tenant_id, t.name, a.disabled, a.created_at, a.created_by,
	       p.password_hash, p.totp_sealed, p.totp_kek_id, p.totp_last_step
	FROM accounts a LEFT JOIN tenants t ON t.id = a.tenant_id LEFT JOIN account_passwords p ON p.account_id = a.id`

func (d *DB) passwordCred(ctx context.Context, where string, arg any) (Account, *PasswordCred, error) {
	var a Account
	var tenantID *int64
	var tenantName, hash, kekID *string
	var sealed []byte
	var step *int64
	err := d.Pool.QueryRow(ctx, passwordSelect+where, arg).Scan(&a.ID, &a.Email, &a.Role, &tenantID, &tenantName, &a.Disabled, &a.CreatedAt, &a.CreatedBy,
		&hash, &sealed, &kekID, &step)
	if errors.Is(err, pgx.ErrNoRows) {
		return Account{}, nil, ErrNotFound
	}
	if err != nil {
		return Account{}, nil, fmt.Errorf("password credential: %w", err)
	}
	if tenantID != nil {
		a.TenantID = *tenantID
	}
	if tenantName != nil {
		a.TenantName = *tenantName
	}
	if hash == nil {
		return a, nil, nil
	}
	return a, &PasswordCred{Hash: *hash, TOTPSealed: sealed, TOTPKEKID: *kekID, TOTPLastStep: *step}, nil
}

// PasswordByEmail は、メールアドレス（正規化したもの）のアカウントと、そのパスワード＋確認コード（持っていなければ nil）を返す。
// アカウントがなければ ErrNotFound。
func (d *DB) PasswordByEmail(ctx context.Context, email string) (Account, *PasswordCred, error) {
	return d.passwordCred(ctx, " WHERE a.email = $1", email)
}

// PasswordByAccount は、ID のアカウントと、そのパスワード＋確認コード（持っていなければ nil）を返す。
func (d *DB) PasswordByAccount(ctx context.Context, id int64) (Account, *PasswordCred, error) {
	return d.passwordCred(ctx, " WHERE a.id = $1", id)
}

// PasswordSet は、登録するパスワード＋確認コード。TOTPStep は登録の確認に使った符号の時間の枠（その符号を使用済みにする）。
type PasswordSet struct {
	AccountID  int64
	Hash       string
	TOTPSealed []byte
	TOTPKEKID  string
	TOTPStep   int64
	Now        time.Time
}

// SetPassword は、招待のセッションからパスワード＋確認コードを登録し、同じトランザクションで招待のセッションと途中の状態を消す
// （登録の後は改めてログインする。設計概要 §5.4。LG3）。既に資格情報（パスワード＋確認コードかパスキー）を持っていれば ErrConflict、
// アカウントがなければ ErrNotFound。
func (d *DB) SetPassword(ctx context.Context, p PasswordSet) error {
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		// 招待のセッションで登録するのは 1 つの方式だけ（もう一方は自分の画面で足す）。別の画面でパスキーを先に登録していれば断る。
		var hasPasskey bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM account_passkeys WHERE account_id = $1)", p.AccountID).Scan(&hasPasskey); err != nil {
			return err
		}
		if hasPasskey {
			return ErrConflict
		}
		_, err := tx.Exec(ctx, `INSERT INTO account_passwords
			(account_id, password_hash, totp_sealed, totp_kek_id, totp_last_step, password_changed_at, totp_changed_at)
			VALUES ($1, $2, $3, $4, $5, $6, $6)`, p.AccountID, p.Hash, p.TOTPSealed, p.TOTPKEKID, p.TOTPStep, p.Now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM login_sessions WHERE account_id = $1 AND kind = $2", p.AccountID, SessionEnroll); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM login_flows WHERE account_id = $1", p.AccountID)
		return err
	})
	switch {
	case errors.Is(err, ErrConflict), pgErrorCode(err) == pgUniqueViolation:
		return ErrConflict
	case pgErrorCode(err) == pgForeignKeyViolation:
		return ErrNotFound
	case err != nil:
		return fmt.Errorf("set password: %w", err)
	}
	return nil
}

// UpdatePasswordHash は、パスワードのハッシュを計算し直したものに入れ替える（argon2id の設定を変えた後の、正しいパスワードでのログイン）。
// ハッシュが old のままのときだけ入れ替える。
func (d *DB) UpdatePasswordHash(ctx context.Context, accountID int64, old, new string) error {
	if _, err := d.Pool.Exec(ctx, "UPDATE account_passwords SET password_hash = $3 WHERE account_id = $1 AND password_hash = $2",
		accountID, old, new); err != nil {
		return fmt.Errorf("update password hash: %w", err)
	}
	return nil
}

// ErrReplay は、確認コードが既に使われた（最後に通した時間の枠より新しくない）こと。ErrDisabled は、アカウントが無効であること。
var (
	ErrReplay   = errors.New("the code has already been used")
	ErrDisabled = errors.New("the account is disabled")
)

// LoginFinish はログインの完了。Session は作る完全なセッション（Method は確かめた方式）。
// TOTPStep は通した確認コードの時間の枠（パスワード＋確認コードのとき）、Passkey は使ったパスキーのこの回の値（パスキーのとき）。
type LoginFinish struct {
	Session  LoginSessionCreate
	TOTPStep int64
	Passkey  PasskeyUse
}

// LoginFinished は FinishLogin の結果。Dropped は数の上限で消した古いセッションの数、Clone はこの回に見た複製の疑い（なければ nil）。
type LoginFinished struct {
	SessionID int64
	Dropped   int64
	Clone     *PasskeyClone
}

// FinishLogin はログインを完了し、完全なセッションを作る。**完全なセッションを作るのはここだけ**（設計概要 §5.4）。
// 同じトランザクションで、アカウントが使えること（ある、テナントの利用者、無効でない）を確かめ、
// パスワード＋確認コードなら確認コードの時間の枠を進め（進まなければ ErrReplay。同じ符号を二度通さない）、
// パスキーなら署名カウンター・旗・最後に使った時刻を書き戻し（複製の疑いは印を付けて通す）、最後のログインを記録する。
// アカウント（パスキーのときはそのパスキーも）がない・テナントの利用者でなければ ErrNotFound、
// 無効なら ErrDisabled（時間の枠もカウンターも進めない）。
func (d *DB) FinishLogin(ctx context.Context, f LoginFinish) (LoginFinished, error) {
	s := f.Session
	s.Kind = SessionFull
	var res LoginFinished
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		var role authz.Role
		var disabled bool
		if err := tx.QueryRow(ctx, "SELECT role, disabled FROM accounts WHERE id = $1 FOR UPDATE", s.AccountID).Scan(&role, &disabled); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		switch {
		case !role.TenantScoped():
			return ErrNotFound
		case disabled:
			return ErrDisabled
		}
		switch s.Method {
		case MethodPasswordTOTP:
			tag, err := tx.Exec(ctx, "UPDATE account_passwords SET totp_last_step = $2 WHERE account_id = $1 AND totp_last_step < $2",
				s.AccountID, f.TOTPStep)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return ErrReplay
			}
		case MethodPasskey:
			var err error
			if res.Clone, err = usePasskey(ctx, tx, s.AccountID, f.Passkey, s.Now); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unknown login method %q", s.Method)
		}
		if _, err := tx.Exec(ctx, "UPDATE accounts SET last_login_at = $2, last_login_method = $3 WHERE id = $1", s.AccountID, s.Now, s.Method); err != nil {
			return err
		}
		var err error
		res.SessionID, res.Dropped, err = createLoginSession(ctx, tx, s)
		return err
	})
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrDisabled), errors.Is(err, ErrReplay):
		return LoginFinished{}, err
	case err != nil:
		return LoginFinished{}, fmt.Errorf("finish login: %w", err)
	}
	return res, nil
}

// ---- 試行の記録と締め出し ----

// 試行の道と結果（login_attempts の path・result の値）。
const (
	AttemptPassword = "password"
	AttemptTOTP     = "totp"
	AttemptPasskey  = "passkey"
	AttemptInvite   = "invite"
	AttemptReauth   = "reauth"

	AttemptOK     = "ok"
	AttemptFail   = "fail"
	AttemptLocked = "locked"
)

// LoginAttempt は試行の 1 行。Email は入力されたメールアドレス（正規化したもの。使える形でなければ空）、
// Remote は数える単位の接続元。パスワードや確認コードの値は入れない。
type LoginAttempt struct {
	Time      time.Time
	Email     string
	AccountID int64
	Remote    string
	Path      string
	Result    string
	Reason    string
}

// LockRule は締め出しの決まり（Window の間に Max 回の失敗で Duration の締め出し）。
type LockRule struct {
	Window   time.Duration
	Max      int
	Duration time.Duration
}

// LockRules は、利用者（入力されたメールアドレス）ごとと接続元ごとの決まり。
type LockRules struct {
	Email  LockRule
	Remote LockRule
}

// LoginLocked は、単位ごとの締め出し（今効いているか、または今回新しく締め出したか）。
type LoginLocked struct {
	Email  bool
	Remote bool
}

// Any はどちらかが真か。
func (l LoginLocked) Any() bool { return l.Email || l.Remote }

const (
	lockUnitEmail  = "email"
	lockUnitRemote = "remote"
)

// LoginLocks は、now の時点で効いている締め出しを返す。
func (d *DB) LoginLocks(ctx context.Context, email, remote string, now time.Time) (LoginLocked, error) {
	var l LoginLocked
	err := d.Pool.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM login_locks WHERE unit = 'email' AND subject = $1 AND $1 <> '' AND until > $3 AND released_at IS NULL),
		EXISTS (SELECT 1 FROM login_locks WHERE unit = 'remote' AND subject = $2 AND $2 <> '' AND until > $3 AND released_at IS NULL)`,
		email, remote, now).Scan(&l.Email, &l.Remote)
	if err != nil {
		return LoginLocked{}, fmt.Errorf("login locks: %w", err)
	}
	return l, nil
}

// countsForEmail は、利用者ごとの失敗に数える道（パスワード・確認コード・再確認）か。
func countsForEmail(path string) bool {
	return path == AttemptPassword || path == AttemptTOTP || path == AttemptReauth
}

// countsForRemote は、接続元ごとの失敗に数える道か（パスキーは数えない。署名は当て推量できない）。
func countsForRemote(path string) bool { return countsForEmail(path) || path == AttemptInvite }

// RecordLoginAttempt は試行を 1 行残す。失敗（fail）なら、同じトランザクションで単位ごとに数え、決まりの回数に達した単位を
// 締め出して、今回新しく締め出した単位を返す（設計概要 §5.5。LG5）。
// 数えるのは、決まりの時間の内で、かつ前の締め出しが明けた（解除された）時刻より後の失敗だけ。締め出し中の試行（locked）は数えない。
// 時計が少し戻っても数え漏れないよう、記録の時刻が今回より先の失敗も数える。
func (d *DB) RecordLoginAttempt(ctx context.Context, a LoginAttempt, rules LockRules) (LoginLocked, error) {
	var locked LoginLocked
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO login_attempts (time, email, account_id, remote, path, result, reason)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`, a.Time, a.Email, tenantArg(a.AccountID), a.Remote, a.Path, a.Result, a.Reason); err != nil {
			return err
		}
		if a.Result != AttemptFail {
			return nil
		}
		var err error
		if a.Email != "" && countsForEmail(a.Path) {
			if locked.Email, err = lockIfOver(ctx, tx, lockUnitEmail, "email", a.Email, a.Time, rules.Email); err != nil {
				return err
			}
		}
		if a.Remote != "" && countsForRemote(a.Path) {
			if locked.Remote, err = lockIfOver(ctx, tx, lockUnitRemote, "remote", a.Remote, a.Time, rules.Remote); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return LoginLocked{}, fmt.Errorf("record login attempt: %w", err)
	}
	return locked, nil
}

// lockIfOver は、単位 unit の subject の失敗を数え、決まりの回数に達していれば締め出す。新しく締め出したら true。
// column は login_attempts の列の名前（email か remote。呼び出し側が決めた固定の値）。
func lockIfOver(ctx context.Context, tx pgx.Tx, unit, column, subject string, now time.Time, rule LockRule) (bool, error) {
	if rule.Max <= 0 {
		return false, nil
	}
	// 同じ単位の同時の試行で数え間違えないよう、順に数える。
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", "login-lock:"+unit+":"+subject); err != nil {
		return false, err
	}
	var active bool
	var since *time.Time
	if err := tx.QueryRow(ctx, `SELECT
		COALESCE(bool_or(until > $3 AND released_at IS NULL), false),
		max(COALESCE(released_at, until)) FILTER (WHERE NOT (until > $3 AND released_at IS NULL))
		FROM login_locks WHERE unit = $1 AND subject = $2`, unit, subject, now).Scan(&active, &since); err != nil {
		return false, err
	}
	if active {
		return false, nil
	}
	from := now.Add(-rule.Window)
	if since != nil && since.After(from) {
		from = *since
	}
	paths := []string{AttemptPassword, AttemptTOTP, AttemptReauth}
	if unit == lockUnitRemote {
		paths = append(paths, AttemptInvite)
	}
	// 上の端（今の時刻）では切らない。時計が少し戻ったとき（時刻の合わせ直し）に、直前の失敗が「先の時刻」になって
	// 数え漏れるのを防ぐ（記録は今回の行より前に書いたものだけなので、先の時刻の行も実際には過去の失敗）。
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM login_attempts
		WHERE result = 'fail' AND `+column+` = $1 AND path = ANY($2) AND time > $3`, subject, paths, from).Scan(&n); err != nil {
		return false, err
	}
	if n < rule.Max {
		return false, nil
	}
	_, err := tx.Exec(ctx, "INSERT INTO login_locks (unit, subject, locked_at, until) VALUES ($1, $2, $3, $4)", unit, subject, now, now.Add(rule.Duration))
	return err == nil, err
}

// ---- KEK の入れ替え ----

// CountOpenJobs は、暗号化したファイルを持つ一括投入のジョブ（確定待ち・待ち・実行中）の数を返す（KEK を入れ替える前に確かめる）。
func (d *DB) CountOpenJobs(ctx context.Context) (int, error) {
	var n int
	if err := d.Pool.QueryRow(ctx, "SELECT count(*) FROM bulk_jobs WHERE state IN ('validated', 'queued', 'running')").Scan(&n); err != nil {
		return 0, fmt.Errorf("count open jobs: %w", err)
	}
	return n, nil
}

// CountTOTPOtherKEK は、識別子が kekID でない KEK で暗号化された確認コードの秘密の値の数を返す（起動のときに確かめる。
// 0 でなければ、その利用者はパスワード＋確認コードでログインできない）。
func (d *DB) CountTOTPOtherKEK(ctx context.Context, kekID string) (int, error) {
	var n int
	if err := d.Pool.QueryRow(ctx, "SELECT count(*) FROM account_passwords WHERE totp_kek_id <> $1", kekID).Scan(&n); err != nil {
		return 0, fmt.Errorf("count totp secrets of another kek: %w", err)
	}
	return n, nil
}

// RotateTOTP は、全部の利用者の確認コードの秘密の値を reseal で暗号化し直し、KEK の識別子を kekID にする（aka-ossbss rotate-kek）。
// 1 つのトランザクションで行い、1 つでも失敗したら何も変えない。入れ替えた数を返す。
func (d *DB) RotateTOTP(ctx context.Context, kekID string, reseal func(accountID int64, sealed []byte) ([]byte, error)) (int, error) {
	n := 0
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT account_id, totp_sealed FROM account_passwords ORDER BY account_id FOR UPDATE")
		if err != nil {
			return err
		}
		type item struct {
			id     int64
			sealed []byte
		}
		items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (item, error) {
			var it item
			err := row.Scan(&it.id, &it.sealed)
			return it, err
		})
		if err != nil {
			return err
		}
		for _, it := range items {
			out, err := reseal(it.id, it.sealed)
			if err != nil {
				return fmt.Errorf("account %d: %w", it.id, err)
			}
			if _, err := tx.Exec(ctx, "UPDATE account_passwords SET totp_sealed = $2, totp_kek_id = $3 WHERE account_id = $1", it.id, out, kekID); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("rotate totp secrets: %w", err)
	}
	return n, nil
}
