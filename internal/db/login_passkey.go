package db

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// ログインの内蔵の手順 ③（設計概要 §5.3・§5.9）: パスキー。

// MaxPasskeys は 1 人が持てるパスキーの数（LG10）。
const MaxPasskeys = 10

// ErrLimit は数の上限に達していること。
var ErrLimit = errors.New("the limit has been reached")

// Passkey は利用者のパスキー（WebAuthn の資格情報）の 1 行。
type Passkey struct {
	ID        int64
	AccountID int64
	// CredentialID は資格情報の ID、PublicKey は COSE の形の公開鍵、AAGUID は認証器の機種の値。
	CredentialID []byte
	PublicKey    []byte
	AAGUID       []byte
	// SignCount は最後に受けた署名カウンター、Flags は認証器のデータの旗（1 バイト）。
	SignCount uint32
	Flags     uint8
	// Transports は認証器のつなぎ方、Attachment は platform か cross-platform、AttestationFormat は登録のときの attestation の形式。
	Transports        []string
	Attachment        string
	AttestationFormat string
	Name              string
	CreatedAt         time.Time
	LastUsedAt        *time.Time
	// CloneSuspectedAt・CloneSuspectedCount は複製の疑いの最後の時刻と回数（LG11）。
	CloneSuspectedAt    *time.Time
	CloneSuspectedCount int
}

// PasskeyOwner は、パスキーの持ち主のアカウントと、その userHandle とパスキーの全部。
type PasskeyOwner struct {
	Account    Account
	UserHandle []byte
	Passkeys   []Passkey
}

const passkeyColumns = `id, account_id, credential_id, public_key, aaguid, sign_count, flags, transports, attachment, attestation_format,
	name, created_at, last_used_at, clone_suspected_at, clone_suspected_count`

func scanPasskey(row pgx.CollectableRow) (Passkey, error) {
	var p Passkey
	var count int64
	var flags int16
	err := row.Scan(&p.ID, &p.AccountID, &p.CredentialID, &p.PublicKey, &p.AAGUID, &count, &flags, &p.Transports, &p.Attachment,
		&p.AttestationFormat, &p.Name, &p.CreatedAt, &p.LastUsedAt, &p.CloneSuspectedAt, &p.CloneSuspectedCount)
	p.SignCount, p.Flags = uint32(count), uint8(flags)
	return p, err
}

// passkeyOwner は、where（accounts の別名 a の条件）に当たるアカウントと、そのパスキーを読む。なければ ErrNotFound。
func (d *DB) passkeyOwner(ctx context.Context, where string, arg any) (PasskeyOwner, error) {
	var o PasskeyOwner
	err := pgx.BeginTxFunc(ctx, d.Pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		var tenantID *int64
		var tenantName *string
		a := &o.Account
		if err := tx.QueryRow(ctx, `SELECT a.id, a.email, a.role, a.tenant_id, t.name, a.disabled, a.created_at, a.created_by, a.user_handle
			FROM accounts a LEFT JOIN tenants t ON t.id = a.tenant_id WHERE `+where, arg).
			Scan(&a.ID, &a.Email, &a.Role, &tenantID, &tenantName, &a.Disabled, &a.CreatedAt, &a.CreatedBy, &o.UserHandle); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if tenantID != nil {
			a.TenantID = *tenantID
		}
		if tenantName != nil {
			a.TenantName = *tenantName
		}
		rows, err := tx.Query(ctx, "SELECT "+passkeyColumns+" FROM account_passkeys WHERE account_id = $1 ORDER BY id", a.ID)
		if err != nil {
			return err
		}
		o.Passkeys, err = pgx.CollectRows(rows, scanPasskey)
		return err
	})
	switch {
	case errors.Is(err, ErrNotFound):
		return PasskeyOwner{}, ErrNotFound
	case err != nil:
		return PasskeyOwner{}, fmt.Errorf("passkey owner: %w", err)
	}
	return o, nil
}

// PasskeyOwner は、ID のアカウントと、その userHandle とパスキーを返す（パスキーの登録）。なければ ErrNotFound。
func (d *DB) PasskeyOwner(ctx context.Context, accountID int64) (PasskeyOwner, error) {
	return d.passkeyOwner(ctx, "a.id = $1", accountID)
}

// PasskeyOwnerByHandle は、userHandle のアカウントと、そのパスキーを返す（利用者名なしのパスキーのログイン）。なければ ErrNotFound。
func (d *DB) PasskeyOwnerByHandle(ctx context.Context, userHandle []byte) (PasskeyOwner, error) {
	return d.passkeyOwner(ctx, "a.user_handle = $1", userHandle)
}

// PasskeyAdd は登録するパスキー。Name が空なら「パスキー N」（使っていない一番小さい N）を付ける。
// EndEnroll なら、招待のセッションからの登録として、同じトランザクションで招待のセッションと途中の状態を消す
// （登録の後は改めてログインする。設計概要 §5.4。LG3）。このときは、まだ資格情報を持っていないことも確かめる。
type PasskeyAdd struct {
	Passkey   Passkey
	EndEnroll bool
	Now       time.Time
}

// defaultPasskeyName は、名前を付けなかったパスキーの名前（LI3-3）。
func defaultPasskeyName(n int) string { return "パスキー " + strconv.Itoa(n) }

// AddPasskey はパスキーを登録し、付けた名前を返す。アカウントがなければ ErrNotFound、1 人の上限（MaxPasskeys）に達していれば ErrLimit、
// 資格情報の ID が（どの利用者のものとでも）重なる・EndEnroll で既に資格情報を持っていれば ErrConflict。
func (d *DB) AddPasskey(ctx context.Context, a PasskeyAdd) (string, error) {
	p := a.Passkey
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		// 同じ利用者の同時の登録で数え間違えないよう、アカウントの行を取ってから数える。
		var one int
		if err := tx.QueryRow(ctx, "SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE", p.AccountID).Scan(&one); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		rows, err := tx.Query(ctx, "SELECT name FROM account_passkeys WHERE account_id = $1", p.AccountID)
		if err != nil {
			return err
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if len(names) >= MaxPasskeys {
			return ErrLimit
		}
		if a.EndEnroll {
			var hasPassword bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM account_passwords WHERE account_id = $1)", p.AccountID).Scan(&hasPassword); err != nil {
				return err
			}
			if hasPassword || len(names) > 0 {
				return ErrConflict
			}
		}
		if p.Name == "" {
			used := map[string]bool{}
			for _, n := range names {
				used[n] = true
			}
			for n := 1; ; n++ {
				if !used[defaultPasskeyName(n)] {
					p.Name = defaultPasskeyName(n)
					break
				}
			}
		}
		transports := p.Transports
		if transports == nil {
			transports = []string{}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO account_passkeys
			(account_id, credential_id, public_key, aaguid, sign_count, flags, transports, attachment, attestation_format, name, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			p.AccountID, p.CredentialID, p.PublicKey, p.AAGUID, int64(p.SignCount), int16(p.Flags), transports, p.Attachment,
			p.AttestationFormat, p.Name, a.Now); err != nil {
			return err
		}
		if !a.EndEnroll {
			return nil
		}
		if _, err := tx.Exec(ctx, "DELETE FROM login_sessions WHERE account_id = $1 AND kind = $2", p.AccountID, SessionEnroll); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM login_flows WHERE account_id = $1", p.AccountID)
		return err
	})
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrLimit), errors.Is(err, ErrConflict):
		return "", err
	case pgErrorCode(err) == pgUniqueViolation:
		return "", ErrConflict
	case err != nil:
		return "", fmt.Errorf("add passkey: %w", err)
	}
	return p.Name, nil
}

// PasskeyUse は、ログインに使ったパスキーの、この回の値（FinishLogin が書き戻す）。
type PasskeyUse struct {
	ID int64
	// SignCount は応答の署名カウンター、Flags は応答の認証器のデータの旗。
	SignCount uint32
	Flags     uint8
}

// PasskeyClone は、この回のログインで見た複製の疑い（保存の値と応答の署名カウンター、印の回数）。
type PasskeyClone struct {
	Stored, Got uint32
	Count       int
}

// cloneSuspected は、署名カウンターが戻った・進まないか（どちらも 0 のときは、カウンターを使わない認証器なので疑わない）。
func cloneSuspected(stored, got uint32) bool { return got <= stored && (got != 0 || stored != 0) }

// usePasskey は、トランザクションの中で、ログインに使ったパスキーの署名カウンター（大きくなるときだけ）・旗・最後に使った時刻を書き戻す。
// 署名カウンターが戻った・進まないときは複製の疑いの印を付け、それを返す（ログインは通す。LG11）。
// パスキーがない（ログインの途中で消された）・持ち主が違えば ErrNotFound。
func usePasskey(ctx context.Context, tx pgx.Tx, accountID int64, u PasskeyUse, now time.Time) (*PasskeyClone, error) {
	var stored int64
	var owner int64
	if err := tx.QueryRow(ctx, "SELECT account_id, sign_count FROM account_passkeys WHERE id = $1 FOR UPDATE", u.ID).Scan(&owner, &stored); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if owner != accountID {
		return nil, ErrNotFound
	}
	clone := cloneSuspected(uint32(stored), u.SignCount)
	var count int
	if err := tx.QueryRow(ctx, `UPDATE account_passkeys SET sign_count = GREATEST(sign_count, $2), flags = $3, last_used_at = $4,
		clone_suspected_at = CASE WHEN $5 THEN $4 ELSE clone_suspected_at END,
		clone_suspected_count = clone_suspected_count + CASE WHEN $5 THEN 1 ELSE 0 END
		WHERE id = $1 RETURNING clone_suspected_count`, u.ID, int64(u.SignCount), int16(u.Flags), now, clone).Scan(&count); err != nil {
		return nil, err
	}
	if !clone {
		return nil, nil
	}
	return &PasskeyClone{Stored: uint32(stored), Got: u.SignCount, Count: count}, nil
}
