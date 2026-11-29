package db

import (
	"bytes"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
)

func testPasskey(account int64, id string) Passkey {
	return Passkey{AccountID: account, CredentialID: hashOf("cred-" + id), PublicKey: []byte("cose-" + id), AAGUID: make([]byte, 16),
		SignCount: 1, Flags: 0x45, Transports: []string{"internal"}, Attachment: "platform", AttestationFormat: "none"}
}

func finishPasskey(t *testing.T, d *DB, account, passkey int64, token string, count uint32, at time.Time) (LoginFinished, error) {
	t.Helper()
	return d.FinishLogin(t.Context(), LoginFinish{Passkey: PasskeyUse{ID: passkey, SignCount: count, Flags: 0x05},
		Session: LoginSessionCreate{TokenHash: hashOf(token), AccountID: account, Method: MethodPasskey, Now: at, ExpiresAt: at.Add(12 * time.Hour)}})
}

func TestPasskeys(t *testing.T) {
	d, tenant, a, b, c := loginFixture(t)
	ctx := t.Context()

	// 招待のセッションからの登録: 招待のセッションと途中の状態を消し、名前がなければ「パスキー 1」。
	issue(t, d, a, "inv-a", loginT0)
	if _, err := d.UseInvite(ctx, hashOf("inv-a"), enrollSession("enroll-a", loginT0)); err != nil {
		t.Fatal(err)
	}
	if err := d.PutLoginFlow(ctx, hashOf("flow-a"), LoginFlow{Kind: FlowPasskeyRegister, AccountID: a, CreatedAt: loginT0, ExpiresAt: loginT0.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	name, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: testPasskey(a, "a1"), EndEnroll: true, Now: loginT0})
	if err != nil || name != "パスキー 1" {
		t.Fatalf("add = %q, %v", name, err)
	}
	if n := count(t, d, "SELECT count(*) FROM login_sessions WHERE account_id = $1", a); n != 0 {
		t.Errorf("enroll sessions left: %d", n)
	}
	if n := count(t, d, "SELECT count(*) FROM login_flows WHERE account_id = $1", a); n != 0 {
		t.Errorf("flows left: %d", n)
	}
	// 招待のセッションでもう 1 つ（パスキーでもパスワードでも）は登録できない。
	if _, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: testPasskey(a, "a2"), EndEnroll: true, Now: loginT0}); !errors.Is(err, ErrConflict) {
		t.Errorf("second enroll passkey: %v", err)
	}
	if err := d.SetPassword(ctx, PasswordSet{AccountID: a, Hash: "$argon2id$x", TOTPSealed: []byte("s"), TOTPKEKID: "k", TOTPStep: 1, Now: loginT0}); !errors.Is(err, ErrConflict) {
		t.Errorf("password after a passkey: %v", err)
	}
	setPassword(t, d, b, loginT0)
	if _, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: testPasskey(b, "b1"), EndEnroll: true, Now: loginT0}); !errors.Is(err, ErrConflict) {
		t.Errorf("passkey after a password: %v", err)
	}
	// 資格情報の ID は全体で一意（別の利用者とも重ならない）。
	if _, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: testPasskey(b, "a1"), Now: loginT0}); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate credential id: %v", err)
	}
	if _, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: testPasskey(99999, "z"), Now: loginT0}); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing account: %v", err)
	}
	// 名前は使っていない一番小さい番号、付けた名前はそのまま。1 人 10 個まで。
	if name, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: func() Passkey { p := testPasskey(a, "a3"); p.Name = "仕事の PC"; return p }(), Now: loginT0}); err != nil || name != "仕事の PC" {
		t.Errorf("named = %q, %v", name, err)
	}
	for i := 4; i <= MaxPasskeys+1; i++ {
		if _, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: testPasskey(a, "a"+strconv.Itoa(i)), Now: loginT0}); err != nil {
			t.Fatalf("add %d: %v", i, err)
		}
	}
	if _, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: testPasskey(a, "over"), Now: loginT0}); !errors.Is(err, ErrLimit) {
		t.Errorf("over the limit: %v", err)
	}

	// 持ち主を ID と userHandle で引ける（パスキーは登録の順、値は保存したまま）。
	o, err := d.PasskeyOwner(ctx, a)
	if err != nil || o.Account.Email != "a@example.com" || o.Account.TenantName != "テナントA" || len(o.UserHandle) != 32 || len(o.Passkeys) != MaxPasskeys {
		t.Fatalf("owner = %+v, %v", o, err)
	}
	first := o.Passkeys[0]
	if first.Name != "パスキー 1" || first.SignCount != 1 || first.Flags != 0x45 || first.Attachment != "platform" || first.Transports[0] != "internal" ||
		!bytes.Equal(first.CredentialID, hashOf("cred-a1")) || first.LastUsedAt != nil || o.Passkeys[1].Name != "仕事の PC" || o.Passkeys[2].Name != "パスキー 2" {
		t.Errorf("passkeys = %+v", o.Passkeys[:3])
	}
	byHandle, err := d.PasskeyOwnerByHandle(ctx, o.UserHandle)
	if err != nil || byHandle.Account.ID != a || len(byHandle.Passkeys) != MaxPasskeys {
		t.Errorf("by handle = %+v, %v", byHandle.Account, err)
	}
	if _, err := d.PasskeyOwnerByHandle(ctx, hashOf("nobody")); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown handle: %v", err)
	}

	// ログインの完了: カウンター・旗・最後に使った時刻を書き戻し、最後のログインを記録し、完全なセッションを作る。
	at := loginT0.Add(time.Hour)
	fin, err := finishPasskey(t, d, a, first.ID, "s1", 5, at)
	if err != nil || fin.SessionID == 0 || fin.Clone != nil {
		t.Fatalf("finish = %+v, %v", fin, err)
	}
	o, _ = d.PasskeyOwner(ctx, a)
	if p := o.Passkeys[0]; p.SignCount != 5 || p.Flags != 0x05 || p.LastUsedAt == nil || !p.LastUsedAt.Equal(at) || p.CloneSuspectedAt != nil {
		t.Errorf("after login = %+v", p)
	}
	if n := count(t, d, "SELECT count(*) FROM accounts WHERE id = $1 AND last_login_method = 'passkey'", a); n != 1 {
		t.Error("last login not recorded")
	}
	// 複製の疑い（カウンターが戻った・進まない）: ログインは通し、印を付ける。カウンターは小さくしない。
	for i, got := range []uint32{3, 5} {
		fin, err := finishPasskey(t, d, a, first.ID, "c"+strconv.Itoa(i), got, at.Add(time.Duration(i+1)*time.Minute))
		if err != nil || fin.Clone == nil || fin.Clone.Stored != 5 || fin.Clone.Got != got || fin.Clone.Count != i+1 {
			t.Fatalf("clone %d = %+v, %v", i, fin.Clone, err)
		}
	}
	o, _ = d.PasskeyOwner(ctx, a)
	if p := o.Passkeys[0]; p.SignCount != 5 || p.CloneSuspectedCount != 2 || p.CloneSuspectedAt == nil {
		t.Errorf("after clone = %+v", p)
	}
	if fin, err := finishPasskey(t, d, a, first.ID, "s2", 6, at.Add(time.Hour)); err != nil || fin.Clone != nil {
		t.Errorf("after counting up = %+v, %v", fin, err)
	}
	// 同期されるパスキー（カウンターが常に 0）は疑わない。
	zero := o.Passkeys[1]
	if _, err := d.Pool.Exec(ctx, "UPDATE account_passkeys SET sign_count = 0 WHERE id = $1", zero.ID); err != nil {
		t.Fatal(err)
	}
	if fin, err := finishPasskey(t, d, a, zero.ID, "z1", 0, at); err != nil || fin.Clone != nil {
		t.Errorf("zero counter = %+v, %v", fin, err)
	}
	// ほかの利用者のパスキー・ないパスキーでは完了しない。
	if _, err := finishPasskey(t, d, b, first.ID, "x1", 9, at); !errors.Is(err, ErrNotFound) {
		t.Errorf("another account's passkey: %v", err)
	}
	if _, err := finishPasskey(t, d, a, 99999, "x2", 9, at); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing passkey: %v", err)
	}
	// 無効のアカウントは ErrDisabled（カウンターは進めない）。
	if err := d.SetAccountDisabled(ctx, a, AccountState{Role: authz.TenantUser, TenantID: tenant}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := finishPasskey(t, d, a, first.ID, "x3", 100, at); !errors.Is(err, ErrDisabled) {
		t.Errorf("disabled: %v", err)
	}
	o, _ = d.PasskeyOwner(ctx, a)
	if o.Passkeys[0].SignCount != 6 {
		t.Errorf("counter moved on a disabled account: %d", o.Passkeys[0].SignCount)
	}
	if err := d.SetAccountDisabled(ctx, a, AccountState{Role: authz.TenantUser, TenantID: tenant}, false); err != nil {
		t.Fatal(err)
	}

	// 招待のやり直しでパスキーは全部消える。
	if res := issue(t, d, a, "inv-a2", loginT0.Add(2*time.Hour)); res.Passkeys != MaxPasskeys {
		t.Errorf("redo reset = %+v", res)
	}
	if n := count(t, d, "SELECT count(*) FROM account_passkeys WHERE account_id = $1", a); n != 0 {
		t.Errorf("passkeys left after the redo: %d", n)
	}
	// 入口をまたぐ役割の変更でも消える。アカウントの削除でも一緒に消える。
	if _, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: testPasskey(b, "b2"), Now: loginT0}); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateAccount(ctx, b, AccountState{Role: authz.TenantAdmin, TenantID: tenant}, AccountState{Role: authz.Operator}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, d, "SELECT count(*) FROM account_passkeys WHERE account_id = $1", b); n != 0 {
		t.Errorf("passkeys left after the role change: %d", n)
	}
	// C・D のアカウントでは完了しない（顧客の入口から入れない）。
	if _, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: testPasskey(c, "c1"), Now: loginT0}); err != nil {
		t.Fatal(err)
	}
	oc, _ := d.PasskeyOwner(ctx, c)
	if _, err := finishPasskey(t, d, c, oc.Passkeys[0].ID, "x4", 9, at); !errors.Is(err, ErrNotFound) {
		t.Errorf("operator: %v", err)
	}
	if err := d.DeleteAccount(ctx, c, AccountState{Role: authz.Operator}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, d, "SELECT count(*) FROM account_passkeys WHERE account_id = $1", c); n != 0 {
		t.Errorf("passkeys left after the deletion: %d", n)
	}
}
