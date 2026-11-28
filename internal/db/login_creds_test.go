package db

import (
	"errors"
	"testing"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
)

var loginT0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func issue(t *testing.T, d *DB, account int64, token string, at time.Time) LoginReset {
	t.Helper()
	res, err := d.IssueInvite(t.Context(), InviteIssue{AccountID: account, TokenHash: hashOf(token), By: "d@example.com", Now: at, ExpiresAt: at.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func enrollSession(token string, at time.Time) LoginSessionCreate {
	return LoginSessionCreate{TokenHash: hashOf(token), Now: at, ExpiresAt: at.Add(30 * time.Minute), Remote: "203.0.113.1"}
}

func setPassword(t *testing.T, d *DB, account int64, at time.Time) {
	t.Helper()
	if err := d.SetPassword(t.Context(), PasswordSet{AccountID: account, Hash: "$argon2id$v=19$m=64,t=1,p=1$c2FsdA$aGFzaA",
		TOTPSealed: []byte("sealed"), TOTPKEKID: "kek1", TOTPStep: 100, Now: at}); err != nil {
		t.Fatal(err)
	}
}

func TestInvites(t *testing.T) {
	d, tenant, a, b, c := loginFixture(t)
	ctx := t.Context()

	// 出した招待は確認の画面で読める（読むだけでは使用済みにならない）。
	if res := issue(t, d, a, "inv1", loginT0); res != (LoginReset{}) {
		t.Errorf("first invite reset = %+v", res)
	}
	inv, acc, err := d.InviteByToken(ctx, hashOf("inv1"))
	if err != nil || inv.AccountID != a || inv.CreatedBy != "d@example.com" || !inv.Usable(loginT0.Add(time.Hour)) || inv.Usable(loginT0.Add(24*time.Hour)) ||
		acc.Email != "a@example.com" || acc.TenantID != tenant || acc.TenantName != "テナントA" {
		t.Errorf("invite = %+v, %+v, %v", inv, acc, err)
	}
	if _, _, err := d.InviteByToken(ctx, hashOf("nope")); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
	// テナントの利用者でないアカウント・ないアカウントには出せない。
	if _, err := d.IssueInvite(ctx, InviteIssue{AccountID: c, TokenHash: hashOf("x"), Now: loginT0, ExpiresAt: loginT0.Add(time.Hour)}); !errors.Is(err, ErrConflict) {
		t.Errorf("operator: %v", err)
	}
	if _, err := d.IssueInvite(ctx, InviteIssue{AccountID: 99999, TokenHash: hashOf("y"), Now: loginT0, ExpiresAt: loginT0.Add(time.Hour)}); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing: %v", err)
	}

	// 使うと招待のセッションができ、二度は使えない。
	got, err := d.UseInvite(ctx, hashOf("inv1"), enrollSession("e1", loginT0.Add(time.Hour)))
	if err != nil || got.ID != a {
		t.Fatalf("use = %+v, %v", got, err)
	}
	s, _, err := d.LoginSessionByToken(ctx, hashOf("e1"))
	if err != nil || s.AccountID != a || s.Kind != SessionEnroll || s.Method != MethodInvite || !s.ExpiresAt.Equal(loginT0.Add(90*time.Minute)) {
		t.Errorf("enroll session = %+v, %v", s, err)
	}
	if _, err := d.UseInvite(ctx, hashOf("inv1"), enrollSession("e2", loginT0.Add(2*time.Hour))); !errors.Is(err, ErrNotFound) {
		t.Errorf("second use: %v", err)
	}
	if inv, _, _ = d.InviteByToken(ctx, hashOf("inv1")); inv.UsedAt == nil || inv.Usable(loginT0.Add(2*time.Hour)) {
		t.Errorf("used invite = %+v", inv)
	}
	if n := count(t, d, "SELECT count(*) FROM invites WHERE used_remote = '203.0.113.1'"); n != 1 {
		t.Errorf("used_remote rows = %d", n)
	}

	// 使えない招待: 期限切れ、取り消し（新しい招待を出した）、相手が無効、どれも同じ誤り。
	issue(t, d, b, "exp", loginT0)
	if _, err := d.UseInvite(ctx, hashOf("exp"), enrollSession("e3", loginT0.Add(24*time.Hour))); !errors.Is(err, ErrNotFound) {
		t.Errorf("expired: %v", err)
	}
	if res := issue(t, d, b, "new", loginT0.Add(time.Hour)); res.Invites != 1 {
		t.Errorf("reissue reset = %+v", res)
	}
	if _, err := d.UseInvite(ctx, hashOf("exp"), enrollSession("e4", loginT0.Add(2*time.Hour))); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoked: %v", err)
	}
	adminB := AccountState{Role: authz.TenantAdmin, TenantID: tenant}
	if err := d.SetAccountDisabled(ctx, b, adminB, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UseInvite(ctx, hashOf("new"), enrollSession("e5", loginT0.Add(2*time.Hour))); !errors.Is(err, ErrNotFound) {
		t.Errorf("disabled account: %v", err)
	}
	if n := count(t, d, "SELECT count(*) FROM login_sessions WHERE account_id = $1", b); n != 0 {
		t.Errorf("sessions for the unusable invites = %d", n)
	}
}

// TestInviteRedo は、招待のやり直しで資格情報・セッション・途中の状態が消えることを確かめる（LG4）。
func TestInviteRedo(t *testing.T) {
	d, _, a, b, _ := loginFixture(t)
	ctx := t.Context()
	issue(t, d, a, "inv1", loginT0)
	if _, err := d.UseInvite(ctx, hashOf("inv1"), enrollSession("e1", loginT0)); err != nil {
		t.Fatal(err)
	}
	setPassword(t, d, a, loginT0)
	// 登録が済むと、招待のセッションは消える。
	if _, _, err := d.LoginSessionByToken(ctx, hashOf("e1")); !errors.Is(err, ErrNotFound) {
		t.Errorf("enroll session after enrolling: %v", err)
	}
	// 二重の登録は断る。
	if err := d.SetPassword(ctx, PasswordSet{AccountID: a, Hash: "$argon2id$x", TOTPSealed: []byte("s"), TOTPKEKID: "k", Now: loginT0}); !errors.Is(err, ErrConflict) {
		t.Errorf("second set: %v", err)
	}
	for _, tok := range []string{"s1", "s2"} {
		if _, _, err := d.FinishLogin(ctx, LoginFinish{TOTPStep: map[string]int64{"s1": 101, "s2": 102}[tok], Session: LoginSessionCreate{TokenHash: hashOf(tok), AccountID: a,
			Method: MethodPasswordTOTP, Now: loginT0, ExpiresAt: loginT0.Add(12 * time.Hour)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.PutLoginFlow(ctx, hashOf("f1"), LoginFlow{Kind: FlowTOTP, AccountID: a, CreatedAt: loginT0, ExpiresAt: loginT0.Add(5 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	// ほかの人のものは残る。
	issue(t, d, b, "invb", loginT0)

	res := issue(t, d, a, "inv2", loginT0.Add(time.Hour))
	if !res.HadPassword || res.Sessions != 2 || res.Invites != 0 {
		t.Errorf("redo reset = %+v", res)
	}
	if _, cred, err := d.PasswordByAccount(ctx, a); err != nil || cred != nil {
		t.Errorf("credential after redo = %+v, %v", cred, err)
	}
	if n := count(t, d, "SELECT (SELECT count(*) FROM login_sessions WHERE account_id = $1) + (SELECT count(*) FROM login_flows WHERE account_id = $1)", a); n != 0 {
		t.Errorf("sessions and flows after redo = %d", n)
	}
	if inv, _, err := d.InviteByToken(ctx, hashOf("invb")); err != nil || !inv.Usable(loginT0.Add(time.Hour)) {
		t.Errorf("another account's invite = %+v, %v", inv, err)
	}
	if _, err := d.UseInvite(ctx, hashOf("inv2"), enrollSession("e2", loginT0.Add(time.Hour))); err != nil {
		t.Errorf("new invite: %v", err)
	}
}

func TestPasswordCredAndFinishLogin(t *testing.T) {
	d, tenant, a, b, c := loginFixture(t)
	ctx := t.Context()
	// 持っていない利用者、いない利用者。
	if acc, cred, err := d.PasswordByEmail(ctx, "a@example.com"); err != nil || cred != nil || acc.ID != a || acc.TenantName != "テナントA" {
		t.Errorf("no credential = %+v, %+v, %v", acc, cred, err)
	}
	if _, _, err := d.PasswordByEmail(ctx, "nobody@example.com"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
	setPassword(t, d, a, loginT0)
	acc, cred, err := d.PasswordByEmail(ctx, "a@example.com")
	if err != nil || cred == nil || acc.ID != a || cred.TOTPKEKID != "kek1" || string(cred.TOTPSealed) != "sealed" || cred.TOTPLastStep != 100 {
		t.Fatalf("credential = %+v, %+v, %v", acc, cred, err)
	}
	if _, byID, err := d.PasswordByAccount(ctx, a); err != nil || byID == nil || byID.Hash != cred.Hash {
		t.Errorf("by account = %+v, %v", byID, err)
	}

	finish := func(account int64, token string, step int64) error {
		_, _, err := d.FinishLogin(ctx, LoginFinish{TOTPStep: step, Session: LoginSessionCreate{TokenHash: hashOf(token), AccountID: account,
			Kind: SessionEnroll, Method: MethodPasswordTOTP, Now: loginT0.Add(time.Minute), ExpiresAt: loginT0.Add(12 * time.Hour)}})
		return err
	}
	// 登録の確認に使った枠（100）と、それより前の枠の符号は通さない。新しい枠は通り、同じ枠は二度通さない。
	for _, step := range []int64{100, 99} {
		if err := finish(a, "r", step); !errors.Is(err, ErrReplay) {
			t.Errorf("step %d: %v", step, err)
		}
	}
	if err := finish(a, "s1", 101); err != nil {
		t.Fatal(err)
	}
	if err := finish(a, "s2", 101); !errors.Is(err, ErrReplay) {
		t.Errorf("same step twice: %v", err)
	}
	// 作るのはいつも完全なセッション（呼び出し側の種類を使わない）。最後のログインを記録する。
	s, _, err := d.LoginSessionByToken(ctx, hashOf("s1"))
	if err != nil || s.Kind != SessionFull || s.Method != MethodPasswordTOTP {
		t.Errorf("session = %+v, %v", s, err)
	}
	if n := count(t, d, "SELECT count(*) FROM accounts WHERE id = $1 AND last_login_method = 'password_totp' AND last_login_at = $2", a, loginT0.Add(time.Minute)); n != 1 {
		t.Error("last login is not recorded")
	}
	if n := count(t, d, "SELECT count(*) FROM login_sessions"); n != 1 {
		t.Errorf("sessions = %d (the refused logins must not create one)", n)
	}

	// 無効のアカウントは ErrDisabled で、時間の枠を進めない。運用担当・ないアカウントは ErrNotFound。
	setPassword(t, d, b, loginT0)
	if err := d.SetAccountDisabled(ctx, b, AccountState{Role: authz.TenantAdmin, TenantID: tenant}, true); err != nil {
		t.Fatal(err)
	}
	if err := finish(b, "s3", 101); !errors.Is(err, ErrDisabled) {
		t.Errorf("disabled: %v", err)
	}
	if _, cred, _ := d.PasswordByAccount(ctx, b); cred == nil || cred.TOTPLastStep != 100 {
		t.Errorf("step of the disabled account = %+v", cred)
	}
	for _, id := range []int64{c, 99999} {
		if err := finish(id, "s4", 101); !errors.Is(err, ErrNotFound) {
			t.Errorf("account %d: %v", id, err)
		}
	}

	// ハッシュの入れ替えは、前のハッシュのままのときだけ。
	if err := d.UpdatePasswordHash(ctx, a, "$argon2id$other", "$argon2id$new1"); err != nil {
		t.Fatal(err)
	}
	if _, got, _ := d.PasswordByAccount(ctx, a); got.Hash != cred.Hash {
		t.Errorf("hash changed with a stale old value: %q", got.Hash)
	}
	if err := d.UpdatePasswordHash(ctx, a, cred.Hash, "$argon2id$new2"); err != nil {
		t.Fatal(err)
	}
	if _, got, _ := d.PasswordByAccount(ctx, a); got.Hash != "$argon2id$new2" {
		t.Errorf("hash = %q", got.Hash)
	}

	// 入口をまたぐ役割の変更で、資格情報が消え、使っていない招待が取り消される（SD4）。
	issue(t, d, a, "pending", loginT0)
	setPassword(t, d, a, loginT0)
	if err := d.UpdateAccount(ctx, a, AccountState{Role: authz.TenantUser, TenantID: tenant}, AccountState{Role: authz.Operator}); err != nil {
		t.Fatal(err)
	}
	if _, cred, _ := d.PasswordByAccount(ctx, a); cred != nil {
		t.Error("credential remains after the role moved to another entrance")
	}
	if inv, _, _ := d.InviteByToken(ctx, hashOf("pending")); inv.RevokedAt == nil {
		t.Error("the pending invite is not revoked")
	}
}

var testRules = LockRules{Email: LockRule{Window: 10 * time.Minute, Max: 5, Duration: 5 * time.Minute},
	Remote: LockRule{Window: 10 * time.Minute, Max: 30, Duration: 10 * time.Minute}}

// TestLoginLocks は、試行の制限（LG5）を確かめる。
func TestLoginLocks(t *testing.T) {
	d, _, _, _, _ := loginFixture(t)
	ctx := t.Context()
	rec := func(at time.Time, email, remote, path, result string) LoginLocked {
		t.Helper()
		l, err := d.RecordLoginAttempt(ctx, LoginAttempt{Time: at, Email: email, Remote: remote, Path: path, Result: result}, testRules)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	locks := func(at time.Time, email, remote string) LoginLocked {
		t.Helper()
		l, err := d.LoginLocks(ctx, email, remote, at)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	const who, ip = "a@example.com", "203.0.113.1"

	// パスワードと確認コードの失敗を合わせて数え、5 回目で 5 分の締め出し。登録のないメールアドレスも同じに数える。
	for i, path := range []string{AttemptPassword, AttemptTOTP, AttemptPassword, AttemptPassword} {
		if l := rec(loginT0.Add(time.Duration(i)*time.Minute), who, ip, path, AttemptFail); l.Any() {
			t.Fatalf("locked at failure %d", i+1)
		}
	}
	// 成功と、締め出し中の扱いの行は数えない。ほかの人の失敗も数えない。
	rec(loginT0.Add(4*time.Minute), who, ip, AttemptTOTP, AttemptOK)
	rec(loginT0.Add(4*time.Minute), who, ip, AttemptPassword, AttemptLocked)
	rec(loginT0.Add(4*time.Minute), "nobody@example.com", "198.51.100.2", AttemptPassword, AttemptFail)
	if l := locks(loginT0.Add(4*time.Minute), who, ip); l.Any() {
		t.Fatalf("locked before the limit: %+v", l)
	}
	if l := rec(loginT0.Add(5*time.Minute), who, ip, AttemptPassword, AttemptFail); !l.Email || l.Remote {
		t.Fatalf("fifth failure = %+v", l)
	}
	if l := locks(loginT0.Add(5*time.Minute+time.Second), who, ip); !l.Email || l.Remote {
		t.Errorf("locks = %+v", l)
	}
	if l := locks(loginT0.Add(6*time.Minute), "nobody@example.com", "198.51.100.2"); l.Any() {
		t.Errorf("another subject is locked: %+v", l)
	}
	// 締め出しの間の失敗では、締め出しを重ねず、期限も延びない。
	if l := rec(loginT0.Add(6*time.Minute), who, ip, AttemptPassword, AttemptFail); l.Any() {
		t.Errorf("locked again during the lock: %+v", l)
	}
	if n := count(t, d, "SELECT count(*) FROM login_locks"); n != 1 {
		t.Errorf("locks = %d", n)
	}
	// 5 分で明ける。明けた後は、明けた時刻より後の失敗だけを数える（前の失敗が窓の内に残っていても、1 回では締め出さない）。
	after := loginT0.Add(10*time.Minute + time.Second)
	if l := locks(after, who, ip); l.Any() {
		t.Fatalf("still locked after the lock ended: %+v", l)
	}
	for i := range 4 {
		if l := rec(after.Add(time.Duration(i)*time.Second), who, ip, AttemptPassword, AttemptFail); l.Any() {
			t.Fatalf("locked at failure %d after the lock ended", i+1)
		}
	}
	if l := rec(after.Add(5*time.Second), who, ip, AttemptReauth, AttemptFail); !l.Email {
		t.Errorf("fifth failure after the lock ended = %+v", l)
	}

	// 窓（10 分）より古い失敗は数えない。
	const slow = "slow@example.com"
	for i := range 6 {
		if l := rec(loginT0.Add(time.Duration(i)*3*time.Minute), slow, "198.51.100.3", AttemptPassword, AttemptFail); l.Any() {
			t.Errorf("locked by slow failures at %d", i+1)
		}
	}

	// 接続元ごと: いろいろなメールアドレスと、使えない招待のトークンを合わせて 30 回で 10 分。パスキーの失敗は数えない。
	const ip2 = "2001:db8:1:2::/64"
	base := loginT0.Add(time.Hour)
	for i := range 29 {
		path := AttemptPassword
		email := "u" + string(rune('a'+i%26)) + "@example.com"
		if i%3 == 0 {
			path, email = AttemptInvite, ""
		}
		if l := rec(base.Add(time.Duration(i)*time.Second), email, ip2, path, AttemptFail); l.Any() {
			t.Fatalf("locked at remote failure %d: %+v", i+1, l)
		}
	}
	rec(base.Add(40*time.Second), "", ip2, AttemptPasskey, AttemptFail)
	if l := locks(base.Add(41*time.Second), "", ip2); l.Any() {
		t.Fatalf("locked by a passkey failure: %+v", l)
	}
	if l := rec(base.Add(50*time.Second), "z@example.com", ip2, AttemptPassword, AttemptFail); !l.Remote || l.Email {
		t.Fatalf("30th remote failure = %+v", l)
	}
	if l := locks(base.Add(5*time.Minute), "fresh@example.com", ip2); !l.Remote || l.Email {
		t.Errorf("remote lock = %+v", l)
	}
	if l := locks(base.Add(50*time.Second+10*time.Minute), "fresh@example.com", ip2); l.Any() {
		t.Errorf("remote lock after 10 minutes = %+v", l)
	}
	// 時計が少し戻っても数え漏れない（記録の時刻が今回より先の失敗も数える）。
	const skew, ip3 = "skew@example.com", "198.51.100.9"
	at := loginT0.Add(2 * time.Hour)
	for _, d := range []time.Duration{7 * time.Second, 0, 8 * time.Second, 9 * time.Second} {
		if l := rec(at.Add(d), skew, ip3, AttemptPassword, AttemptFail); l.Any() {
			t.Fatalf("locked before the fifth failure with a skewed clock")
		}
	}
	if l := rec(at.Add(time.Second), skew, ip3, AttemptPassword, AttemptFail); !l.Email {
		t.Errorf("fifth failure with a clock that went back = %+v", l)
	}
	if l := locks(at.Add(10*time.Second), skew, ip3); !l.Email {
		t.Errorf("lock with a skewed clock = %+v", l)
	}

	// 空の単位は数えない・引かない。
	if l := rec(base, "", "", AttemptPassword, AttemptFail); l.Any() {
		t.Errorf("empty subjects: %+v", l)
	}
}

func TestRotateTOTPAndSweep(t *testing.T) {
	d, _, a, b, _ := loginFixture(t)
	ctx := t.Context()
	setPassword(t, d, a, loginT0)
	setPassword(t, d, b, loginT0)
	// 1 つでも失敗したら、何も変えない。
	if _, err := d.RotateTOTP(ctx, "kek2", func(id int64, sealed []byte) ([]byte, error) {
		if id == b {
			return nil, errors.New("boom")
		}
		return []byte("new"), nil
	}); err == nil {
		t.Fatal("rotate should fail")
	}
	if n := count(t, d, "SELECT count(*) FROM account_passwords WHERE totp_kek_id = 'kek1' AND totp_sealed = 'sealed'"); n != 2 {
		t.Errorf("rows unchanged = %d", n)
	}
	n, err := d.RotateTOTP(ctx, "kek2", func(id int64, sealed []byte) ([]byte, error) { return append([]byte("re-"), sealed...), nil })
	if err != nil || n != 2 {
		t.Fatalf("rotate = %d, %v", n, err)
	}
	if n := count(t, d, "SELECT count(*) FROM account_passwords WHERE totp_kek_id = 'kek2' AND totp_sealed = 're-sealed'"); n != 2 {
		t.Errorf("rotated rows = %d", n)
	}
	if n, err := d.CountOpenJobs(ctx); err != nil || n != 0 {
		t.Errorf("open jobs = %d, %v", n, err)
	}

	// 整理: 30 日より古い試行の記録・明けた締め出し・期限の切れた招待を消す。新しいものは残す。
	old, recent := loginT0.AddDate(0, 0, -31), loginT0.AddDate(0, 0, -29)
	for _, at := range []time.Time{old, recent} {
		if _, err := d.RecordLoginAttempt(ctx, LoginAttempt{Time: at, Email: "a@example.com", Remote: "203.0.113.1", Path: AttemptPassword, Result: AttemptFail}, LockRules{}); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Pool.Exec(ctx, "INSERT INTO login_locks (unit, subject, locked_at, until) VALUES ('email', 'a@example.com', $1, $1)", at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.IssueInvite(ctx, InviteIssue{AccountID: a, TokenHash: hashOf("old"), Now: old.Add(-24 * time.Hour), ExpiresAt: old}); err != nil {
		t.Fatal(err)
	}
	issue(t, d, b, "recent", recent)
	sw, err := d.SweepLogin(ctx, loginT0, loginT0.Add(-time.Hour))
	if err != nil || sw.Attempts != 1 || sw.Locks != 1 || sw.Invites != 1 {
		t.Errorf("sweep = %+v, %v", sw, err)
	}
	if n := count(t, d, "SELECT (SELECT count(*) FROM login_attempts) + (SELECT count(*) FROM login_locks) + (SELECT count(*) FROM invites)"); n != 3 {
		t.Errorf("rows left = %d", n)
	}
}
