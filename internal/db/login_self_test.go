package db

import (
	"errors"
	"testing"
	"time"
)

// fullSessionOf は、アカウントに完全なセッションを作って ID を返す。
func fullSessionOf(t *testing.T, d *DB, account int64, token string, at time.Time) int64 {
	t.Helper()
	id, _, err := d.CreateLoginSession(t.Context(), LoginSessionCreate{TokenHash: hashOf(token), AccountID: account, Kind: SessionFull,
		Method: MethodPasswordTOTP, Now: at, ExpiresAt: at.Add(12 * time.Hour), Remote: "203.0.113.1", UserAgent: "ua-" + token})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func verifiedAt(t *testing.T, d *DB, token string) time.Time {
	t.Helper()
	s, _, err := d.LoginSessionByToken(t.Context(), hashOf(token))
	if err != nil {
		t.Fatal(err)
	}
	return s.VerifiedAt
}

// TestReauth は、再確認がセッションの直近の本人確認の時刻を更新してトークンを替え、確認コードの使い回しとほかの人のセッションを断ることを確かめる。
func TestReauth(t *testing.T) {
	d, _, a, b, _ := loginFixture(t)
	ctx := t.Context()
	setPassword(t, d, a, loginT0) // 最後に通した枠は 100
	sa := fullSessionOf(t, d, a, "sa", loginT0)
	fullSessionOf(t, d, a, "sa2", loginT0)
	sb := fullSessionOf(t, d, b, "sb", loginT0)
	later := loginT0.Add(30 * time.Minute)

	// 使った枠と同じか前の枠は断る（何も変えない）。
	for _, step := range []int64{99, 100} {
		if err := d.PasswordReauth(ctx, a, sa, step, hashOf("x"), later); !errors.Is(err, ErrReplay) {
			t.Errorf("step %d: %v", step, err)
		}
	}
	if v := verifiedAt(t, d, "sa"); !v.Equal(loginT0) {
		t.Errorf("verified after a replay = %v", v)
	}
	// ほかの人のセッションは更新しない（枠も進めない）。
	if err := d.PasswordReauth(ctx, a, sb, 101, hashOf("x"), later); !errors.Is(err, ErrNotFound) {
		t.Errorf("other's session: %v", err)
	}
	if n := count(t, d, "SELECT totp_last_step FROM account_passwords WHERE account_id = $1", a); n != 100 {
		t.Errorf("last step after a rejected reauth = %d", n)
	}
	// 通れば、今のセッションだけが新しくなり、枠が進む。トークンは替わり、前のトークンでは引けない（同じセッションの行のまま）。
	if err := d.PasswordReauth(ctx, a, sa, 101, hashOf("sa-new"), later); err != nil {
		t.Fatal(err)
	}
	if v := verifiedAt(t, d, "sa-new"); !v.Equal(later) {
		t.Errorf("verified = %v", v)
	}
	if s, _, err := d.LoginSessionByToken(ctx, hashOf("sa-new")); err != nil || s.ID != sa {
		t.Errorf("rotated session = %+v, %v", s, err)
	}
	if _, _, err := d.LoginSessionByToken(ctx, hashOf("sa")); !errors.Is(err, ErrNotFound) {
		t.Errorf("the old token still works: %v", err)
	}
	if v := verifiedAt(t, d, "sa2"); !v.Equal(loginT0) {
		t.Errorf("other session verified = %v", v)
	}
	if err := d.PasswordReauth(ctx, a, sa, 101, hashOf("y"), later); !errors.Is(err, ErrReplay) {
		t.Errorf("same step again: %v", err)
	}
	// パスワードを持っていなければ ErrNotFound。
	if err := d.PasswordReauth(ctx, b, sb, 200, hashOf("y"), later); !errors.Is(err, ErrNotFound) {
		t.Errorf("no password: %v", err)
	}

	// パスキー: 署名カウンターを書き戻し、自分のパスキーでなければ断る。複製の疑いは印を付けて返す（それでも通す）。
	if _, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: testPasskey(b, "rb"), Now: loginT0}); err != nil {
		t.Fatal(err)
	}
	ob, err := d.PasskeyOwner(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	pb := ob.Passkeys[0].ID
	if _, err := d.PasskeyReauth(ctx, a, sa, hashOf("z"), PasskeyUse{ID: pb, SignCount: 5, Flags: 0x05}, later); !errors.Is(err, ErrNotFound) {
		t.Errorf("other's passkey: %v", err)
	}
	if clone, err := d.PasskeyReauth(ctx, b, sb, hashOf("sb-new"), PasskeyUse{ID: pb, SignCount: 5, Flags: 0x05}, later); err != nil || clone != nil {
		t.Fatalf("passkey reauth = %v, %v", clone, err)
	}
	if v := verifiedAt(t, d, "sb-new"); !v.Equal(later) {
		t.Errorf("passkey verified = %v", v)
	}
	if n := count(t, d, "SELECT sign_count FROM account_passkeys WHERE id = $1", pb); n != 5 {
		t.Errorf("sign count = %d", n)
	}
	clone, err := d.PasskeyReauth(ctx, b, sb, hashOf("sb-new2"), PasskeyUse{ID: pb, SignCount: 5, Flags: 0x05}, later.Add(time.Minute))
	if err != nil || clone == nil || clone.Stored != 5 || clone.Got != 5 || clone.Count != 1 {
		t.Errorf("clone = %+v, %v", clone, err)
	}
	// 招待のセッションは再確認の相手にしない。
	issue(t, d, a, "inv", loginT0)
	if _, err := d.UseInvite(ctx, hashOf("inv"), enrollSession("enroll", loginT0)); err != nil {
		t.Fatal(err)
	}
	enroll, _, err := d.LoginSessionByToken(ctx, hashOf("enroll"))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.PasswordReauth(ctx, a, enroll.ID, 500, hashOf("w"), later); !errors.Is(err, ErrNotFound) {
		t.Errorf("enroll session: %v", err)
	}
}

// TestSelfCredentials は、自分の画面の資格情報の変更と、ほかのセッションの消し方（LI4-3）、最後の方式の守り（LG13）を確かめる。
func TestSelfCredentials(t *testing.T) {
	d, _, a, b, _ := loginFixture(t)
	ctx := t.Context()
	setPassword(t, d, a, loginT0)
	keep := fullSessionOf(t, d, a, "keep", loginT0)
	fullSessionOf(t, d, a, "other1", loginT0)
	sb := fullSessionOf(t, d, b, "b", loginT0)
	now := loginT0.Add(time.Hour)
	sessionsOf := func(acc int64) int {
		return count(t, d, "SELECT count(*) FROM login_sessions WHERE account_id = $1", acc)
	}

	// パスワードの変更: 確認コードはそのまま、今のセッションだけ残す。ほかの人のセッションは消さない。
	n, err := d.ChangePassword(ctx, a, "$argon2id$new", keep, now)
	if err != nil || n != 1 {
		t.Fatalf("change = %d, %v", n, err)
	}
	_, cred, err := d.PasswordByAccount(ctx, a)
	if err != nil || cred.Hash != "$argon2id$new" || string(cred.TOTPSealed) != "sealed" || cred.TOTPLastStep != 100 {
		t.Errorf("cred = %+v, %v", cred, err)
	}
	if sessionsOf(a) != 1 || sessionsOf(b) != 1 {
		t.Errorf("sessions a=%d b=%d", sessionsOf(a), sessionsOf(b))
	}
	if _, err := d.ChangePassword(ctx, b, "$argon2id$x", sb, now); !errors.Is(err, ErrNotFound) {
		t.Errorf("change without a password: %v", err)
	}

	// 確認コードの付け直し: 秘密の値と、確かめに使った枠を入れ、ほかのセッションを消す。
	fullSessionOf(t, d, a, "other2", now)
	n, err = d.ReplaceTOTP(ctx, TOTPReplace{AccountID: a, Sealed: []byte("sealed2"), KEKID: "kek2", Step: 7, Keep: keep, Now: now})
	if err != nil || n != 1 {
		t.Fatalf("replace = %d, %v", n, err)
	}
	if _, cred, _ = d.PasswordByAccount(ctx, a); string(cred.TOTPSealed) != "sealed2" || cred.TOTPKEKID != "kek2" || cred.TOTPLastStep != 7 {
		t.Errorf("after replace = %+v", cred)
	}
	if _, err := d.ReplaceTOTP(ctx, TOTPReplace{AccountID: b, Sealed: []byte("s"), KEKID: "k", Step: 1, Keep: sb, Now: now}); !errors.Is(err, ErrNotFound) {
		t.Errorf("replace without a password: %v", err)
	}

	// パスワード＋確認コードしかなければ消せない（何も消さない）。
	fullSessionOf(t, d, a, "other3", now)
	if _, err := d.RemovePassword(ctx, a, keep); !errors.Is(err, ErrLastMethod) {
		t.Errorf("remove the last method: %v", err)
	}
	if _, cred, _ = d.PasswordByAccount(ctx, a); cred == nil || sessionsOf(a) != 2 {
		t.Errorf("after a refused remove: cred=%v sessions=%d", cred, sessionsOf(a))
	}

	// パスキーを足してもセッションは消さない。足した後はパスワードを消せ、ほかのセッションは消える。
	if _, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: testPasskey(a, "p1"), Now: now}); err != nil {
		t.Fatal(err)
	}
	if sessionsOf(a) != 2 {
		t.Errorf("sessions after adding a passkey = %d", sessionsOf(a))
	}
	if n, err := d.RemovePassword(ctx, a, keep); err != nil || n != 1 {
		t.Fatalf("remove password = %d, %v", n, err)
	}
	if _, cred, _ = d.PasswordByAccount(ctx, a); cred != nil {
		t.Errorf("password left: %+v", cred)
	}
	if _, err := d.RemovePassword(ctx, a, keep); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove again: %v", err)
	}

	// 自分の画面からのパスワード＋確認コードの登録: セッションは消さない。二度目は ErrConflict、ないアカウントは ErrNotFound。
	fullSessionOf(t, d, a, "other4", now)
	add := PasswordSet{AccountID: a, Hash: "$argon2id$add", TOTPSealed: []byte("s3"), TOTPKEKID: "kek3", TOTPStep: 9, Now: now}
	if err := d.AddPassword(ctx, add); err != nil {
		t.Fatal(err)
	}
	if sessionsOf(a) != 2 {
		t.Errorf("sessions after adding a password = %d", sessionsOf(a))
	}
	if err := d.AddPassword(ctx, add); !errors.Is(err, ErrConflict) {
		t.Errorf("add twice: %v", err)
	}
	add.AccountID = 99999
	if err := d.AddPassword(ctx, add); !errors.Is(err, ErrNotFound) {
		t.Errorf("add to a missing account: %v", err)
	}

	// パスキーの名前の変更は自分のものだけ。
	o, err := d.PasskeyOwner(ctx, a)
	if err != nil || len(o.Passkeys) != 1 {
		t.Fatalf("owner = %+v, %v", o, err)
	}
	p1 := o.Passkeys[0]
	if err := d.RenamePasskey(ctx, a, p1.ID, "家の PC"); err != nil {
		t.Fatal(err)
	}
	if err := d.RenamePasskey(ctx, b, p1.ID, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("rename other's: %v", err)
	}
	if o, _ = d.PasskeyOwner(ctx, a); o.Passkeys[0].Name != "家の PC" {
		t.Errorf("name = %q", o.Passkeys[0].Name)
	}

	// パスキーの削除: ほかの人のは断る。パスワードがあれば最後のパスキーも消せ、消したもの（資格情報の ID つき）を返す。
	if _, _, err := d.RemovePasskey(ctx, b, p1.ID, sb); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove other's passkey: %v", err)
	}
	p, n, err := d.RemovePasskey(ctx, a, p1.ID, keep)
	if err != nil || n != 1 || p.ID != p1.ID || string(p.CredentialID) != string(p1.CredentialID) || p.Name != "家の PC" {
		t.Fatalf("remove passkey = %+v, %d, %v", p, n, err)
	}
	if _, _, err := d.RemovePasskey(ctx, a, p1.ID, keep); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove twice: %v", err)
	}

	// パスキーだけの利用者は、最後の 1 つを消せない（2 つあれば 1 つは消せる）。
	if _, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: testPasskey(b, "b1"), Now: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: testPasskey(b, "b2"), Now: now}); err != nil {
		t.Fatal(err)
	}
	ob, _ := d.PasskeyOwner(ctx, b)
	if _, _, err := d.RemovePasskey(ctx, b, ob.Passkeys[0].ID, sb); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.RemovePasskey(ctx, b, ob.Passkeys[1].ID, sb); !errors.Is(err, ErrLastMethod) {
		t.Errorf("remove the last passkey: %v", err)
	}
	if n := count(t, d, "SELECT count(*) FROM account_passkeys WHERE account_id = $1", b); n != 1 {
		t.Errorf("passkeys left = %d", n)
	}
}

// TestSelfSessions は、自分のセッションの一覧（完全なものだけ、新しい順）と打ち切りを確かめる。
func TestSelfSessions(t *testing.T) {
	d, _, a, b, _ := loginFixture(t)
	ctx := t.Context()
	// 招待のセッションは一覧に出さない（招待を出すとセッションは消えるので、先に作る）。
	issue(t, d, a, "inv", loginT0)
	if _, err := d.UseInvite(ctx, hashOf("inv"), enrollSession("enroll", loginT0)); err != nil {
		t.Fatal(err)
	}
	s1 := fullSessionOf(t, d, a, "s1", loginT0)
	s2 := fullSessionOf(t, d, a, "s2", loginT0.Add(time.Minute))
	s3 := fullSessionOf(t, d, a, "s3", loginT0.Add(2*time.Minute))
	sb := fullSessionOf(t, d, b, "sb", loginT0)
	if err := d.TouchLoginSession(ctx, s1, loginT0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	list, err := d.LoginSessions(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].ID != s1 || list[1].ID != s3 || list[2].ID != s2 || list[0].UserAgent != "ua-s1" || list[0].Remote != "203.0.113.1" {
		t.Fatalf("list = %+v", list)
	}
	// ほかの人のセッションは消せない。
	if err := d.RevokeLoginSession(ctx, a, sb); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoke other's: %v", err)
	}
	if err := d.RevokeLoginSession(ctx, a, s2); err != nil {
		t.Fatal(err)
	}
	if err := d.RevokeLoginSession(ctx, a, s2); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoke twice: %v", err)
	}
	// 今のもの以外を全部（招待のセッションも）。keep が 0 なら全部。
	if n, err := d.RevokeOtherSessions(ctx, a, s3); err != nil || n != 2 {
		t.Errorf("revoke others = %d, %v", n, err)
	}
	if list, _ = d.LoginSessions(ctx, a); len(list) != 1 || list[0].ID != s3 {
		t.Errorf("left = %+v", list)
	}
	if n, err := d.RevokeOtherSessions(ctx, a, 0); err != nil || n != 1 {
		t.Errorf("revoke all = %d, %v", n, err)
	}
	if n := count(t, d, "SELECT count(*) FROM login_sessions WHERE account_id = $1", b); n != 1 {
		t.Errorf("b's sessions = %d", n)
	}
}

// TestLoginStatusesAndLocks は、管理者の画面のログインの状態と、締め出しの一覧と解除を確かめる。
func TestLoginStatusesAndLocks(t *testing.T) {
	d, _, a, b, c := loginFixture(t)
	ctx := t.Context()
	now := loginT0.Add(time.Hour)

	// a: 招待中。b: パスワード＋パスキー 2 つ（1 つに複製の疑い）、最後のログイン、セッション 1、締め出し中。c: 何もなし。
	issue(t, d, a, "inv-a", loginT0)
	setPassword(t, d, b, loginT0)
	for _, id := range []string{"k1", "k2"} {
		if _, err := d.AddPasskey(ctx, PasskeyAdd{Passkey: testPasskey(b, id), Now: loginT0}); err != nil {
			t.Fatal(err)
		}
	}
	ob, _ := d.PasskeyOwner(ctx, b)
	if _, err := finishPasskey(t, d, b, ob.Passkeys[0].ID, "login-b", 1, loginT0.Add(time.Minute)); err != nil { // 保存 1、応答 1 で疑い
		t.Fatal(err)
	}
	rules := LockRules{Email: LockRule{Window: 10 * time.Minute, Max: 2, Duration: 5 * time.Minute}}
	for i := range 2 {
		at := now.Add(time.Duration(i) * time.Second)
		if _, err := d.RecordLoginAttempt(ctx, LoginAttempt{Time: at, Email: "b@example.com", Path: AttemptPassword, Result: AttemptFail}, rules); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.RecordLoginAttempt(ctx, LoginAttempt{Time: now, Remote: "198.51.100.7", Path: AttemptPassword, Result: AttemptFail},
		LockRules{Remote: LockRule{Window: 10 * time.Minute, Max: 1, Duration: 10 * time.Minute}}); err != nil {
		t.Fatal(err)
	}

	st, err := d.LoginStatuses(ctx, []int64{a, b, c}, now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	sa, sb, sc := st[a], st[b], st[c]
	if sa.InviteExpiresAt == nil || !sa.InviteExpiresAt.Equal(loginT0.Add(24*time.Hour)) || sa.HasPassword || sa.Passkeys != 0 || sa.LastLoginAt != nil {
		t.Errorf("a = %+v", sa)
	}
	if !sb.HasPassword || sb.Passkeys != 2 || sb.CloneSuspected != 1 || sb.LastLoginAt == nil || sb.LastLoginMethod != MethodPasskey ||
		sb.Sessions != 1 || sb.LockedUntil == nil || !sb.LockedUntil.Equal(now.Add(time.Second+5*time.Minute)) || sb.InviteExpiresAt != nil {
		t.Errorf("b = %+v", sb)
	}
	if sc.HasPassword || sc.Passkeys != 0 || sc.InviteExpiresAt != nil || sc.LockedUntil != nil || sc.Sessions != 0 {
		t.Errorf("c = %+v", sc)
	}
	if st, err := d.LoginStatuses(ctx, nil, now); err != nil || len(st) != 0 {
		t.Errorf("empty = %v, %v", st, err)
	}
	// 締め出しが明けた後は出さない。
	if st, _ := d.LoginStatuses(ctx, []int64{b}, now.Add(time.Hour)); st[b].LockedUntil != nil {
		t.Errorf("expired lock = %v", st[b].LockedUntil)
	}

	locks, err := d.ActiveLocks(ctx, "remote", now)
	if err != nil || len(locks) != 1 || locks[0].Subject != "198.51.100.7" || !locks[0].Until.Equal(now.Add(10*time.Minute)) {
		t.Errorf("remote locks = %+v, %v", locks, err)
	}
	if locks, _ := d.ActiveLocks(ctx, "email", now.Add(2*time.Second)); len(locks) != 1 || locks[0].Subject != "b@example.com" {
		t.Errorf("email locks = %+v", locks)
	}

	// 解除: 効いているものだけを解除し、解除した後は効かない。解除より前の失敗は数えない。
	at := now.Add(3 * time.Second)
	if n, err := d.ReleaseLock(ctx, "email", "b@example.com", "d@example.com", at); err != nil || n != 1 {
		t.Fatalf("release = %d, %v", n, err)
	}
	if n, _ := d.ReleaseLock(ctx, "email", "b@example.com", "d@example.com", at); n != 0 {
		t.Errorf("release twice = %d", n)
	}
	l, err := d.LoginLocks(ctx, "b@example.com", "", at)
	if err != nil || l.Email {
		t.Errorf("after release = %+v, %v", l, err)
	}
	if n := count(t, d, "SELECT count(*) FROM login_locks WHERE released_by = 'd@example.com'"); n != 1 {
		t.Errorf("released_by rows = %d", n)
	}
	locked, err := d.RecordLoginAttempt(ctx, LoginAttempt{Time: at.Add(time.Second), Email: "b@example.com", Path: AttemptReauth, Result: AttemptFail}, rules)
	if err != nil || locked.Email {
		t.Errorf("one failure after release locked = %+v, %v", locked, err)
	}
	// 再確認の失敗も締め出しに数える（2 回目で締め出す）。パスキーの失敗は数えない。
	if locked, _ := d.RecordLoginAttempt(ctx, LoginAttempt{Time: at.Add(2 * time.Second), Email: "b@example.com", Path: AttemptPasskey, Result: AttemptFail}, rules); locked.Email {
		t.Error("a passkey failure locked the user")
	}
	if locked, _ := d.RecordLoginAttempt(ctx, LoginAttempt{Time: at.Add(3 * time.Second), Email: "b@example.com", Path: AttemptReauth, Result: AttemptFail}, rules); !locked.Email {
		t.Error("the second reauth failure did not lock the user")
	}
}
