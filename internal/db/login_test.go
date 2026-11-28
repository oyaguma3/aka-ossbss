package db

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
)

// loginFixture は、移行した DB にテナント 1 つと利用者 3 人（A・B・C）を作り、その ID を返す。
func loginFixture(t *testing.T) (d *DB, tenant, a, b, c int64) {
	t.Helper()
	d = openTestDB(t)
	ctx := t.Context()
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := d.Pool.QueryRow(ctx, "INSERT INTO tenants (name) VALUES ('テナントA') RETURNING id").Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	var err error
	if a, err = d.CreateAccount(ctx, "a@example.com", authz.TenantUser, tenant, "test"); err != nil {
		t.Fatal(err)
	}
	if b, err = d.CreateAccount(ctx, "b@example.com", authz.TenantAdmin, tenant, "test"); err != nil {
		t.Fatal(err)
	}
	if c, err = d.CreateAccount(ctx, "c@example.com", authz.Operator, 0, "test"); err != nil {
		t.Fatal(err)
	}
	return d, tenant, a, b, c
}

func hashOf(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func count(t *testing.T, d *DB, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := d.Pool.QueryRow(t.Context(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestUserHandle は、移行 0008 が既にある行にも新しい行にも、別々の 32 バイトの user_handle を入れることを確かめる。
func TestUserHandle(t *testing.T) {
	d := openTestDB(t)
	ctx := t.Context()
	// 0007 までを適用した DB に行を作ってから、0008 を適用する。
	ms, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.version == 8 {
			if _, err := d.Pool.Exec(ctx, `INSERT INTO accounts (email, role) VALUES
				('old1@example.com', 'operator'), ('old2@example.com', 'system_admin')`); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := d.Pool.Exec(ctx, m.sql); err != nil {
			t.Fatalf("migration %d: %v", m.version, err)
		}
	}
	if _, err := d.Pool.Exec(ctx, "INSERT INTO accounts (email, role) VALUES ('new@example.com', 'operator')"); err != nil {
		t.Fatal(err)
	}
	rows, err := d.Pool.Query(ctx, "SELECT user_handle FROM accounts ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var handles [][]byte
	for rows.Next() {
		var h []byte
		if err := rows.Scan(&h); err != nil {
			t.Fatal(err)
		}
		handles = append(handles, h)
	}
	if len(handles) != 3 {
		t.Fatalf("accounts = %d", len(handles))
	}
	for i, h := range handles {
		if len(h) != 32 {
			t.Errorf("handle %d: %d bytes", i, len(h))
		}
		for j := range i {
			if bytes.Equal(h, handles[j]) {
				t.Errorf("handles %d and %d are the same", i, j)
			}
		}
	}
}

func TestLoginSessions(t *testing.T) {
	d, tenant, a, b, _ := loginFixture(t)
	ctx := t.Context()
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

	id, dropped, err := d.CreateLoginSession(ctx, LoginSessionCreate{TokenHash: hashOf("t1"), AccountID: a, Kind: SessionFull,
		Method: MethodPasskey, Now: t0, ExpiresAt: t0.Add(12 * time.Hour), Remote: "203.0.113.1", UserAgent: strings.Repeat("あ", 300)})
	if err != nil || id == 0 || dropped != 0 {
		t.Fatalf("create = %d, %d, %v", id, dropped, err)
	}
	s, acc, err := d.LoginSessionByToken(ctx, hashOf("t1"))
	if err != nil {
		t.Fatal(err)
	}
	if s.ID != id || s.AccountID != a || s.Kind != SessionFull || s.Method != MethodPasskey || !s.CreatedAt.Equal(t0) ||
		!s.VerifiedAt.Equal(t0) || !s.LastSeenAt.Equal(t0) || !s.ExpiresAt.Equal(t0.Add(12*time.Hour)) || s.Remote != "203.0.113.1" ||
		len([]rune(s.UserAgent)) != 255 {
		t.Errorf("session = %+v", s)
	}
	if acc.ID != a || acc.Email != "a@example.com" || acc.Role != authz.TenantUser || acc.TenantID != tenant || acc.TenantName != "テナントA" || acc.Disabled {
		t.Errorf("account = %+v", acc)
	}
	if _, _, err := d.LoginSessionByToken(ctx, hashOf("nope")); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown token: %v", err)
	}
	// 同じトークンは二度作れない。ないアカウントには作れない。
	if _, _, err := d.CreateLoginSession(ctx, LoginSessionCreate{TokenHash: hashOf("t1"), AccountID: b, Kind: SessionFull,
		Method: MethodPasskey, Now: t0, ExpiresAt: t0.Add(time.Hour)}); err == nil {
		t.Error("duplicate token hash was accepted")
	}
	if _, _, err := d.CreateLoginSession(ctx, LoginSessionCreate{TokenHash: hashOf("x"), AccountID: 99999, Kind: SessionFull,
		Method: MethodPasskey, Now: t0, ExpiresAt: t0.Add(time.Hour)}); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing account: %v", err)
	}

	// 最後の操作の時刻は進むだけで、戻らない。
	if err := d.TouchLoginSession(ctx, id, t0.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := d.TouchLoginSession(ctx, id, t0.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if s, _, _ = d.LoginSessionByToken(ctx, hashOf("t1")); !s.LastSeenAt.Equal(t0.Add(10 * time.Minute)) {
		t.Errorf("last seen = %v", s.LastSeenAt)
	}

	// 消すと引けない。もう一度消しても誤りにしない。
	if err := d.DeleteLoginSession(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteLoginSession(ctx, id); err != nil {
		t.Errorf("second delete: %v", err)
	}
	if _, _, err := d.LoginSessionByToken(ctx, hashOf("t1")); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted: %v", err)
	}
}

// TestLoginSessionLimit は、完全なセッションが 1 人 10 個までで、11 個目で最後の操作のいちばん古いものが消えることを確かめる。
func TestLoginSessionLimit(t *testing.T) {
	d, _, a, b, _ := loginFixture(t)
	ctx := t.Context()
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	mk := func(account int64, kind, token string, at time.Time) int64 {
		t.Helper()
		_, dropped, err := d.CreateLoginSession(ctx, LoginSessionCreate{TokenHash: hashOf(token), AccountID: account, Kind: kind,
			Method: MethodPasswordTOTP, Now: at, ExpiresAt: at.Add(12 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return dropped
	}
	names := []string{"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9"}
	for i, n := range names {
		if dropped := mk(a, SessionFull, n, t0.Add(time.Duration(i)*time.Minute)); dropped != 0 {
			t.Fatalf("session %d dropped %d", i, dropped)
		}
	}
	// いちばん古い s0 を使い直すと、次に消えるのは s1。
	s0, _, err := d.LoginSessionByToken(ctx, hashOf("s0"))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.TouchLoginSession(ctx, s0.ID, t0.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// ほかの人のセッションと、招待のセッションは数えない。
	mk(b, SessionFull, "other", t0)
	mk(a, SessionEnroll, "enroll1", t0)
	if dropped := mk(a, SessionFull, "s10", t0.Add(40*time.Minute)); dropped != 1 {
		t.Errorf("11th session dropped %d", dropped)
	}
	if _, _, err := d.LoginSessionByToken(ctx, hashOf("s1")); !errors.Is(err, ErrNotFound) {
		t.Errorf("s1 should be dropped: %v", err)
	}
	for _, n := range []string{"s0", "s2", "s10", "other", "enroll1"} {
		if _, _, err := d.LoginSessionByToken(ctx, hashOf(n)); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	if n := count(t, d, "SELECT count(*) FROM login_sessions WHERE account_id = $1 AND kind = 'full'", a); n != MaxLoginSessions {
		t.Errorf("full sessions = %d", n)
	}
	// 招待のセッションは 1 人 1 個（前のものを消す）。
	if dropped := mk(a, SessionEnroll, "enroll2", t0.Add(time.Hour)); dropped != 1 {
		t.Errorf("second enroll session dropped %d", dropped)
	}
	if _, _, err := d.LoginSessionByToken(ctx, hashOf("enroll1")); !errors.Is(err, ErrNotFound) {
		t.Errorf("enroll1 should be dropped: %v", err)
	}
}

// TestLoginSessionsDropped は、無効化・入口をまたぐ役割の変更・アカウントの削除でセッションと途中の状態が消え、
// それ以外の変更（有効化、同じ入口の中の役割の変更）では残ることを確かめる。
func TestLoginSessionsDropped(t *testing.T) {
	d, tenant, a, b, _ := loginFixture(t)
	ctx := t.Context()
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	give := func(account int64, token string) {
		t.Helper()
		if _, _, err := d.CreateLoginSession(ctx, LoginSessionCreate{TokenHash: hashOf(token), AccountID: account, Kind: SessionFull,
			Method: MethodPasskey, Now: t0, ExpiresAt: t0.Add(12 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if err := d.PutLoginFlow(ctx, hashOf("flow-"+token), LoginFlow{Kind: FlowReauth, AccountID: account, CreatedAt: t0, ExpiresAt: t0.Add(5 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	left := func(account int64) (int, int) {
		return count(t, d, "SELECT count(*) FROM login_sessions WHERE account_id = $1", account),
			count(t, d, "SELECT count(*) FROM login_flows WHERE account_id = $1", account)
	}
	userA := AccountState{Role: authz.TenantUser, TenantID: tenant}

	// 同じ入口の中の役割の変更（A → B）では残る。
	give(a, "a1")
	if err := d.UpdateAccount(ctx, a, userA, AccountState{Role: authz.TenantAdmin, TenantID: tenant}); err != nil {
		t.Fatal(err)
	}
	if s, f := left(a); s != 1 || f != 1 {
		t.Errorf("after A → B: sessions %d, flows %d", s, f)
	}
	// 画面を開いた後に変わっていれば、何も消さない。
	if err := d.UpdateAccount(ctx, a, userA, AccountState{Role: authz.Operator}); !errors.Is(err, ErrNotFound) {
		t.Errorf("stale update: %v", err)
	}
	if s, _ := left(a); s != 1 {
		t.Errorf("after a stale update: sessions %d", s)
	}
	// 入口をまたぐ変更（B → C）で消える。
	if err := d.UpdateAccount(ctx, a, AccountState{Role: authz.TenantAdmin, TenantID: tenant}, AccountState{Role: authz.Operator}); err != nil {
		t.Fatal(err)
	}
	if s, f := left(a); s != 0 || f != 0 {
		t.Errorf("after B → C: sessions %d, flows %d", s, f)
	}

	// 無効にすると消え、有効に戻しても生き返らない。ほかの人のものは残る。
	adminB := AccountState{Role: authz.TenantAdmin, TenantID: tenant}
	give(b, "b1")
	give(a, "a2")
	if err := d.SetAccountDisabled(ctx, b, adminB, true); err != nil {
		t.Fatal(err)
	}
	if s, f := left(b); s != 0 || f != 0 {
		t.Errorf("after disable: sessions %d, flows %d", s, f)
	}
	if err := d.SetAccountDisabled(ctx, b, adminB, false); err != nil {
		t.Fatal(err)
	}
	if s, _ := left(b); s != 0 {
		t.Errorf("after enable: sessions %d", s)
	}
	if s, f := left(a); s != 1 || f != 1 {
		t.Errorf("another account: sessions %d, flows %d", s, f)
	}
	// 有効にするだけでは消えない。
	give(b, "b2")
	if err := d.SetAccountDisabled(ctx, b, adminB, false); err != nil {
		t.Fatal(err)
	}
	if s, _ := left(b); s != 1 {
		t.Errorf("after enabling an enabled account: sessions %d", s)
	}
	// アカウントを削除すると一緒に消える。
	if err := d.DeleteAccount(ctx, b, adminB); err != nil {
		t.Fatal(err)
	}
	if n := count(t, d, "SELECT count(*) FROM login_sessions") + count(t, d, "SELECT count(*) FROM login_flows"); n != 2 {
		t.Errorf("rows left after deleting the account = %d (want the other account's 2)", n)
	}
}

func TestLoginFlows(t *testing.T) {
	d, _, a, _, _ := loginFixture(t)
	ctx := t.Context()
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	put := func(token, kind string, account int64, data string) {
		t.Helper()
		if err := d.PutLoginFlow(ctx, hashOf(token), LoginFlow{Kind: kind, AccountID: account, Data: []byte(data), CreatedAt: t0, ExpiresAt: t0.Add(5 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	// 取り出せるのは 1 回だけ。
	put("f1", FlowTOTP, a, `{"next":"/subscribers"}`)
	f, err := d.TakeLoginFlow(ctx, hashOf("f1"), FlowTOTP, t0.Add(time.Minute))
	if err != nil || f.Kind != FlowTOTP || f.AccountID != a || !strings.Contains(string(f.Data), `"/subscribers"`) || !f.ExpiresAt.Equal(t0.Add(5*time.Minute)) {
		t.Errorf("take = %+v, %v", f, err)
	}
	if _, err := d.TakeLoginFlow(ctx, hashOf("f1"), FlowTOTP, t0.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Errorf("second take: %v", err)
	}
	// 利用者の決まっていない状態（利用者名なしのパスキーのログイン）と、中身のない状態。
	put("f2", FlowPasskeyLogin, 0, "")
	if f, err := d.TakeLoginFlow(ctx, hashOf("f2"), FlowPasskeyLogin, t0); err != nil || f.AccountID != 0 || string(f.Data) != "{}" {
		t.Errorf("take without an account = %+v, %v", f, err)
	}
	// 種類が違う・期限が切れているときは返さず、行も消す。
	put("f3", FlowPasskeyRegister, a, "")
	if _, err := d.TakeLoginFlow(ctx, hashOf("f3"), FlowPasskeyLogin, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("wrong kind: %v", err)
	}
	put("f4", FlowReauth, a, "")
	if _, err := d.TakeLoginFlow(ctx, hashOf("f4"), FlowReauth, t0.Add(5*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Errorf("expired: %v", err)
	}
	if n := count(t, d, "SELECT count(*) FROM login_flows"); n != 0 {
		t.Errorf("flows left = %d", n)
	}
}

func TestSweepLogin(t *testing.T) {
	d, _, a, b, _ := loginFixture(t)
	ctx := t.Context()
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	mk := func(account int64, token string, at time.Time) {
		t.Helper()
		if _, _, err := d.CreateLoginSession(ctx, LoginSessionCreate{TokenHash: hashOf(token), AccountID: account, Kind: SessionFull,
			Method: MethodPasskey, Now: at, ExpiresAt: at.Add(12 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	mk(a, "old", t0.Add(-13*time.Hour))     // 絶対の期限が切れている
	mk(a, "idle", t0.Add(-2*time.Hour))     // 無操作の期限が切れている
	mk(b, "alive", t0.Add(-30*time.Minute)) // どちらも切れていない
	for token, exp := range map[string]time.Time{"gone": t0.Add(-time.Second), "kept": t0.Add(time.Minute)} {
		if err := d.PutLoginFlow(ctx, hashOf(token), LoginFlow{Kind: FlowTOTP, AccountID: a, CreatedAt: t0.Add(-time.Minute), ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
	}
	sessions, flows, err := d.SweepLogin(ctx, t0, t0.Add(-time.Hour))
	if err != nil || sessions != 2 || flows != 1 {
		t.Errorf("sweep = %d, %d, %v", sessions, flows, err)
	}
	if _, _, err := d.LoginSessionByToken(ctx, hashOf("alive")); err != nil {
		t.Errorf("alive: %v", err)
	}
	if _, err := d.TakeLoginFlow(ctx, hashOf("kept"), FlowTOTP, t0); err != nil {
		t.Errorf("kept: %v", err)
	}
	if sessions, flows, err = d.SweepLogin(ctx, t0, t0.Add(-time.Hour)); err != nil || sessions != 0 || flows != 0 {
		t.Errorf("second sweep = %d, %d, %v", sessions, flows, err)
	}
}
