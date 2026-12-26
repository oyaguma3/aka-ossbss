package web

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/login"
	"github.com/oyaguma3/aka-ossbss/internal/login/passkeytest"
)

// 自分の画面と再確認（設計概要 §5.6・§5.7。手順 ④）と、管理者の画面のログインの状態の試験。

const newPassword = "umi-yama-kawa 2026"

// sessionOf はクッキーの値のセッションを返す（なければ ok が false）。
func (e *loginEnv) sessionOf(cookie string) (db.LoginSession, bool) {
	e.t.Helper()
	h, ok := hashToken(cookie)
	if !ok {
		return db.LoginSession{}, false
	}
	s, _, err := e.db.LoginSessionByToken(context.Background(), h)
	return s, err == nil
}

// stale は、直近の本人確認が 11 分前のセッションを作る（再確認が要る）。
func (e *loginEnv) stale(email string) string {
	return e.session(email, func(s *db.LoginSession) { s.Method, s.VerifiedAt = db.MethodPasswordTOTP, e.now.Add(-11*time.Minute) })
}

// fresh は、直近の本人確認が今のセッションを作る。
func (e *loginEnv) fresh(email string) string {
	return e.session(email, func(s *db.LoginSession) { s.Method = db.MethodPasswordTOTP })
}

// withPasskey は、招待のセッションから認証器 a でパスキーを登録する（パスキーだけの利用者を作る）。
func (e *loginEnv) withPasskey(email string, a *passkeytest.Authenticator, name string) db.Passkey {
	e.t.Helper()
	if _, finish := e.enrollPasskey(e.enrollSession(email), a, name); finish == nil || finish.Code != http.StatusOK {
		e.t.Fatalf("enroll passkey: %+v", finish)
	}
	pks := e.passkeysOf(email)
	return pks[len(pks)-1]
}

// me は自分の画面のフォームを送る（クッキーは sess と、あれば flow）。
func (e *loginEnv) me(method, path, sess, flow string, form url.Values) *httptest.ResponseRecorder {
	e.t.Helper()
	c := map[string]string{sessionCookieName: sess}
	if flow != "" {
		c[flowCookieName] = flow
	}
	return e.send(method, path, c, form, nil)
}

func location(w *httptest.ResponseRecorder) string { return w.Header().Get("Location") }

func (e *loginEnv) passwordOf(email string) *db.PasswordCred {
	e.db.mu.Lock()
	defer e.db.mu.Unlock()
	c := e.db.login.passwords[e.db.accounts[email].ID]
	if c == nil {
		return nil
	}
	cp := *c
	return &cp
}

func (e *loginEnv) reauthAttempts(path, result string) int {
	e.db.mu.Lock()
	defer e.db.mu.Unlock()
	n := 0
	for _, a := range e.db.login.attempts {
		if a.Path == path && a.Result == result {
			n++
		}
	}
	return n
}

// TestMePage は、自分の画面の中身と、入れる人（顧客の入口の完全なセッションだけ）を確かめる（LI4-1・LI4-8・LI4-11）。
func TestMePage(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	e.give("a@example.com", goodPassword)
	cur := e.fresh("a@example.com")
	e.now = e.now.Add(time.Minute)
	other := e.session("a@example.com", func(s *db.LoginSession) { s.Remote, s.UserAgent = "192.0.2.44", "Firefox/150" })
	so, _ := e.sessionOf(other)

	w := e.me("GET", "/me", cur, "", nil)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "自分のログインの設定") || !strings.Contains(body, `href="/me/password"`) ||
		!strings.Contains(body, `href="/me/totp"`) || !strings.Contains(body, `data-passkey-enroll="/me/passkey"`) ||
		!strings.Contains(body, "action=\"/me/sessions/"+strconv.FormatInt(so.ID, 10)+"/revoke\"") || !strings.Contains(body, "この端末") ||
		!strings.Contains(body, "192.0.2.44") || !strings.Contains(body, "Firefox/150") || !strings.Contains(body, `action="/me/sessions/revoke-others"`) {
		t.Fatalf("me page: %d %s", w.Code, body)
	}
	// パスキーがないので、パスワード＋確認コードは消せない。
	if strings.Contains(body, `action="/me/password/remove"`) || !strings.Contains(body, "削除はできません") {
		t.Error("the last method can be removed on the page")
	}
	// ヘッダーのメールアドレスは自分の画面へのリンク（顧客の入口だけ）。
	if !strings.Contains(body, `<a href="/me" class="hidden sm:inline link link-hover"`) {
		t.Error("the header has no link to /me")
	}
	if w := do(e.ops, "GET", "/", map[string]string{"X-Test-Email": "d@example.com"}); strings.Contains(w.Body.String(), `href="/me"`) {
		t.Error("the ops entrance links to /me")
	}
	if w := do(e.ops, "GET", "/me", map[string]string{"X-Test-Email": "d@example.com"}); w.Code != http.StatusNotFound {
		t.Errorf("ops /me: %d", w.Code)
	}
	// セッションがなければログインの画面へ。招待のセッションでは開けない。
	if w := e.req("GET", "/me", "", nil, nil); w.Code != http.StatusSeeOther || !strings.HasPrefix(location(w), "/login") {
		t.Errorf("no session: %d %s", w.Code, location(w))
	}
	if w := e.me("GET", "/me", e.enrollSession("b@example.com"), "", nil); w.Code == http.StatusOK {
		t.Errorf("enroll session: %d", w.Code)
	}
	// 終わった操作の文。知らない値は出さない。
	if w := e.me("GET", "/me?done=sessions", cur, "", nil); !strings.Contains(w.Body.String(), meDone["sessions"]) {
		t.Error("done message")
	}
	if w := e.me("GET", "/me?removed=***", cur, "", nil); strings.Contains(w.Body.String(), "data-passkey-signal") {
		t.Error("signal for a bad id")
	}
}

// TestReauthRequired は、資格情報を変える操作が、直近の本人確認から 10 分を過ぎていれば再確認の画面へ送ることを確かめる（LG12）。
func TestReauthRequired(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	secret := e.give("a@example.com", goodPassword)
	before := e.passwordOf("a@example.com").Hash
	cur := e.stale("a@example.com")
	pw := url.Values{"password": {newPassword}, "confirm": {newPassword}}

	for _, c := range []struct {
		method, path, next string
		form               url.Values
	}{
		{"GET", "/me/password", "/me/password", nil},
		{"POST", "/me/password", "/me/password", pw},
		{"GET", "/me/totp", "/me/totp", nil},
		{"POST", "/me/totp", "/me", url.Values{"code": {"123456"}}},
		{"POST", "/me/password/remove", "/me", url.Values{}},
		{"POST", "/me/passkeys/1/remove", "/me", url.Values{}},
		{"GET", "/me/password/add", "/me/password/add", nil},
	} {
		w := e.me(c.method, c.path, cur, "", c.form)
		if w.Code != http.StatusSeeOther || location(w) != reauthURL(c.next) {
			t.Errorf("%s %s: %d %s", c.method, c.path, w.Code, location(w))
		}
	}
	if e.passwordOf("a@example.com").Hash != before {
		t.Fatal("the password changed without a reauthentication")
	}
	// パスキーの追加の口は JSON で再確認の画面を返す。
	if r := replyOf(t, e.postJSON("/me/passkey/begin", map[string]string{sessionCookieName: cur}, []byte("{}"))); r.Redirect != reauthURL("/me") {
		t.Errorf("passkey begin: %+v", r)
	}

	// 再確認の画面: 持っている方式だけ（パスキーはない）、戻る先を持つ。
	w := e.me("GET", "/me/reauth?next=%2Fme%2Fpassword", cur, "", nil)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, `name="next" value="/me/password"`) || !strings.Contains(body, `action="/me/reauth"`) ||
		strings.Contains(body, "data-passkey-login") {
		t.Fatalf("reauth page: %d %s", w.Code, body)
	}
	// 通れば、今のセッションの直近の本人確認が今になり、元の画面へ戻る。
	w = e.me("POST", "/me/reauth", cur, "", url.Values{"password": {goodPassword}, "code": {e.code(secret, 0)}, "next": {"/me/password"}})
	if w.Code != http.StatusSeeOther || location(w) != "/me/password" {
		t.Fatalf("reauth: %d %s %s", w.Code, location(w), w.Body.String())
	}
	// 再認証でトークンが替わる（前のクッキーは使えない。OWASP ASVS 7.2.4）。
	old := cur
	cur = setCookies(w)[sessionCookieName]
	if cur == "" || cur == old {
		t.Fatalf("the session token was not rotated")
	}
	if _, ok := e.sessionOf(old); ok {
		t.Error("the old token still works")
	}
	if s, _ := e.sessionOf(cur); !s.VerifiedAt.Equal(e.now) {
		t.Errorf("verified at = %v", s.VerifiedAt)
	}
	if e.reauthAttempts(db.AttemptReauth, db.AttemptOK) != 1 {
		t.Error("the reauthentication is not in the attempts")
	}
	if w := e.me("GET", "/me/password", cur, "", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `action="/me/password"`) {
		t.Errorf("password form after reauth: %d", w.Code)
	}
	// 10 分の内は続けて操作でき、ちょうど 10 分で再確認に戻る。
	e.now = e.now.Add(reauthWindow - time.Second)
	if w := e.me("GET", "/me/totp", cur, "", nil); w.Code != http.StatusOK {
		t.Errorf("within the window: %d", w.Code)
	}
	e.now = e.now.Add(time.Second)
	if w := e.me("GET", "/me/totp", cur, "", nil); w.Code != http.StatusSeeOther {
		t.Errorf("at the end of the window: %d", w.Code)
	}
	// 戻る先は同じ origin のパスだけ。
	e.now = e.now.Add(time.Minute)
	w = e.me("POST", "/me/reauth", cur, "", url.Values{"password": {goodPassword}, "code": {e.code(secret, 0)}, "next": {"https://evil.example.com/"}})
	if w.Code != http.StatusSeeOther || location(w) != "/me" {
		t.Errorf("unsafe next: %d %s", w.Code, location(w))
	}
}

// TestReauthPasswordFailures は、パスワードの道の再確認の失敗が締め出しに数えられ、確認コードの使い回しを断ることを確かめる（LI4-2）。
func TestReauthPasswordFailures(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	secret := e.give("a@example.com", goodPassword)
	cur := e.stale("a@example.com")
	reauth := func(password, code string) *httptest.ResponseRecorder {
		w := e.me("POST", "/me/reauth", cur, "", url.Values{"password": {password}, "code": {code}, "next": {"/me"}})
		if c := setCookies(w)[sessionCookieName]; c != "" {
			cur = c
		}
		return w
	}

	// 確認コードの使い回しは断る（1 回目で使用済みになる）。
	code := e.code(secret, 0)
	if w := reauth(goodPassword, code); w.Code != http.StatusSeeOther {
		t.Fatalf("first: %d", w.Code)
	}
	if w := reauth(goodPassword, code); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), msgReauthFailed) {
		t.Errorf("replayed code: %d", w.Code)
	}
	// パスワードか確認コードの誤り。合わせて 5 回で締め出し、その後は正しくても通らない。
	if w := reauth("wrong password 123", e.code(secret, 1)); w.Code != http.StatusUnauthorized {
		t.Errorf("wrong password: %d", w.Code)
	}
	for range 3 {
		if w := reauth(goodPassword, "000000"); w.Code != http.StatusUnauthorized {
			t.Errorf("wrong code: %d", w.Code)
		}
	}
	if n := e.reauthAttempts(db.AttemptReauth, db.AttemptFail); n != 5 {
		t.Errorf("failures = %d", n)
	}
	if !e.db.locked("email", "a@example.com", e.now) {
		t.Fatal("not locked after 5 failures")
	}
	if w := reauth(goodPassword, e.code(secret, 1)); w.Code != http.StatusUnauthorized || e.reauthAttempts(db.AttemptReauth, db.AttemptLocked) != 1 {
		t.Errorf("locked: %d", w.Code)
	}
	// 締め出しは時間で明ける。
	e.now = e.now.Add(6 * time.Minute)
	if w := reauth(goodPassword, e.code(secret, 0)); w.Code != http.StatusSeeOther {
		t.Errorf("after the lock: %d", w.Code)
	}
}

// TestReauthPasskey は、パスキーでの再確認がその人のパスキーだけを許し、失敗を締め出しに数えないことを確かめる（LI4-2）。
func TestReauthPasskey(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	auth := passkeytest.New(loginOrigin)
	other := passkeytest.New(loginOrigin)
	pk := e.withPasskey("a@example.com", auth, "家の PC")
	e.withPasskey("b@example.com", other, "")
	cur := e.stale("a@example.com")

	// 画面にはパスキーだけ（パスワードを持っていない）。
	w := e.me("GET", "/me/reauth?next=/me", cur, "", nil)
	if body := w.Body.String(); !strings.Contains(body, `data-passkey-login="/me/reauth/passkey"`) || strings.Contains(body, `action="/me/reauth"`) {
		t.Fatalf("reauth page: %s", body)
	}
	begin := func() *httptest.ResponseRecorder {
		w := e.postJSON("/me/reauth/passkey/begin", map[string]string{sessionCookieName: cur}, []byte(`{"next":"/me/password/add"}`))
		if w.Code != http.StatusOK {
			t.Fatalf("begin: %d %s", w.Code, w.Body.String())
		}
		return w
	}
	finish := func(b *httptest.ResponseRecorder, body []byte) *httptest.ResponseRecorder {
		w := e.postJSON("/me/reauth/passkey/finish", map[string]string{sessionCookieName: cur, flowCookieName: setCookies(b)[flowCookieName]}, body)
		if c := setCookies(w)[sessionCookieName]; c != "" {
			cur = c
		}
		return w
	}

	// options には、その人のパスキーだけが入る。
	b := begin()
	if !strings.Contains(b.Body.String(), `"allowCredentials"`) || !strings.Contains(b.Body.String(), base64.RawURLEncoding.EncodeToString(pk.CredentialID)) ||
		!strings.Contains(b.Body.String(), `"userVerification":"required"`) {
		t.Fatalf("options: %s", b.Body.String())
	}
	// ほかの人のパスキーの応答は断る（何度でも締め出しには数えない）。
	for range 6 {
		b := begin()
		body, err := other.Get(b.Body.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if w := finish(b, body); w.Code != http.StatusUnauthorized || replyOf(t, w).Error == "" {
			t.Fatalf("other's passkey: %d", w.Code)
		}
	}
	if e.db.locked("email", "a@example.com", e.now) || e.reauthAttempts(db.AttemptPasskey, db.AttemptFail) != 6 {
		t.Error("passkey failures were counted for the lock or not recorded")
	}
	if s, _ := e.sessionOf(cur); !s.VerifiedAt.Before(e.now.Add(-10 * time.Minute)) {
		t.Errorf("verified after failures: %v", s.VerifiedAt)
	}
	// ほかの人の儀式は使えない。
	ob := e.postJSON("/me/reauth/passkey/begin", map[string]string{sessionCookieName: e.fresh("b@example.com")}, nil)
	obody, _ := other.Get(ob.Body.Bytes())
	if w := finish(ob, obody); w.Code != http.StatusUnauthorized {
		t.Errorf("other's ceremony: %d", w.Code)
	}

	// 自分のパスキーで通る。セッションの直近の本人確認と、パスキーの署名カウンターが新しくなる。
	b = begin()
	body, err := auth.Get(b.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	old := cur
	w = finish(b, body)
	if r := replyOf(t, w); w.Code != http.StatusOK || r.Redirect != "/me/password/add" {
		t.Fatalf("reauth: %d %+v", w.Code, r)
	}
	if _, ok := e.sessionOf(old); ok || cur == old {
		t.Error("the session token was not rotated")
	}
	if s, _ := e.sessionOf(cur); !s.VerifiedAt.Equal(e.now) {
		t.Errorf("verified at = %v", s.VerifiedAt)
	}
	if p := e.passkeysOf("a@example.com")[0]; p.SignCount != 2 || p.LastUsedAt == nil {
		t.Errorf("passkey = %+v", p)
	}
	// 同じ応答の 2 回目は通らない。
	if w := finish(b, body); w.Code != http.StatusUnauthorized {
		t.Errorf("replay: %d", w.Code)
	}
	// 署名カウンターが進まなければ複製の疑いを記録する（再確認は通す）。
	e.db.mu.Lock()
	e.db.login.passkeys[e.db.accounts["a@example.com"].ID][0].SignCount = 100
	e.db.mu.Unlock()
	b = begin()
	body, _ = auth.Get(b.Body.Bytes())
	if w := finish(b, body); w.Code != http.StatusOK || !e.db.hasAudit(auditPasskeyClone) || !strings.Contains(e.logs.String(), "PASSKEY_CLONE_SUSPECTED") {
		t.Errorf("clone: %d", w.Code)
	}
	// セッションがなければ、ほかの口と同じくログインの案内（401）。
	if w := e.postJSON("/me/reauth/passkey/begin", nil, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d", w.Code)
	}
}

// TestMePasswordChange は、パスワードの変更（方針の検査、ほかのセッションを消す、監査ログ）を確かめる（LI4-3・LI4-4）。
func TestMePasswordChange(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	e.give("a@example.com", goodPassword)
	cur := e.fresh("a@example.com")
	other := e.fresh("a@example.com")
	bs := e.fresh("b@example.com")

	for _, f := range []url.Values{
		{"current": {goodPassword}, "password": {"short"}, "confirm": {"short"}},
		{"current": {goodPassword}, "password": {newPassword}, "confirm": {newPassword + "x"}},
		{"current": {goodPassword}, "password": {"a@example.com 2026 x"}, "confirm": {"a@example.com 2026 x"}},
		// 文脈の語（このサービスの語、画面の題、認証アプリの表示名、テナントの名前）を含むもの。
		{"current": {goodPassword}, "password": {"my ossbss password 1"}, "confirm": {"my ossbss password 1"}},
		{"current": {goodPassword}, "password": {"検証ポータルの合言葉 12"}, "confirm": {"検証ポータルの合言葉 12"}},
		{"current": {goodPassword}, "password": {"試験の入口の合言葉 123"}, "confirm": {"試験の入口の合言葉 123"}},
		{"current": {goodPassword}, "password": {"テナントA の鍵です 12"}, "confirm": {"テナントA の鍵です 12"}},
	} {
		if w := e.me("POST", "/me/password", cur, "", f); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "入力を確かめてください") {
			t.Errorf("%v: %d", f, w.Code)
		}
	}
	// 今のパスワードは、再確認の後でもいつも求める（OWASP ASVS 6.2.3）。誤りは再確認の失敗として締め出しに数える。
	for _, cur0 := range []string{"", "wrong password 123"} {
		w := e.me("POST", "/me/password", cur, "", url.Values{"current": {cur0}, "password": {newPassword}, "confirm": {newPassword}})
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), msgCurrentPassword) {
			t.Errorf("current %q: %d", cur0, w.Code)
		}
	}
	if n := e.reauthAttempts(db.AttemptReauth, db.AttemptFail); n != 2 {
		t.Errorf("failures = %d", n)
	}
	if ok, _, _ := e.hasher.Verify(t.Context(), goodPassword, e.passwordOf("a@example.com").Hash); !ok {
		t.Fatal("the password changed with a wrong current password")
	}
	w := e.me("POST", "/me/password", cur, "", url.Values{"current": {goodPassword}, "password": {newPassword}, "confirm": {newPassword}})
	if w.Code != http.StatusSeeOther || location(w) != "/me?done=password" {
		t.Fatalf("change: %d %s", w.Code, w.Body.String())
	}
	c := e.passwordOf("a@example.com")
	if ok, _, _ := e.hasher.Verify(t.Context(), newPassword, c.Hash); !ok {
		t.Error("the new password does not verify")
	}
	if _, ok := e.sessionOf(other); ok {
		t.Error("the other session is left")
	}
	if _, ok := e.sessionOf(cur); !ok {
		t.Error("the current session was dropped")
	}
	if _, ok := e.sessionOf(bs); !ok {
		t.Error("another user's session was dropped")
	}
	if au := e.db.lastAudit(); au.Action != auditPasswordChange || au.ActorEmail != "a@example.com" || au.TenantID != 10 || au.Detail["dropped_sessions"] != float64(1) && au.Detail["dropped_sessions"] != int64(1) {
		t.Errorf("audit = %+v", au)
	}
	if w := e.me("GET", "/me?done=password", cur, "", nil); !strings.Contains(w.Body.String(), meDone["password"]) {
		t.Error("done message")
	}
	// パスワードを持っていなければ、変更の画面ではなく自分の画面へ。
	if w := e.me("GET", "/me/password", e.fresh("b@example.com"), "", nil); w.Code != http.StatusSeeOther || location(w) != "/me" {
		t.Errorf("no password: %d %s", w.Code, location(w))
	}
}

// TestMePasswordChangeLocked は、締め出しの間は、変更のフォームの今のパスワードが正しくても通さないことを確かめる。
func TestMePasswordChangeLocked(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	e.give("a@example.com", goodPassword)
	cur := e.fresh("a@example.com")
	form := func(current string) url.Values {
		return url.Values{"current": {current}, "password": {newPassword}, "confirm": {newPassword}}
	}
	for range 5 {
		e.me("POST", "/me/password", cur, "", form("wrong password 123"))
	}
	if !e.db.locked("email", "a@example.com", e.now) {
		t.Fatal("not locked")
	}
	if w := e.me("POST", "/me/password", cur, "", form(goodPassword)); w.Code != http.StatusUnprocessableEntity || e.reauthAttempts(db.AttemptReauth, db.AttemptLocked) != 1 {
		t.Errorf("locked: %d", w.Code)
	}
	if ok, _, _ := e.hasher.Verify(t.Context(), goodPassword, e.passwordOf("a@example.com").Hash); !ok {
		t.Error("the password changed during the lock")
	}
}

// TestMeTOTPReplace は、確認コードの付け直し（新しい QR、符号を 1 つ確かめる、その符号は使用済み、ほかのセッションを消す）を確かめる（LI4-5）。
func TestMeTOTPReplace(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	old := e.give("a@example.com", goodPassword)
	cur := e.fresh("a@example.com")
	other := e.fresh("a@example.com")

	w := e.me("GET", "/me/totp", cur, "", nil)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, `action="/me/totp"`) || !strings.Contains(body, "確認コードの付け直し") {
		t.Fatalf("totp page: %d %s", w.Code, body)
	}
	secret := secretFrom(t, body)
	flow := setCookies(w)[flowCookieName]
	// 違う符号（前の認証アプリのものも）は断り、同じ QR のままやり直せる。
	w = e.me("POST", "/me/totp", cur, flow, url.Values{"code": {e.code(old, 0)}})
	if w.Code != http.StatusUnprocessableEntity || string(secretFrom(t, w.Body.String())) != string(secret) {
		t.Fatalf("old code: %d", w.Code)
	}
	if string(e.passwordOf("a@example.com").TOTPSealed) == "" {
		t.Fatal("no credential")
	}
	flow = setCookies(w)[flowCookieName]
	// ほかの人のセッションでは、この途中の状態を使えない。
	if w := e.me("POST", "/me/totp", e.fresh("b@example.com"), flow, url.Values{"code": {e.code(secret, 0)}}); w.Code != http.StatusConflict {
		t.Errorf("other's flow: %d", w.Code)
	}
	w = e.me("GET", "/me/totp", cur, "", nil)
	secret, flow = secretFrom(t, w.Body.String()), setCookies(w)[flowCookieName]
	w = e.me("POST", "/me/totp", cur, flow, url.Values{"code": {e.code(secret, 0)}})
	if w.Code != http.StatusSeeOther || location(w) != "/me?done=totp" {
		t.Fatalf("replace: %d %s", w.Code, w.Body.String())
	}
	c := e.passwordOf("a@example.com")
	got, err := e.kek.Open(c.TOTPSealed, totpAAD(e.db.accounts["a@example.com"].ID))
	if err != nil || string(got) != string(secret) || c.TOTPLastStep != login.TOTPStep(e.now) {
		t.Errorf("stored = %v %d", err, c.TOTPLastStep)
	}
	if _, ok := e.sessionOf(other); ok {
		t.Error("the other session is left")
	}
	if au := e.db.lastAudit(); au.Action != auditTOTPReplace {
		t.Errorf("audit = %+v", au)
	}
	// 途中の状態は 1 回限り。
	if w := e.me("POST", "/me/totp", cur, flow, url.Values{"code": {e.code(secret, 1)}}); w.Code != http.StatusConflict {
		t.Errorf("flow twice: %d", w.Code)
	}
	// 確かめに使った符号は使用済みで、前の秘密の値の符号は通らない。
	if w := e.me("POST", "/me/reauth", cur, "", url.Values{"password": {goodPassword}, "code": {e.code(secret, 0)}}); w.Code != http.StatusUnauthorized {
		t.Errorf("the used code: %d", w.Code)
	}
	if w := e.me("POST", "/me/reauth", cur, "", url.Values{"password": {goodPassword}, "code": {e.code(old, 1)}}); w.Code != http.StatusUnauthorized {
		t.Errorf("the old secret: %d", w.Code)
	}
	if w := e.me("POST", "/me/reauth", cur, "", url.Values{"password": {goodPassword}, "code": {e.code(secret, 1)}}); w.Code != http.StatusSeeOther {
		t.Errorf("the next code: %d", w.Code)
	}
}

// TestMeMethods は、パスキーだけの利用者のパスワード＋確認コードの追加、パスキーの名前の変更と削除、最後の方式の守りを確かめる
// （LI4-3・LI4-6・LG13）。
func TestMeMethods(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	auth := passkeytest.New(loginOrigin)
	pk := e.withPasskey("a@example.com", auth, "家の PC")
	cur := e.fresh("a@example.com")
	other := e.fresh("a@example.com")
	pkPath := "/me/passkeys/" + strconv.FormatInt(pk.ID, 10)

	w := e.me("GET", "/me", cur, "", nil)
	body := w.Body.String()
	if !strings.Contains(body, `href="/me/password/add"`) || strings.Contains(body, `href="/me/password"`) || strings.Contains(body, `action="`+pkPath+`/remove"`) ||
		!strings.Contains(body, "最後のパスキーは削除できません") || !strings.Contains(body, `value="家の PC"`) {
		t.Fatalf("me page: %s", body)
	}
	// 最後の方式は消せない。持っていないパスワードの削除は何もしない。
	if w := e.me("POST", pkPath+"/remove", cur, "", url.Values{}); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "最後のログインの方式は削除できません") {
		t.Errorf("remove the last passkey: %d", w.Code)
	}
	if len(e.passkeysOf("a@example.com")) != 1 {
		t.Fatal("the last passkey was removed")
	}
	if w := e.me("POST", "/me/password/remove", cur, "", url.Values{}); w.Code != http.StatusSeeOther || location(w) != "/me" {
		t.Errorf("remove a missing password: %d %s", w.Code, location(w))
	}

	// 名前の変更は再確認なしでできる。空と長すぎる名前、ほかの人のパスキーは断る。
	if w := e.me("POST", pkPath+"/rename", e.stale("a@example.com"), "", url.Values{"name": {" 仕事の PC "}}); w.Code != http.StatusSeeOther || location(w) != "/me?done=passkey-rename" {
		t.Errorf("rename: %d %s", w.Code, location(w))
	}
	if p := e.passkeysOf("a@example.com")[0]; p.Name != "仕事の PC" || e.db.lastAudit().Action != auditPasskeyRename {
		t.Errorf("renamed = %q", p.Name)
	}
	for _, name := range []string{"", strings.Repeat("あ", 41)} {
		if w := e.me("POST", pkPath+"/rename", cur, "", url.Values{"name": {name}}); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("name %q: %d", name, w.Code)
		}
	}
	if w := e.me("POST", pkPath+"/rename", e.fresh("b@example.com"), "", url.Values{"name": {"x"}}); w.Code != http.StatusNotFound {
		t.Errorf("rename other's: %d", w.Code)
	}

	// パスワード＋確認コードを足す: パスワードを決め → 確認コードを確かめて保存。セッションは消さない。
	if w := e.me("GET", "/me/password/add", cur, "", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `action="/me/password/add"`) {
		t.Fatalf("add form: %d %s", w.Code, w.Body.String())
	}
	w = e.me("POST", "/me/password/add", cur, "", url.Values{"password": {newPassword}, "confirm": {newPassword}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "パスワードと確認コードの登録（2 / 2）") {
		t.Fatalf("add password: %d %s", w.Code, w.Body.String())
	}
	if e.passwordOf("a@example.com") != nil {
		t.Fatal("saved before the code")
	}
	secret, flow := secretFrom(t, w.Body.String()), setCookies(w)[flowCookieName]
	w = e.me("POST", "/me/totp", cur, flow, url.Values{"code": {e.code(secret, 0)}})
	if w.Code != http.StatusSeeOther || location(w) != "/me?done=password-add" {
		t.Fatalf("add totp: %d %s", w.Code, w.Body.String())
	}
	if c := e.passwordOf("a@example.com"); c == nil || c.TOTPLastStep != login.TOTPStep(e.now) || e.db.lastAudit().Action != auditPasswordSet {
		t.Fatalf("added = %+v", c)
	}
	if _, ok := e.sessionOf(other); !ok {
		t.Error("adding a password dropped the other session")
	}
	// もう持っているので、登録の画面ではなく自分の画面へ。
	if w := e.me("GET", "/me/password/add", cur, "", nil); w.Code != http.StatusSeeOther || location(w) != "/me" {
		t.Errorf("add again: %d", w.Code)
	}

	// これで最後のパスキーも消せる。消すとほかのセッションが消え、認証器の側に知らせる値が出る。
	if w := e.me("GET", "/me", cur, "", nil); !strings.Contains(w.Body.String(), `action="`+pkPath+`/remove"`) {
		t.Error("no remove button")
	}
	w = e.me("POST", pkPath+"/remove", cur, "", url.Values{})
	removed := base64.RawURLEncoding.EncodeToString(pk.CredentialID)
	if w.Code != http.StatusSeeOther || location(w) != "/me?done=passkey-remove&removed="+removed {
		t.Fatalf("remove: %d %s", w.Code, location(w))
	}
	if len(e.passkeysOf("a@example.com")) != 0 || e.db.lastAudit().Action != auditPasskeyRemove {
		t.Error("not removed")
	}
	if _, ok := e.sessionOf(other); ok {
		t.Error("removing a passkey left the other session")
	}
	w = e.me("GET", location(w), cur, "", nil)
	var sig struct {
		RPID         string `json:"rpId"`
		CredentialID string `json:"credentialId"`
	}
	m := strings.SplitN(w.Body.String(), `data-passkey-signal="`, 2)
	if len(m) != 2 {
		t.Fatalf("no signal: %s", w.Body.String())
	}
	raw := strings.ReplaceAll(m[1][:strings.Index(m[1], `"`)], "&#34;", `"`)
	if err := json.Unmarshal([]byte(raw), &sig); err != nil || sig.RPID != "portal.example.com" || sig.CredentialID != removed {
		t.Errorf("signal = %q %+v %v", raw, sig, err)
	}
	// パスワード＋確認コードだけになったので、それは消せない。
	if w := e.me("POST", "/me/password/remove", cur, "", url.Values{}); w.Code != http.StatusConflict {
		t.Errorf("remove the last password: %d", w.Code)
	}
	if e.passwordOf("a@example.com") == nil {
		t.Error("the last method was removed")
	}
}

// TestMePasskeyAdd は、自分の画面からのパスキーの追加（登録済みを除く、上限、名前、セッションを消さない）を確かめる（LI4-6）。
func TestMePasskeyAdd(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	e.give("a@example.com", goodPassword)
	cur := e.fresh("a@example.com")
	other := e.fresh("a@example.com")
	sess := map[string]string{sessionCookieName: cur}
	add := func(a *passkeytest.Authenticator, name string) (begin, finish *httptest.ResponseRecorder) {
		in, _ := json.Marshal(map[string]string{"name": name})
		begin = e.postJSON("/me/passkey/begin", sess, in)
		if begin.Code != http.StatusOK {
			return begin, nil
		}
		body, err := a.Create(begin.Body.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		return begin, e.postJSON("/me/passkey/finish", map[string]string{sessionCookieName: cur, flowCookieName: setCookies(begin)[flowCookieName]}, body)
	}

	auth := passkeytest.New(loginOrigin)
	b, f := add(auth, "家の PC")
	if strings.Contains(b.Body.String(), "excludeCredentials") && strings.Contains(b.Body.String(), `"excludeCredentials":[{`) {
		t.Errorf("first options exclude something: %s", b.Body.String())
	}
	if r := replyOf(t, f); f.Code != http.StatusOK || r.Redirect != "/me?done=passkey" {
		t.Fatalf("add: %d %+v", f.Code, r)
	}
	pks := e.passkeysOf("a@example.com")
	if len(pks) != 1 || pks[0].Name != "家の PC" || e.db.lastAudit().Action != auditPasskeyAdd {
		t.Fatalf("passkeys = %+v", pks)
	}
	if _, ok := e.sessionOf(other); !ok {
		t.Error("adding a passkey dropped the other session")
	}
	// 2 つ目の options は、登録済みを excludeCredentials に入れる（同じ認証器での二重の登録をブラウザーが断る）。
	b, _ = add(passkeytest.New(loginOrigin), "")
	if !strings.Contains(b.Body.String(), `"excludeCredentials"`) || !strings.Contains(b.Body.String(), base64.RawURLEncoding.EncodeToString(pks[0].CredentialID)) {
		t.Errorf("exclusions: %s", b.Body.String())
	}
	// 名前は 40 文字まで。
	long, _ := json.Marshal(map[string]string{"name": strings.Repeat("あ", 41)})
	if w := e.postJSON("/me/passkey/begin", sess, long); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("long name: %d", w.Code)
	}
	// 上限の 10 個に達していれば始めない。
	e.db.mu.Lock()
	id := e.db.accounts["a@example.com"].ID
	for i := len(e.db.login.passkeys[id]); i < db.MaxPasskeys; i++ {
		e.db.login.passkeys[id] = append(e.db.login.passkeys[id], db.Passkey{ID: int64(9000 + i), AccountID: id, CredentialID: []byte{byte(i)}, Name: "p"})
	}
	e.db.mu.Unlock()
	if w := e.postJSON("/me/passkey/begin", sess, nil); w.Code != http.StatusConflict {
		t.Errorf("over the limit: %d", w.Code)
	}
	if w := e.me("GET", "/me", cur, "", nil); strings.Contains(w.Body.String(), `data-passkey-enroll="/me/passkey"`) {
		t.Error("the add form is shown at the limit")
	}
	// 始めた後に 10 分を過ぎたら、finish も再確認へ。
	e.db.mu.Lock()
	e.db.login.passkeys[id] = e.db.login.passkeys[id][:1]
	e.db.mu.Unlock()
	b = e.postJSON("/me/passkey/begin", sess, nil)
	body, _ := passkeytest.New(loginOrigin).Create(b.Body.Bytes())
	e.now = e.now.Add(reauthWindow)
	if r := replyOf(t, e.postJSON("/me/passkey/finish", map[string]string{sessionCookieName: cur, flowCookieName: setCookies(b)[flowCookieName]}, body)); r.Redirect != reauthURL("/me") {
		t.Errorf("finish after the window: %+v", r)
	}
	if len(e.passkeysOf("a@example.com")) != 1 {
		t.Error("saved after the window")
	}
}

// TestMeSessions は、自分のセッションの打ち切り（1 つずつ、今のもの以外を全部）を確かめる（LI4-8）。
func TestMeSessions(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	cur := e.fresh("a@example.com")
	s2, s3 := e.fresh("a@example.com"), e.fresh("a@example.com")
	bs := e.fresh("b@example.com")
	idOf := func(c string) string { s, _ := e.sessionOf(c); return strconv.FormatInt(s.ID, 10) }

	// 打ち切りも、直近の本人確認から 10 分の内だけ（OWASP ASVS 7.5.2）。
	old := e.stale("a@example.com")
	for _, path := range []string{"/me/sessions/" + idOf(s2) + "/revoke", "/me/sessions/revoke-others"} {
		if w := e.me("POST", path, old, "", url.Values{}); w.Code != http.StatusSeeOther || location(w) != reauthURL("/me") {
			t.Errorf("%s without a recent check: %d %s", path, w.Code, location(w))
		}
	}
	if _, ok := e.sessionOf(s2); !ok {
		t.Fatal("revoked without a recent check")
	}
	e.me("POST", "/me/sessions/"+idOf(old)+"/revoke", cur, "", url.Values{})
	if w := e.me("POST", "/me/sessions/"+idOf(cur)+"/revoke", cur, "", url.Values{}); w.Code != http.StatusConflict {
		t.Errorf("revoke the current: %d", w.Code)
	}
	if w := e.me("POST", "/me/sessions/"+idOf(s2)+"/revoke", cur, "", url.Values{}); w.Code != http.StatusSeeOther || location(w) != "/me?done=session" {
		t.Errorf("revoke: %d %s", w.Code, location(w))
	}
	if _, ok := e.sessionOf(s2); ok {
		t.Error("not revoked")
	}
	if au := e.db.lastAudit(); au.Action != auditSessionRevoke || au.Detail["by"] != "self" {
		t.Errorf("audit = %+v", au)
	}
	// ほかの人のセッションは消せない。
	e.me("POST", "/me/sessions/"+idOf(bs)+"/revoke", cur, "", url.Values{})
	if _, ok := e.sessionOf(bs); !ok {
		t.Error("another user's session was revoked")
	}
	if w := e.me("POST", "/me/sessions/revoke-others", cur, "", url.Values{}); w.Code != http.StatusSeeOther || location(w) != "/me?done=sessions" {
		t.Errorf("revoke others: %d", w.Code)
	}
	if _, ok := e.sessionOf(s3); ok {
		t.Error("s3 is left")
	}
	if _, ok := e.sessionOf(cur); !ok {
		t.Error("the current session was revoked")
	}
	if _, ok := e.sessionOf(bs); !ok {
		t.Error("another user's session was revoked")
	}
	// 終えたセッションでは入れない。
	if w := e.me("GET", "/me", s3, "", nil); w.Code == http.StatusOK {
		t.Errorf("revoked session: %d", w.Code)
	}
}

// TestAdminLogin は、管理者の画面のログインの状態・セッションの打ち切り・締め出しの解除と、それぞれを使える人を確かめる（LI4-9）。
func TestAdminLogin(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	e.give("a@example.com", goodPassword)
	auth := passkeytest.New(loginOrigin)
	e.withPasskey("b@example.com", auth, "")
	e.fresh("a@example.com")
	e.fresh("a@example.com")
	e.db.mu.Lock()
	e.db.login.locks = append(e.db.login.locks, fakeLock{unit: "email", subject: "a@example.com", until: e.now.Add(5 * time.Minute)},
		fakeLock{unit: "remote", subject: "198.51.100.50", until: e.now.Add(10 * time.Minute)})
	bid := e.db.accounts["b@example.com"].ID
	e.db.login.passkeys[bid][0].CloneSuspectedAt, e.db.login.passkeys[bid][0].CloneSuspectedCount = new(e.now), 2
	e.db.mu.Unlock()
	d := map[string]string{"X-Test-Email": "d@example.com"}
	opsForm := func(path, email string, f url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://ossbss.example"+path, strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Test-Email", email)
		w := httptest.NewRecorder()
		e.ops.ServeHTTP(w, r)
		return w
	}
	from := url.Values{"from_role": {"tenant_user"}, "from_tenant": {"10"}}

	// 一覧: テナントの利用者にログインの状態、システム管理者に締め出し中の接続元。
	w := do(e.ops, "GET", "/accounts?tenant=10", d)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "<th>ログイン</th>") || !strings.Contains(body, "締め出し中") || !strings.Contains(body, "登録済み") ||
		!strings.Contains(body, "複製の疑い") || !strings.Contains(body, "締め出し中の接続元") || !strings.Contains(body, "198.51.100.50") {
		t.Fatalf("accounts: %d %s", w.Code, body)
	}
	// 詳細: 状態・方式・セッションの数と、解除と打ち切りのボタン。
	w = do(e.ops, "GET", "/accounts/1", d)
	body = w.Body.String()
	if !strings.Contains(body, "パスワードと確認コード") || !strings.Contains(body, `hx-post="/accounts/1/unlock"`) || !strings.Contains(body, `hx-post="/accounts/1/sessions/revoke"`) {
		t.Fatalf("account: %s", body)
	}
	if body := do(e.ops, "GET", "/accounts/2", d).Body.String(); !strings.Contains(body, "パスキー 1 個") || !strings.Contains(body, "複製の疑い（") {
		t.Errorf("account b: %s", body)
	}

	// 顧客の入口のテナント管理者: 自分のテナントの利用者の打ち切りはできるが、解除はできない（ボタンも出さない）。
	bs := e.fresh("b@example.com")
	w = e.me("GET", "/accounts/1", bs, "", nil)
	if body := w.Body.String(); w.Code != http.StatusOK || strings.Contains(body, "/accounts/1/unlock") || !strings.Contains(body, "/accounts/1/sessions/revoke") {
		t.Fatalf("tenant admin account: %d %s", w.Code, body)
	}
	if w := e.me("POST", "/accounts/1/unlock", bs, "", from); w.Code != http.StatusForbidden {
		t.Errorf("tenant admin unlock: %d", w.Code)
	}
	if w := e.me("POST", "/accounts/locks/unlock", bs, "", url.Values{"subject": {"198.51.100.50"}}); w.Code != http.StatusForbidden {
		t.Errorf("tenant admin remote unlock: %d", w.Code)
	}
	if e.db.hasAudit(auditLoginUnlock) || !e.db.locked("email", "a@example.com", e.now) {
		t.Fatal("unlocked by a tenant admin")
	}
	if w := e.me("POST", "/accounts/1/sessions/revoke", bs, "", from); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "セッションを全部終えました") {
		t.Errorf("tenant admin revoke: %d %s", w.Code, w.Body.String())
	}
	if n := e.loginSessionsOf("a@example.com"); n != 0 {
		t.Errorf("a's sessions = %d", n)
	}
	if au := e.db.lastAudit(); au.Action != auditSessionRevoke || au.ActorEmail != "b@example.com" || au.Detail["by"] != "admin" {
		t.Errorf("audit = %+v", au)
	}
	// 運用担当はアカウントを扱えない。
	if w := opsForm("/accounts/1/sessions/revoke", "c@example.com", from); w.Code != http.StatusForbidden {
		t.Errorf("operator revoke: %d", w.Code)
	}

	// システム管理者の解除。
	w = opsForm("/accounts/1/unlock", "d@example.com", from)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "締め出しを解除しました") || e.db.locked("email", "a@example.com", e.now) {
		t.Fatalf("unlock: %d %s", w.Code, w.Body.String())
	}
	if au := e.db.lastAudit(); au.Action != auditLoginUnlock || au.ActorEmail != "d@example.com" || au.Detail["unit"] != "email" {
		t.Errorf("audit = %+v", au)
	}
	w = opsForm("/accounts/locks/unlock", "d@example.com", url.Values{"subject": {"198.51.100.50"}})
	if w.Code != http.StatusSeeOther || location(w) != "/accounts?unlocked=1" || e.db.locked("remote", "198.51.100.50", e.now) {
		t.Fatalf("remote unlock: %d %s", w.Code, location(w))
	}
	if body := do(e.ops, "GET", "/accounts?tenant=10&unlocked=1", d).Body.String(); !strings.Contains(body, "接続元の締め出しを解除しました") || strings.Contains(body, "締め出し中の接続元") {
		t.Error("accounts after the remote unlock")
	}
	// 運用担当とシステム管理者のアカウントには、ログインの状態を出さない（Access で入る）。
	if body := do(e.ops, "GET", "/accounts/3", d).Body.String(); strings.Contains(body, "/accounts/3/sessions/revoke") {
		t.Error("login card for an operator")
	}
	if w := opsForm("/accounts/3/sessions/revoke", "d@example.com", url.Values{"from_role": {"operator"}, "from_tenant": {"0"}}); w.Code != http.StatusForbidden {
		t.Errorf("revoke an operator's sessions: %d", w.Code)
	}
}

func (e *loginEnv) loginSessionsOf(email string) int {
	e.db.mu.Lock()
	defer e.db.mu.Unlock()
	n := 0
	for _, s := range e.db.loginSessions {
		if s.email == email {
			n++
		}
	}
	return n
}
