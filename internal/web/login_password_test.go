package web

import (
	"encoding/base32"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/login"
)

// 招待・登録・パスワード＋確認コードのログイン・試行の制限（設計概要 §5.3〜§5.5。手順 ②）の試験。

const (
	flowCookieName = "__Host-" + flowCookie
	hintCookieName = "__Host-" + hintCookie
	goodPassword   = "kumo-tsuki-hoshi 42"
)

// give は、email の利用者にパスワード＋確認コードを持たせ、確認コードの秘密の値を返す。
func (e *loginEnv) give(email, password string) []byte {
	e.t.Helper()
	id := e.db.accounts[email].ID
	enc, err := e.hasher.Hasher.Hash(e.t.Context(), password)
	if err != nil {
		e.t.Fatal(err)
	}
	secret := login.NewTOTPSecret()
	sealed, err := e.kek.Seal(secret, totpAAD(id))
	if err != nil {
		e.t.Fatal(err)
	}
	e.db.mu.Lock()
	e.db.login.passwords[id] = &db.PasswordCred{Hash: enc, TOTPSealed: sealed, TOTPKEKID: e.kek.ID()}
	e.db.mu.Unlock()
	return secret
}

// code は、今の時刻から offset 個先の時間の枠の確認コード。
func (e *loginEnv) code(secret []byte, offset int64) string {
	return login.TOTPCode(secret, login.TOTPStep(e.now)+offset)
}

// send は、顧客の入口にクッキーを付けて要求を送る（cookies は名前から値）。
func (e *loginEnv) send(method, path string, cookies map[string]string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	h := map[string]string{}
	for k, v := range hdr {
		h[k] = v
	}
	var parts []string
	for k, v := range cookies {
		parts = append(parts, k+"="+v)
	}
	if len(parts) > 0 {
		h["Cookie"] = strings.Join(parts, "; ")
	}
	return e.req(method, path, "", form, h)
}

// password は 1 画面目を送る。
func (e *loginEnv) password(email, password string, hdr map[string]string) *httptest.ResponseRecorder {
	return e.send("POST", "/login", nil, url.Values{"email": {email}, "password": {password}, "next": {"/subscribers"}}, hdr)
}

// totp は、1 画面目の応答 first の途中の状態で 2 画面目を送る。
func (e *loginEnv) totp(first *httptest.ResponseRecorder, code string) *httptest.ResponseRecorder {
	return e.send("POST", "/login/totp", map[string]string{flowCookieName: setCookies(first)[flowCookieName]}, url.Values{"code": {code}}, nil)
}

var (
	inviteLinkRe = regexp.MustCompile(`value="(https://portal\.example\.com/invite\?t=[A-Za-z0-9_-]{43})"`)
	secretRe     = regexp.MustCompile(`id="totp-secret"`)
	secretValRe  = regexp.MustCompile(`readonly value="([A-Z2-7 ]+)" id="totp-secret"`)
)

func secretFrom(t *testing.T, body string) []byte {
	t.Helper()
	m := secretValRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("the secret is not on the page: %s", body)
	}
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(m[1], " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestInviteEnrollLogin は、アカウントの作成 → 招待 → 登録 → ログインを通す（設計概要 §5.4・§5.5）。
func TestInviteEnrollLogin(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	admin := map[string]string{"X-Test-Email": "d@example.com"}
	create := func(email, role, tenant string) string {
		t.Helper()
		r := httptest.NewRequest("POST", "http://ossbss.example/accounts", strings.NewReader(url.Values{"email": {email}, "role": {role}, "tenant": {tenant}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Test-Email", "d@example.com")
		w := httptest.NewRecorder()
		e.ops.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("create %s: %d %s", email, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	// 運用担当には招待を出さない（Access のポリシーの案内のまま）。
	if body := create("ops2@example.com", "operator", "none"); strings.Contains(body, "/invite?t=") || !strings.Contains(body, "Cloudflare Access のポリシーにも") {
		t.Errorf("operator: %s", body)
	}
	// テナントユーザーには、招待のリンクを 1 度だけ出す。
	body := create("new@example.com", "tenant_user", "10")
	m := inviteLinkRe.FindStringSubmatch(body)
	if m == nil || !strings.Contains(body, "このリンクが出るのは今だけです") || strings.Contains(body, "Cloudflare Access のポリシーにも、このメールアドレス") {
		t.Fatalf("invite link: %s", body)
	}
	link := strings.TrimPrefix(m[1], loginOrigin)
	token := strings.TrimPrefix(link, "/invite?t=")
	if a := e.db.lastAudit(); a.Action != auditInviteCreate || a.Target != "new@example.com" || a.ActorEmail != "d@example.com" || a.TenantID != 10 {
		t.Errorf("audit = %+v", a)
	}
	if body := do(e.ops, "GET", "/accounts", admin).Body.String(); strings.Contains(body, "/invite?t=") {
		t.Error("the invite link is shown again")
	}
	if strings.Contains(e.logs.String(), token) {
		t.Error("the invite token is in the log")
	}

	// 確認の画面: 開いただけでは使用済みにならない（2 回開ける）。リンクを参照元として送らせない。
	for range 2 {
		w := e.send("GET", link, nil, nil, nil)
		body := w.Body.String()
		if w.Code != http.StatusOK || !strings.Contains(body, "new@example.com") || !strings.Contains(body, `name="t" value="`+token+`"`) ||
			w.Header().Get("Referrer-Policy") != "no-referrer" || len(setCookies(w)) != 0 {
			t.Fatalf("invite page: %d %s", w.Code, body)
		}
	}
	// 当たらないトークンは、同じ「使えません」の画面で、接続元の失敗に数える。
	other, _ := newToken()
	for _, bad := range []string{"/invite?t=" + other, "/invite?t=short", "/invite"} {
		if w := e.send("GET", bad, nil, nil, nil); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "この招待は使えません") {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
	if n := e.db.attemptsOf(db.AttemptFail); n != 3 {
		t.Errorf("invite failures = %d", n)
	}

	// ボタンで使用済みにし、招待のセッションで登録の画面へ。
	w := e.send("POST", "/invite", nil, url.Values{"t": {token}}, nil)
	enroll := setCookies(w)[sessionCookieName]
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/enroll" || enroll == "" {
		t.Fatalf("use invite: %d %q", w.Code, w.Header().Get("Location"))
	}
	if a := e.db.lastAudit(); a.Action != auditInviteUse || a.ActorEmail != "new@example.com" || a.TenantID != 10 {
		t.Errorf("audit = %+v", a)
	}
	// 二度は使えない（確認の画面も、ボタンも）。
	if w := e.send("GET", link, nil, nil, nil); w.Code != http.StatusNotFound {
		t.Errorf("used invite page: %d", w.Code)
	}
	if w := e.send("POST", "/invite", nil, url.Values{"t": {token}}, nil); w.Code != http.StatusNotFound || len(setCookies(w)) != 0 {
		t.Errorf("second use: %d", w.Code)
	}
	sess := map[string]string{sessionCookieName: enroll}
	if w := e.send("GET", "/enroll", sess, nil, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "new@example.com") {
		t.Fatalf("enroll page: %d", w.Code)
	}

	// パスワードの方針。
	for pw, want := range map[string]string{
		"short":                 "12 文字以上",
		"password1234":          "よく使われているパスワード",
		"xx new@example.com xx": "メールアドレスを含む",
	} {
		w := e.send("POST", "/enroll/password", sess, url.Values{"password": {pw}, "confirm": {pw}}, nil)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), want) || len(setCookies(w)) != 0 {
			t.Errorf("password %q: %d", pw, w.Code)
		}
	}
	if w := e.send("POST", "/enroll/password", sess, url.Values{"password": {goodPassword}, "confirm": {goodPassword + "x"}}, nil); w.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(w.Body.String(), "2 つの欄のパスワードが違います") {
		t.Errorf("mismatch: %d", w.Code)
	}

	// 正しいパスワード → QR コードと手入力用の文字列。まだ保存しない。
	w = e.send("POST", "/enroll/password", sess, url.Values{"password": {goodPassword}, "confirm": {goodPassword}}, nil)
	body = w.Body.String()
	flow := setCookies(w)[flowCookieName]
	if w.Code != http.StatusOK || !strings.Contains(body, `src="data:image/png;base64,`) || !secretRe.MatchString(body) || flow == "" || strings.Contains(body, goodPassword) {
		t.Fatalf("totp step: %d %s", w.Code, body)
	}
	secret := secretFrom(t, body)
	id := e.db.accounts["new@example.com"].ID
	if _, ok := e.db.login.passwords[id]; ok {
		t.Fatal("the credential is stored before the code is checked")
	}
	// 間違った確認コード: 同じ QR コードのまま、やり直せる。
	w = e.send("POST", "/enroll/totp", map[string]string{sessionCookieName: enroll, flowCookieName: flow}, url.Values{"code": {"000000"}}, nil)
	if w.Code != http.StatusUnprocessableEntity || string(secretFrom(t, w.Body.String())) != string(secret) || setCookies(w)[flowCookieName] == "" {
		t.Fatalf("wrong code: %d", w.Code)
	}
	// 前の途中の状態は使えない（1 回限り）。
	if w := e.send("POST", "/enroll/totp", map[string]string{sessionCookieName: enroll, flowCookieName: flow}, url.Values{"code": {e.code(secret, 0)}}, nil); w.Code != http.StatusConflict {
		t.Errorf("stale flow: %d", w.Code)
	}
	// パスワードからやり直す（途中の状態は 1 回限りなので、新しい秘密の値になる）。
	w = e.send("POST", "/enroll/password", sess, url.Values{"password": {goodPassword}, "confirm": {goodPassword}}, nil)
	secret, flow = secretFrom(t, w.Body.String()), setCookies(w)[flowCookieName]
	w = e.send("POST", "/enroll/totp", map[string]string{sessionCookieName: enroll, flowCookieName: flow}, url.Values{"code": {e.code(secret, 0)}}, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?enrolled=1" || !cleared(w) || setCookies(w)[hintCookieName] != "new@example.com" {
		t.Fatalf("enroll: %d %q %v", w.Code, w.Header().Get("Location"), setCookies(w))
	}
	cred := e.db.login.passwords[id]
	if cred == nil || !strings.HasPrefix(cred.Hash, "$argon2id$") || cred.TOTPKEKID != e.kek.ID() || cred.TOTPLastStep != login.TOTPStep(e.now) {
		t.Fatalf("credential = %+v", cred)
	}
	if a := e.db.lastAudit(); a.Action != auditPasswordSet || a.ActorEmail != "new@example.com" {
		t.Errorf("audit = %+v", a)
	}
	// 登録の後は改めてログインする: 招待のセッションは消え、完全なセッションはまだない（LG3）。
	if e.db.sessionCount() != 0 {
		t.Errorf("sessions after enrolling = %d", e.db.sessionCount())
	}
	if w := e.send("GET", "/", sess, nil, nil); w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/login") {
		t.Errorf("enroll session after enrolling: %d", w.Code)
	}
	w = e.send("GET", "/login?enrolled=1", map[string]string{hintCookieName: "new@example.com"}, nil, nil)
	if body := w.Body.String(); !strings.Contains(body, "登録が済みました") || !strings.Contains(body, `name="email" value="new@example.com"`) {
		t.Errorf("login page after enrolling: %s", body)
	}

	// ログイン: 登録の確認に使った符号は使えず、次の符号で入れる。
	first := e.password("new@example.com", goodPassword, nil)
	if first.Code != http.StatusSeeOther || first.Header().Get("Location") != "/login/totp" {
		t.Fatalf("password step: %d %q", first.Code, first.Header().Get("Location"))
	}
	w = e.totp(first, e.code(secret, 0))
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), msgLoginFailed) || setCookies(w)[sessionCookieName] != "" {
		t.Fatalf("the code used for enrolling was accepted: %d", w.Code)
	}
	w = e.send("POST", "/login/totp", map[string]string{flowCookieName: setCookies(w)[flowCookieName]}, url.Values{"code": {e.code(secret, 1)}}, nil)
	session := setCookies(w)[sessionCookieName]
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/subscribers" || session == "" {
		t.Fatalf("login: %d %q", w.Code, w.Header().Get("Location"))
	}
	if a := e.db.lastAudit(); a.Action != auditLoginSuccess || a.ActorEmail != "new@example.com" || a.ActorRole != authz.TenantUser || a.TenantID != 10 || a.Remote != "203.0.113.9" {
		t.Errorf("audit = %+v", a)
	}
	if w := e.req("GET", "/", session, nil, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "new@example.com") {
		t.Errorf("home after login: %d", w.Code)
	}
	if e.db.login.lastLogin[id] != db.MethodPasswordTOTP {
		t.Error("the last login is not recorded")
	}
	for _, secretText := range []string{goodPassword, login.TOTPSecretText(secret), e.code(secret, 1)} {
		if strings.Contains(e.logs.String(), secretText) {
			t.Errorf("the log has %q", secretText)
		}
	}
}

// TestPasswordLogin は、2 画面のログインの細部（やり直し、使い回し、期限、無効のアカウント）を確かめる。
func TestPasswordLogin(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	secret := e.give("a@example.com", goodPassword)

	// 確認コードの画面は、1 画面目を通っていなければ開けない。
	if w := e.send("GET", "/login/totp", nil, nil, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Errorf("totp page without the first step: %d", w.Code)
	}
	first := e.password(" A@Example.com ", goodPassword, nil)
	flow := setCookies(first)[flowCookieName]
	if first.Code != http.StatusSeeOther || flow == "" || setCookies(first)[sessionCookieName] != "" {
		t.Fatalf("password step: %d", first.Code)
	}
	if w := e.send("GET", "/login/totp", map[string]string{flowCookieName: flow}, nil, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="code"`) {
		t.Errorf("totp page: %d", w.Code)
	}
	// 間違えても同じ画面でやり直せる（途中の状態は置き直す）。前の途中の状態は使えない。
	w := e.totp(first, "123 456")
	retry := setCookies(w)[flowCookieName]
	if w.Code != http.StatusUnauthorized || retry == "" || retry == flow || !strings.Contains(w.Body.String(), `action="/login/totp"`) {
		t.Fatalf("wrong code: %d", w.Code)
	}
	if w := e.totp(first, e.code(secret, 0)); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?again=1" {
		t.Errorf("reused flow: %d %q", w.Code, w.Header().Get("Location"))
	}
	w = e.send("POST", "/login/totp", map[string]string{flowCookieName: retry}, url.Values{"code": {e.code(secret, 0)}}, nil)
	if w.Code != http.StatusSeeOther || setCookies(w)[sessionCookieName] == "" {
		t.Fatalf("login after a retry: %d", w.Code)
	}
	// 同じ符号は二度通さない。前の枠の符号も通さない。次の枠なら通る。
	for _, offset := range []int64{0, -1} {
		if w := e.totp(e.password("a@example.com", goodPassword, nil), e.code(secret, offset)); w.Code != http.StatusUnauthorized {
			t.Errorf("offset %d after use: %d", offset, w.Code)
		}
	}
	e.now = e.now.Add(30 * time.Second)
	if w := e.totp(e.password("a@example.com", goodPassword, nil), e.code(secret, 0)); w.Code != http.StatusSeeOther {
		t.Errorf("next step: %d", w.Code)
	}
	// 5 分を過ぎた途中の状態は使えない。
	first = e.password("a@example.com", goodPassword, nil)
	e.now = e.now.Add(5 * time.Minute)
	if w := e.totp(first, e.code(secret, 0)); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?again=1" {
		t.Errorf("expired flow: %d %q", w.Code, w.Header().Get("Location"))
	}
	if body := e.send("GET", "/login?again=1", nil, nil, nil).Body.String(); !strings.Contains(body, "もう一度ログインしてください") {
		t.Error("the notice for an expired step is missing")
	}

	// 無効のアカウント: 案内は、資格情報が全部正しかったときにだけ出す。セッションは作らない。
	bSecret := e.give("b@example.com", goodPassword)
	acc := e.db.accounts["b@example.com"]
	acc.Disabled = true
	e.db.accounts["b@example.com"] = acc
	before := e.db.sessionCount()
	if w := e.password("b@example.com", "wrong password 123", nil); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "無効") {
		t.Errorf("disabled, wrong password: %d", w.Code)
	}
	if w := e.totp(e.password("b@example.com", goodPassword, nil), "000000"); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "無効") {
		t.Errorf("disabled, wrong code: %d", w.Code)
	}
	w = e.totp(e.password("b@example.com", goodPassword, nil), e.code(bSecret, 0))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), msgDisabled) || setCookies(w)[sessionCookieName] != "" || e.db.sessionCount() != before {
		t.Errorf("disabled, all correct: %d", w.Code)
	}
	if a := e.db.lastAudit(); a.Action != auditLoginDisabled || a.ActorEmail != "b@example.com" {
		t.Errorf("audit = %+v", a)
	}

	// KEK が違って確認コードの秘密の値を読めないときも、利用者への応答は同じ（ログには出す）。
	e.db.login.passwords[e.db.accounts["a@example.com"].ID].TOTPSealed = []byte("not a sealed value at all, long enough")
	e.now = e.now.Add(time.Minute)
	if w := e.totp(e.password("a@example.com", goodPassword, nil), e.code(secret, 0)); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), msgLoginFailed) {
		t.Errorf("undecryptable secret: %d", w.Code)
	}
	if !strings.Contains(e.logs.String(), `"event_id":"LOGIN_DECRYPT_ERR"`) {
		t.Error("LOGIN_DECRYPT_ERR is not logged")
	}
}

// TestLoginFailuresLookAlike は、1 画面目の失敗がどの理由でも同じ応答で、ハッシュの計算をちょうど 1 回通すことを確かめる（LG7）。
func TestLoginFailuresLookAlike(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	e.give("a@example.com", goodPassword)
	e.give("c@example.com", goodPassword) // 運用担当が資格情報を持っていても（ありえないが）、顧客の入口からは入れない
	// 締め出し中の利用者（locked@…。登録はない）。
	e.db.login.locks = append(e.db.login.locks, fakeLock{unit: "email", subject: "locked@example.com", until: e.now.Add(time.Minute)})

	var bodies []string
	for name, c := range map[string]struct{ email, password string }{
		"wrong password":   {"a@example.com", "wrong password 123"},
		"unknown address":  {"nobody@example.com", goodPassword},
		"no credential":    {"b@example.com", goodPassword},
		"operator":         {"c@example.com", goodPassword},
		"system admin":     {"d@example.com", goodPassword},
		"locked":           {"locked@example.com", goodPassword},
		"overlong":         {"a@example.com", strings.Repeat("x", 129)},
		"invalid password": {"a@example.com", "bad\xffbytes in the password"},
		"empty password":   {"a@example.com", ""},
	} {
		before := e.hasher.checks()
		w := e.password(c.email, c.password, nil)
		if w.Code != http.StatusUnauthorized || setCookies(w)[flowCookieName] != "" || setCookies(w)[sessionCookieName] != "" {
			t.Errorf("%s: %d %v", name, w.Code, setCookies(w))
		}
		if got := e.hasher.checks() - before; got != 1 {
			t.Errorf("%s: %d password checks (want exactly 1)", name, got)
		}
		// 入力したメールアドレスの欄を除けば、応答の本文は同じ。
		bodies = append(bodies, strings.ReplaceAll(w.Body.String(), c.email, "EMAIL"))
	}
	for i, b := range bodies {
		if b != bodies[0] {
			t.Errorf("response %d differs from response 0", i)
		}
	}
	// 形の違うメールアドレスも同じ扱い（欄には戻さない）。
	before := e.hasher.checks()
	w := e.password("not an address", goodPassword, nil)
	if w.Code != http.StatusUnauthorized || e.hasher.checks()-before != 1 || strings.Contains(w.Body.String(), "not an address") {
		t.Errorf("bad address: %d", w.Code)
	}
	// 成功の道も 1 回（Verify）。設定が同じなら、計算し直しはしない。
	before, hashes := e.hasher.checks(), e.hasher.hashes.Load()
	if w := e.password("a@example.com", goodPassword, nil); w.Code != http.StatusSeeOther || e.hasher.checks()-before != 1 || e.hasher.hashes.Load() != hashes {
		t.Errorf("correct password: %d", w.Code)
	}
	if strings.Contains(e.logs.String(), "wrong password 123") || strings.Contains(e.logs.String(), goodPassword) {
		t.Error("a password is in the log")
	}
}

// TestLoginLock は、試行の制限（LG5）を画面から確かめる。
func TestLoginLock(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	secret := e.give("a@example.com", goodPassword)
	e.give("b@example.com", goodPassword)

	// パスワードの誤り 3 回と確認コードの誤り 2 回で、5 回目に締め出す。
	for range 3 {
		e.password("a@example.com", "wrong password 123", nil)
	}
	first := e.password("a@example.com", goodPassword, nil)
	w := e.totp(first, "000000")
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `action="/login/totp"`) {
		t.Fatalf("fourth failure: %d", w.Code)
	}
	w = e.send("POST", "/login/totp", map[string]string{flowCookieName: setCookies(w)[flowCookieName]}, url.Values{"code": {"000000"}}, nil)
	// 締め出したら 1 画面目に戻す（同じ文）。
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `action="/login"`) || !strings.Contains(w.Body.String(), msgLoginFailed) {
		t.Fatalf("fifth failure: %d", w.Code)
	}
	if !strings.Contains(e.logs.String(), `"event_id":"LOGIN_LOCKED"`) {
		t.Error("LOGIN_LOCKED is not logged")
	}
	if a := e.db.lastAudit(); a.Action != auditLoginLock || a.Target != "a@example.com" || a.ActorEmail != "system" || a.TenantID != 10 {
		t.Errorf("audit = %+v", a)
	}
	// 締め出しの間は、正しいパスワードでも同じ誤り。試行は数えない（locked）。ハッシュの計算は 1 回通す。
	fails, before := e.db.attemptsOf(db.AttemptFail), e.hasher.checks()
	for range 3 {
		if w := e.password("a@example.com", goodPassword, nil); w.Code != http.StatusUnauthorized || setCookies(w)[flowCookieName] != "" {
			t.Fatalf("login during the lock: %d", w.Code)
		}
	}
	if e.db.attemptsOf(db.AttemptFail) != fails || e.db.attemptsOf(db.AttemptLocked) != 3 || e.hasher.checks()-before != 3 {
		t.Errorf("during the lock: fails %d → %d, locked %d, checks %d", fails, e.db.attemptsOf(db.AttemptFail), e.db.attemptsOf(db.AttemptLocked), e.hasher.checks()-before)
	}
	// ほかの利用者は、同じ接続元からでも入れる。
	if w := e.password("b@example.com", goodPassword, nil); w.Code != http.StatusSeeOther {
		t.Errorf("another user during the lock: %d", w.Code)
	}
	// 5 分で戻る（期限は延びていない）。
	e.now = e.now.Add(5*time.Minute + time.Second)
	w = e.totp(e.password("a@example.com", goodPassword, nil), e.code(secret, 0))
	if w.Code != http.StatusSeeOther || setCookies(w)[sessionCookieName] == "" {
		t.Fatalf("login after the lock: %d", w.Code)
	}

	// 接続元ごと: いろいろなメールアドレスで 30 回間違えると、その接続元からは正しい利用者も入れない。ほかの接続元からは入れる。
	bad := map[string]string{"Cf-Connecting-IP": "2001:db8:1:2:aaaa::1"}
	for i := range 30 {
		e.password("u"+string(rune('a'+i%26))+string(rune('a'+i/26))+"@example.com", "wrong password 123", bad)
	}
	if !strings.Contains(e.logs.String(), `"event_id":"LOGIN_SOURCE_LOCKED"`) {
		t.Fatal("LOGIN_SOURCE_LOCKED is not logged")
	}
	// 同じ /64 の別のアドレスも同じ単位。
	if w := e.password("b@example.com", goodPassword, map[string]string{"Cf-Connecting-IP": "2001:db8:1:2:bbbb::2"}); w.Code != http.StatusUnauthorized {
		t.Errorf("same /64 during the source lock: %d", w.Code)
	}
	if w := e.password("b@example.com", goodPassword, map[string]string{"Cf-Connecting-IP": "2001:db8:1:3::1"}); w.Code != http.StatusSeeOther {
		t.Errorf("another /64: %d", w.Code)
	}
	if w := e.password("b@example.com", goodPassword, nil); w.Code != http.StatusSeeOther {
		t.Errorf("another source: %d", w.Code)
	}
}

// TestAccountInviteRedo は「招待をやり直す」（LG4）と、その権限を確かめる。
func TestAccountInviteRedo(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	e.give("a@example.com", goodPassword)
	aSession := e.session("a@example.com", nil)
	bSession := e.session("b@example.com", nil)
	from := func(a db.Account) url.Values {
		return url.Values{"from_role": {string(a.Role)}, "from_tenant": {"10"}}
	}
	a, b := e.db.accounts["a@example.com"], e.db.accounts["b@example.com"]

	// 詳細の画面にボタンが出る（テナントの利用者だけ）。
	admin := map[string]string{"X-Test-Email": "d@example.com"}
	if body := do(e.ops, "GET", "/accounts/1", admin).Body.String(); !strings.Contains(body, "招待をやり直す") {
		t.Error("the redo button is missing")
	}
	if body := do(e.ops, "GET", "/accounts/3", admin).Body.String(); strings.Contains(body, "招待をやり直す") {
		t.Error("the redo button is shown for an operator")
	}

	// テナント管理者（顧客の入口）は、自分のテナントのテナントユーザーの招待をやり直せる。
	w := e.send("POST", "/accounts/1/invite", map[string]string{sessionCookieName: bSession}, from(a), nil)
	body := w.Body.String()
	if w.Code != http.StatusOK || inviteLinkRe.FindStringSubmatch(body) == nil || !strings.Contains(body, "招待をやり直しました") {
		t.Fatalf("redo by the tenant admin: %d %s", w.Code, body)
	}
	if _, ok := e.db.login.passwords[a.ID]; ok {
		t.Error("the credential remains")
	}
	if w := e.req("GET", "/", aSession, nil, nil); w.Code != http.StatusSeeOther {
		t.Errorf("the session of the user remains: %d", w.Code)
	}
	if au := e.db.lastAudit(); au.Action != auditInviteRedo || au.Target != "a@example.com" || au.ActorEmail != "b@example.com" || au.TenantID != 10 ||
		au.Detail["had_password"] != true || au.Detail["sessions"] != int64(1) {
		t.Errorf("audit = %+v", au)
	}
	if w := e.password("a@example.com", goodPassword, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("the old password still works: %d", w.Code)
	}
	// もう一度やり直すと、前の招待は使えなくなる。
	old := strings.TrimPrefix(inviteLinkRe.FindStringSubmatch(body)[1], loginOrigin)
	w = e.send("POST", "/accounts/1/invite", map[string]string{sessionCookieName: bSession}, from(a), nil)
	if w.Code != http.StatusOK {
		t.Fatalf("second redo: %d", w.Code)
	}
	if w := e.send("GET", old, nil, nil, nil); w.Code != http.StatusNotFound {
		t.Errorf("the revoked invite: %d", w.Code)
	}
	// 自分自身・同じテナントのテナント管理者・テナントユーザーからは断る。
	if w := e.send("POST", "/accounts/2/invite", map[string]string{sessionCookieName: bSession}, from(b), nil); w.Code != http.StatusForbidden {
		t.Errorf("redo for oneself: %d", w.Code)
	}
	aSession = e.session("a@example.com", nil)
	if w := e.send("POST", "/accounts/2/invite", map[string]string{sessionCookieName: aSession}, from(b), nil); w.Code != http.StatusForbidden {
		t.Errorf("redo by a tenant user: %d", w.Code)
	}

	// システム管理者（運用の入口）は、テナント管理者の招待もやり直せる。運用担当のアカウントには出せない。
	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://ossbss.example"+path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Test-Email", "d@example.com")
		w := httptest.NewRecorder()
		e.ops.ServeHTTP(w, r)
		return w
	}
	if w := post("/accounts/2/invite", from(b)); w.Code != http.StatusOK || inviteLinkRe.FindStringSubmatch(w.Body.String()) == nil {
		t.Errorf("redo by the system admin: %d", w.Code)
	}
	if w := e.req("GET", "/", bSession, nil, nil); w.Code != http.StatusSeeOther {
		t.Errorf("the session of the tenant admin remains: %d", w.Code)
	}
	if w := post("/accounts/3/invite", url.Values{"from_role": {"operator"}, "from_tenant": {"0"}}); w.Code != http.StatusConflict {
		t.Errorf("redo for an operator: %d", w.Code)
	}
	// 画面を開いた後に役割が変わっていれば断る。
	if w := post("/accounts/1/invite", url.Values{"from_role": {"tenant_admin"}, "from_tenant": {"10"}}); w.Code != http.StatusConflict {
		t.Errorf("stale form: %d", w.Code)
	}
}

// TestInviteSwitchesUser は、別の利用者でログイン中に招待を開いたとき、確かめてから切り替えることを確かめる（設計概要 §5.4）。
func TestInviteSwitchesUser(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	bSession := e.session("b@example.com", nil)
	w := e.send("POST", "/accounts/1/invite", map[string]string{sessionCookieName: bSession}, url.Values{"from_role": {"tenant_user"}, "from_tenant": {"10"}}, nil)
	link := strings.TrimPrefix(inviteLinkRe.FindStringSubmatch(w.Body.String())[1], loginOrigin)

	// b としてログインしたまま a の招待を開くと、ログアウトすることを知らせる。開いただけでは b のセッションは残る。
	w = e.send("GET", link, map[string]string{sessionCookieName: bSession}, nil, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "いま b@example.com としてログインしています") {
		t.Fatalf("invite page while logged in: %d", w.Code)
	}
	if w := e.req("GET", "/", bSession, nil, nil); w.Code != http.StatusOK {
		t.Errorf("the session after opening the invite: %d", w.Code)
	}
	w = e.send("POST", "/invite", map[string]string{sessionCookieName: bSession}, url.Values{"t": {strings.TrimPrefix(link, "/invite?t=")}}, nil)
	enroll := setCookies(w)[sessionCookieName]
	if w.Code != http.StatusSeeOther || enroll == "" || enroll == bSession {
		t.Fatalf("use invite while logged in: %d", w.Code)
	}
	// b のセッションは終わり、a の招待のセッションだけが残る。
	if w := e.req("GET", "/", bSession, nil, nil); w.Code != http.StatusSeeOther {
		t.Errorf("the previous session remains: %d", w.Code)
	}
	if w := e.req("GET", "/enroll", enroll, nil, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "a@example.com") {
		t.Errorf("enroll page: %d", w.Code)
	}
	// 登録をやめてログアウトできる（ログインではないので、監査ログにログアウトは残さない）。
	audits := len(e.db.audit)
	if w := e.req("POST", "/logout", enroll, nil, nil); w.Code != http.StatusSeeOther || e.db.sessionCount() != 0 || len(e.db.audit) != audits {
		t.Errorf("logout from the enroll session: %d sessions=%d", w.Code, e.db.sessionCount())
	}
	// 無効にしたアカウントの招待は、確認の画面でも使えない（同じ「使えません」）。
	bSession = e.session("b@example.com", nil)
	w = e.send("POST", "/accounts/1/invite", map[string]string{sessionCookieName: bSession}, url.Values{"from_role": {"tenant_user"}, "from_tenant": {"10"}}, nil)
	link = strings.TrimPrefix(inviteLinkRe.FindStringSubmatch(w.Body.String())[1], loginOrigin)
	acc := e.db.accounts["a@example.com"]
	acc.Disabled = true
	e.db.accounts["a@example.com"] = acc
	if w := e.send("GET", link, nil, nil, nil); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "この招待は使えません") {
		t.Errorf("invite of a disabled account: %d", w.Code)
	}
	if w := e.send("POST", "/invite", nil, url.Values{"t": {strings.TrimPrefix(link, "/invite?t=")}}, nil); w.Code != http.StatusNotFound || len(setCookies(w)) != 0 {
		t.Errorf("use the invite of a disabled account: %d", w.Code)
	}
}

func TestRemoteUnit(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9":          "203.0.113.9",
		"::ffff:203.0.113.9":   "203.0.113.9",
		"2001:db8:1:2:aaaa::1": "2001:db8:1:2::/64",
		"2001:db8:1:2::":       "2001:db8:1:2::/64",
		"::1":                  "::/64",
		"not an address":       "not an address",
		"":                     "",
	} {
		if got := remoteUnit(in); got != want {
			t.Errorf("remoteUnit(%q) = %q, want %q", in, got, want)
		}
	}
}
