package web

import (
	"bytes"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/login/passkeytest"
)

// パスキー（設計概要 §5.3・§5.5。手順 ③）の画面の試験。ブラウザーの代わりにソフトウェアの認証器（passkeytest）を使う。

// postJSON は、顧客の入口に JSON の本文とクッキーを付けて POST を送る（passkey.js の fetch の代わり）。
func (e *loginEnv) postJSON(path string, cookies map[string]string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	r := httptest.NewRequest("POST", loginOrigin+path, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Cf-Connecting-IP", "203.0.113.9")
	for k, v := range cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	e.cust.ServeHTTP(w, r)
	return w
}

// replyOf は passkey.js に返す結果を読む。
func replyOf(t *testing.T, w *httptest.ResponseRecorder) passkeyReply {
	t.Helper()
	var r passkeyReply
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || json.Unmarshal(w.Body.Bytes(), &r) != nil {
		t.Fatalf("not a JSON reply: %d %s", w.Code, w.Body.String())
	}
	return r
}

// enrollSession は email の利用者の招待のセッションを作る。
func (e *loginEnv) enrollSession(email string) string {
	return e.session(email, func(s *db.LoginSession) {
		s.Kind, s.Method, s.ExpiresAt = db.SessionEnroll, db.MethodInvite, e.now.Add(30*time.Minute)
	})
}

// enrollPasskey は、招待のセッション enroll から、認証器 a でパスキーを登録する（begin と finish の応答を返す）。
func (e *loginEnv) enrollPasskey(enroll string, a *passkeytest.Authenticator, name string) (begin, finish *httptest.ResponseRecorder) {
	e.t.Helper()
	sess := map[string]string{sessionCookieName: enroll}
	in, _ := json.Marshal(map[string]string{"name": name})
	begin = e.postJSON("/enroll/passkey/begin", sess, in)
	if begin.Code != http.StatusOK {
		return begin, nil
	}
	body, err := a.Create(begin.Body.Bytes())
	if err != nil {
		e.t.Fatal(err)
	}
	return begin, e.postJSON("/enroll/passkey/finish", map[string]string{sessionCookieName: enroll, flowCookieName: setCookies(begin)[flowCookieName]}, body)
}

// passkeyLogin は、認証器 a で「パスキーでログイン」を通す（begin の応答と、finish に送った本文と応答を返す）。
func (e *loginEnv) passkeyLogin(a *passkeytest.Authenticator, next string) (begin *httptest.ResponseRecorder, body []byte, finish *httptest.ResponseRecorder) {
	e.t.Helper()
	in, _ := json.Marshal(map[string]string{"next": next})
	begin = e.postJSON("/login/passkey/begin", nil, in)
	if begin.Code != http.StatusOK {
		e.t.Fatalf("begin: %d %s", begin.Code, begin.Body.String())
	}
	body, err := a.Get(begin.Body.Bytes())
	if err != nil {
		e.t.Fatal(err)
	}
	return begin, body, e.postJSON("/login/passkey/finish", map[string]string{flowCookieName: setCookies(begin)[flowCookieName]}, body)
}

func (e *loginEnv) passkeysOf(email string) []db.Passkey {
	e.db.mu.Lock()
	defer e.db.mu.Unlock()
	return e.db.login.passkeys[e.db.accounts[email].ID]
}

// TestPasskeyEnrollAndLogin は、招待のセッションからのパスキーの登録と、利用者名なしのログインを通す（LI3-1）。
func TestPasskeyEnrollAndLogin(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	a := passkeytest.New(loginOrigin)

	// 登録の画面に、パスキーとパスワードの 2 つの方式がある（パスキーの部分はブラウザーが対応しているときだけ JavaScript が出す）。
	enroll := e.enrollSession("a@example.com")
	w := e.send("GET", "/enroll", map[string]string{sessionCookieName: enroll}, nil, nil)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, `data-passkey-enroll="/enroll/passkey"`) || !strings.Contains(body, `data-passkey hidden`) ||
		!strings.Contains(body, `action="/enroll/password"`) || !strings.Contains(body, `/static/passkey.js?v=`) {
		t.Fatalf("enroll page: %d %s", w.Code, body)
	}
	// 名前は 40 文字まで。
	long, _ := json.Marshal(map[string]string{"name": strings.Repeat("あ", 41)})
	if w := e.postJSON("/enroll/passkey/begin", map[string]string{sessionCookieName: enroll}, long); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("long name: %d", w.Code)
	}

	begin, finish := e.enrollPasskey(enroll, a, " 仕事の PC ")
	if begin.Code != http.StatusOK || !strings.Contains(begin.Body.String(), `"userVerification":"required"`) ||
		!strings.Contains(begin.Body.String(), `"residentKey":"required"`) || begin.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("enroll begin: %d %s", begin.Code, begin.Body.String())
	}
	if r := replyOf(t, finish); finish.Code != http.StatusOK || r.Redirect != "/login?enrolled=passkey" || !cleared(finish) ||
		setCookies(finish)[hintCookieName] != "a@example.com" {
		t.Fatalf("enroll finish: %d %+v", finish.Code, r)
	}
	pks := e.passkeysOf("a@example.com")
	if len(pks) != 1 || pks[0].Name != "仕事の PC" || pks[0].SignCount != 1 || pks[0].Attachment != "platform" || pks[0].Flags&0x04 == 0 {
		t.Fatalf("stored passkeys = %+v", pks)
	}
	if au := e.db.lastAudit(); au.Action != auditPasskeyAdd || au.ActorEmail != "a@example.com" || au.TenantID != 10 || au.Detail["passkey"] != "仕事の PC" {
		t.Errorf("audit = %+v", au)
	}
	// 登録の後は招待のセッションがなくなり、同じ儀式はもう使えない。
	if e.db.sessionCount() != 0 {
		t.Errorf("sessions left after the enrollment: %d", e.db.sessionCount())
	}
	if w := e.postJSON("/enroll/passkey/finish", map[string]string{sessionCookieName: enroll, flowCookieName: setCookies(begin)[flowCookieName]}, []byte("{}")); w.Code == http.StatusOK {
		t.Error("the enrollment ceremony was used twice")
	}

	// ログインの画面: 登録の後の案内（確認コードの文は出さない）と、「パスキーでログイン」。
	w = e.send("GET", "/login?enrolled=passkey", map[string]string{hintCookieName: "a@example.com"}, nil, nil)
	body = w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "「パスキーでログイン」からログインしてください") || strings.Contains(body, "確認コードは、登録") ||
		!strings.Contains(body, `data-passkey-login="/login/passkey"`) {
		t.Fatalf("login page: %d %s", w.Code, body)
	}

	// 利用者名なしのログイン: options は誰に対しても同じ形で、利用者の情報を含まない。
	beginLogin, sent, w := e.passkeyLogin(a, "/subscribers")
	if strings.Contains(beginLogin.Body.String(), "allowCredentials") || strings.Contains(beginLogin.Body.String(), "a@example.com") {
		t.Errorf("login options reveal the user: %s", beginLogin.Body.String())
	}
	cookie := setCookies(w)[sessionCookieName]
	if r := replyOf(t, w); w.Code != http.StatusOK || r.Redirect != "/subscribers" || cookie == "" {
		t.Fatalf("passkey login: %d %+v", w.Code, r)
	}
	if au := e.db.lastAudit(); au.Action != auditLoginSuccess || au.ActorEmail != "a@example.com" || au.Detail["method"] != db.MethodPasskey {
		t.Errorf("audit = %+v", au)
	}
	if e.db.login.lastLogin[e.db.accounts["a@example.com"].ID] != db.MethodPasskey || e.db.attemptsOf(db.AttemptOK) != 1 {
		t.Error("last login or attempt not recorded")
	}
	if pk := e.passkeysOf("a@example.com")[0]; pk.SignCount != 2 || pk.LastUsedAt == nil {
		t.Errorf("counter not written back: %+v", pk)
	}
	if w := e.req("GET", "/subscribers", cookie, nil, nil); w.Code != http.StatusOK {
		t.Errorf("session: %d", w.Code)
	}

	// 同じ応答の 2 回目は通らない（儀式のデータは 1 回限り）。新しい儀式に前の応答を送っても通らない（challenge が違う）。
	if w := e.postJSON("/login/passkey/finish", map[string]string{flowCookieName: setCookies(beginLogin)[flowCookieName]}, sent); w.Code != http.StatusUnauthorized ||
		replyOf(t, w).Error != msgPasskeyFailed || len(setCookies(w)) != 0 {
		t.Errorf("replayed flow: %d", w.Code)
	}
	again := e.postJSON("/login/passkey/begin", nil, nil)
	if w := e.postJSON("/login/passkey/finish", map[string]string{flowCookieName: setCookies(again)[flowCookieName]}, sent); w.Code != http.StatusUnauthorized {
		t.Errorf("replayed response: %d", w.Code)
	}
	// 戻る先は同じ origin のパスだけ。
	if _, _, w := e.passkeyLogin(a, "https://evil.example.com/"); replyOf(t, w).Redirect != "/" {
		t.Errorf("unsafe next: %+v", replyOf(t, w))
	}
}

// TestPasskeyLoginFailures は、パスキーのログインの失敗の扱いを確かめる（LI3-4・LI3-5・LI3-8）。
func TestPasskeyLoginFailures(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	a := passkeytest.New(loginOrigin)
	if _, w := e.enrollPasskey(e.enrollSession("a@example.com"), a, ""); w == nil || w.Code != http.StatusOK {
		t.Fatal("enroll")
	}
	if name := e.passkeysOf("a@example.com")[0].Name; name != "パスキー 1" {
		t.Errorf("default name = %q", name)
	}
	failed := func(w *httptest.ResponseRecorder) bool {
		return w.Code == http.StatusUnauthorized && replyOf(t, w).Error == msgPasskeyFailed && setCookies(w)[sessionCookieName] == ""
	}

	// 本人確認の旗のない応答は断る。
	a.NoUV = true
	if _, _, w := e.passkeyLogin(a, ""); !failed(w) {
		t.Errorf("without user verification: %d %s", w.Code, w.Body.String())
	}
	a.NoUV = false
	// 違う origin の応答、壊れた本文、儀式のないもの、大きすぎる本文は断る。
	wrong := passkeytest.New("https://evil.example.com")
	*wrong = *a
	wrong.Origin = "https://evil.example.com"
	begin := e.postJSON("/login/passkey/begin", nil, nil)
	resp, _ := a.Get(begin.Body.Bytes())
	beginW := e.postJSON("/login/passkey/begin", nil, nil)
	fromEvil, _ := wrong.Get(beginW.Body.Bytes())
	for name, w := range map[string]*httptest.ResponseRecorder{
		"other origin": e.postJSON("/login/passkey/finish", map[string]string{flowCookieName: setCookies(beginW)[flowCookieName]}, fromEvil),
		"broken body":  e.postJSON("/login/passkey/finish", map[string]string{flowCookieName: setCookies(begin)[flowCookieName]}, []byte("{")),
		"no ceremony":  e.postJSON("/login/passkey/finish", nil, resp),
		"large body": e.postJSON("/login/passkey/finish", map[string]string{flowCookieName: setCookies(e.postJSON("/login/passkey/begin", nil, nil))[flowCookieName]},
			make([]byte, 70<<10)),
	} {
		if !failed(w) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}

	// 失敗は試行の表に残すが、締め出しには数えない（接続元ごとの 30 回を超えても締め出さない）。
	for range 40 {
		e.postJSON("/login/passkey/finish", nil, resp)
	}
	e.db.mu.Lock()
	nLocks := len(e.db.login.locks)
	e.db.mu.Unlock()
	if nLocks != 0 {
		t.Errorf("passkey failures locked out: %d", nLocks)
	}
	if n := e.db.attemptsOf(db.AttemptFail); n < 40 {
		t.Errorf("failures not recorded: %d", n)
	}
	// パスワードの道の締め出しの間も、パスキーでは入れる（LG5）。
	e.db.mu.Lock()
	e.db.login.locks = append(e.db.login.locks, fakeLock{unit: "email", subject: "a@example.com", until: e.now.Add(time.Hour)},
		fakeLock{unit: "remote", subject: "203.0.113.9", until: e.now.Add(time.Hour)})
	e.db.mu.Unlock()
	if _, _, w := e.passkeyLogin(a, ""); w.Code != http.StatusOK {
		t.Fatalf("passkey login while locked out: %d %s", w.Code, w.Body.String())
	}

	// 複製の疑い（署名カウンターが戻った）: ログインは通し、監査ログと WARN のログに残す（LI3-5）。
	a.Credentials()[0].Counter = 1
	if _, _, w := e.passkeyLogin(a, ""); w.Code != http.StatusOK {
		t.Fatalf("login with a cloned counter: %d", w.Code)
	}
	if !e.db.hasAudit(auditPasskeyClone) || !strings.Contains(e.logs.String(), `"event_id":"PASSKEY_CLONE_SUSPECTED"`) {
		t.Error("clone suspicion not recorded")
	}
	if pk := e.passkeysOf("a@example.com")[0]; pk.CloneSuspectedCount != 1 || pk.CloneSuspectedAt == nil {
		t.Errorf("clone mark = %+v", pk)
	}

	// 無効のアカウント: 署名が正しかったときだけ無効の案内（LI3-8）。セッションは作らない。
	e.db.setDisabled("a@example.com", true)
	if _, _, w := e.passkeyLogin(a, ""); w.Code != http.StatusForbidden || replyOf(t, w).Error != msgDisabled || setCookies(w)[sessionCookieName] != "" {
		t.Errorf("disabled: %d %s", w.Code, w.Body.String())
	}
	if au := e.db.lastAudit(); au.Action != auditLoginDisabled || au.Detail["method"] != db.MethodPasskey {
		t.Errorf("audit = %+v", au)
	}
	// 署名が正しくない応答では、無効の案内を出さない（誤りの文だけ）。
	a.NoUV = true
	if _, _, w := e.passkeyLogin(a, ""); !failed(w) {
		t.Errorf("disabled with a bad response: %d %s", w.Code, w.Body.String())
	}
	a.NoUV = false
	e.db.setDisabled("a@example.com", false)

	// 役割が運用担当（C）に変わったアカウントのパスキーでは、顧客の入口から入れない（誤りの文だけ。LI3-8）。
	// 本物の DB は役割の変更でパスキーを消すが、変更とログインが重なった場合の守り。
	e.db.setRole("a@example.com", authz.Operator)
	if _, _, w := e.passkeyLogin(a, ""); !failed(w) || strings.Contains(w.Body.String(), "無効") {
		t.Errorf("operator: %d %s", w.Code, w.Body.String())
	}
}

// TestPasskeyEnrollRefusals は、パスキーの登録を断る場合を確かめる。
func TestPasskeyEnrollRefusals(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)

	// 招待のセッションがなければ、登録の口は使えない。
	if w := e.postJSON("/enroll/passkey/begin", nil, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("without a session: %d", w.Code)
	}
	// ログイン済み（完全なセッション）では、招待の登録の口は使えない（追加は自分の画面。手順 ④）。
	full := e.session("a@example.com", nil)
	if w := e.postJSON("/enroll/passkey/begin", map[string]string{sessionCookieName: full}, nil); w.Code != http.StatusConflict {
		t.Errorf("full session: %d", w.Code)
	}
	// 本人確認のない認証器では登録できない。何も残らず、招待のセッションも続く。
	enroll := e.enrollSession("a@example.com")
	noUV := passkeytest.New(loginOrigin)
	noUV.NoUV = true
	if _, w := e.enrollPasskey(enroll, noUV, ""); w.Code != http.StatusUnprocessableEntity || replyOf(t, w).Error != msgPasskeyEnrollFailed {
		t.Errorf("without user verification: %d %s", w.Code, w.Body.String())
	}
	if len(e.passkeysOf("a@example.com")) != 0 {
		t.Error("a passkey without user verification was stored")
	}
	// 別の画面でパスワードを先に登録していれば、パスキーは登録しない（招待で登録するのは 1 つの方式）。
	e.give("a@example.com", goodPassword)
	if _, w := e.enrollPasskey(enroll, passkeytest.New(loginOrigin), ""); w.Code != http.StatusConflict {
		t.Errorf("after a password: %d %s", w.Code, w.Body.String())
	}
	// 儀式のデータは、ほかの利用者の招待のセッションでは使えない。
	enrollB := e.enrollSession("b@example.com")
	begin := e.postJSON("/enroll/passkey/begin", map[string]string{sessionCookieName: enrollB}, nil)
	body, _ := passkeytest.New(loginOrigin).Create(begin.Body.Bytes())
	enrollA2 := e.enrollSession("a@example.com")
	if w := e.postJSON("/enroll/passkey/finish", map[string]string{sessionCookieName: enrollA2, flowCookieName: setCookies(begin)[flowCookieName]}, body); w.Code != http.StatusConflict {
		t.Errorf("another user's ceremony: %d", w.Code)
	}
}

// setDisabled と setRole は、偽の DB のアカウントを書き換える。
func (f *fakeDB) setDisabled(email string, disabled bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.accounts[email]
	a.Disabled = disabled
	f.accounts[email] = a
}

func (f *fakeDB) setRole(email string, role authz.Role) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.accounts[email]
	a.Role, a.TenantID, a.TenantName = role, 0, ""
	f.accounts[email] = a
}

// hasAudit は、action の監査ログがあるか。
func (f *fakeDB) hasAudit(action string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.audit {
		if a.Action == action {
			return true
		}
	}
	return false
}
