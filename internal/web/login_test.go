package web

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/access"
	"github.com/oyaguma3/aka-ossbss/internal/audit"
	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/kek"
	"github.com/oyaguma3/aka-ossbss/internal/login"
)

// 顧客の入口（設計概要 §5.2・§5.6。手順 ①）の試験。

const loginOrigin = "https://portal.example.com"

// fakeLoginSession は偽の DB のセッション（持ち主はメールアドレスで持つ）。
type fakeLoginSession struct {
	db.LoginSession
	email string
}

func (f *fakeDB) LoginSessionByToken(_ context.Context, tokenHash []byte) (db.LoginSession, db.Account, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return db.LoginSession{}, db.Account{}, f.err
	}
	s, ok := f.loginSessions[hex.EncodeToString(tokenHash)]
	if !ok {
		return db.LoginSession{}, db.Account{}, db.ErrNotFound
	}
	return s.LoginSession, f.accounts[s.email], nil
}

func (f *fakeDB) TouchLoginSession(_ context.Context, id int64, now time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.loginSessions {
		if s.ID == id && s.LastSeenAt.Before(now) {
			s.LastSeenAt = now
			f.loginTouches++
		}
	}
	return f.err
}

func (f *fakeDB) DeleteLoginSession(_ context.Context, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	for k, s := range f.loginSessions {
		if s.ID == id {
			delete(f.loginSessions, k)
		}
	}
	return nil
}

func (f *fakeDB) sessionCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.loginSessions)
}

// headerIdent は、試験用の運用の入口の利用者の決め方（ヘッダー X-Test-Email を Access の JWT の代わりにする）。
type headerIdent struct{}

func (headerIdent) Identify(r *http.Request) (string, error) {
	if e := r.Header.Get("X-Test-Email"); e != "" {
		return e, nil
	}
	return "", access.ErrInvalid
}
func (headerIdent) ClientIP(*http.Request) string { return "198.51.100.7" }
func (headerIdent) Dev() bool                     { return false }

// loginEnv は、顧客の入口を開いた画面（運用の入口 ops と顧客の入口 cust）。時計は now を進めて動かす。
type loginEnv struct {
	t      *testing.T
	db     *fakeDB
	now    time.Time
	logs   *bytes.Buffer
	ops    http.Handler
	cust   http.Handler
	kek    *kek.KEK
	hasher *countingHasher
}

// testHasher は試験用の軽い値のハッシュの部品。
func testHasher(t *testing.T) *countingHasher {
	t.Helper()
	h, err := login.NewHasher(login.Params{Memory: 64, Time: 1, Threads: 1})
	if err != nil {
		t.Fatal(err)
	}
	return &countingHasher{Hasher: h}
}

func newLoginEnv(t *testing.T, origin string) *loginEnv {
	t.Helper()
	e := &loginEnv{t: t, db: newFakeDB(), now: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), logs: &bytes.Buffer{}, hasher: testHasher(t)}
	var err error
	if e.kek, err = kek.Generate(io.Discard); err != nil {
		t.Fatal(err)
	}
	h, err := New(Options{Radsec: newFakeRadsec(), Log: slog.New(slog.NewJSONHandler(e.logs, nil)), Version: "test", SiteName: "検証ポータル", DB: e.db,
		Identifier: headerIdent{}, Provisioner: newFakePV(), AuditFiles: audit.NewFiles(t.TempDir(), 14), KEK: e.kek,
		Login: &LoginOptions{Origin: origin, SessionIdle: time.Hour, SessionMax: 12 * time.Hour, Now: func() time.Time { return e.now },
			Hasher: e.hasher, DisplayName: "試験の入口"}})
	if err != nil {
		t.Fatal(err)
	}
	e.ops, e.cust = h.Routes(), h.LoginRoutes()
	return e
}

// session は email の利用者のセッションを作り、クッキーの値を返す。
func (e *loginEnv) session(email string, mod func(*db.LoginSession)) string {
	e.t.Helper()
	value, hash := newToken()
	e.db.login.nextID++
	s := &fakeLoginSession{email: email, LoginSession: db.LoginSession{ID: e.db.login.nextID, AccountID: e.db.accounts[email].ID,
		Kind: db.SessionFull, Method: db.MethodPasskey, CreatedAt: e.now, VerifiedAt: e.now, LastSeenAt: e.now, ExpiresAt: e.now.Add(12 * time.Hour)}}
	if mod != nil {
		mod(&s.LoginSession)
	}
	e.db.mu.Lock()
	e.db.loginSessions[hex.EncodeToString(hash)] = s
	e.db.mu.Unlock()
	return value
}

// req は顧客の入口に要求を送る（cookie が空でなければセッションのクッキーを付ける）。
func (e *loginEnv) req(method, path, cookie string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	var r *http.Request
	if form != nil {
		r = httptest.NewRequest(method, loginOrigin+path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, loginOrigin+path, nil)
	}
	r.Header.Set("Cf-Connecting-IP", "203.0.113.9")
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookie})
	}
	for k, v := range hdr {
		if k == "Host" {
			r.Host = v
			continue
		}
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.cust.ServeHTTP(w, r)
	return w
}

// setCookies は、応答が値を入れたクッキー（消すクッキーを除く）を、名前から値への表で返す。
func setCookies(w *httptest.ResponseRecorder) map[string]string {
	m := map[string]string{}
	for _, c := range w.Result().Cookies() {
		if c.Value != "" && c.MaxAge >= 0 {
			m[c.Name] = c.Value
		}
	}
	return m
}

// cleared は、応答がセッションのクッキーを消しているか。
func cleared(w *httptest.ResponseRecorder) bool {
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookieName && c.Value == "" && c.MaxAge < 0 {
			return true
		}
	}
	return false
}

// TestOpsEntranceWithLogin は、顧客の入口を開いているとき、運用の入口がテナントの利用者（A・B）を断ることを確かめる（LI1-4）。
func TestOpsEntranceWithLogin(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	for _, email := range []string{"a@example.com", "b@example.com"} {
		w := do(e.ops, "GET", "/", map[string]string{"X-Test-Email": email})
		body := w.Body.String()
		if w.Code != http.StatusForbidden || !strings.Contains(body, "このアドレスは運用担当とシステム管理者用です") ||
			!strings.Contains(body, `href="https://portal.example.com/login"`) {
			t.Errorf("%s: %d %s", email, w.Code, body)
		}
	}
	for _, email := range []string{"c@example.com", "d@example.com"} {
		if w := do(e.ops, "GET", "/", map[string]string{"X-Test-Email": email}); w.Code != http.StatusOK {
			t.Errorf("%s: %d", email, w.Code)
		}
	}
	// 運用の入口はセッションのクッキーを見ない。ログインの口もない。
	cookie := e.session("a@example.com", nil)
	if w := do(e.ops, "GET", "/", map[string]string{"Cookie": sessionCookieName + "=" + cookie}); w.Code != http.StatusUnauthorized {
		t.Errorf("session cookie on the operations entrance: %d", w.Code)
	}
	if w := do(e.ops, "GET", "/login", map[string]string{"X-Test-Email": "d@example.com"}); w.Code != http.StatusNotFound {
		t.Errorf("/login on the operations entrance: %d", w.Code)
	}
	// 運用の入口のログアウトは Access のまま。
	if body := do(e.ops, "GET", "/", map[string]string{"X-Test-Email": "d@example.com"}).Body.String(); !strings.Contains(body, accessLogoutURL) || strings.Contains(body, `action="/logout"`) {
		t.Error("the operations entrance should keep the Access logout link")
	}
}

// TestOpsEntranceWithoutLogin は、顧客の入口を開いていなければ、テナントの利用者も運用の入口から入れる（v1.0.0 と同じ）ことを確かめる。
func TestOpsEntranceWithoutLogin(t *testing.T) {
	d := newFakeDB()
	h, err := New(Options{Radsec: newFakeRadsec(), Log: discard, Version: "test", DB: d, Identifier: headerIdent{}, Provisioner: newFakePV()})
	if err != nil {
		t.Fatal(err)
	}
	if h.LoginRoutes() != nil {
		t.Error("LoginRoutes should be nil without the login options")
	}
	if w := do(h.Routes(), "GET", "/", map[string]string{"X-Test-Email": "a@example.com"}); w.Code != http.StatusOK {
		t.Errorf("tenant user: %d", w.Code)
	}
	// 招待は出せない（ボタンを出さず、口も断る）。アカウントの作成は、Access のポリシーの案内のまま。
	admin := map[string]string{"X-Test-Email": "d@example.com"}
	if body := do(h.Routes(), "GET", "/accounts/1", admin).Body.String(); strings.Contains(body, "招待をやり直す") {
		t.Error("the redo button is shown without the customer entrance")
	}
	r := httptest.NewRequest("POST", "http://ossbss.example/accounts/1/invite", strings.NewReader("from_role=tenant_user&from_tenant=10"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-Test-Email", "d@example.com")
	w := httptest.NewRecorder()
	h.Routes().ServeHTTP(w, r)
	if w.Code != http.StatusConflict {
		t.Errorf("invite without the customer entrance: %d", w.Code)
	}
	r = httptest.NewRequest("POST", "http://ossbss.example/accounts", strings.NewReader("email=n@example.com&role=tenant_user&tenant=10"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-Test-Email", "d@example.com")
	w = httptest.NewRecorder()
	h.Routes().ServeHTTP(w, r)
	if body := w.Body.String(); w.Code != http.StatusOK || strings.Contains(body, "/invite?t=") || !strings.Contains(body, "Cloudflare Access のポリシーにも") {
		t.Errorf("create without the customer entrance: %d", w.Code)
	}
}

// TestCustomerEntranceWithoutSession は、ログインしていない要求の扱い（LI1-5）を確かめる。
func TestCustomerEntranceWithoutSession(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	// GET はログインの画面へ。戻る先は同じ origin のパスとクエリ。トップには戻る先を付けない。
	for path, want := range map[string]string{
		"/":                             "/login",
		"/subscribers":                  "/login?next=%2Fsubscribers",
		"/subscribers?state=active&p=2": "/login?next=%2Fsubscribers%3Fstate%3Dactive%26p%3D2",
		"/no-such-page":                 "/login?next=%2Fno-such-page",
	} {
		w := e.req("GET", path, "", nil, nil)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
			t.Errorf("GET %s: %d %q, want %q", path, w.Code, w.Header().Get("Location"), want)
		}
	}
	// htmx の要求は HX-Redirect で、戻る先を付けない。
	if w := e.req("GET", "/subscribers", "", nil, map[string]string{"HX-Request": "true"}); w.Code != http.StatusOK || w.Header().Get("HX-Redirect") != "/login" {
		t.Errorf("htmx: %d %q", w.Code, w.Header().Get("HX-Redirect"))
	}
	// GET 以外は 401。
	w := e.req("POST", "/subscribers/440100000000001/state", "", url.Values{"state": {"inactive"}}, nil)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `href="/login"`) {
		t.Errorf("POST: %d %s", w.Code, w.Body.String())
	}
	// Access の JWT や、運用の入口の利用者の決め方は見ない。
	if w := e.req("GET", "/subscribers", "", nil, map[string]string{"X-Test-Email": "d@example.com", access.Header: "x.y.z"}); w.Code != http.StatusSeeOther {
		t.Errorf("with an Access token: %d", w.Code)
	}
	// /healthz と静的ファイルは、セッションも Host も見ない。
	if w := e.req("GET", "/healthz", "", nil, map[string]string{"Host": "127.0.0.1:8447"}); w.Code != http.StatusOK {
		t.Errorf("healthz: %d", w.Code)
	}
	// ほかのホスト名では、ログインの画面も出さない。
	for _, path := range []string{"/login", "/", "/subscribers"} {
		if w := e.req("GET", path, "", nil, map[string]string{"Host": "ossbss.example.com"}); w.Code != http.StatusMisdirectedRequest {
			t.Errorf("another host %s: %d", path, w.Code)
		}
	}
	if w := e.req("GET", "/login", "", nil, map[string]string{"Host": "PORTAL.example.com"}); w.Code != http.StatusOK {
		t.Errorf("host in another case: %d", w.Code)
	}
}

// TestCustomerSession は、セッションで入れること、最後の操作の時刻を 1 分に 1 回まで書くこと、期限を確かめる。
func TestCustomerSession(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	cookie := e.session("a@example.com", nil)
	w := e.req("GET", "/", cookie, nil, nil)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "a@example.com") || !strings.Contains(body, `<form method="post" action="/logout">`) ||
		strings.Contains(body, accessLogoutURL) || strings.Contains(body, "開発用の設定") {
		t.Fatalf("home: %d %s", w.Code, body)
	}
	if w := e.req("GET", "/subscribers", cookie, nil, nil); w.Code != http.StatusOK {
		t.Errorf("subscribers: %d", w.Code)
	}
	// テナントの利用者の権限のまま（システム管理者だけの画面は 403）。
	if w := e.req("GET", "/tenants", cookie, nil, nil); w.Code != http.StatusForbidden {
		t.Errorf("tenants: %d", w.Code)
	}
	if e.db.loginTouches != 0 {
		t.Errorf("touches right after login = %d", e.db.loginTouches)
	}
	// 1 分たつまでは書かない。たったら 1 回書く。
	e.now = e.now.Add(59 * time.Second)
	e.req("GET", "/", cookie, nil, nil)
	if e.db.loginTouches != 0 {
		t.Errorf("touches within a minute = %d", e.db.loginTouches)
	}
	e.now = e.now.Add(2 * time.Second)
	e.req("GET", "/", cookie, nil, nil)
	e.req("GET", "/", cookie, nil, nil)
	if e.db.loginTouches != 1 {
		t.Errorf("touches after a minute = %d", e.db.loginTouches)
	}

	// 無操作の期限: 最後の操作から 1 時間ちょうどで切れる。行を消し、クッキーを消し、ログインの画面へ送る。
	e.now = e.now.Add(time.Hour - time.Second)
	if w := e.req("GET", "/", cookie, nil, nil); w.Code != http.StatusOK {
		t.Fatalf("just before the idle limit: %d", w.Code)
	}
	e.now = e.now.Add(time.Hour)
	w = e.req("GET", "/subscribers", cookie, nil, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?expired=1&next=%2Fsubscribers" || !cleared(w) || e.db.sessionCount() != 0 {
		t.Errorf("idle: %d %q cleared=%v sessions=%d", w.Code, w.Header().Get("Location"), cleared(w), e.db.sessionCount())
	}

	// 絶対の期限: 使い続けていても、作ってから 12 時間で切れる。
	cookie = e.session("b@example.com", nil)
	for range 23 {
		e.now = e.now.Add(30 * time.Minute)
		if w := e.req("GET", "/", cookie, nil, nil); w.Code != http.StatusOK {
			t.Fatalf("within the absolute limit: %d", w.Code)
		}
	}
	e.now = e.now.Add(30 * time.Minute)
	if w := e.req("GET", "/", cookie, nil, nil); w.Code != http.StatusSeeOther || !cleared(w) || e.db.sessionCount() != 0 {
		t.Errorf("absolute: %d cleared=%v sessions=%d", w.Code, cleared(w), e.db.sessionCount())
	}
}

// TestCustomerSessionRefused は、使えないセッション（役割が違う、無効、消された、形が違う、招待のセッション）を確かめる。
func TestCustomerSessionRefused(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	gone := func(name, cookie string, left int) {
		t.Helper()
		w := e.req("GET", "/", cookie, nil, nil)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?expired=1" || !cleared(w) || e.db.sessionCount() != left {
			t.Errorf("%s: %d %q cleared=%v sessions=%d", name, w.Code, w.Header().Get("Location"), cleared(w), e.db.sessionCount())
		}
	}
	// 運用担当・システム管理者のアカウントのセッション（役割が後から変わったとき）は使えず、行を消す。
	gone("operator", e.session("c@example.com", nil), 0)
	gone("system admin", e.session("d@example.com", nil), 0)
	// 無効のアカウント。
	cookie := e.session("b@example.com", nil)
	acc := e.db.accounts["b@example.com"]
	acc.Disabled = true
	e.db.accounts["b@example.com"] = acc
	gone("disabled", cookie, 0)
	// 消されたセッション、形の違うクッキー。
	unknown, _ := newToken()
	gone("unknown token", unknown, 0)
	gone("malformed", "not-a-token", 0)

	// 招待のセッションは、資格情報の登録の口だけで使える。ほかの画面は開けず、登録の画面へ送る（消さない）。
	enroll := e.session("a@example.com", func(s *db.LoginSession) { s.Kind, s.ExpiresAt = db.SessionEnroll, e.now.Add(30*time.Minute) })
	for _, path := range []string{"/", "/subscribers", "/accounts"} {
		w := e.req("GET", path, enroll, nil, nil)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/enroll" || cleared(w) || e.db.sessionCount() != 1 {
			t.Errorf("enroll %s: %d %q cleared=%v sessions=%d", path, w.Code, w.Header().Get("Location"), cleared(w), e.db.sessionCount())
		}
	}
	if w := e.req("POST", "/subscribers/440100000000001/state", enroll, url.Values{"state": {"inactive"}}, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/enroll" {
		t.Errorf("enroll POST: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := e.req("GET", "/enroll", enroll, nil, nil); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `action="/logout"`) {
		t.Errorf("enroll page: %d", w.Code)
	}
	// 30 分で切れる。
	e.now = e.now.Add(30 * time.Minute)
	gone("enroll expired", enroll, 0)
	e.now = e.now.Add(-30 * time.Minute)

	// DB を使えなければ 503（ログインの画面へは送らない）。
	cookie = e.session("a@example.com", nil)
	e.db.err = context.DeadlineExceeded
	if w := e.req("GET", "/", cookie, nil, nil); w.Code != http.StatusServiceUnavailable {
		t.Errorf("db error: %d", w.Code)
	}
}

// TestLoginPage は、ログインの画面と、手順 ① では誰も入れないこと（LI1-2）を確かめる。
func TestLoginPage(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	w := e.req("GET", "/login", "", nil, nil)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, `<form method="post" action="/login"`) || !strings.Contains(body, `name="password"`) ||
		w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("login page: %d %s", w.Code, body)
	}
	// 案内の文。
	if body := e.req("GET", "/login?expired=1", "", nil, nil).Body.String(); !strings.Contains(body, "時間が経ったのでログアウトしました") {
		t.Error("expired notice is missing")
	}
	if body := e.req("GET", "/login?out=1", "", nil, nil).Body.String(); !strings.Contains(body, "ログアウトしました。") {
		t.Error("logout notice is missing")
	}
	// 戻る先は、同じ origin のパスだけを画面に持つ。
	if body := e.req("GET", "/login?next=%2Fsubscribers%3Fp%3D2", "", nil, nil).Body.String(); !strings.Contains(body, `name="next" value="/subscribers?p=2"`) {
		t.Errorf("next is not kept: %s", body)
	}
	if body := e.req("GET", "/login?next=https%3A%2F%2Fevil.example%2F", "", nil, nil).Body.String(); !strings.Contains(body, `name="next" value=""`) {
		t.Errorf("an outside next is kept: %s", body)
	}

	// 送信: 資格情報がまだないので、だれでも同じ誤りの文。セッションは作らず、パスワードは画面にもログにも残さない。
	for _, email := range []string{"a@example.com", "nobody@example.com", "d@example.com", " A@Example.com ", "bad address"} {
		w := e.req("POST", "/login", "", url.Values{"email": {email}, "password": {"correct horse battery staple"}, "next": {"/subscribers"}}, nil)
		body := w.Body.String()
		if w.Code != http.StatusUnauthorized || !strings.Contains(body, msgLoginFailed) || len(setCookies(w)) != 0 ||
			strings.Contains(body, "correct horse") || !strings.Contains(body, `name="next" value="/subscribers"`) {
			t.Errorf("%q: %d cookies=%v %s", email, w.Code, setCookies(w), body)
		}
	}
	logs := e.logs.String()
	if !strings.Contains(logs, `"event_id":"LOGIN_FAILED"`) || !strings.Contains(logs, `"email":"a@example.com"`) || !strings.Contains(logs, `"remote":"203.0.113.9"`) {
		t.Errorf("log: %s", logs)
	}
	if strings.Contains(logs, "correct horse") || strings.Contains(logs, "bad address") {
		t.Errorf("the log has a value that must not be recorded: %s", logs)
	}

	// ログイン済みなら、ログインの画面は戻る先（なければトップ）へ送る。
	cookie := e.session("a@example.com", nil)
	if w := e.req("GET", "/login", cookie, nil, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Errorf("logged in: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := e.req("GET", "/login?next=%2Fsessions", cookie, nil, nil); w.Header().Get("Location") != "/sessions" {
		t.Errorf("logged in with next: %q", w.Header().Get("Location"))
	}
	if w := e.req("GET", "/login?next=%2F%2Fevil.example", cookie, nil, nil); w.Header().Get("Location") != "/" {
		t.Errorf("logged in with an outside next: %q", w.Header().Get("Location"))
	}
}

func TestLogout(t *testing.T) {
	e := newLoginEnv(t, loginOrigin)
	cookie := e.session("b@example.com", nil)
	other := e.session("a@example.com", nil)

	// 他のサイトからの POST は受けない（セッションは残る）。
	if w := e.req("POST", "/logout", cookie, nil, map[string]string{"Sec-Fetch-Site": "cross-site"}); w.Code != http.StatusForbidden || e.db.sessionCount() != 2 {
		t.Errorf("cross-site: %d sessions=%d", w.Code, e.db.sessionCount())
	}
	// GET では消さない。
	if w := e.req("GET", "/logout", cookie, nil, nil); w.Code == http.StatusSeeOther || e.db.sessionCount() != 2 {
		t.Errorf("GET /logout: %d sessions=%d", w.Code, e.db.sessionCount())
	}

	w := e.req("POST", "/logout", cookie, nil, map[string]string{"Sec-Fetch-Site": "same-origin"})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?out=1" || !cleared(w) || e.db.sessionCount() != 1 {
		t.Fatalf("logout: %d %q cleared=%v sessions=%d", w.Code, w.Header().Get("Location"), cleared(w), e.db.sessionCount())
	}
	a := e.db.lastAudit()
	if a.Action != auditLoginLogout || a.ActorEmail != "b@example.com" || a.ActorRole != authz.TenantAdmin || a.TenantID != 10 ||
		a.Target != "b@example.com" || a.Remote != "203.0.113.9" {
		t.Errorf("audit = %+v", a)
	}
	// 消したセッションのクッキーは使えない。ほかの人のセッションは残る。
	if w := e.req("GET", "/", cookie, nil, nil); w.Code != http.StatusSeeOther {
		t.Errorf("after logout: %d", w.Code)
	}
	if w := e.req("GET", "/", other, nil, nil); w.Code != http.StatusOK {
		t.Errorf("another session: %d", w.Code)
	}
	// ログインしていないログアウトは、ログインの画面へ送るだけ。
	if w := e.req("POST", "/logout", "", nil, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Errorf("logout without a session: %d %q", w.Code, w.Header().Get("Location"))
	}
}

// TestSessionCookie は、セッションのクッキーの名前と属性（設計概要 §5.6）を確かめる。
func TestSessionCookie(t *testing.T) {
	hasher := testHasher(t)
	l, err := newLogin(LoginOptions{Origin: loginOrigin, SessionIdle: time.Hour, SessionMax: 12 * time.Hour, Hasher: hasher})
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2026, 12, 1, 21, 0, 0, 0, time.UTC)
	c := l.sessionCookie("value", exp)
	if c.Name != "__Host-ossbss_session" || c.Path != "/" || c.Domain != "" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode ||
		!c.Expires.Equal(exp) || c.MaxAge != 0 {
		t.Errorf("cookie = %+v", c)
	}
	if c := l.sessionCookie("", time.Time{}); c.Name != "__Host-ossbss_session" || c.MaxAge >= 0 || !c.Secure || !c.HttpOnly || c.Path != "/" {
		t.Errorf("clearing cookie = %+v", c)
	}
	// 手元の確かめ用の http://localhost では、__Host- と Secure を外す。
	local, err := newLogin(LoginOptions{Origin: "http://localhost:18447", SessionIdle: time.Hour, SessionMax: 12 * time.Hour, Hasher: hasher})
	if err != nil {
		t.Fatal(err)
	}
	if c := local.sessionCookie("value", exp); c.Name != "ossbss_session" || c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || local.host != "localhost:18447" {
		t.Errorf("local cookie = %+v, host %q", c, local.host)
	}
	for _, bad := range []LoginOptions{
		{Origin: "portal.example.com", SessionIdle: time.Hour, SessionMax: time.Hour, Hasher: hasher},
		{Origin: "https://portal.example.com/", SessionIdle: time.Hour, SessionMax: time.Hour, Hasher: hasher},
		{Origin: "https://portal.example.com", SessionMax: time.Hour, Hasher: hasher},
		{Origin: "https://portal.example.com", SessionIdle: time.Hour, SessionMax: time.Hour},
	} {
		if _, err := newLogin(bad); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

func TestToken(t *testing.T) {
	v1, h1 := newToken()
	v2, h2 := newToken()
	if v1 == v2 || bytes.Equal(h1, h2) || len(v1) != 43 || len(h1) != 32 {
		t.Errorf("tokens: %q %q", v1, v2)
	}
	if h, ok := hashToken(v1); !ok || !bytes.Equal(h, h1) {
		t.Error("hashToken does not match newToken")
	}
	for _, bad := range []string{"", "abc", v1 + "A", strings.Repeat("=", 43), v1[:42] + "!"} {
		if _, ok := hashToken(bad); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/":                             "/",
		"/subscribers":                  "/subscribers",
		"/subscribers?state=active":     "/subscribers?state=active",
		"/tenants/10/aps/3":             "/tenants/10/aps/3",
		"":                              "",
		"subscribers":                   "",
		"//evil.example/":               "",
		"/\\evil.example":               "",
		"https://evil.example/":         "",
		"javascript:alert(1)":           "",
		"/login":                        "",
		"/login?next=/x":                "",
		"/logout":                       "",
		"/login/totp":                   "",
		"/invite?t=abc":                 "",
		"/enroll":                       "",
		"/enroll/totp":                  "",
		"/a\nb":                         "",
		"/" + strings.Repeat("a", 2000): "",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}
