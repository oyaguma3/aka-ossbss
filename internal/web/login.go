package web

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
)

// 顧客の入口（設計概要 §5.2〜§5.6）: テナントの利用者（A・B）が、aka-ossbss のログインで作ったセッションで入る。
// 手順 ①（LI1-1〜LI1-8）では、入口・セッションの確かめ・ログインの画面の骨組み・ログアウトまでを作る。
// 資格情報（パスワード＋確認コード、パスキー）と招待は手順 ②・③ で足すので、今はログインに成功する道がない。

// LoginOptions は顧客の入口の設定。
type LoginOptions struct {
	// Origin は外から見える origin（https://<顧客用のホスト名>。OSSBSS_LOGIN_ORIGIN を正規化したもの）。
	Origin string
	// SessionIdle と SessionMax はセッションの無操作の期限と絶対の期限。
	SessionIdle time.Duration
	SessionMax  time.Duration
	// Now は今の時刻（nil なら time.Now。試験で差し替える）。
	Now func() time.Time
}

// login は顧客の入口の設定（確かめて、使う形にしたもの）。
type login struct {
	origin string
	// host は要求の Host と比べる値（origin のホスト名とポート）。
	host string
	// secure は origin が https か（手元の確かめ用の http://localhost では false）。
	secure bool
	idle   time.Duration
	max    time.Duration
	now    func() time.Time
}

// セッションのクッキーの名前（設計概要 §5.6）。https の origin では __Host-（Secure・Path=/・Domain なしをブラウザーが強制する）を付ける。
// http://localhost（手元の確かめ用）では、__Host- と Secure を付けられないので外す。
const (
	sessionCookieName      = "__Host-ossbss_session"
	sessionCookieNameLocal = "ossbss_session"
)

func newLogin(o LoginOptions) (*login, error) {
	u, err := url.Parse(o.Origin)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || o.Origin != u.Scheme+"://"+u.Host {
		return nil, fmt.Errorf("web: login origin %q must be scheme://host", o.Origin)
	}
	if o.SessionIdle <= 0 || o.SessionMax <= 0 {
		return nil, errors.New("web: login session limits are required")
	}
	l := &login{origin: o.Origin, host: u.Host, secure: u.Scheme == "https", idle: o.SessionIdle, max: o.SessionMax, now: o.Now}
	if l.now == nil {
		l.now = time.Now
	}
	return l, nil
}

func (l *login) cookieName() string {
	if l.secure {
		return sessionCookieName
	}
	return sessionCookieNameLocal
}

// sessionCookie はセッションのクッキーを作る。value が空なら、消すクッキー。
func (l *login) sessionCookie(value string, expires time.Time) *http.Cookie {
	c := &http.Cookie{Name: l.cookieName(), Value: value, Path: "/", Secure: l.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if value == "" {
		c.MaxAge = -1
	} else {
		c.Expires = expires
	}
	return c
}

// tokenBytes はセッションと途中の状態のトークンの長さ（乱数）。
const tokenBytes = 32

// newToken はクッキーに入れる値（乱数 32 バイトの base64url）と、DB に持つその SHA-256 を返す。
func newToken() (value string, hash []byte) {
	b := make([]byte, tokenBytes)
	rand.Read(b)
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(b), sum[:]
}

// hashToken は、クッキーの値から DB を引く SHA-256 を返す。形が違えば false（DB を引かない）。
func hashToken(value string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(b) != tokenBytes {
		return nil, false
	}
	sum := sha256.Sum256(b)
	return sum[:], true
}

type sessionKey struct{}

// sessionFrom は要求のセッションを返す（顧客の入口で、authenticateSession を通った要求だけ）。
func sessionFrom(ctx context.Context) (db.LoginSession, bool) {
	s, ok := ctx.Value(sessionKey{}).(db.LoginSession)
	return s, ok
}

// sessionState は要求のクッキーから読んだセッションの状態。
type sessionState int

const (
	// sessionNone はクッキーがない。
	sessionNone sessionState = iota
	// sessionGone はクッキーはあるが使えない（期限切れ、消された、持ち主が無効・役割が違う、形が違う）。
	sessionGone
	// sessionOK は使える。
	sessionOK
)

// touchInterval は、最後の操作の時刻を書く間隔の下限（要求のたびには書かない。設計概要 §5.6）。
const touchInterval = time.Minute

// loadSession は要求のクッキーから、使えるセッションとその持ち主を返す。
// 無操作と絶対の期限、持ち主が無効でないこと、役割がテナントの利用者（A・B）であることを、要求のたびに確かめる。
// 使えなくなったセッションの行は消す。
func (h *Handler) loadSession(r *http.Request) (db.LoginSession, db.Account, sessionState, error) {
	c, err := r.Cookie(h.login.cookieName())
	if err != nil || c.Value == "" {
		return db.LoginSession{}, db.Account{}, sessionNone, nil
	}
	hash, ok := hashToken(c.Value)
	if !ok {
		return db.LoginSession{}, db.Account{}, sessionGone, nil
	}
	ctx, cancel := dbContext(r)
	defer cancel()
	s, u, err := h.db.LoginSessionByToken(ctx, hash)
	if errors.Is(err, db.ErrNotFound) {
		return db.LoginSession{}, db.Account{}, sessionGone, nil
	}
	if err != nil {
		return db.LoginSession{}, db.Account{}, sessionNone, err
	}
	if s.Kind != db.SessionFull {
		// 招待のセッション（手順 ②）は、資格情報の登録の口だけで使う。ほかの画面では、ログインしていないのと同じ。
		return db.LoginSession{}, db.Account{}, sessionNone, nil
	}
	now := h.login.now()
	if !now.Before(s.ExpiresAt) || now.Sub(s.LastSeenAt) >= h.login.idle || u.Disabled || !u.Role.TenantScoped() {
		if err := h.db.DeleteLoginSession(ctx, s.ID); err != nil {
			h.log.Warn("cannot delete an unusable login session", "error", err)
		}
		return db.LoginSession{}, db.Account{}, sessionGone, nil
	}
	if now.Sub(s.LastSeenAt) >= touchInterval {
		if err := h.db.TouchLoginSession(ctx, s.ID, now); err != nil {
			h.log.Warn("cannot record the last use of a login session", "error", err)
		} else {
			s.LastSeenAt = now
		}
	}
	return s, u, sessionOK, nil
}

// authenticateSession は顧客の入口で要求の利用者を決める（設計概要 §5.2・§5.6）。
// Cf-Access-Jwt-Assertion は見ない。Host が顧客用のホスト名と違えば 421、セッションがなければログインの画面へ送る
// （GET 以外は 401）。ログインの画面（/login）とログアウト（/logout）は、セッションがなくても通す。
func (h *Handler) authenticateSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isPublic(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if !strings.EqualFold(r.Host, h.login.host) {
			// cloudflared の向け先を取り違えたときに、別のホスト名でログインの画面を出さない。
			h.log.Warn("request for another host on the customer entrance", "host", r.Host, "path", r.URL.Path)
			h.renderError(w, r, http.StatusMisdirectedRequest, "このアドレスでは開けません。")
			return
		}
		s, u, state, err := h.loadSession(r)
		if err != nil {
			h.log.Error("lookup login session", "error", err)
			h.renderError(w, r, http.StatusServiceUnavailable, "データベースに接続できません。しばらくしてから開き直してください。")
			return
		}
		if state == sessionGone {
			http.SetCookie(w, h.login.sessionCookie("", time.Time{}))
		}
		if state == sessionOK {
			if info, ok := r.Context().Value(reqInfoKey{}).(*reqInfo); ok {
				info.email = u.Email
			}
			r = r.WithContext(context.WithValue(withUser(r.Context(), u), sessionKey{}, s))
		} else if r.URL.Path != "/login" && r.URL.Path != "/logout" {
			h.toLogin(w, r, state == sessionGone)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// toLogin は、ログインしていない要求をログインの画面へ送る（LI1-5）。GET はログインの後に元の画面へ戻れるよう、
// 戻る先（同じ origin のパスだけ）を付ける。GET 以外は戻さず 401 を返す（入力はやり直し）。
func (h *Handler) toLogin(w http.ResponseWriter, r *http.Request, expired bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.renderErrorData(w, r, errorData{Status: http.StatusUnauthorized,
			Message:     "ログインしていないか、時間が経ってログアウトしました。ログインし直してから、もう一度操作してください。",
			OutsideLink: "/login", OutsideLabel: "ログインの画面へ"})
		return
	}
	q := url.Values{}
	if expired {
		q.Set("expired", "1")
	}
	// htmx の部分の要求（一覧の続きなど）の URL には戻さない（画面の一部だけが出るため）。
	if next := safeNext(r.URL.RequestURI()); next != "" && next != "/" && !isHTMX(r) {
		q.Set("next", next)
	}
	to := "/login"
	if len(q) > 0 {
		to += "?" + q.Encode()
	}
	seeOther(w, r, to)
}

// safeNext は、ログインの後に戻る先として使ってよい値（同じ origin のパスとクエリ）だけを返す。ほかは空。
// 外の URL（スキームやホストつき、// や \ で始まるもの）へは送らない。
func safeNext(s string) string {
	if s == "" || len(s) > 2000 || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.ContainsAny(s, "\\\r\n\t") {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || !strings.HasPrefix(u.Path, "/") {
		return ""
	}
	if u.Path == "/login" || u.Path == "/logout" {
		return ""
	}
	return u.RequestURI()
}

// msgLoginFailed は、ログインの誤りの文（設計概要 §5.5。LG7）。登録がない・パスワードが違う・資格情報を持たない・
// 締め出し中のどれでも、この 1 つだけを返す。
const msgLoginFailed = "メールアドレス、パスワード、確認コードのいずれかが正しくありません。続けて間違えると、しばらくログインできなくなります。"

// ログアウトの監査ログの操作の名前（設計概要 §5.8）。
const auditLoginLogout = "login.logout"

// loginData はログインの画面の値。
type loginData struct {
	Email  string
	Next   string
	Notice string
	Error  string
}

// loginPage はログインの画面を出す。ログイン済みなら、戻る先（なければトップ）へ送る。
func (h *Handler) loginPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	next := safeNext(q.Get("next"))
	if _, ok := sessionFrom(r.Context()); ok {
		seeOther(w, r, cmp.Or(next, "/"))
		return
	}
	d := loginData{Next: next}
	switch {
	case q.Get("expired") != "":
		d.Notice = "時間が経ったのでログアウトしました。ログインし直してください。"
	case q.Get("out") != "":
		d.Notice = "ログアウトしました。"
	}
	h.render(w, r, http.StatusOK, "login", "ログイン", d)
}

// loginSubmit はログインの 1 画面目の送信を受ける。
// 手順 ① では資格情報がまだないので、いつも誤りの文を返す（誰も入れない。LI1-2）。確かめは手順 ②（パスワード＋確認コード）で足す。
func (h *Handler) loginSubmit(w http.ResponseWriter, r *http.Request) {
	if _, ok := sessionFrom(r.Context()); ok {
		seeOther(w, r, "/")
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "フォームを読めません。画面を開き直してください。")
		return
	}
	// 記録に残すのは、アカウントに使える形のメールアドレスだけ（入力の欄に入れたほかの値を残さない）。
	email := authz.NormalizeEmail(r.PostFormValue("email"))
	logged := email
	if !authz.ValidEmail(email) {
		logged = "(invalid)"
	}
	h.log.InfoContext(r.Context(), "login failed", "event_id", "LOGIN_FAILED", "email", logged, "remote", h.clientIP(r), "reason", "no_credentials")
	if len(email) > 64 {
		email = ""
	}
	h.render(w, r, http.StatusUnauthorized, "login", "ログイン",
		loginData{Email: email, Next: safeNext(r.PostFormValue("next")), Error: msgLoginFailed})
}

// logout はセッションを消してログインの画面へ送る。
func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	s, ok := sessionFrom(r.Context())
	if !ok {
		seeOther(w, r, "/login")
		return
	}
	ctx, cancel := dbContext(r)
	err := h.db.DeleteLoginSession(ctx, s.ID)
	cancel()
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	u := userFrom(r.Context())
	h.record(r, auditLoginLogout, u.Email, u.TenantID, nil)
	http.SetCookie(w, h.login.sessionCookie("", time.Time{}))
	seeOther(w, r, "/login?out=1")
}
