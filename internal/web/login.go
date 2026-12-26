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
	"github.com/oyaguma3/aka-ossbss/internal/login"
)

// 顧客の入口（設計概要 §5.2〜§5.6）: テナントの利用者（A・B）が、aka-ossbss のログインで作ったセッションで入る。
// このファイルは入口とセッションの確かめ・ログインの画面・ログアウト（手順 ①）。招待と登録は login_invite.go、
// パスワード＋確認コードのログインと試行の制限は login_password.go（手順 ②）。パスキーは login_passkey.go（手順 ③）。

// LoginOptions は顧客の入口の設定。
type LoginOptions struct {
	// Origin は外から見える origin（https://<顧客用のホスト名>。OSSBSS_LOGIN_ORIGIN を正規化したもの）。
	Origin string
	// SessionIdle と SessionMax はセッションの無操作の期限と絶対の期限。
	SessionIdle time.Duration
	SessionMax  time.Duration
	// Now は今の時刻（nil なら time.Now。試験で差し替える）。
	Now func() time.Time
	// Hasher はパスワードのハッシュ（login.Hasher）。DisplayName は認証アプリに出る名前（OSSBSS_LOGIN_DISPLAY_NAME）。
	Hasher      PasswordHasher
	DisplayName string
}

// PasswordHasher はパスワードのハッシュの計算（*login.Hasher が満たす）。どの失敗の道でも、Verify か Waste のどちらかを
// ちょうど 1 回呼ぶ（応答の時間をそろえる。設計概要 §5.5。LG7）。
type PasswordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
	Verify(ctx context.Context, password, encoded string) (ok, rehash bool, err error)
	Waste(ctx context.Context, password string) error
}

// loginSetup は顧客の入口の設定（確かめて、使う形にしたもの）。
type loginSetup struct {
	origin string
	// host は要求の Host と比べる値（origin のホスト名とポート）。
	host string
	// secure は origin が https か（手元の確かめ用の http://localhost では false）。
	secure bool
	idle   time.Duration
	max    time.Duration
	now    func() time.Time
	hasher PasswordHasher
	// displayName は認証アプリに出る名前。
	displayName string
	// passkeys はパスキーの儀式（RP ID は origin のホスト名）。
	passkeys *login.Passkeys
}

// セッションのクッキーの名前（設計概要 §5.6）。https の origin では __Host-（Secure・Path=/・Domain なしをブラウザーが強制する）を付ける。
// http://localhost（手元の確かめ用）では、__Host- と Secure を付けられないので外す。
const (
	sessionCookieName      = "__Host-ossbss_session"
	sessionCookieNameLocal = "ossbss_session"
	// flowCookie は途中の状態（確認コードの画面、確認コードの登録）、hintCookie は登録の後のログインの画面に入れておくメールアドレス。
	flowCookie = "ossbss_flow"
	hintCookie = "ossbss_login_hint"
)

func newLogin(o LoginOptions) (*loginSetup, error) {
	u, err := url.Parse(o.Origin)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || o.Origin != u.Scheme+"://"+u.Host {
		return nil, fmt.Errorf("web: login origin %q must be scheme://host", o.Origin)
	}
	if o.SessionIdle <= 0 || o.SessionMax <= 0 {
		return nil, errors.New("web: login session limits are required")
	}
	if o.Hasher == nil {
		return nil, errors.New("web: the password hasher is required for the customer entrance")
	}
	l := &loginSetup{origin: o.Origin, host: u.Host, secure: u.Scheme == "https", idle: o.SessionIdle, max: o.SessionMax, now: o.Now,
		hasher: o.Hasher, displayName: cmp.Or(o.DisplayName, defaultSiteName)}
	if l.now == nil {
		l.now = time.Now
	}
	if l.passkeys, err = login.NewPasskeys(o.Origin, l.displayName); err != nil {
		return nil, fmt.Errorf("web: %w", err)
	}
	return l, nil
}

func (l *loginSetup) cookieName() string { return l.prefixed("ossbss_session") }

// prefixed はクッキーの名前を返す。https の origin では __Host- を付ける。
func (l *loginSetup) prefixed(name string) string {
	if l.secure {
		return "__Host-" + name
	}
	return name
}

// shortCookie は、短い間だけ使うクッキー（途中の状態、ログインの画面に入れておくメールアドレス）を作る。
// 同じサイトの中の画面の移り変わりでだけ送らせる（SameSite=Strict）。value が空なら、消すクッキー。
func (l *loginSetup) shortCookie(name, value string, maxAge time.Duration) *http.Cookie {
	c := &http.Cookie{Name: l.prefixed(name), Value: value, Path: "/", Secure: l.secure, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if value == "" {
		c.MaxAge = -1
	} else {
		c.MaxAge = int(maxAge.Seconds())
	}
	return c
}

// sessionCookie はセッションのクッキーを作る。value が空なら、消すクッキー。
func (l *loginSetup) sessionCookie(value string, expires time.Time) *http.Cookie {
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
	now := h.login.now()
	// 招待のセッションは 30 分の絶対の期限だけ（無操作の期限は見ない）。
	idle := h.login.idle
	if s.Kind == db.SessionEnroll {
		idle = h.login.max
	}
	if !now.Before(s.ExpiresAt) || now.Sub(s.LastSeenAt) >= idle || u.Disabled || !u.Role.TenantScoped() {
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
// （GET 以外は 401）。ログイン・ログアウト・招待の確認の口（openPath）は、セッションがなくても通す。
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
		open := openPath(r.URL.Path)
		switch {
		case state == sessionOK && s.Kind == db.SessionEnroll:
			// 招待のセッションは、資格情報の登録の口だけで使える（設計概要 §5.4）。ほかの画面は開けず、登録の画面へ送る。
			// 画面の利用者（userFrom）には入れない（メニューを出さず、ほかの操作の権限を持たせない）。
			if info, ok := r.Context().Value(reqInfoKey{}).(*reqInfo); ok {
				info.email = u.Email
			}
			if !open && !strings.HasPrefix(r.URL.Path, "/enroll") {
				seeOther(w, r, "/enroll")
				return
			}
			r = r.WithContext(context.WithValue(context.WithValue(r.Context(), sessionKey{}, s), enrollKey{}, u))
		case state == sessionOK:
			if info, ok := r.Context().Value(reqInfoKey{}).(*reqInfo); ok {
				info.email = u.Email
			}
			r = r.WithContext(context.WithValue(withUser(r.Context(), u), sessionKey{}, s))
		case !open:
			h.toLogin(w, r, state == sessionGone)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// openPath は、セッションがなくても通す顧客の入口のパスか（ログイン、確認コードの画面、パスキーのログイン、ログアウト、招待の確認）。
func openPath(path string) bool {
	switch path {
	case "/login", "/login/totp", "/login/passkey/begin", "/login/passkey/finish", "/logout", "/invite":
		return true
	}
	return false
}

type enrollKey struct{}

// enrollUser は、招待のセッションの持ち主を返す（招待のセッションの要求だけ）。
func enrollUser(ctx context.Context) (db.Account, bool) {
	u, ok := ctx.Value(enrollKey{}).(db.Account)
	return u, ok
}

// fullSession は、要求が完全なセッション（ログイン済み）か。
func fullSession(ctx context.Context) bool {
	s, ok := sessionFrom(ctx)
	return ok && s.Kind == db.SessionFull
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
	if openPath(u.Path) || strings.HasPrefix(u.Path, "/enroll") {
		return ""
	}
	return u.RequestURI()
}

// msgLoginFailed は、ログインの誤りの文（設計概要 §5.5。LG7）。登録がない・パスワードが違う・資格情報を持たない・
// 確認コードが違う・締め出し中のどれでも、この 1 つだけを返す。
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

// loginPage はログインの画面（1 画面目）を出す。ログイン済みなら、戻る先（なければトップ）へ送る。
func (h *Handler) loginPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	next := safeNext(q.Get("next"))
	if fullSession(r.Context()) {
		seeOther(w, r, cmp.Or(next, "/"))
		return
	}
	d := loginData{Next: next}
	switch {
	case q.Get("enrolled") != "":
		d.Notice = "登録が済みました。ログインしてください。確認コードは、登録の確認に使ったものの次に出るコードを入力してください。"
		if q.Get("enrolled") == "passkey" {
			d.Notice = "登録が済みました。「パスキーでログイン」からログインしてください。"
		}
		// 登録の後は、メールアドレスを入れておく（1 回だけ）。
		if c, err := r.Cookie(h.login.prefixed(hintCookie)); err == nil && authz.ValidEmail(c.Value) {
			d.Email = c.Value
		}
		http.SetCookie(w, h.login.shortCookie(hintCookie, "", 0))
	case q.Get("expired") != "":
		d.Notice = "時間が経ったのでログアウトしました。ログインし直してください。"
	case q.Get("again") != "":
		d.Notice = "時間が経ちました。もう一度ログインしてください。"
	case q.Get("out") != "":
		d.Notice = "ログアウトしました。"
	}
	h.render(w, r, http.StatusOK, "login", "ログイン", d)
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
	// 招待のセッション（登録の途中でやめた）は、ログインではないので監査ログに残さない。
	if u := userFrom(r.Context()); u.Email != "" {
		h.record(r, auditLoginLogout, u.Email, u.TenantID, nil)
	}
	http.SetCookie(w, h.login.sessionCookie("", time.Time{}))
	seeOther(w, r, "/login?out=1")
}
