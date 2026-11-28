package web

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/login"
	"github.com/oyaguma3/aka-ossbss/internal/trace"
)

// パスワード＋確認コードのログイン（2 画面）と、試行の制限（設計概要 §5.5。手順 ②）。

// lockRules は締め出しの決まり（LG5）: 利用者（入力されたメールアドレス）ごとに 10 分に 5 回の失敗で 5 分、
// 接続元ごとに 10 分に 30 回の失敗で 10 分。
var lockRules = db.LockRules{
	Email:  db.LockRule{Window: 10 * time.Minute, Max: 5, Duration: 5 * time.Minute},
	Remote: db.LockRule{Window: 10 * time.Minute, Max: 30, Duration: 10 * time.Minute},
}

// flowTTL は、確認コードの画面に進んでから入力するまでの上限。
const flowTTL = 5 * time.Minute

// 監査ログの操作の名前（設計概要 §5.8）。
const (
	auditLoginSuccess  = "login.success"
	auditLoginDisabled = "login.disabled"
	auditLoginLock     = "login.lock"
)

// msgDisabled は、無効のアカウントへの案内。資格情報が全部正しかったときにだけ出す（LG7）。
const msgDisabled = "このアカウントは無効になっています。管理者に連絡してください。"

// remoteUnit は、接続元のアドレスを、試行を数える単位にする（IPv6 は /64 にまとめる。設計概要 §5.2）。
func remoteUnit(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is4() {
		return a.String()
	}
	p, err := a.Prefix(64)
	if err != nil {
		return a.String()
	}
	return p.String()
}

// totpAAD は、確認コードの秘密の値の暗号化の AAD。
func totpAAD(accountID int64) string { return login.TOTPAAD(accountID) }

// totpFlow は、確認コードの画面の途中の状態の中身。
type totpFlow struct {
	Next string `json:"next,omitempty"`
}

// recordAs は、利用者がまだコンテキストにいない要求（ログイン、招待）の監査ログを、acc を操作者として書く。
func (h *Handler) recordAs(r *http.Request, acc db.Account, action string, detail map[string]any) {
	h.rec.Record(r.Context(), db.AuditEntry{ActorEmail: acc.Email, ActorRole: acc.Role, TenantID: acc.TenantID, Action: action,
		Target: acc.Email, Detail: detail, TraceID: trace.From(r.Context()), Remote: h.clientIP(r)})
}

// attempt は試行を 1 行残し、ログに出す。今回の失敗で新しく締め出したら、監査ログと WARN のログにも残す。
// DB に書けなくても、応答は変えない（ログに出す）。
func (h *Handler) attempt(r *http.Request, a db.LoginAttempt, acc db.Account) db.LoginLocked {
	a.Time, a.Remote = h.login.now(), remoteUnit(h.clientIP(r))
	a.AccountID = acc.ID
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), dbTimeout)
	defer cancel()
	locked, err := h.db.RecordLoginAttempt(ctx, a, lockRules)
	if err != nil {
		h.log.ErrorContext(r.Context(), "cannot record a login attempt", "error", err)
	}
	if a.Result != db.AttemptOK {
		h.log.InfoContext(r.Context(), "login failed", "event_id", "LOGIN_FAILED", "email", a.Email, "remote", a.Remote,
			"path", a.Path, "result", a.Result, "reason", a.Reason)
	}
	if locked.Email {
		h.log.WarnContext(r.Context(), "too many failed logins for an address", "event_id", "LOGIN_LOCKED", "email", a.Email, "remote", a.Remote,
			"minutes", int(lockRules.Email.Duration.Minutes()))
		h.rec.Record(ctx, db.AuditEntry{ActorEmail: "system", TenantID: acc.TenantID, Action: auditLoginLock, Target: a.Email,
			Detail: map[string]any{"unit": "email", "minutes": int(lockRules.Email.Duration.Minutes())}, TraceID: trace.From(r.Context()), Remote: h.clientIP(r)})
	}
	if locked.Remote {
		h.log.WarnContext(r.Context(), "too many failed logins from a source", "event_id", "LOGIN_SOURCE_LOCKED", "remote", a.Remote,
			"minutes", int(lockRules.Remote.Duration.Minutes()))
		h.rec.Record(ctx, db.AuditEntry{ActorEmail: "system", Action: auditLoginLock, Target: a.Remote,
			Detail: map[string]any{"unit": "remote", "minutes": int(lockRules.Remote.Duration.Minutes())}, TraceID: trace.From(r.Context()), Remote: h.clientIP(r)})
	}
	return locked
}

// loginBusy は、ハッシュの計算の空きを取れなかったときの 503 を返す。
func (h *Handler) loginBusy(w http.ResponseWriter, r *http.Request) {
	h.log.WarnContext(r.Context(), "too many password checks in progress", "event_id", "LOGIN_BUSY", "remote", h.clientIP(r))
	w.Header().Set("Retry-After", "5")
	h.renderError(w, r, http.StatusServiceUnavailable, "ただいま混み合っています。少し待ってから、もう一度お試しください。")
}

// loginFailed は、1 画面目の誤り（どの理由でも同じ文と同じ応答）を返す。
func (h *Handler) loginFailed(w http.ResponseWriter, r *http.Request, email, next string) {
	http.SetCookie(w, h.login.shortCookie(flowCookie, "", 0))
	h.render(w, r, http.StatusUnauthorized, "login", "ログイン", loginData{Email: email, Next: next, Error: msgLoginFailed})
}

// loginSubmit は 1 画面目（メールアドレスとパスワード）の送信を受ける。パスワードが合っていれば、確認コードの画面へ進める（SD2）。
//
// どの失敗の道でも、応答は同じ（401 と msgLoginFailed）で、パスワードのハッシュの計算をちょうど 1 回通す
// （登録がない・パスワードを持たない・役割が違う・締め出し中でも。設計概要 §5.5。LG7）。
func (h *Handler) loginSubmit(w http.ResponseWriter, r *http.Request) {
	if fullSession(r.Context()) {
		seeOther(w, r, "/")
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "フォームを読めません。画面を開き直してください。")
		return
	}
	// 数える前と引く前に、同じ規則で正規化する。記録に残すのは、アカウントに使える形のメールアドレスだけ。
	email := authz.NormalizeEmail(r.PostFormValue("email"))
	next := safeNext(r.PostFormValue("next"))
	password, okPassword := login.NormalizePassword(r.PostFormValue("password"))
	if len([]rune(password)) > login.MaxPasswordLength {
		password, okPassword = "", false
	}
	shown, logged := email, email
	if !authz.ValidEmail(email) {
		shown, logged = "", ""
	}
	fail := func(acc db.Account, result, reason string) {
		h.attempt(r, db.LoginAttempt{Email: logged, Path: db.AttemptPassword, Result: result, Reason: reason}, acc)
		h.loginFailed(w, r, shown, next)
	}
	// waste は、確かめるハッシュがないときに、同じ重さの計算を 1 回通す。
	waste := func() bool {
		if err := h.login.hasher.Waste(r.Context(), password); err != nil {
			h.loginBusy(w, r)
			return false
		}
		return true
	}

	ctx, cancel := dbContext(r)
	defer cancel()
	locks, err := h.db.LoginLocks(ctx, logged, remoteUnit(h.clientIP(r)), h.login.now())
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	switch {
	case locks.Any():
		// 締め出しの間の試行は数えず、期限も延ばさない。
		reason := "locked_remote"
		if locks.Email {
			reason = "locked_email"
		}
		if waste() {
			fail(db.Account{}, db.AttemptLocked, reason)
		}
		return
	case logged == "" || !okPassword:
		if waste() {
			fail(db.Account{}, db.AttemptFail, "bad_input")
		}
		return
	}
	acc, cred, err := h.db.PasswordByEmail(ctx, email)
	switch {
	case errors.Is(err, db.ErrNotFound):
		if waste() {
			fail(db.Account{}, db.AttemptFail, "no_account")
		}
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	case !acc.Role.TenantScoped():
		// 運用担当とシステム管理者は、顧客の入口からは入れない（設計概要 §5.2）。
		if waste() {
			fail(acc, db.AttemptFail, "role")
		}
		return
	case cred == nil:
		// 招待の前、またはパスキーだけの利用者。
		if waste() {
			fail(acc, db.AttemptFail, "no_password")
		}
		return
	}
	ok, rehash, err := h.login.hasher.Verify(r.Context(), password, cred.Hash)
	switch {
	case errors.Is(err, login.ErrBusy) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		h.loginBusy(w, r)
		return
	case err != nil:
		h.log.ErrorContext(r.Context(), "cannot check a stored password hash", "account", acc.ID, "error", err)
		fail(acc, db.AttemptFail, "bad_hash")
		return
	case !ok:
		fail(acc, db.AttemptFail, "password")
		return
	}
	if rehash {
		// argon2id の設定を変えた後は、正しいパスワードが分かるこの時に計算し直す（失敗してもログインは続ける）。
		if enc, err := h.login.hasher.Hash(r.Context(), password); err == nil {
			if err := h.db.UpdatePasswordHash(ctx, acc.ID, cred.Hash, enc); err != nil {
				h.log.WarnContext(r.Context(), "cannot store the recomputed password hash", "account", acc.ID, "error", err)
			}
		}
	}
	// 2 画面目へ。進んだことは、5 分だけ有効な途中の状態に持つ（無効かどうかは、確認コードが合ってから確かめる）。
	if !h.putTOTPFlow(w, r, acc.ID, next, h.login.now().Add(flowTTL)) {
		return
	}
	seeOther(w, r, "/login/totp")
}

// putTOTPFlow は、確認コードの画面の途中の状態を置き、そのクッキーを付ける。失敗したら 503 を返して false。
func (h *Handler) putTOTPFlow(w http.ResponseWriter, r *http.Request, accountID int64, next string, expires time.Time) bool {
	data, err := json.Marshal(totpFlow{Next: next})
	if err != nil {
		h.renderError(w, r, http.StatusInternalServerError, "内部の誤りが起きました。")
		return false
	}
	value, hash := newToken()
	now := h.login.now()
	ctx, cancel := dbContext(r)
	defer cancel()
	if err := h.db.PutLoginFlow(ctx, hash, db.LoginFlow{Kind: db.FlowTOTP, AccountID: accountID, Data: data, CreatedAt: now, ExpiresAt: expires}); err != nil {
		h.dbUnavailable(w, r, err)
		return false
	}
	http.SetCookie(w, h.login.shortCookie(flowCookie, value, expires.Sub(now)))
	return true
}

// takeFlow は、要求のクッキーの途中の状態を取り出して消す（1 回限り）。なければ false。
func (h *Handler) takeFlow(r *http.Request, kind string) (db.LoginFlow, bool, error) {
	c, err := r.Cookie(h.login.prefixed(flowCookie))
	if err != nil {
		return db.LoginFlow{}, false, nil
	}
	hash, ok := hashToken(c.Value)
	if !ok {
		return db.LoginFlow{}, false, nil
	}
	ctx, cancel := dbContext(r)
	defer cancel()
	f, err := h.db.TakeLoginFlow(ctx, hash, kind, h.login.now())
	if errors.Is(err, db.ErrNotFound) {
		return db.LoginFlow{}, false, nil
	}
	return f, err == nil, err
}

// totpData は確認コードの画面（2 画面目）の値。
type totpData struct {
	Error string
}

// loginTOTPPage は確認コードの画面を出す。1 画面目を通っていなければ、ログインの画面へ送る。
func (h *Handler) loginTOTPPage(w http.ResponseWriter, r *http.Request) {
	if fullSession(r.Context()) {
		seeOther(w, r, "/")
		return
	}
	if _, err := r.Cookie(h.login.prefixed(flowCookie)); err != nil {
		seeOther(w, r, "/login")
		return
	}
	h.render(w, r, http.StatusOK, "login_totp", "確認コード", totpData{})
}

// loginTOTPSubmit は 2 画面目（確認コード）の送信を受け、合っていればログインを完了する。
// 間違えたら同じ画面でやり直せる（途中の状態を、元の期限のまま置き直す）。締め出されたら 1 画面目へ戻す。
func (h *Handler) loginTOTPSubmit(w http.ResponseWriter, r *http.Request) {
	if fullSession(r.Context()) {
		seeOther(w, r, "/")
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "フォームを読めません。画面を開き直してください。")
		return
	}
	flow, ok, err := h.takeFlow(r, db.FlowTOTP)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	if !ok {
		http.SetCookie(w, h.login.shortCookie(flowCookie, "", 0))
		seeOther(w, r, "/login?again=1")
		return
	}
	var data totpFlow
	_ = json.Unmarshal(flow.Data, &data)
	next := safeNext(data.Next)

	ctx, cancel := dbContext(r)
	defer cancel()
	acc, cred, err := h.db.PasswordByAccount(ctx, flow.AccountID)
	switch {
	case errors.Is(err, db.ErrNotFound) || (err == nil && (cred == nil || !acc.Role.TenantScoped())):
		// 1 画面目の後に、アカウントや資格情報が消えた・役割が変わった。
		h.attempt(r, db.LoginAttempt{Email: acc.Email, Path: db.AttemptTOTP, Result: db.AttemptFail, Reason: "gone"}, acc)
		h.loginFailed(w, r, "", next)
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	locks, err := h.db.LoginLocks(ctx, acc.Email, remoteUnit(h.clientIP(r)), h.login.now())
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	if locks.Any() {
		h.attempt(r, db.LoginAttempt{Email: acc.Email, Path: db.AttemptTOTP, Result: db.AttemptLocked, Reason: "locked"}, acc)
		h.loginFailed(w, r, "", next)
		return
	}
	// retry は、確認コードの誤りを数え、締め出されていなければ同じ画面でやり直させる。
	retry := func(reason string) {
		locked := h.attempt(r, db.LoginAttempt{Email: acc.Email, Path: db.AttemptTOTP, Result: db.AttemptFail, Reason: reason}, acc)
		if locked.Any() || !h.login.now().Before(flow.ExpiresAt) {
			h.loginFailed(w, r, "", next)
			return
		}
		if !h.putTOTPFlow(w, r, acc.ID, next, flow.ExpiresAt) {
			return
		}
		h.render(w, r, http.StatusUnauthorized, "login_totp", "確認コード", totpData{Error: msgLoginFailed})
	}
	secret, err := h.kek.Open(cred.TOTPSealed, totpAAD(acc.ID))
	if err != nil {
		// KEK を入れ替えた・失った。利用者は招待のやり直しが要る（設計概要 §5.9）。利用者への応答は変えない。
		h.log.ErrorContext(r.Context(), "cannot decrypt a TOTP secret", "event_id", "LOGIN_DECRYPT_ERR", "account", acc.ID,
			"stored_kek_id", cred.TOTPKEKID, "kek_id", h.kek.ID(), "error", err)
		retry("decrypt")
		return
	}
	now := h.login.now()
	step, ok := login.VerifyTOTP(secret, r.PostFormValue("code"), now, cred.TOTPLastStep)
	if !ok {
		retry("code")
		return
	}
	value, hash := newToken()
	expires := now.Add(h.login.max)
	_, dropped, err := h.db.FinishLogin(ctx, db.LoginFinish{TOTPStep: step, Session: db.LoginSessionCreate{TokenHash: hash, AccountID: acc.ID,
		Method: db.MethodPasswordTOTP, Now: now, ExpiresAt: expires, Remote: h.clientIP(r), UserAgent: r.UserAgent()}})
	switch {
	case errors.Is(err, db.ErrReplay):
		// 同じ符号での同時のログイン。2 つ目は通さない。
		retry("replay")
		return
	case errors.Is(err, db.ErrDisabled):
		// 資格情報は全部正しかったので、無効であることを案内する（LG7）。セッションは作らない。
		h.attempt(r, db.LoginAttempt{Email: acc.Email, Path: db.AttemptTOTP, Result: db.AttemptOK, Reason: "disabled"}, acc)
		h.recordAs(r, acc, auditLoginDisabled, map[string]any{"method": db.MethodPasswordTOTP})
		http.SetCookie(w, h.login.shortCookie(flowCookie, "", 0))
		h.renderErrorData(w, r, errorData{Status: http.StatusForbidden, Message: msgDisabled, OutsideLink: "/login", OutsideLabel: "ログインの画面へ"})
		return
	case errors.Is(err, db.ErrNotFound):
		h.attempt(r, db.LoginAttempt{Email: acc.Email, Path: db.AttemptTOTP, Result: db.AttemptFail, Reason: "gone"}, acc)
		h.loginFailed(w, r, "", next)
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	h.attempt(r, db.LoginAttempt{Email: acc.Email, Path: db.AttemptTOTP, Result: db.AttemptOK}, acc)
	h.recordAs(r, acc, auditLoginSuccess, map[string]any{"method": db.MethodPasswordTOTP, "dropped_sessions": dropped})
	http.SetCookie(w, h.login.shortCookie(flowCookie, "", 0))
	http.SetCookie(w, h.login.sessionCookie(value, expires))
	seeOther(w, r, cmp.Or(next, "/"))
}
