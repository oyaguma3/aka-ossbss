package web

import (
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/login"
)

// 自分の画面（/me。顧客の入口だけ）と再確認（設計概要 §5.6・§5.7。手順 ④。確認事項 LI4-1〜LI4-8）。

// reauthWindow は、資格情報を変える操作の前の再確認が効く時間（直近の本人確認から。LG12）。
const reauthWindow = 10 * time.Minute

// 監査ログの操作の名前（設計概要 §5.8。LI4-10）。
const (
	auditPasswordChange = "credential.password.change"
	auditPasswordRemove = "credential.password.remove"
	auditTOTPReplace    = "credential.totp.replace"
	auditPasskeyRename  = "credential.passkey.rename"
	auditPasskeyRemove  = "credential.passkey.remove"
	auditSessionRevoke  = "session.revoke"
	auditLoginUnlock    = "login.unlock"
)

// msgReauthFailed は再確認の誤りの文。
const msgReauthFailed = "パスワードか確認コードが正しくありません。続けて間違えると、しばらく確かめられなくなります。"

// selfFrom は、自分の画面の利用者と、今のセッションを返す（完全なセッションだけ。ほかはログインの画面へ送って false）。
func (h *Handler) selfFrom(w http.ResponseWriter, r *http.Request) (db.Account, db.LoginSession, bool) {
	s, ok := sessionFrom(r.Context())
	u := userFrom(r.Context())
	if !ok || s.Kind != db.SessionFull || u.ID == 0 {
		seeOther(w, r, "/login")
		return db.Account{}, db.LoginSession{}, false
	}
	return u, s, true
}

// recent は、今のセッションの直近の本人確認が 10 分の内か。
func (h *Handler) recent(s db.LoginSession) bool {
	return h.login.now().Sub(s.VerifiedAt) < reauthWindow
}

// reauthURL は、再確認の画面の URL（済んだら next へ戻る）。
func reauthURL(next string) string { return "/me/reauth?next=" + url.QueryEscape(next) }

// requireRecent は、資格情報を変える操作の前に、直近の本人確認が 10 分の内かを確かめる。過ぎていれば再確認の画面へ送って false
// （フォームを出すときと書き込むときの両方で呼ぶ。LG12）。
func (h *Handler) requireRecent(w http.ResponseWriter, r *http.Request, s db.LoginSession, next string) bool {
	if h.recent(s) {
		return true
	}
	seeOther(w, r, reauthURL(next))
	return false
}

// ---- 自分の画面 ----

// passkeyRow は自分の画面のパスキーの一覧の 1 行。
type passkeyRow struct {
	db.Passkey
	Synced bool
}

// sessionRow は自分の画面のセッションの一覧の 1 行。
type sessionRow struct {
	db.LoginSession
	Current bool
}

// meData は自分の画面の値。
type meData struct {
	Account     db.Account
	HasPassword bool
	Passkeys    []passkeyRow
	Sessions    []sessionRow
	// CanRemovePassword・CanRemovePasskey は最後の方式でないか（LG13）、CanAddPasskey は上限に達していないか。
	CanRemovePassword bool
	CanRemovePasskey  bool
	CanAddPasskey     bool
	MaxPasskeys       int
	Message           string
	Error             string
	// Signal は、消したパスキーを認証器の側にも知らせる値（passkey.js が signalUnknownCredential に渡す）。
	Signal string
}

// meDone は、操作の後の画面に出す文（?done= の値ごと）。
var meDone = map[string]string{
	"password":        "パスワードを変えました。ほかの端末のログインは終わりました。",
	"password-add":    "パスワードと確認コードを登録しました。",
	"password-remove": "パスワードと確認コードを削除しました。ほかの端末のログインは終わりました。",
	"totp":            "確認コードを付け直しました。前の認証アプリの登録は使えません。ほかの端末のログインは終わりました。",
	"passkey":         "パスキーを登録しました。",
	"passkey-rename":  "パスキーの名前を変えました。",
	"passkey-remove":  "パスキーを削除しました。ほかの端末のログインは終わりました。",
	"session":         "セッションを終えました。",
	"sessions":        "ほかのセッションを全部終えました。",
}

// loadMe は自分の画面の値を集める。
func (h *Handler) loadMe(r *http.Request, u db.Account, s db.LoginSession) (meData, error) {
	ctx, cancel := dbContext(r)
	defer cancel()
	owner, err := h.db.PasskeyOwner(ctx, u.ID)
	if err != nil {
		return meData{}, err
	}
	_, cred, err := h.db.PasswordByAccount(ctx, u.ID)
	if err != nil {
		return meData{}, err
	}
	sessions, err := h.db.LoginSessions(ctx, u.ID)
	if err != nil {
		return meData{}, err
	}
	d := meData{Account: u, HasPassword: cred != nil, MaxPasskeys: db.MaxPasskeys}
	for _, p := range owner.Passkeys {
		eligible, _ := login.BackupState(p.Flags)
		d.Passkeys = append(d.Passkeys, passkeyRow{Passkey: p, Synced: eligible})
	}
	for _, x := range sessions {
		d.Sessions = append(d.Sessions, sessionRow{LoginSession: x, Current: x.ID == s.ID})
	}
	d.CanRemovePassword = len(d.Passkeys) > 0
	d.CanRemovePasskey = len(d.Passkeys) > 1 || d.HasPassword
	d.CanAddPasskey = len(d.Passkeys) < db.MaxPasskeys
	return d, nil
}

// renderMe は自分の画面を出す。
func (h *Handler) renderMe(w http.ResponseWriter, r *http.Request, status int, mutate func(*meData)) {
	u, s, ok := h.selfFrom(w, r)
	if !ok {
		return
	}
	d, err := h.loadMe(r, u, s)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	if mutate != nil {
		mutate(&d)
	}
	h.render(w, r, status, "me", "自分のログインの設定", d)
}

func (h *Handler) mePage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	h.renderMe(w, r, http.StatusOK, func(d *meData) {
		d.Message = meDone[q.Get("done")]
		// 消したパスキーの ID（公開の値）から、Signal API に渡す値を作る。
		if id, err := base64.RawURLEncoding.DecodeString(q.Get("removed")); err == nil && len(id) > 0 && len(id) <= 1023 {
			d.Signal = h.login.passkeys.SignalUnknown(id)
		}
	})
}

// meFail は、自分の画面に誤りの文を出す。
func (h *Handler) meFail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	h.renderMe(w, r, status, func(d *meData) { d.Error = msg })
}

// ---- 再確認 ----

// reauthData は再確認の画面の値。
type reauthData struct {
	Next        string
	HasPassword bool
	HasPasskey  bool
	Error       string
}

func (h *Handler) reauthMethods(r *http.Request, u db.Account) (bool, bool, error) {
	ctx, cancel := dbContext(r)
	defer cancel()
	_, cred, err := h.db.PasswordByAccount(ctx, u.ID)
	if err != nil {
		return false, false, err
	}
	owner, err := h.db.PasskeyOwner(ctx, u.ID)
	if err != nil {
		return false, false, err
	}
	return cred != nil, len(owner.Passkeys) > 0, nil
}

// reauthPage は再確認の画面を出す（持っている方式のどちらかで確かめ直す）。
func (h *Handler) reauthPage(w http.ResponseWriter, r *http.Request) {
	h.renderReauth(w, r, http.StatusOK, safeNext(r.URL.Query().Get("next")), "")
}

func (h *Handler) renderReauth(w http.ResponseWriter, r *http.Request, status int, next, msg string) {
	u, _, ok := h.selfFrom(w, r)
	if !ok {
		return
	}
	hasPassword, hasPasskey, err := h.reauthMethods(r, u)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	h.render(w, r, status, "me_reauth", "本人の確認", reauthData{Next: cmpNext(next), HasPassword: hasPassword, HasPasskey: hasPasskey, Error: msg})
}

// cmpNext は戻る先（なければ自分の画面）。
func cmpNext(next string) string {
	if next == "" {
		return "/me"
	}
	return next
}

// reauthPassword は、パスワード＋確認コードで再確認する。失敗はパスワードの道と同じく締め出しに数える（道 reauth。LI4-2）。
func (h *Handler) reauthPassword(w http.ResponseWriter, r *http.Request) {
	u, s, ok := h.selfFrom(w, r)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "フォームを読めません。画面を開き直してください。")
		return
	}
	next := cmpNext(safeNext(r.PostFormValue("next")))
	fail := func(result, reason string) {
		h.attempt(r, db.LoginAttempt{Email: u.Email, Path: db.AttemptReauth, Result: result, Reason: reason}, u)
		h.renderReauth(w, r, http.StatusUnauthorized, next, msgReauthFailed)
	}
	ctx, cancel := dbContext(r)
	defer cancel()
	locks, err := h.db.LoginLocks(ctx, u.Email, remoteUnit(h.clientIP(r)), h.login.now())
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	if locks.Any() {
		fail(db.AttemptLocked, "locked")
		return
	}
	_, cred, err := h.db.PasswordByAccount(ctx, u.ID)
	switch {
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	case cred == nil:
		fail(db.AttemptFail, "no_password")
		return
	}
	password, _ := login.NormalizePassword(r.PostFormValue("password"))
	okPassword, _, err := h.login.hasher.Verify(r.Context(), password, cred.Hash)
	switch {
	case errors.Is(err, login.ErrBusy):
		h.loginBusy(w, r)
		return
	case err != nil || !okPassword:
		fail(db.AttemptFail, "password")
		return
	}
	secret, err := h.kek.Open(cred.TOTPSealed, totpAAD(u.ID))
	if err != nil {
		h.log.ErrorContext(r.Context(), "cannot decrypt a TOTP secret", "event_id", "LOGIN_DECRYPT_ERR", "account", u.ID, "error", err)
		fail(db.AttemptFail, "decrypt")
		return
	}
	step, okCode := login.VerifyTOTP(secret, r.PostFormValue("code"), h.login.now(), cred.TOTPLastStep)
	if !okCode {
		fail(db.AttemptFail, "code")
		return
	}
	value, hash := newToken()
	switch err := h.db.PasswordReauth(ctx, u.ID, s.ID, step, hash, h.login.now()); {
	case errors.Is(err, db.ErrReplay):
		fail(db.AttemptFail, "replay")
		return
	case errors.Is(err, db.ErrNotFound):
		seeOther(w, r, "/login")
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	// 再認証でトークンを替える（前のクッキーは使えなくなる）。
	http.SetCookie(w, h.login.sessionCookie(value, s.ExpiresAt))
	h.attempt(r, db.LoginAttempt{Email: u.Email, Path: db.AttemptReauth, Result: db.AttemptOK}, u)
	seeOther(w, r, next)
}

// reauthPasskeyBegin は、パスキーでの再確認の儀式を始める（その人のパスキーだけを許す）。
func (h *Handler) reauthPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	u, ok := userFromSession(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, passkeyReply{Redirect: "/login"})
		return
	}
	var in struct {
		Next string `json:"next"`
	}
	if b, ok := readBody(w, r, maxPasskeyBegin); ok && len(b) > 0 {
		_ = json.Unmarshal(b, &in)
	}
	ctx, cancel := dbContext(r)
	owner, err := h.db.PasskeyOwner(ctx, u.ID)
	cancel()
	if err != nil {
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return
	}
	options, ceremony, err := h.login.passkeys.BeginReauth(passkeyUser(owner))
	if err != nil {
		writeJSON(w, http.StatusConflict, passkeyReply{Error: "パスキーが登録されていません。"})
		return
	}
	if !h.putPasskeyFlow(w, r, db.FlowReauth, u.ID, passkeyFlow{Ceremony: ceremony, Next: cmpNext(safeNext(in.Next))}, h.login.now().Add(login.PasskeyTimeout)) {
		return
	}
	writeOptions(w, options)
}

// userFromSession は、完全なセッションの利用者を返す（JSON の口のため。画面へは送らない）。
func userFromSession(r *http.Request) (db.Account, bool) {
	u := userFrom(r.Context())
	return u, fullSession(r.Context()) && u.ID != 0
}

// reauthPasskeyFinish は、パスキーでの再確認の応答を検証し、今のセッションの直近の本人確認の時刻を更新する。
// 失敗は試行の表に残すが、締め出しには数えない（LI4-2）。
func (h *Handler) reauthPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	u, ok := userFromSession(r)
	s, _ := sessionFrom(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, passkeyReply{Redirect: "/login"})
		return
	}
	body, okBody := readBody(w, r, login.MaxPasskeyResponse)
	flow, f, ok, err := h.takePasskeyFlow(w, r, db.FlowReauth)
	fail := func(reason string, cause error) {
		if cause != nil {
			h.log.InfoContext(r.Context(), "passkey reauthentication rejected", "reason", reason, "detail", login.PasskeyErrorDetail(cause))
		}
		h.attempt(r, db.LoginAttempt{Email: u.Email, Path: db.AttemptPasskey, Result: db.AttemptFail, Reason: "reauth_" + reason}, u)
		writeJSON(w, http.StatusUnauthorized, passkeyReply{Error: "パスキーで確かめられませんでした。"})
	}
	switch {
	case err != nil:
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return
	case !ok || flow.AccountID != u.ID:
		fail("no_ceremony", nil)
		return
	case !okBody:
		fail("bad_input", nil)
		return
	}
	ctx, cancel := dbContext(r)
	defer cancel()
	owner, err := h.db.PasskeyOwner(ctx, u.ID)
	if err != nil {
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return
	}
	res, err := h.login.passkeys.FinishReauth(passkeyUser(owner), login.Ceremony(f.Ceremony), body)
	if err != nil {
		fail("verify", err)
		return
	}
	var used db.Passkey
	for _, p := range owner.Passkeys {
		if string(p.CredentialID) == string(res.CredentialID) {
			used = p
		}
	}
	value, hash := newToken()
	clone, err := h.db.PasskeyReauth(ctx, u.ID, s.ID, hash, db.PasskeyUse{ID: used.ID, SignCount: res.SignCount, Flags: res.Flags}, h.login.now())
	switch {
	case errors.Is(err, db.ErrNotFound):
		fail("gone", nil)
		return
	case err != nil:
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return
	}
	if clone != nil {
		h.log.WarnContext(r.Context(), "the signature counter of a passkey did not increase", "event_id", "PASSKEY_CLONE_SUSPECTED",
			"account", u.ID, "passkey", used.ID, "stored", clone.Stored, "got", clone.Got, "count", clone.Count)
		h.recordAs(r, u, auditPasskeyClone, map[string]any{"passkey": used.Name, "stored": clone.Stored, "got": clone.Got, "count": clone.Count})
	}
	http.SetCookie(w, h.login.sessionCookie(value, s.ExpiresAt))
	h.attempt(r, db.LoginAttempt{Email: u.Email, Path: db.AttemptPasskey, Result: db.AttemptOK, Reason: "reauth"}, u)
	writeJSON(w, http.StatusOK, passkeyReply{Redirect: f.Next})
}

// ---- パスワードと確認コード ----

// mePasswordData はパスワードの変更・登録の画面の値。
type mePasswordData struct {
	Email  string
	Add    bool
	Errors fieldErrors
	Error  string
}

// contextWords は、パスワードに含めてはいけない文脈の語（このサービスの語、画面の題、認証アプリに出る表示名、利用者のテナントの名前。
// OWASP ASVS 6.2.11）。
func (h *Handler) contextWords(u db.Account) []string {
	return append(slices.Clone(login.ServiceWords), h.siteName, h.login.displayName, u.TenantName)
}

// passwordCred は、利用者のパスワード＋確認コード（なければ nil）を返す。
func (h *Handler) passwordCred(r *http.Request, id int64) (*db.PasswordCred, error) {
	ctx, cancel := dbContext(r)
	defer cancel()
	_, cred, err := h.db.PasswordByAccount(ctx, id)
	return cred, err
}

// mePasswordForm は、パスワードの変更（add なら登録）の画面を出す。
func (h *Handler) mePasswordForm(add bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, s, ok := h.selfFrom(w, r)
		if !ok || !h.requireRecent(w, r, s, r.URL.Path) {
			return
		}
		cred, err := h.passwordCred(r, u.ID)
		if err != nil {
			h.dbUnavailable(w, r, err)
			return
		}
		if (cred != nil) == add {
			seeOther(w, r, "/me")
			return
		}
		h.render(w, r, http.StatusOK, "me_password", "パスワード", mePasswordData{Email: u.Email, Add: add, Errors: fieldErrors{}})
	}
}

// checkNewPassword は、新しいパスワードを方針で確かめる。誤りがあれば画面を返して false。
func (h *Handler) checkNewPassword(w http.ResponseWriter, r *http.Request, u db.Account, add bool) (string, bool) {
	d := mePasswordData{Email: u.Email, Add: add, Errors: fieldErrors{}}
	password, okPassword := login.NormalizePassword(r.PostFormValue("password"))
	confirm, _ := login.NormalizePassword(r.PostFormValue("confirm"))
	problem := login.PasswordInvalid
	if okPassword {
		problem = login.CheckPassword(password, u.Email, h.contextWords(u)...)
	}
	d.Errors.check(problem == login.PasswordOK, "password", problem.Message())
	d.Errors.check(problem != login.PasswordOK || password == confirm, "confirm", "2 つの欄のパスワードが違います。")
	if len(d.Errors) > 0 {
		d.Error = "入力を確かめてください。"
		h.render(w, r, http.StatusUnprocessableEntity, "me_password", "パスワード", d)
		return "", false
	}
	return password, true
}

// mePasswordChange はパスワードを変える（再確認の後。確認コードはそのまま。ほかのセッションは消す。LI4-3・LI4-4）。
func (h *Handler) mePasswordChange(w http.ResponseWriter, r *http.Request) {
	u, s, ok := h.selfFrom(w, r)
	if !ok || !h.requireRecent(w, r, s, "/me/password") {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "フォームを読めません。画面を開き直してください。")
		return
	}
	if !h.checkCurrentPassword(w, r, u) {
		return
	}
	password, ok := h.checkNewPassword(w, r, u, false)
	if !ok {
		return
	}
	enc, err := h.login.hasher.Hash(r.Context(), password)
	if err != nil {
		h.loginBusy(w, r)
		return
	}
	ctx, cancel := dbContext(r)
	defer cancel()
	n, err := h.db.ChangePassword(ctx, u.ID, enc, s.ID, h.login.now())
	switch {
	case errors.Is(err, db.ErrNotFound):
		seeOther(w, r, "/me")
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	h.record(r, auditPasswordChange, u.Email, u.TenantID, map[string]any{"dropped_sessions": n})
	seeOther(w, r, "/me?done=password")
}

// checkCurrentPassword は、パスワードの変更のフォームの今のパスワードを確かめる（再確認の後でも、いつも求める。OWASP ASVS 6.2.3）。
// 誤りは再確認の失敗と同じく試行の表（道 reauth）に残して締め出しに数え、締め出しの間は正しくても通さない。誤りなら画面を返して false。
func (h *Handler) checkCurrentPassword(w http.ResponseWriter, r *http.Request, u db.Account) bool {
	ctx, cancel := dbContext(r)
	defer cancel()
	locks, err := h.db.LoginLocks(ctx, u.Email, remoteUnit(h.clientIP(r)), h.login.now())
	if err != nil {
		h.dbUnavailable(w, r, err)
		return false
	}
	_, cred, err := h.db.PasswordByAccount(ctx, u.ID)
	switch {
	case err != nil:
		h.dbUnavailable(w, r, err)
		return false
	case cred == nil:
		seeOther(w, r, "/me")
		return false
	}
	fail := func(result, reason string) bool {
		h.attempt(r, db.LoginAttempt{Email: u.Email, Path: db.AttemptReauth, Result: result, Reason: reason}, u)
		h.render(w, r, http.StatusUnprocessableEntity, "me_password", "パスワード", mePasswordData{Email: u.Email,
			Errors: fieldErrors{"current": msgCurrentPassword}, Error: "入力を確かめてください。"})
		return false
	}
	if locks.Any() {
		return fail(db.AttemptLocked, "locked")
	}
	current, _ := login.NormalizePassword(r.PostFormValue("current"))
	ok, _, err := h.login.hasher.Verify(r.Context(), current, cred.Hash)
	switch {
	case errors.Is(err, login.ErrBusy):
		h.loginBusy(w, r)
		return false
	case err != nil || !ok:
		return fail(db.AttemptFail, "current_password")
	}
	return true
}

// msgCurrentPassword は、パスワードの変更の今のパスワードの誤りの文。
const msgCurrentPassword = "今のパスワードが正しくありません。続けて間違えると、しばらく変えられなくなります。"

// mePasswordAdd は、パスキーだけの利用者がパスワードを決め、確認コードの登録の画面へ進む（まだ保存しない）。
func (h *Handler) mePasswordAdd(w http.ResponseWriter, r *http.Request) {
	u, s, ok := h.selfFrom(w, r)
	if !ok || !h.requireRecent(w, r, s, "/me/password/add") {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "フォームを読めません。画面を開き直してください。")
		return
	}
	password, ok := h.checkNewPassword(w, r, u, true)
	if !ok {
		return
	}
	enc, err := h.login.hasher.Hash(r.Context(), password)
	if err != nil {
		h.loginBusy(w, r)
		return
	}
	h.startTOTP(w, r, u, enc)
}

// startTOTP は、新しい確認コードの秘密の値を作って途中の状態に置き、QR コードの画面を出す。hash が空でなければパスワードの登録の続き、
// 空なら確認コードの付け直し。
func (h *Handler) startTOTP(w http.ResponseWriter, r *http.Request, u db.Account, hash string) {
	secret := login.NewTOTPSecret()
	sealed, err := h.kek.Seal(secret, totpAAD(u.ID))
	if err != nil {
		h.log.ErrorContext(r.Context(), "cannot encrypt a TOTP secret", "error", err)
		h.renderError(w, r, http.StatusInternalServerError, "内部の誤りが起きました。")
		return
	}
	h.totpStep(w, r, u, enrollFlow{Hash: hash, Sealed: sealed, KEKID: h.kek.ID()}, secret, h.login.now().Add(enrollFlowTTL), http.StatusOK, "", meTOTPPage(hash != ""))
}

// meTOTPPage は、自分の画面からの確認コードの画面の文言。
func meTOTPPage(add bool) totpPage {
	p := totpPage{Action: "/me/totp", Back: "/me", BackLabel: "やめる", Title: "確認コードの付け直し", Done: "付け直すと、前の認証アプリの登録は使えなくなります。"}
	if add {
		p.Title, p.Done = "パスワードと確認コードの登録（2 / 2）: 確認コード", "登録が済むと、自分の画面に戻ります。"
	}
	return p
}

// meTOTPForm は、確認コードの付け直しの画面を出す（新しい秘密の値の QR コード）。
func (h *Handler) meTOTPForm(w http.ResponseWriter, r *http.Request) {
	u, s, ok := h.selfFrom(w, r)
	if !ok || !h.requireRecent(w, r, s, "/me/totp") {
		return
	}
	cred, err := h.passwordCred(r, u.ID)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	if cred == nil {
		seeOther(w, r, "/me")
		return
	}
	h.startTOTP(w, r, u, "")
}

// meTOTP は、確認コードを 1 つ確かめてから、付け直し（または、パスワード＋確認コードの登録）を保存する（LI4-5）。
func (h *Handler) meTOTP(w http.ResponseWriter, r *http.Request) {
	u, s, ok := h.selfFrom(w, r)
	if !ok || !h.requireRecent(w, r, s, "/me") {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "フォームを読めません。画面を開き直してください。")
		return
	}
	flow, ok, err := h.takeFlow(r, db.FlowTOTPEnroll)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	var f enrollFlow
	if ok {
		ok = flow.AccountID == u.ID && json.Unmarshal(flow.Data, &f) == nil && len(f.Sealed) > 0
	}
	if !ok {
		http.SetCookie(w, h.login.shortCookie(flowCookie, "", 0))
		h.meFail(w, r, http.StatusConflict, "時間が経ちました。もう一度はじめからやり直してください。")
		return
	}
	secret, err := h.kek.Open(f.Sealed, totpAAD(u.ID))
	if err != nil {
		h.log.ErrorContext(r.Context(), "cannot decrypt a TOTP secret", "event_id", "LOGIN_DECRYPT_ERR", "account", u.ID, "error", err)
		h.renderError(w, r, http.StatusInternalServerError, "内部の誤りが起きました。")
		return
	}
	now := h.login.now()
	step, ok := login.VerifyTOTP(secret, r.PostFormValue("code"), now, 0)
	if !ok {
		h.totpStep(w, r, u, f, secret, flow.ExpiresAt, http.StatusUnprocessableEntity,
			"確認コードが正しくありません。認証アプリに出ている 6 桁の数字を入力してください。", meTOTPPage(f.Hash != ""))
		return
	}
	http.SetCookie(w, h.login.shortCookie(flowCookie, "", 0))
	ctx, cancel := dbContext(r)
	defer cancel()
	if f.Hash != "" {
		switch err := h.db.AddPassword(ctx, db.PasswordSet{AccountID: u.ID, Hash: f.Hash, TOTPSealed: f.Sealed, TOTPKEKID: f.KEKID, TOTPStep: step, Now: now}); {
		case errors.Is(err, db.ErrConflict), errors.Is(err, db.ErrNotFound):
			h.meFail(w, r, http.StatusConflict, "パスワードと確認コードは、もう登録されています。")
			return
		case err != nil:
			h.dbUnavailable(w, r, err)
			return
		}
		h.record(r, auditPasswordSet, u.Email, u.TenantID, nil)
		seeOther(w, r, "/me?done=password-add")
		return
	}
	n, err := h.db.ReplaceTOTP(ctx, db.TOTPReplace{AccountID: u.ID, Sealed: f.Sealed, KEKID: f.KEKID, Step: step, Keep: s.ID, Now: now})
	switch {
	case errors.Is(err, db.ErrNotFound):
		h.meFail(w, r, http.StatusConflict, "パスワードと確認コードが登録されていません。")
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	h.record(r, auditTOTPReplace, u.Email, u.TenantID, map[string]any{"dropped_sessions": n})
	seeOther(w, r, "/me?done=totp")
}

// mePasswordRemove は、パスワード＋確認コードを削除する（パスキーがあるときだけ。ほかのセッションは消す）。
func (h *Handler) mePasswordRemove(w http.ResponseWriter, r *http.Request) {
	u, s, ok := h.selfFrom(w, r)
	if !ok || !h.requireRecent(w, r, s, "/me") {
		return
	}
	ctx, cancel := dbContext(r)
	defer cancel()
	n, err := h.db.RemovePassword(ctx, u.ID, s.ID)
	switch {
	case errors.Is(err, db.ErrLastMethod):
		h.meFail(w, r, http.StatusConflict, "最後のログインの方式は削除できません。先にパスキーを登録してください。")
		return
	case errors.Is(err, db.ErrNotFound):
		seeOther(w, r, "/me")
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	h.record(r, auditPasswordRemove, u.Email, u.TenantID, map[string]any{"dropped_sessions": n})
	seeOther(w, r, "/me?done=password-remove")
}

// ---- パスキー ----

// mePasskeyBegin は、自分の画面からのパスキーの追加の儀式を始める（再確認の後。登録済みは全部 excludeCredentials に入れる。LI4-6）。
func (h *Handler) mePasskeyBegin(w http.ResponseWriter, r *http.Request) {
	u, ok := userFromSession(r)
	s, _ := sessionFrom(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, passkeyReply{Redirect: "/login"})
		return
	}
	if !h.recent(s) {
		writeJSON(w, http.StatusOK, passkeyReply{Redirect: reauthURL("/me")})
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if b, ok := readBody(w, r, maxPasskeyBegin); !ok || (len(b) > 0 && json.Unmarshal(b, &in) != nil) {
		writeJSON(w, http.StatusBadRequest, passkeyReply{Error: "要求を読めません。画面を開き直してください。"})
		return
	}
	name, ok := login.CleanPasskeyName(in.Name)
	if !ok {
		writeJSON(w, http.StatusUnprocessableEntity, passkeyReply{Error: "パスキーの名前は 40 文字までにしてください（制御文字は使えません）。"})
		return
	}
	ctx, cancel := dbContext(r)
	owner, err := h.db.PasskeyOwner(ctx, u.ID)
	cancel()
	switch {
	case err != nil:
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return
	case len(owner.Passkeys) >= db.MaxPasskeys:
		writeJSON(w, http.StatusConflict, passkeyReply{Error: "パスキーは " + strconv.Itoa(db.MaxPasskeys) + " 個まで登録できます。使っていないものを削除してください。"})
		return
	}
	options, ceremony, err := h.login.passkeys.BeginRegistration(passkeyUser(owner))
	if err != nil {
		h.log.ErrorContext(r.Context(), "cannot begin a passkey registration", "error", err)
		writeJSON(w, http.StatusInternalServerError, passkeyReply{Error: msgPasskeyEnrollFailed})
		return
	}
	if !h.putPasskeyFlow(w, r, db.FlowPasskeyRegister, u.ID, passkeyFlow{Ceremony: ceremony, Name: name}, h.login.now().Add(login.PasskeyTimeout)) {
		return
	}
	writeOptions(w, options)
}

// mePasskeyFinish は、追加の応答を検証してパスキーを保存する（ほかのセッションは消さない。LI4-3）。
func (h *Handler) mePasskeyFinish(w http.ResponseWriter, r *http.Request) {
	u, ok := userFromSession(r)
	s, _ := sessionFrom(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, passkeyReply{Redirect: "/login"})
		return
	}
	body, okBody := readBody(w, r, login.MaxPasskeyResponse)
	flow, f, ok, err := h.takePasskeyFlow(w, r, db.FlowPasskeyRegister)
	switch {
	case err != nil:
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return
	case !h.recent(s):
		writeJSON(w, http.StatusOK, passkeyReply{Redirect: reauthURL("/me")})
		return
	case !ok || flow.AccountID != u.ID:
		writeJSON(w, http.StatusConflict, passkeyReply{Error: "時間が経ちました。もう一度「パスキーを追加する」を押してください。"})
		return
	case !okBody:
		writeJSON(w, http.StatusBadRequest, passkeyReply{Error: msgPasskeyEnrollFailed})
		return
	}
	ctx, cancel := dbContext(r)
	defer cancel()
	owner, err := h.db.PasskeyOwner(ctx, u.ID)
	if err != nil {
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return
	}
	np, err := h.login.passkeys.FinishRegistration(passkeyUser(owner), login.Ceremony(f.Ceremony), body)
	if err != nil {
		h.log.InfoContext(r.Context(), "passkey registration rejected", "account", u.ID, "detail", login.PasskeyErrorDetail(err))
		writeJSON(w, http.StatusUnprocessableEntity, passkeyReply{Error: msgPasskeyEnrollFailed})
		return
	}
	name, err := h.db.AddPasskey(ctx, db.PasskeyAdd{Now: h.login.now(), Passkey: db.Passkey{AccountID: u.ID, Name: f.Name,
		CredentialID: np.CredentialID, PublicKey: np.PublicKey, AAGUID: np.AAGUID, SignCount: np.SignCount, Flags: np.Flags,
		Transports: np.Transports, Attachment: np.Attachment, AttestationFormat: np.AttestationFormat}})
	switch {
	case errors.Is(err, db.ErrLimit):
		writeJSON(w, http.StatusConflict, passkeyReply{Error: "パスキーは " + strconv.Itoa(db.MaxPasskeys) + " 個まで登録できます。使っていないものを削除してください。"})
		return
	case errors.Is(err, db.ErrConflict):
		writeJSON(w, http.StatusConflict, passkeyReply{Error: "このパスキーは、もう登録されています。"})
		return
	case err != nil:
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return
	}
	eligible, _ := login.BackupState(np.Flags)
	h.record(r, auditPasskeyAdd, u.Email, u.TenantID, map[string]any{"passkey": name, "attachment": np.Attachment, "synced": eligible})
	writeJSON(w, http.StatusOK, passkeyReply{Redirect: "/me?done=passkey"})
}

// pathPasskeyID は URL のパスキーの ID を返す。
func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

// mePasskeyRename は、パスキーの名前を変える（再確認は求めない。LI4-6）。
func (h *Handler) mePasskeyRename(w http.ResponseWriter, r *http.Request) {
	u, _, ok := h.selfFrom(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r)
	if !ok {
		h.notFound(w, r)
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "フォームを読めません。画面を開き直してください。")
		return
	}
	name, ok := login.CleanPasskeyName(r.PostFormValue("name"))
	if !ok || name == "" {
		h.meFail(w, r, http.StatusUnprocessableEntity, "パスキーの名前は 1〜40 文字にしてください（制御文字は使えません）。")
		return
	}
	ctx, cancel := dbContext(r)
	defer cancel()
	switch err := h.db.RenamePasskey(ctx, u.ID, id, name); {
	case errors.Is(err, db.ErrNotFound):
		h.meFail(w, r, http.StatusNotFound, "パスキーが見つかりません。画面を開き直してください。")
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	h.record(r, auditPasskeyRename, u.Email, u.TenantID, map[string]any{"passkey": name})
	seeOther(w, r, "/me?done=passkey-rename")
}

// mePasskeyRemove は、パスキーを削除する（再確認の後。最後の方式は消させない。ほかのセッションは消す。LI4-6）。
// 認証器の側にも知らせるため、消したパスキーの ID を付けて自分の画面へ戻す。
func (h *Handler) mePasskeyRemove(w http.ResponseWriter, r *http.Request) {
	u, s, ok := h.selfFrom(w, r)
	if !ok || !h.requireRecent(w, r, s, "/me") {
		return
	}
	id, ok := pathID(r)
	if !ok {
		h.notFound(w, r)
		return
	}
	ctx, cancel := dbContext(r)
	defer cancel()
	p, n, err := h.db.RemovePasskey(ctx, u.ID, id, s.ID)
	switch {
	case errors.Is(err, db.ErrLastMethod):
		h.meFail(w, r, http.StatusConflict, "最後のログインの方式は削除できません。先に別のパスキーか、パスワードと確認コードを登録してください。")
		return
	case errors.Is(err, db.ErrNotFound):
		h.meFail(w, r, http.StatusNotFound, "パスキーが見つかりません。画面を開き直してください。")
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	h.record(r, auditPasskeyRemove, u.Email, u.TenantID, map[string]any{"passkey": p.Name, "dropped_sessions": n})
	seeOther(w, r, "/me?done=passkey-remove&removed="+base64.RawURLEncoding.EncodeToString(p.CredentialID))
}

// ---- セッション ----

// meSessionRevoke は、自分のセッションを 1 つ終える（今のセッションはログアウトで終える）。
func (h *Handler) meSessionRevoke(w http.ResponseWriter, r *http.Request) {
	u, s, ok := h.selfFrom(w, r)
	if !ok || !h.requireRecent(w, r, s, "/me") {
		return
	}
	id, ok := pathID(r)
	if !ok {
		h.notFound(w, r)
		return
	}
	if id == s.ID {
		h.meFail(w, r, http.StatusConflict, "今のセッションは、ログアウトで終えてください。")
		return
	}
	ctx, cancel := dbContext(r)
	defer cancel()
	switch err := h.db.RevokeLoginSession(ctx, u.ID, id); {
	case errors.Is(err, db.ErrNotFound):
		seeOther(w, r, "/me?done=session")
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	h.record(r, auditSessionRevoke, u.Email, u.TenantID, map[string]any{"sessions": 1, "by": "self"})
	seeOther(w, r, "/me?done=session")
}

// meSessionsRevokeOthers は、今のセッション以外を全部終える。
func (h *Handler) meSessionsRevokeOthers(w http.ResponseWriter, r *http.Request) {
	u, s, ok := h.selfFrom(w, r)
	if !ok || !h.requireRecent(w, r, s, "/me") {
		return
	}
	ctx, cancel := dbContext(r)
	defer cancel()
	n, err := h.db.RevokeOtherSessions(ctx, u.ID, s.ID)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	h.record(r, auditSessionRevoke, u.Email, u.TenantID, map[string]any{"sessions": n, "by": "self"})
	seeOther(w, r, "/me?done=sessions")
}
