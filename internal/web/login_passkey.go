package web

import (
	"bytes"
	"cmp"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/login"
)

// パスキー（設計概要 §5.3・§5.5。手順 ③）: 1 画面目の「パスキーでログイン」（利用者名なし）と、招待のセッションからのパスキーの登録。
// ブラウザーの API（navigator.credentials）は static/passkey.js が呼び、ここの口とは JSON でやりとりする。
// 儀式のデータは途中の状態（login_flows。5 分）にだけ持ち、finish の最初に取り出して消す（検証の成否に関わらず 1 回限り）。

// 監査ログの操作の名前（設計概要 §5.8）。
const (
	auditPasskeyAdd   = "credential.passkey.add"
	auditPasskeyClone = "credential.passkey.clone"
)

// msgPasskeyFailed は、パスキーのログインの誤りの文（LI3-4）。どの理由でも、この 1 つだけを返す。
const msgPasskeyFailed = "パスキーでログインできませんでした。"

// msgPasskeyEnrollFailed は、パスキーの登録の誤りの文（理由は記録にだけ残す）。
const msgPasskeyEnrollFailed = "パスキーを登録できませんでした。もう一度お試しください。"

// maxPasskeyBegin は begin の本文の上限（戻る先と名前だけ）。
const maxPasskeyBegin = 4 << 10

// passkeyFlow は、パスキーの儀式の途中の状態の中身。
type passkeyFlow struct {
	Ceremony []byte `json:"ceremony"`
	// Next はログインの後に戻る先、Name は登録するパスキーの名前（空なら既定の名前）。
	Next string `json:"next,omitempty"`
	Name string `json:"name,omitempty"`
}

// writeJSON は JSON の応答を返す。
func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(b)
}

// passkeyReply は、passkey.js に返す結果。成功なら Redirect へ移り、失敗なら Error を出す。
type passkeyReply struct {
	Redirect string `json:"redirect,omitempty"`
	Error    string `json:"error,omitempty"`
}

// writeOptions は、ライブラリが作った options（{"publicKey": …} の JSON）をそのまま返す。
func writeOptions(w http.ResponseWriter, options []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	w.Write(options)
}

// readBody は本文を limit まで読む。超えたら false。
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	return b, err == nil
}

// passkeyUser は、パスキーの持ち主を、パスキーの包みの形にする。
func passkeyUser(o db.PasskeyOwner) login.PasskeyUser {
	u := login.PasskeyUser{Handle: o.UserHandle, Name: o.Account.Email}
	for _, p := range o.Passkeys {
		u.Passkeys = append(u.Passkeys, login.StoredPasskey{CredentialID: p.CredentialID, PublicKey: p.PublicKey, AAGUID: p.AAGUID,
			SignCount: p.SignCount, Flags: p.Flags, Transports: p.Transports, AttestationFormat: p.AttestationFormat})
	}
	return u
}

// putPasskeyFlow は、儀式の途中の状態を置き、そのクッキーを付ける。失敗したら JSON の 503 を返して false。
func (h *Handler) putPasskeyFlow(w http.ResponseWriter, r *http.Request, kind string, accountID int64, f passkeyFlow, expires time.Time) bool {
	data, err := json.Marshal(f)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, passkeyReply{Error: "内部の誤りが起きました。"})
		return false
	}
	value, hash := newToken()
	now := h.login.now()
	ctx, cancel := dbContext(r)
	defer cancel()
	if err := h.db.PutLoginFlow(ctx, hash, db.LoginFlow{Kind: kind, AccountID: accountID, Data: data, CreatedAt: now, ExpiresAt: expires}); err != nil {
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return false
	}
	http.SetCookie(w, h.login.shortCookie(flowCookie, value, expires.Sub(now)))
	return true
}

// takePasskeyFlow は、儀式の途中の状態を取り出して消し（1 回限り）、クッキーも消す。なければ false。
func (h *Handler) takePasskeyFlow(w http.ResponseWriter, r *http.Request, kind string) (db.LoginFlow, passkeyFlow, bool, error) {
	http.SetCookie(w, h.login.shortCookie(flowCookie, "", 0))
	flow, ok, err := h.takeFlow(r, kind)
	if err != nil || !ok {
		return db.LoginFlow{}, passkeyFlow{}, false, err
	}
	var f passkeyFlow
	if json.Unmarshal(flow.Data, &f) != nil || len(f.Ceremony) == 0 {
		return db.LoginFlow{}, passkeyFlow{}, false, nil
	}
	return flow, f, true, nil
}

// ---- ログイン ----

// passkeyLoginBegin は、利用者名なしのパスキーのログインの儀式を始め、options を返す。応答は誰に対しても同じ形になる。
func (h *Handler) passkeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if fullSession(r.Context()) {
		writeJSON(w, http.StatusConflict, passkeyReply{Redirect: "/"})
		return
	}
	var in struct {
		Next string `json:"next"`
	}
	if b, ok := readBody(w, r, maxPasskeyBegin); ok && len(b) > 0 {
		_ = json.Unmarshal(b, &in)
	}
	options, ceremony, err := h.login.passkeys.BeginLogin()
	if err != nil {
		h.log.ErrorContext(r.Context(), "cannot begin a passkey login", "error", err)
		writeJSON(w, http.StatusInternalServerError, passkeyReply{Error: msgPasskeyFailed})
		return
	}
	if !h.putPasskeyFlow(w, r, db.FlowPasskeyLogin, 0, passkeyFlow{Ceremony: ceremony, Next: safeNext(in.Next)}, h.login.now().Add(login.PasskeyTimeout)) {
		return
	}
	writeOptions(w, options)
}

// passkeyLoginFinish は、パスキーのログインの応答を検証し、合っていればログインを完了する。
//
// 失敗は試行の表に残すが、締め出しには数えない（署名は当て推量できない。LI3-4）。締め出しの間も使える（LG5）。
// 誤りの文は 1 つ（msgPasskeyFailed）。無効のアカウントへの案内は、署名が正しかったときにだけ出す（LI3-8）。
func (h *Handler) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if fullSession(r.Context()) {
		writeJSON(w, http.StatusConflict, passkeyReply{Redirect: "/"})
		return
	}
	body, okBody := readBody(w, r, login.MaxPasskeyResponse)
	_, f, ok, err := h.takePasskeyFlow(w, r, db.FlowPasskeyLogin)
	if err != nil {
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return
	}
	fail := func(acc db.Account, reason string, cause error) {
		if cause != nil {
			h.log.InfoContext(r.Context(), "passkey login rejected", "reason", reason, "detail", login.PasskeyErrorDetail(cause))
		}
		h.attempt(r, db.LoginAttempt{Email: acc.Email, Path: db.AttemptPasskey, Result: db.AttemptFail, Reason: reason}, acc)
		writeJSON(w, http.StatusUnauthorized, passkeyReply{Error: msgPasskeyFailed})
	}
	switch {
	case !ok:
		// 時間が経った・同じ儀式の 2 回目・クッキーがない。
		fail(db.Account{}, "no_ceremony", nil)
		return
	case !okBody:
		fail(db.Account{}, "bad_input", nil)
		return
	}

	ctx, cancel := dbContext(r)
	defer cancel()
	var owner db.PasskeyOwner
	var found bool
	var lookupErr error
	lookup := func(handle []byte) (login.PasskeyUser, error) {
		o, err := h.db.PasskeyOwnerByHandle(ctx, handle)
		switch {
		case errors.Is(err, db.ErrNotFound):
			return login.PasskeyUser{}, errors.New("no account for the user handle")
		case err != nil:
			lookupErr = err
			return login.PasskeyUser{}, err
		}
		owner, found = o, true
		if !o.Account.Role.TenantScoped() {
			// 運用担当とシステム管理者は顧客の入口から入れない（設計概要 §5.2）。パスキーの誤りの文だけを返す（LI3-8）。
			return login.PasskeyUser{}, errors.New("the account is not a tenant user")
		}
		return passkeyUser(o), nil
	}
	res, err := h.login.passkeys.FinishLogin(login.Ceremony(f.Ceremony), body, lookup)
	switch {
	case lookupErr != nil:
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", lookupErr)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return
	case err != nil:
		reason := "verify"
		switch {
		case !found:
			reason = "no_account"
		case !owner.Account.Role.TenantScoped():
			reason = "role"
		case errors.Is(err, login.ErrNoUserVerification):
			reason = "no_uv"
		}
		fail(owner.Account, reason, err)
		return
	}
	acc := owner.Account
	var used db.Passkey
	for _, p := range owner.Passkeys {
		if bytes.Equal(p.CredentialID, res.CredentialID) {
			used = p
		}
	}
	if used.ID == 0 {
		fail(acc, "gone", nil)
		return
	}
	now := h.login.now()
	value, hash := newToken()
	expires := now.Add(h.login.max)
	fin, err := h.db.FinishLogin(ctx, db.LoginFinish{
		Passkey: db.PasskeyUse{ID: used.ID, SignCount: res.SignCount, Flags: res.Flags},
		Session: db.LoginSessionCreate{TokenHash: hash, AccountID: acc.ID, Method: db.MethodPasskey, Now: now, ExpiresAt: expires,
			Remote: h.clientIP(r), UserAgent: r.UserAgent()}})
	switch {
	case errors.Is(err, db.ErrDisabled):
		// 署名は正しかったので、無効であることを案内する（LI3-8）。セッションは作らない。
		h.attempt(r, db.LoginAttempt{Email: acc.Email, Path: db.AttemptPasskey, Result: db.AttemptOK, Reason: "disabled"}, acc)
		h.recordAs(r, acc, auditLoginDisabled, map[string]any{"method": db.MethodPasskey})
		writeJSON(w, http.StatusForbidden, passkeyReply{Error: msgDisabled})
		return
	case errors.Is(err, db.ErrNotFound):
		// 検証の後に、アカウントかパスキーが消えた・役割が変わった。
		fail(acc, "gone", nil)
		return
	case err != nil:
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return
	}
	if c := fin.Clone; c != nil {
		// 複製の疑い（署名カウンターが戻った・進まない）。ログインは通し、記録に残す（LG11。画面に出すのは手順 ④）。
		h.log.WarnContext(r.Context(), "the signature counter of a passkey did not increase", "event_id", "PASSKEY_CLONE_SUSPECTED",
			"account", acc.ID, "passkey", used.ID, "stored", c.Stored, "got", c.Got, "count", c.Count)
		h.recordAs(r, acc, auditPasskeyClone, map[string]any{"passkey": used.Name, "stored": c.Stored, "got": c.Got, "count": c.Count})
	}
	h.attempt(r, db.LoginAttempt{Email: acc.Email, Path: db.AttemptPasskey, Result: db.AttemptOK}, acc)
	h.recordAs(r, acc, auditLoginSuccess, map[string]any{"method": db.MethodPasskey, "passkey": used.Name, "dropped_sessions": fin.Dropped})
	http.SetCookie(w, h.login.sessionCookie(value, expires))
	writeJSON(w, http.StatusOK, passkeyReply{Redirect: cmp.Or(f.Next, "/")})
}

// ---- 登録（招待のセッション） ----

// passkeyEnrollBegin は、招待のセッションからパスキーの登録の儀式を始め、options を返す。
// 名前（任意。空なら「パスキー 1」）は begin で受けて確かめ、途中の状態に持つ。
func (h *Handler) passkeyEnrollBegin(w http.ResponseWriter, r *http.Request) {
	u, ok := enrollUser(r.Context())
	s, _ := sessionFrom(r.Context())
	if !ok {
		writeJSON(w, http.StatusConflict, passkeyReply{Redirect: "/"})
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
	if err != nil {
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return
	}
	options, ceremony, err := h.login.passkeys.BeginRegistration(passkeyUser(owner))
	if err != nil {
		h.log.ErrorContext(r.Context(), "cannot begin a passkey registration", "error", err)
		writeJSON(w, http.StatusInternalServerError, passkeyReply{Error: msgPasskeyEnrollFailed})
		return
	}
	expires := h.login.now().Add(login.PasskeyTimeout)
	if s.ExpiresAt.Before(expires) {
		expires = s.ExpiresAt
	}
	if !h.putPasskeyFlow(w, r, db.FlowPasskeyRegister, u.ID, passkeyFlow{Ceremony: ceremony, Name: name}, expires) {
		return
	}
	writeOptions(w, options)
}

// passkeyEnrollFinish は、登録の応答を検証してパスキーを保存する。保存したら招待のセッションを捨て、ログインの画面へ送る
// （登録の後は改めてログインする。LG3）。
func (h *Handler) passkeyEnrollFinish(w http.ResponseWriter, r *http.Request) {
	u, ok := enrollUser(r.Context())
	if !ok {
		writeJSON(w, http.StatusConflict, passkeyReply{Redirect: "/"})
		return
	}
	body, okBody := readBody(w, r, login.MaxPasskeyResponse)
	flow, f, ok, err := h.takePasskeyFlow(w, r, db.FlowPasskeyRegister)
	switch {
	case err != nil:
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return
	case !ok || flow.AccountID != u.ID:
		writeJSON(w, http.StatusConflict, passkeyReply{Error: "時間が経ちました。もう一度「パスキーを登録する」を押してください。"})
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
	now := h.login.now()
	name, err := h.db.AddPasskey(ctx, db.PasskeyAdd{EndEnroll: true, Now: now, Passkey: db.Passkey{AccountID: u.ID, Name: f.Name,
		CredentialID: np.CredentialID, PublicKey: np.PublicKey, AAGUID: np.AAGUID, SignCount: np.SignCount, Flags: np.Flags,
		Transports: np.Transports, Attachment: np.Attachment, AttestationFormat: np.AttestationFormat}})
	switch {
	case errors.Is(err, db.ErrConflict), errors.Is(err, db.ErrLimit):
		h.log.InfoContext(r.Context(), "passkey registration refused", "account", u.ID, "error", err)
		writeJSON(w, http.StatusConflict, passkeyReply{Error: "登録できませんでした。このパスキーは登録済みか、このアカウントの登録はもう済んでいます。"})
		return
	case errors.Is(err, db.ErrNotFound):
		writeJSON(w, http.StatusConflict, passkeyReply{Error: msgInviteUnusable})
		return
	case err != nil:
		h.log.ErrorContext(r.Context(), "db", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusServiceUnavailable, passkeyReply{Error: "データベースに接続できません。しばらくしてからお試しください。"})
		return
	}
	eligible, _ := login.BackupState(np.Flags)
	h.recordAs(r, u, auditPasskeyAdd, map[string]any{"passkey": name, "attachment": np.Attachment, "synced": eligible})
	http.SetCookie(w, h.login.sessionCookie("", time.Time{}))
	http.SetCookie(w, h.login.shortCookie(hintCookie, u.Email, 5*time.Minute))
	writeJSON(w, http.StatusOK, passkeyReply{Redirect: "/login?enrolled=passkey"})
}
