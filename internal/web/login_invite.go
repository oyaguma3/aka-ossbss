package web

import (
	"encoding/json/v2"
	"errors"
	"html/template"
	"net/http"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/login"
)

// 招待と、招待からの資格情報の登録（設計概要 §5.4。手順 ②）。メールは送らず、招待のリンクを作った人の画面に 1 度だけ出す。

const (
	// inviteTTL は招待の期限、enrollTTL は招待のセッション（資格情報の登録だけができる）の期限（LG3）。
	inviteTTL = 24 * time.Hour
	enrollTTL = 30 * time.Minute
	// enrollFlowTTL は、パスワードを決めてから確認コードを確かめるまでの上限（招待のセッションの期限を超えない）。
	enrollFlowTTL = 15 * time.Minute
)

// 監査ログの操作の名前（設計概要 §5.8）。
const (
	auditInviteCreate = "invite.create"
	auditInviteRedo   = "invite.redo"
	auditInviteUse    = "invite.use"
	auditPasswordSet  = "credential.password.set"
)

// msgInviteUnusable は、使えない招待のリンクを開いたときの文。使用済み・取り消し・期限切れ・ない、のどれでも同じ（設計概要 §5.4）。
const msgInviteUnusable = "この招待は使えません。管理者に招待のやり直しを依頼してください。"

// issueInvite は、acc への招待を出し、本人に渡すリンクを返す（リンクは出し直せない。DB にはトークンの SHA-256 だけを持つ）。
// 同時に、その利用者の資格情報・セッション・前の招待を消す（db.IssueInvite）。
func (h *Handler) issueInvite(r *http.Request, acc db.Account) (string, db.LoginReset, error) {
	value, hash := newToken()
	now := h.login.now()
	ctx, cancel := dbContext(r)
	defer cancel()
	res, err := h.db.IssueInvite(ctx, db.InviteIssue{AccountID: acc.ID, TokenHash: hash, By: userFrom(r.Context()).Email, Now: now, ExpiresAt: now.Add(inviteTTL)})
	if err != nil {
		return "", db.LoginReset{}, err
	}
	return h.login.origin + "/invite?t=" + value, res, nil
}

// canInvite は、acc に招待を出せるか（顧客の入口を開いていて、テナントの利用者であること）。
func (h *Handler) canInvite(acc db.Account) bool { return h.login != nil && acc.Role.TenantScoped() }

// accountInvite は「招待をやり直す」（設計概要 §5.4。LG4）。その利用者のパスワード・確認コード・パスキー・セッション・前の招待を全部消し、
// 新しい招待のリンクを 1 度だけ出す。使えるのはアカウントの管理と同じ人（システム管理者、自分のテナントのテナントユーザーにはテナント管理者）。
func (h *Handler) accountInvite(w http.ResponseWriter, r *http.Request) {
	a, _, ok := h.accountAction(w, r)
	if !ok {
		return
	}
	if !h.canInvite(a) {
		h.renderAccount(w, r, a.ID, http.StatusConflict, func(d *accountData) {
			d.Error = "このアカウントには招待を出せません（招待は、テナントユーザーとテナント管理者のためのものです）。"
		})
		return
	}
	link, res, err := h.issueInvite(r, a)
	switch {
	case errors.Is(err, db.ErrNotFound) || errors.Is(err, db.ErrConflict):
		h.renderAccount(w, r, a.ID, http.StatusConflict, func(d *accountData) { d.Error = msgAccountChanged })
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	h.record(r, auditInviteRedo, a.Email, a.TenantID, map[string]any{"had_password": res.HadPassword, "passkeys": res.Passkeys,
		"sessions": res.Sessions, "invites": res.Invites})
	h.renderAccount(w, r, a.ID, http.StatusOK, func(d *accountData) {
		d.InviteLink = link
		d.Message = "招待をやり直しました。前のパスワード・確認コード・パスキー・セッションは消しました。"
	})
}

// ---- 招待の確認 ----

// inviteData は招待の確認の画面の値。
type inviteData struct {
	// Unusable なら、使えない招待の文だけを出す。
	Unusable  bool
	Token     string
	Email     string
	ExpiresAt time.Time
	// Current は、いまログインしている別の利用者（登録を始めるとログアウトする）。
	Current string
}

// inviteUnusable は、使えない招待の画面を返す（理由を出し分けない）。
func (h *Handler) inviteUnusable(w http.ResponseWriter, r *http.Request) {
	h.render(w, r, http.StatusNotFound, "invite", "招待", inviteData{Unusable: true})
}

// lookupInvite は、トークンから使える招待と相手のアカウントを返す。使えなければ画面を返して false。
// 当たらないトークン（当て推量）は、接続元の失敗に数える。
func (h *Handler) lookupInvite(w http.ResponseWriter, r *http.Request, token string) ([]byte, db.Invite, db.Account, bool) {
	hash, ok := hashToken(token)
	var inv db.Invite
	var acc db.Account
	err := db.ErrNotFound
	if ok {
		ctx, cancel := dbContext(r)
		inv, acc, err = h.db.InviteByToken(ctx, hash)
		cancel()
	}
	switch {
	case errors.Is(err, db.ErrNotFound):
		h.attempt(r, db.LoginAttempt{Path: db.AttemptInvite, Result: db.AttemptFail, Reason: "no_invite"}, db.Account{})
		h.inviteUnusable(w, r)
		return nil, db.Invite{}, db.Account{}, false
	case err != nil:
		h.dbUnavailable(w, r, err)
		return nil, db.Invite{}, db.Account{}, false
	case !inv.Usable(h.login.now()) || acc.Disabled || !acc.Role.TenantScoped():
		h.inviteUnusable(w, r)
		return nil, db.Invite{}, db.Account{}, false
	}
	return hash, inv, acc, true
}

// invitePage は、招待のリンクを開いたときの確認の画面を出す。ここでは使用済みにしない（チャットなどの先読みで使われないよう、
// ボタンを押して初めて使う。設計概要 §5.4）。
func (h *Handler) invitePage(w http.ResponseWriter, r *http.Request) {
	// リンクのトークンを、ほかのサイトへの参照元として送らせない。
	w.Header().Set("Referrer-Policy", "no-referrer")
	token := r.URL.Query().Get("t")
	_, inv, acc, ok := h.lookupInvite(w, r, token)
	if !ok {
		return
	}
	d := inviteData{Token: token, Email: acc.Email, ExpiresAt: inv.ExpiresAt}
	if u := userFrom(r.Context()); u.Email != "" && u.Email != acc.Email {
		d.Current = u.Email
	}
	h.render(w, r, http.StatusOK, "invite", "招待", d)
}

// inviteUse は、確認の画面のボタンで招待を使用済みにし、資格情報の登録だけができる招待のセッション（30 分）を作る。
// 別の利用者でログイン中なら、そのセッションを終える（確認の画面で知らせてある）。
func (h *Handler) inviteUse(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "フォームを読めません。画面を開き直してください。")
		return
	}
	hash, _, _, ok := h.lookupInvite(w, r, r.PostFormValue("t"))
	if !ok {
		return
	}
	value, sessionHash := newToken()
	now := h.login.now()
	expires := now.Add(enrollTTL)
	ctx, cancel := dbContext(r)
	defer cancel()
	acc, err := h.db.UseInvite(ctx, hash, db.LoginSessionCreate{TokenHash: sessionHash, Now: now, ExpiresAt: expires, Remote: h.clientIP(r), UserAgent: r.UserAgent()})
	switch {
	case errors.Is(err, db.ErrNotFound):
		// 確かめた後に、ほかの人が先に使った・取り消された。
		h.inviteUnusable(w, r)
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	// いまのセッション（別の利用者のログイン、または前の招待のセッション）を終える。
	if old, ok := sessionFrom(r.Context()); ok {
		if err := h.db.DeleteLoginSession(ctx, old.ID); err != nil {
			h.log.WarnContext(r.Context(), "cannot delete the previous session", "error", err)
		}
	}
	h.recordAs(r, acc, auditInviteUse, nil)
	http.SetCookie(w, h.login.sessionCookie(value, expires))
	seeOther(w, r, "/enroll")
}

// ---- 資格情報の登録（招待のセッション） ----

// enrollData は登録の画面の値。
type enrollData struct {
	Email  string
	Errors fieldErrors
	Error  string
	// QR は QR コード（data: の URI）、Secret は手入力用の文字列（確認コードの登録の段だけ）。
	QR     template.URL
	Secret string
	// Page は確認コードの画面の送り先と文言（招待の登録と、自分の画面で使い分ける）。
	Page totpPage
}

// totpPage は確認コードの画面の送り先と文言。
type totpPage struct {
	Action, Back, BackLabel, Title, Done string
}

// enrollTOTPPage は、招待からの登録の確認コードの画面。
var enrollTOTPPage = totpPage{Action: "/enroll/totp", Back: "/enroll", BackLabel: "パスワードからやり直す",
	Title: "ログインの登録（2 / 2）: 確認コード", Done: "登録が済むと、ログインの画面に移ります。"}

// enrollFlow は、確認コードを確かめるまで持っておく値（パスワードのハッシュと、暗号化した確認コードの秘密の値）。
type enrollFlow struct {
	Hash   string `json:"hash"`
	Sealed []byte `json:"sealed"`
	KEKID  string `json:"kekId"`
}

// requireEnroll は、招待のセッションの持ち主を返す。招待のセッションでなければ、トップ（ログイン済み）かログインの画面へ送って false。
func (h *Handler) requireEnroll(w http.ResponseWriter, r *http.Request) (db.Account, db.LoginSession, bool) {
	u, ok := enrollUser(r.Context())
	s, _ := sessionFrom(r.Context())
	if !ok {
		seeOther(w, r, "/")
		return db.Account{}, db.LoginSession{}, false
	}
	return u, s, true
}

// enrollPage は、パスワードを決める画面を出す。
func (h *Handler) enrollPage(w http.ResponseWriter, r *http.Request) {
	u, _, ok := h.requireEnroll(w, r)
	if !ok {
		return
	}
	h.render(w, r, http.StatusOK, "enroll", "ログインの登録", enrollData{Email: u.Email})
}

// enrollPassword は、パスワードを方針（設計概要 §5.3）で確かめ、確認コードの秘密の値を作って、QR コードの画面を出す。
// ここではまだ保存しない（確認コードを 1 つ確かめてから保存する）。
func (h *Handler) enrollPassword(w http.ResponseWriter, r *http.Request) {
	u, s, ok := h.requireEnroll(w, r)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "フォームを読めません。画面を開き直してください。")
		return
	}
	d := enrollData{Email: u.Email, Errors: fieldErrors{}}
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
		h.render(w, r, http.StatusUnprocessableEntity, "enroll", "ログインの登録", d)
		return
	}
	enc, err := h.login.hasher.Hash(r.Context(), password)
	if err != nil {
		h.loginBusy(w, r)
		return
	}
	secret := login.NewTOTPSecret()
	sealed, err := h.kek.Seal(secret, totpAAD(u.ID))
	if err != nil {
		h.log.ErrorContext(r.Context(), "cannot encrypt a TOTP secret", "error", err)
		h.renderError(w, r, http.StatusInternalServerError, "内部の誤りが起きました。")
		return
	}
	now := h.login.now()
	expires := now.Add(enrollFlowTTL)
	if s.ExpiresAt.Before(expires) {
		expires = s.ExpiresAt
	}
	h.totpStep(w, r, u, enrollFlow{Hash: enc, Sealed: sealed, KEKID: h.kek.ID()}, secret, expires, http.StatusOK, "", enrollTOTPPage)
}

// totpStep は、確かめるまでの値を途中の状態に置き、QR コードと手入力用の文字列の画面を出す。
func (h *Handler) totpStep(w http.ResponseWriter, r *http.Request, u db.Account, f enrollFlow, secret []byte, expires time.Time, status int, msg string, page totpPage) {
	data, err := json.Marshal(f)
	if err != nil {
		h.renderError(w, r, http.StatusInternalServerError, "内部の誤りが起きました。")
		return
	}
	qr, err := login.QRDataURI(login.TOTPURI(h.login.displayName, u.Email, secret))
	if err != nil {
		h.log.ErrorContext(r.Context(), "cannot make a QR code", "error", err)
		h.renderError(w, r, http.StatusInternalServerError, "内部の誤りが起きました。")
		return
	}
	value, hash := newToken()
	now := h.login.now()
	ctx, cancel := dbContext(r)
	defer cancel()
	if err := h.db.PutLoginFlow(ctx, hash, db.LoginFlow{Kind: db.FlowTOTPEnroll, AccountID: u.ID, Data: data, CreatedAt: now, ExpiresAt: expires}); err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	http.SetCookie(w, h.login.shortCookie(flowCookie, value, expires.Sub(now)))
	// QR コードはこのサーバーが作った PNG の data: の URI（外から来た値ではない）。
	h.render(w, r, status, "enroll_totp", "確認コードの登録", enrollData{Email: u.Email, QR: template.URL(qr), Secret: login.TOTPSecretText(secret), Error: msg, Page: page})
}

// enrollTOTP は、認証アプリに出た確認コードを 1 つ確かめてから、パスワード＋確認コードを保存する。
// 保存したら招待のセッションを捨て、ログインの画面へ送る（登録の後は改めてログインする。LG3）。
func (h *Handler) enrollTOTP(w http.ResponseWriter, r *http.Request) {
	u, _, ok := h.requireEnroll(w, r)
	if !ok {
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
		ok = flow.AccountID == u.ID && json.Unmarshal(flow.Data, &f) == nil && f.Hash != ""
	}
	if !ok {
		// 時間が経った・画面を開き直した。パスワードからやり直す。
		http.SetCookie(w, h.login.shortCookie(flowCookie, "", 0))
		h.render(w, r, http.StatusConflict, "enroll", "ログインの登録",
			enrollData{Email: u.Email, Error: "時間が経ちました。もう一度パスワードから入力してください。"})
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
		// 同じ QR コードのまま、やり直せる。
		h.totpStep(w, r, u, f, secret, flow.ExpiresAt, http.StatusUnprocessableEntity,
			"確認コードが正しくありません。認証アプリに出ている 6 桁の数字を入力してください。", enrollTOTPPage)
		return
	}
	ctx, cancel := dbContext(r)
	defer cancel()
	// 登録の確認に使った符号の枠を記録する（同じ符号ではログインできない。LG8）。
	err = h.db.SetPassword(ctx, db.PasswordSet{AccountID: u.ID, Hash: f.Hash, TOTPSealed: f.Sealed, TOTPKEKID: f.KEKID, TOTPStep: step, Now: now})
	switch {
	case errors.Is(err, db.ErrConflict):
		h.renderError(w, r, http.StatusConflict, "このアカウントは、もう登録が済んでいます。ログインの画面からログインしてください。")
		return
	case errors.Is(err, db.ErrNotFound):
		h.inviteUnusable(w, r)
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	h.recordAs(r, u, auditPasswordSet, nil)
	http.SetCookie(w, h.login.sessionCookie("", time.Time{}))
	http.SetCookie(w, h.login.shortCookie(flowCookie, "", 0))
	http.SetCookie(w, h.login.shortCookie(hintCookie, u.Email, 5*time.Minute))
	seeOther(w, r, "/login?enrolled=1")
}
