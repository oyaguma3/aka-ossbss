package web

import (
	"net/http"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
)

// 管理者の画面のログインの状態・セッションの打ち切り・締め出しの解除（設計概要 §5.7。手順 ④。確認事項 LI4-9）。
// 顧客の入口を開いているときだけ出す。セッションの打ち切りはアカウントを扱える人（システム管理者、自分のテナントのテナントユーザーには
// テナント管理者）、締め出しの解除はシステム管理者だけ（SD9）。

// loginView は、テナントの利用者のログインの状態の画面の値。
type loginView struct {
	db.LoginStatus
	// Label と Badge は状態の短い文と色（招待中・招待の期限切れ・登録済み・未登録・締め出し中）。
	Label, Badge string
	// InviteExpired は、招待の期限が切れているか。
	InviteExpired bool
	Locked        bool
}

// newLoginView は状態から画面の値を作る。
func newLoginView(s db.LoginStatus, now time.Time) *loginView {
	v := &loginView{LoginStatus: s, Locked: s.LockedUntil != nil}
	registered := s.HasPassword || s.Passkeys > 0
	switch {
	case v.Locked:
		v.Label, v.Badge = "締め出し中", "badge-error"
	case registered:
		v.Label, v.Badge = "登録済み", "badge-success"
	case s.InviteExpiresAt != nil && !now.Before(*s.InviteExpiresAt):
		v.Label, v.Badge, v.InviteExpired = "招待の期限切れ", "badge-warning", true
	case s.InviteExpiresAt != nil:
		v.Label, v.Badge = "招待中", "badge-info"
	default:
		v.Label, v.Badge = "未登録", "badge-ghost"
	}
	return v
}

// loginStatuses は、アカウントのうちテナントの利用者のログインの状態を返す（顧客の入口を開いていなければ空）。
func (h *Handler) loginStatuses(r *http.Request, accounts []db.Account) (map[int64]*loginView, error) {
	out := map[int64]*loginView{}
	if h.login == nil {
		return out, nil
	}
	var ids []int64
	for _, a := range accounts {
		if a.Role.TenantScoped() {
			ids = append(ids, a.ID)
		}
	}
	ctx, cancel := dbContext(r)
	defer cancel()
	now := h.login.now()
	m, err := h.db.LoginStatuses(ctx, ids, now)
	if err != nil {
		return nil, err
	}
	for id, s := range m {
		out[id] = newLoginView(s, now)
	}
	return out, nil
}

// accountUnlock は、利用者（メールアドレス）の締め出しを解除する（システム管理者だけ）。
func (h *Handler) accountUnlock(w http.ResponseWriter, r *http.Request) {
	a, _, ok := h.accountAction(w, r)
	if !ok {
		return
	}
	u := userFrom(r.Context())
	if u.Role != authz.SystemAdmin || h.login == nil {
		h.forbidden(w, r)
		return
	}
	ctx, cancel := dbContext(r)
	n, err := h.db.ReleaseLock(ctx, "email", a.Email, u.Email, h.login.now())
	cancel()
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	if n > 0 {
		h.record(r, auditLoginUnlock, a.Email, a.TenantID, map[string]any{"unit": "email"})
	}
	h.renderAccount(w, r, a.ID, http.StatusOK, func(d *accountData) { d.Message = "締め出しを解除しました。" })
}

// accountRevokeSessions は、利用者のセッションを全部終える。
func (h *Handler) accountRevokeSessions(w http.ResponseWriter, r *http.Request) {
	a, _, ok := h.accountAction(w, r)
	if !ok {
		return
	}
	if h.login == nil || !a.Role.TenantScoped() {
		h.forbidden(w, r)
		return
	}
	ctx, cancel := dbContext(r)
	n, err := h.db.RevokeOtherSessions(ctx, a.ID, 0)
	cancel()
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	h.record(r, auditSessionRevoke, a.Email, a.TenantID, map[string]any{"sessions": n, "by": "admin"})
	h.renderAccount(w, r, a.ID, http.StatusOK, func(d *accountData) { d.Message = "ログイン中のセッションを全部終えました。" })
}

// remoteUnlock は、接続元の締め出しを解除する（システム管理者だけ）。
func (h *Handler) remoteUnlock(w http.ResponseWriter, r *http.Request) {
	if !h.requireOp(w, r, authz.AccountManage) {
		return
	}
	u := userFrom(r.Context())
	if u.Role != authz.SystemAdmin || h.login == nil {
		h.forbidden(w, r)
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "入力を読み取れませんでした。")
		return
	}
	subject := r.PostForm.Get("subject")
	ctx, cancel := dbContext(r)
	n, err := h.db.ReleaseLock(ctx, "remote", subject, u.Email, h.login.now())
	cancel()
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	if n > 0 {
		h.record(r, auditLoginUnlock, subject, 0, map[string]any{"unit": "remote"})
	}
	seeOther(w, r, "/accounts?unlocked=1")
}
