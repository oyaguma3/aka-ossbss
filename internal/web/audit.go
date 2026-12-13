package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

// 監査ログの画面（設計概要 §14。段階 3-1 の W10）。aka-ossbss の監査ログはテナントの範囲で見せる（テナント管理者は自分の
// テナントの分だけ）。aka-provisioner と下流（aka-vecgen・aka-radius）の監査ログは aka-provisioner を通して読み、テナントで
// 絞れないので、運用担当とシステム管理者が見る。

// auditPerPage は監査ログの 1 回に読み込む件数。
const auditPerPage = 50

// streamIDPattern は provisioner と下流の監査ログのエントリID（Valkey の Stream の ID）の形式。
var streamIDPattern = regexp.MustCompile(`^[0-9]{1,20}-[0-9]{1,20}$`)

// auditTabs は監査ログの種類のタブ（templates/partials/common.html の audit-tabs）。
type auditTabs struct {
	// Current は表示中のタブ（ossbss / provisioner / vecgen / radius）。
	Current string
	// Downstream は aka-provisioner と下流のタブを出すか（運用担当・システム管理者）。
	Downstream bool
}

func auditTabsFor(r *http.Request, current string) auditTabs {
	return auditTabs{Current: current, Downstream: can(r, authz.DownstreamAuditView)}
}

type auditData struct {
	Tabs    auditTabs
	Filter  tenantFilter
	Tenants tenantInfo
	// Action は操作の種類の絞り込み（空ならすべて）。Actions は選択肢。
	Action  string
	Actions []struct{ Action, Label string }
	// Time は日時の範囲、Actor は操作者（メールアドレスの一部）の絞り込み（画面の改修の UI12）。
	Time  timeRange
	Actor string
	// Filtered は、絞り込みの条件があるか（「条件を消す」を出す。該当なしの文を変える）。
	Filtered bool
	Rows     []db.AuditRecord
	Pager    pager
	Error    string
}

// auditActorMax は操作者の絞り込みの文字列の長さの上限（メールアドレスの長さの上限）。
const auditActorMax = 254

// readAuditActor は操作者の絞り込みの値を読む。正しくなければ false を返す。
func readAuditActor(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if utf8.RuneCountInString(v) > auditActorMax || !utf8.ValidString(v) || strings.ContainsFunc(v, unicode.IsControl) {
		return "", false
	}
	return v, true
}

// auditList は aka-ossbss の監査ログの画面（テナント管理者・運用担当・システム管理者）。
func (h *Handler) auditList(w http.ResponseWriter, r *http.Request) {
	if !h.requireOp(w, r, authz.AuditView) {
		return
	}
	q := r.URL.Query()
	d := auditData{Tabs: auditTabsFor(r, "ossbss"), Action: q.Get("action"), Actions: auditActions}
	var exclude []string
	if !can(r, authz.ExternalIDUpdate) {
		d.Actions, exclude = tenantAuditActions, externalIDActions
	}
	status := http.StatusOK
	t, err := h.tenants(r)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	d.Tenants = t
	f, ok := readTenantFilter(r, t, true)
	d.Filter = f
	tr, timeMsg := readTimeRange(q)
	d.Time = tr
	actor, actorOK := readAuditActor(q.Get("actor"))
	d.Actor = actor
	d.Filtered = f.Value != "" || d.Action != "" || tr.FromValue != "" || tr.ToValue != "" || actor != ""
	// 新しい順の一覧なので、続きの位置の after（一覧の順で後ろ）は古い側、before は新しい側になる。
	after, before, posOK := readPos(q)
	switch {
	case !ok:
		status, d.Error = http.StatusBadRequest, "テナントの指定が正しくありません。"
	case d.Action != "" && !knownAction(d.Actions, d.Action):
		status, d.Error = http.StatusBadRequest, "操作の種類の指定が正しくありません。"
	case timeMsg != "":
		status, d.Error = http.StatusBadRequest, timeMsg
	case !actorOK:
		status, d.Error = http.StatusBadRequest, "操作者の指定が正しくありません（254 文字まで）。"
	case !posOK:
		status, d.Error = http.StatusBadRequest, msgBadPos
	default:
		// テナント管理者は readTenantFilter で自分のテナントに固定される。
		ctx, cancel := dbContext(r)
		aq := db.AuditQuery{AllTenants: f.All, NoTenant: f.None, TenantID: f.Tenant, Action: d.Action, ExcludeActions: exclude,
			From: tr.From, To: tr.End, Actor: actor}
		pg, err := readPage(after, before, auditPerPage, func(s db.Seek[int64]) ([]db.AuditRecord, error) {
			return h.db.ListAudit(ctx, aq, s)
		})
		cancel()
		if err != nil {
			h.log.Error("list audit", "error", err)
			status, d.Error = http.StatusServiceUnavailable, "データベースに接続できません。しばらくしてから開き直してください。"
			break
		}
		d.Rows = pg.Rows
		// 条件は全部ページ送りの URL に付ける（付けないと、ページを送ると条件が消える）。
		cond := tr.addTo(url.Values{"tenant": {f.Value}, "action": {d.Action}, "actor": {actor}})
		d.Pager = pg.pager("/audit", cond, func(a db.AuditRecord) string { return idKey(a.ID) })
	}
	h.render(w, r, status, "audit", "監査ログ", d)
}

// downstreamAuditData は aka-provisioner と下流の監査ログの画面に渡す値。
type downstreamAuditData struct {
	Tabs   auditTabs
	Source string
	Title  string
	Rows   []provisioner.AuditLogEntry
	// Pager は「先頭へ」と「次のページ」（aka-provisioner の口は古い側へしか読めない）。
	Pager pager
	Error string
}

// auditSources は aka-provisioner と下流の監査ログの元と、画面の名前。
var auditSources = map[string]string{
	string(provisioner.AuditProvisioner): "aka-provisioner",
	string(provisioner.AuditVecgen):      "aka-vecgen",
	string(provisioner.AuditRadius):      "aka-radius",
}

// downstreamAudit は aka-provisioner と下流の監査ログ（運用担当・システム管理者）。
func (h *Handler) downstreamAudit(w http.ResponseWriter, r *http.Request) {
	src := r.PathValue("source")
	name, ok := auditSources[src]
	if !ok {
		h.notFound(w, r)
		return
	}
	if !h.requireOp(w, r, authz.DownstreamAuditView) {
		return
	}
	// before は続きの位置（その ID より古いものを読む。aka-provisioner の口の値のまま）。
	before := r.URL.Query().Get("before")
	path := "/audit/" + src
	d := downstreamAuditData{Tabs: auditTabsFor(r, src), Source: src, Title: name, Pager: pager{ForwardOnly: true}}
	if before != "" {
		d.Pager.First = path
	}
	status := http.StatusOK
	if before != "" && !streamIDPattern.MatchString(before) {
		status, d.Error = http.StatusBadRequest, msgBadPos
	} else if l, err := h.pv.AuditLogs(r.Context(), provisioner.AuditSource(src), provisioner.AuditLogParams{Before: before, Limit: auditPerPage}); err != nil {
		f := h.apiError(r, err, "")
		h.log.Warn("list "+src+" audit logs", "error", err)
		status, d.Error = f.Status, f.Message
	} else {
		d.Rows = l.Items
		if l.NextBefore != "" {
			d.Pager.Next = listURL(path, nil, "before", l.NextBefore)
		}
	}
	h.render(w, r, status, "audit_downstream", "監査ログ（"+name+"）", d)
}
