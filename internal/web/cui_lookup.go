package web

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

// CUI の値から加入者を探す口（設計概要 §19.2「v1.6.0 で決めたこと」の CG9〜CG11）。CUI の設定の画面は cui.go。

// 探す値の形式。
var (
	// cuiRotatePattern は回転の値（~ で始まる 23 文字。固定の値には ~ を使えないので、形で見分けられる）。
	cuiRotatePattern = regexp.MustCompile(`^~[A-Za-z0-9_-]{22}$`)
	// operatorNamePattern は Operator-Name（RFC 5580。印字できる ASCII の 1〜253 文字）。
	operatorNamePattern = regexp.MustCompile(`^[\x21-\x7E]{1,253}$`)
)

// auditCUILookup は CUI から探した記録の監査ログの操作の名前。
const auditCUILookup = "cui.lookup"

// maxAuditLookupIMSIs は、CUI から探した記録に残す IMSI の数の上限。
const maxAuditLookupIMSIs = 10

// cuiLookupRow は CUI の値に当たった加入者の 1 行。
type cuiLookupRow struct {
	IMSI string
	// Known は台帳にあるか（なければ、詳細へのリンクを出さない。運用担当・システム管理者にだけ出る行）。
	// Deleted は台帳で削除済みか、aka-radius にもういないか。
	Known, Deleted bool
	// TenantID は台帳の所属のテナント（台帳になければ 0）。
	TenantID int64
	// PeriodStart 以上 PeriodEnd より前が、その値を返していた期間（回転の値）。
	PeriodStart, PeriodEnd time.Time
	// ScopeMatched は、範囲（テナントと Operator-Name の組）を確かめられたか（回転の値）。
	ScopeMatched bool
}

// cuiLookupData は「CUI から探す」の欄と結果。
type cuiLookupData struct {
	// Staff は、テナントの列と、調べられない理由を出すか（運用担当・システム管理者）。
	Staff bool
	// CUI と OperatorName は入力。
	CUI, OperatorName string
	Errors            fieldErrors
	Error             string
	// Done は調べたか。Kind は値の種類（rotate / fixed）。
	Done bool
	Kind string
	// NoKeys は、回転の値を戻す鍵を aka-radius の管理API が読んでいず、調べられなかったこと。
	NoKeys bool
	Rows   []cuiLookupRow
	// Many は、固定の値を持つ加入者が逆引きの上限を超えていて、先頭の分だけを調べたこと。
	Many bool
	// CanAudit は、監査ログで前の値を探す案内を出すか（監査ログを見られる役割）。
	CanAudit bool
	Tenants  tenantInfo
}

// Rotating は、調べた値が回転の値か。
func (d cuiLookupData) Rotating() bool { return d.Kind == provisioner.CUIRotate }

// Max は、固定の値の逆引きで 1 回に調べる加入者の数の上限。
func (d cuiLookupData) Max() int { return provisioner.MaxCUILookupItems }

// newCUILookup は、空の「CUI から探す」の欄の値を作る。
func newCUILookup(r *http.Request) cuiLookupData {
	return cuiLookupData{Staff: isStaff(r), Errors: fieldErrors{}, CanAudit: can(r, authz.AuditView)}
}

// renderCUILookup は「CUI から探す」の欄と結果（htmx ではその部分だけ）を返す。
func (h *Handler) renderCUILookup(w http.ResponseWriter, r *http.Request, status int, d cuiLookupData) {
	h.renderPart(w, r, status, "cui_lookup", "cui-lookup", "CUI から探す", d)
}

// cuiLookupPage は「CUI から探す」の欄だけの画面（探した後に読み直したときなど）。値は URL に載せない。
func (h *Handler) cuiLookupPage(w http.ResponseWriter, r *http.Request) {
	if !h.requireOp(w, r, authz.CUILookup) {
		return
	}
	h.render(w, r, http.StatusOK, "cui_lookup", "CUI から探す", newCUILookup(r))
}

// cuiLookup は、AP や Accounting の記録にある CUI の値から加入者を探す（全役割。CG9〜CG11）。値を URL・アクセスログ・
// ブラウザーの履歴に残さないよう POST で受ける。回転の値は aka-radius が鍵で戻し、固定の値は今その値を持つ加入者を返す。
// aka-radius の逆引きはテナントで絞らないので、当たった IMSI を台帳で確かめる。テナントの利用者（A・B）には、自分の
// テナントの加入者だけを出す（ほかのテナントの加入者に当たっても、当たらなかったときと同じ表示）。
// 利用者を特定する操作なので、探すたびに（当たらなくても）監査ログに残す。
func (h *Handler) cuiLookup(w http.ResponseWriter, r *http.Request) {
	if !h.requireOp(w, r, authz.CUILookup) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "入力を読み取れませんでした。")
		return
	}
	d := newCUILookup(r)
	d.CUI, d.OperatorName = strings.TrimSpace(r.PostForm.Get("cui")), strings.TrimSpace(r.PostForm.Get("operator"))
	const badCUI = "CUI の値の形が違います。回転の値は ~ で始まる 23 文字、固定の値は 1〜64 文字の英数字と . _ - @ です。"
	d.Errors.check(cuiRotatePattern.MatchString(d.CUI) || cuiFixedPattern.MatchString(d.CUI), "cui", badCUI)
	d.Errors.check(d.OperatorName == "" || operatorNamePattern.MatchString(d.OperatorName), "operator",
		"Operator-Name は、空白を含まない半角の 253 文字までで入力してください。")
	if len(d.Errors) > 0 {
		d.Error = "入力を確かめてください。"
		h.renderCUILookup(w, r, http.StatusBadRequest, d)
		return
	}
	t, err := h.tenants(r)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	d.Tenants = t

	ctx, cancel := context.WithTimeout(r.Context(), fetchTimeout)
	defer cancel()
	l, err := h.pv.LookupCUI(ctx, d.CUI, d.OperatorName)
	if err != nil {
		h.log.Warn("lookup cui", "error", err)
		if provisioner.StatusOf(err) == http.StatusBadRequest {
			d.Errors.check(false, "cui", badCUI)
			d.Error = "入力を確かめてください。"
			h.renderCUILookup(w, r, http.StatusBadRequest, d)
			return
		}
		af := h.apiError(r, err, db.SideRadius)
		d.Error = af.Message
		h.renderCUILookup(w, r, af.Status, d)
		return
	}
	entries := map[string]db.Entry{}
	if len(l.Items) > 0 {
		imsis := make([]string, len(l.Items))
		for i, it := range l.Items {
			imsis[i] = it.IMSI
		}
		dctx, dcancel := dbContext(r)
		entries, err = h.db.SubscribersByIMSI(dctx, imsis)
		dcancel()
		if err != nil {
			h.dbUnavailable(w, r, err)
			return
		}
	}
	a := userFrom(r.Context()).Actor()
	d.Done, d.Kind = true, l.Kind
	d.NoKeys = d.Rotating() && !l.KeysLoaded
	d.Many = l.Total > int64(len(l.Items))
	for _, it := range l.Items {
		e, known := entries[it.IMSI]
		// 台帳にない IMSI は、どのテナントのものか分からないので、テナントの利用者には出さない。
		if known && !authz.Allowed(a, authz.CUILookup, e.TenantID) || !known && a.Role.TenantScoped() {
			continue
		}
		row := cuiLookupRow{IMSI: it.IMSI, Known: known, Deleted: known && e.Deleted(), TenantID: e.TenantID,
			PeriodStart: it.PeriodStart, PeriodEnd: it.PeriodEnd, ScopeMatched: it.ScopeMatched}
		if d.Rotating() && !it.SubscriberFound {
			row.Deleted = true
		}
		d.Rows = append(d.Rows, row)
	}

	// 記録のテナントは、テナントの利用者なら自分のテナント。運用担当・システム管理者なら、当たった加入者のテナント
	// （1 つに決まるとき。テナント管理者が、自分のテナントの加入者が探されたことを見られる）。
	tenant := a.TenantID
	detail := map[string]any{"cui": d.CUI, "kind": l.Kind, "hits": len(d.Rows)}
	if d.OperatorName != "" {
		detail["operatorName"] = d.OperatorName
	}
	if d.NoKeys {
		detail["keysLoaded"] = false
	}
	if len(d.Rows) > 0 {
		hit := make([]string, 0, maxAuditLookupIMSIs)
		tenants := map[int64]bool{}
		for i, row := range d.Rows {
			if i < maxAuditLookupIMSIs {
				hit = append(hit, row.IMSI)
			}
			tenants[row.TenantID] = true
		}
		detail["imsis"] = hit
		if !a.Role.TenantScoped() && len(tenants) == 1 {
			tenant = d.Rows[0].TenantID
		}
	}
	h.record(r, auditCUILookup, d.CUI, tenant, detail)
	h.renderCUILookup(w, r, http.StatusOK, d)
}
