package web

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/audit"
	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/bulk"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

// テナント単位の一括変更の画面（v1.2.0 の確認事項 TB1〜TB17）。テナントを選んで、その所属の加入者全員の状態（使用中・停止中）、
// 認可ポリシー、解約を変える。使えるのはテナントの管理者（自分のテナント）・運用担当・システム管理者で、解約はシステム管理者だけ。
// 入力 → 確認（対象の人数と内訳、変わる人数の見込み）→ 投入の順に進み、投入のときに台帳から対象の IMSI の一覧を作って固め（TB8）、
// テナント単位の待ち行列に入れる。元に戻す（TB15）はジョブの詳細から。

// テナント単位の一括変更の操作（フォームの op）。
const (
	bulkOpState     = "state"
	bulkOpPolicy    = "policy"
	bulkOpTerminate = "terminate"
)

// bulkPreviewTimeout は、確認の画面でルールの分布を数えるために radius 側を読む時間の上限（2 万件で 500 件ずつ 40 回）。
const bulkPreviewTimeout = 60 * time.Second

// ruleGroup は確認の画面に出す、今のルールの組と人数。
type ruleGroup struct {
	Rules []provisioner.Rule
	Count int
	// Same は書き換えるルールの組と同じか。
	Same bool
}

// tenantBulkData はテナント単位の一括変更の画面の値。
type tenantBulkData struct {
	TenantID   int64
	TenantName string
	// Op は操作、State は状態の変更の行き先（active / inactive）、Reason は理由、ConfirmName は解約の確認に打ち込むテナント名。
	Op, State, Reason, ConfirmName string
	Rules                          []ruleForm
	// CanChange は状態と認可ポリシー、CanTerminate は解約を出せるか。
	CanChange, CanTerminate bool
	Breakdown               db.TenantBreakdown
	// Preview は確認の画面か。Changes は変わる人数の見込み、RuleGroups は今のルールの組の分布（ポリシーのとき）。
	Preview    bool
	Changes    int
	RuleGroups []ruleGroup
	// PreviewError は見込みを数えられなかったときの文（投入はできる）。
	PreviewError string
	// Open は、そのテナントで待ちか実行中のテナント単位のジョブ（なければ ID が 0）。
	Open   db.Job
	Errors fieldErrors
	Error  string
}

// RulesURL はルールの組の編集の口、RulesTenantName はルールのテナントの名前。
func (d tenantBulkData) RulesURL() string {
	return "/tenants/" + strconv.FormatInt(d.TenantID, 10) + "/bulk/rules"
}
func (d tenantBulkData) RulesTenantName() string { return d.TenantName }

// OpLabel は操作の名前。
func (d tenantBulkData) OpLabel() string {
	switch d.Op {
	case bulkOpPolicy:
		return "認可ポリシーの書き換え"
	case bulkOpTerminate:
		return "解約"
	}
	if d.State == db.StateInactive {
		return "全員を止める（停止中）"
	}
	return "全員を使う（使用中）"
}

// kind は操作のジョブの種類。
func (d tenantBulkData) kind() bulk.Kind {
	switch d.Op {
	case bulkOpPolicy:
		return bulk.TenantPolicy
	case bulkOpTerminate:
		return bulk.TenantTerminate
	}
	return bulk.TenantState
}

// tenantBulkURL は、テナントの管理者が使えるテナント全員の一括変更の入口（使えなければ空）。
func tenantBulkURL(r *http.Request) string {
	a := userFrom(r.Context()).Actor()
	if !a.Role.TenantScoped() || !authz.Allowed(a, authz.TenantBulkChange, a.TenantID) {
		return ""
	}
	return "/tenants/" + strconv.FormatInt(a.TenantID, 10) + "/bulk"
}

// tenantBulkScope は URL のテナントを読み、利用者がそのテナントの一括変更を出せるかを確かめる。
// テナントがない・範囲の外なら 404、出せない役割なら 403 を返して false。
func (h *Handler) tenantBulkScope(w http.ResponseWriter, r *http.Request) (tenantBulkData, bool) {
	id, ok := h.pathTenantID(w, r)
	if !ok {
		return tenantBulkData{}, false
	}
	a := userFrom(r.Context()).Actor()
	if a.Role.TenantScoped() && a.TenantID != id {
		h.renderErrorLink(w, r, http.StatusNotFound, msgTenantNotFound, "/subscribers", "加入者の一覧へ")
		return tenantBulkData{}, false
	}
	d := tenantBulkData{TenantID: id, CanChange: authz.Allowed(a, authz.TenantBulkChange, id),
		CanTerminate: authz.Allowed(a, authz.TenantBulkTerminate, id), Errors: fieldErrors{}}
	if !d.CanChange && !d.CanTerminate {
		h.forbidden(w, r)
		return tenantBulkData{}, false
	}
	t, err := h.tenants(r)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return tenantBulkData{}, false
	}
	if !t.Has(id) {
		h.renderErrorLink(w, r, http.StatusNotFound, msgTenantNotFound, "/subscribers", "加入者の一覧へ")
		return tenantBulkData{}, false
	}
	d.TenantName = t.Name(id)
	return d, true
}

// loadBulkState は内訳と、待ちか実行中のジョブを読む。
func (h *Handler) loadBulkState(r *http.Request, d *tenantBulkData) error {
	ctx, cancel := dbContext(r)
	defer cancel()
	b, err := h.db.TenantBreakdown(ctx, d.TenantID)
	if err != nil {
		return err
	}
	d.Breakdown = b
	jobs, err := h.db.ListJobs(ctx, d.TenantID, 1)
	if err != nil {
		return err
	}
	if len(jobs) > 0 && (jobs[0].Active() || jobs[0].State == db.JobValidated) {
		d.Open = jobs[0]
	}
	return nil
}

func (h *Handler) renderTenantBulk(w http.ResponseWriter, r *http.Request, status int, d tenantBulkData) {
	if err := h.loadBulkState(r, &d); err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	if d.Preview && d.Op != bulkOpPolicy {
		d.Changes = countChanges(d.Breakdown, d.Op, d.State)
	}
	if d.Rules == nil {
		d.Rules = []ruleForm{{NASID: "*", SSIDs: "*", TenantID: d.TenantID, Errors: fieldErrors{}}}
	}
	numberRules(d.Rules)
	h.render(w, r, status, "tenant_bulk", "テナント全員の一括変更", d)
}

// tenantBulk は入力の画面を返す。
func (h *Handler) tenantBulk(w http.ResponseWriter, r *http.Request) {
	d, ok := h.tenantBulkScope(w, r)
	if !ok {
		return
	}
	d.Op, d.State = r.URL.Query().Get("op"), db.StateInactive
	switch {
	case d.Op == bulkOpTerminate && d.CanTerminate:
	case (d.Op == bulkOpState || d.Op == bulkOpPolicy) && d.CanChange:
	case d.CanChange:
		d.Op = bulkOpState
	default:
		d.Op = bulkOpTerminate
	}
	h.renderTenantBulk(w, r, http.StatusOK, d)
}

// tenantBulkRules はルールの追加・削除・並べ替えを行ったルールの部分を返す。
func (h *Handler) tenantBulkRules(w http.ResponseWriter, r *http.Request) {
	d, ok := h.tenantBulkScope(w, r)
	if !ok {
		return
	}
	if !d.CanChange {
		h.forbidden(w, r)
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "入力を読み取れませんでした。")
		return
	}
	rules, ok := readRuleForms(r)
	if !ok {
		h.renderError(w, r, http.StatusBadRequest, "入力を読み取れませんでした。画面を開き直してください。")
		return
	}
	d.Rules = applyRuleOp(rules, r.PostForm.Get("op"), d.TenantID)
	if len(d.Rules) > maxRules {
		d.Rules, d.Errors["rules"] = d.Rules[:maxRules], fmt.Sprintf("ルールは %d 件までです。", maxRules)
	}
	numberRules(d.Rules)
	h.renderBlock(w, r, http.StatusOK, "tenant_bulk", "job-rules", d)
}

// readTenantBulk はフォームを読んで確かめ、一律の設定を返す。誤りは d に書く（なければ ok）。
func readTenantBulk(r *http.Request, d *tenantBulkData) (bulk.Settings, bool) {
	pf := r.PostForm
	d.Op, d.State, d.Reason, d.ConfirmName = pf.Get("bulk_op"), pf.Get("state"), strings.TrimSpace(pf.Get("reason")), strings.TrimSpace(pf.Get("confirm_name"))
	s := bulk.Settings{TenantID: d.TenantID, Reason: d.Reason}
	d.Errors.check(len([]rune(d.Reason)) <= maxReasonLen, "reason", "理由は 500 文字までで入力してください。")
	switch d.Op {
	case bulkOpState:
		d.Errors.check(d.CanChange, "op", "この操作はできません。")
		d.Errors.check(d.State == db.StateActive || d.State == db.StateInactive, "state", "状態を選んでください。")
		s.State = d.State
	case bulkOpPolicy:
		d.Errors.check(d.CanChange, "op", "この操作はできません。")
		rules, ok := readRuleForms(r)
		if !ok {
			d.Errors["rules"] = "ルールの入力を読み取れませんでした。画面を開き直してください。"
			break
		}
		d.Rules = rules
		if len(rules) == 0 || len(rules) > maxRules {
			d.Errors["rules"] = fmt.Sprintf("ルールは 1〜%d 件にしてください（どのルールにも一致しない接続は拒否します）。", maxRules)
			break
		}
		for i := range d.Rules {
			rule, ok := d.Rules[i].toRule(d.TenantID)
			if !ok {
				d.Errors["rules"] = "ルールの入力を確かめてください。"
			}
			s.Rules = append(s.Rules, rule)
		}
	case bulkOpTerminate:
		d.Errors.check(d.CanTerminate, "op", "解約はシステム管理者だけができます。")
		d.Errors.check(d.Reason != "", "reason", "解約の理由を入力してください。")
	default:
		d.Errors["op"] = "操作を選んでください。"
	}
	return s, len(d.Errors) == 0
}

// countChanges は台帳の内訳から、状態の変更・解約で変わる人数の見込みを数える（確かめ中は数えない）。
func countChanges(b db.TenantBreakdown, op, state string) int {
	n := 0
	for _, g := range b.Groups {
		if g.CheckNeeded {
			continue
		}
		for _, cur := range []string{g.Vecgen, g.Radius} {
			changes := cur != "absent" && cur != db.StateTerminated && (op == bulkOpTerminate || cur != state)
			if changes {
				n += g.Count
				break
			}
		}
	}
	return n
}

// policyPreview は radius 側を読んで、今のルールの組の分布と変わる人数の見込みを数える。
func (h *Handler) policyPreview(r *http.Request, d *tenantBulkData, want []provisioner.Rule) error {
	ctx, cancel := dbContext(r)
	imsis, err := h.db.TenantIMSIs(ctx, d.TenantID)
	cancel()
	if err != nil {
		return err
	}
	pctx, pcancel := context.WithTimeout(r.Context(), bulkPreviewTimeout)
	defer pcancel()
	groups := map[string]*ruleGroup{}
	var order []string
	const batch = 500
	for chunk := range slices.Chunk(imsis, batch) {
		rb, err := h.pv.RadiusBatchGet(pctx, chunk)
		if err != nil {
			d.PreviewError = "radius 側を読めなかったので、今のルールの分布と変わる人数の見込みを出せません: " + h.apiError(r, err, db.SideRadius).Message
			d.RuleGroups, d.Changes = nil, 0
			return nil
		}
		for _, s := range rb.Items {
			if s.State == db.StateTerminated {
				continue
			}
			raw, _ := json.Marshal(s.Rules, json.Deterministic(true))
			g, ok := groups[string(raw)]
			if !ok {
				g = &ruleGroup{Rules: s.Rules, Same: rulesSame(s.Rules, want)}
				groups[string(raw)], order = g, append(order, string(raw))
			}
			g.Count++
			if !g.Same {
				d.Changes++
			}
		}
	}
	for _, k := range order {
		d.RuleGroups = append(d.RuleGroups, *groups[k])
	}
	slices.SortStableFunc(d.RuleGroups, func(a, b ruleGroup) int { return cmp.Compare(b.Count, a.Count) })
	return nil
}

func rulesSame(a, b []provisioner.Rule) bool {
	x, err1 := json.Marshal(a, json.Deterministic(true))
	y, err2 := json.Marshal(b, json.Deterministic(true))
	return err1 == nil && err2 == nil && string(x) == string(y)
}

// tenantBulkPreview は入力を確かめて、確認の画面を返す（まだ何も変えない）。
func (h *Handler) tenantBulkPreview(w http.ResponseWriter, r *http.Request) {
	d, ok := h.tenantBulkScope(w, r)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "入力を読み取れませんでした。")
		return
	}
	s, ok := readTenantBulk(r, &d)
	if !ok {
		d.Error = "入力を確かめてください。"
		h.renderTenantBulk(w, r, http.StatusBadRequest, d)
		return
	}
	d.Preview = true
	if d.Op == bulkOpPolicy {
		if err := h.policyPreview(r, &d, s.Rules); err != nil {
			h.dbUnavailable(w, r, err)
			return
		}
	}
	h.renderTenantBulk(w, r, http.StatusOK, d)
}

// tenantBulkCreate は対象の IMSI の一覧を台帳から作って固め、ジョブを待ち行列に入れる（TB8）。
func (h *Handler) tenantBulkCreate(w http.ResponseWriter, r *http.Request) {
	d, ok := h.tenantBulkScope(w, r)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "入力を読み取れませんでした。")
		return
	}
	s, ok := readTenantBulk(r, &d)
	if ok && d.Op == bulkOpTerminate && d.ConfirmName != d.TenantName {
		d.Errors["confirm_name"], ok = "テナントの名前が一致しません。", false
	}
	if !ok {
		// 解約の確認の名前だけが違うときは、確認の画面のまま返す。
		d.Error, d.Preview = "入力を確かめてください。", len(d.Errors) == 1 && d.Errors["confirm_name"] != ""
		h.renderTenantBulk(w, r, http.StatusBadRequest, d)
		return
	}
	ctx, cancel := dbContext(r)
	imsis, err := h.db.TenantIMSIs(ctx, d.TenantID)
	cancel()
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	switch {
	case len(imsis) == 0:
		d.Error = "このテナントには加入者がいません。"
	case len(imsis) > bulk.MaxTenantRows:
		d.Error = fmt.Sprintf("加入者が %d 件を超えているので、一括変更できません。", bulk.MaxTenantRows)
	}
	if d.Error != "" {
		h.renderTenantBulk(w, r, http.StatusConflict, d)
		return
	}
	job, ok := h.createTenantJob(w, r, d.kind(), s, imsis, 0)
	if !ok {
		return
	}
	seeOther(w, r, "/jobs/"+job.JobID())
}

// createTenantJob はテナント単位のジョブを待ち行列に入れ、監査ログを書いて知らせる。誤りの画面を返したら false。
func (h *Handler) createTenantJob(w http.ResponseWriter, r *http.Request, kind bulk.Kind, s bulk.Settings, imsis []string, undoOf int64) (db.Job, bool) {
	raw, err := json.Marshal(s, json.Deterministic(true))
	if err != nil {
		h.log.Error("job settings", "error", err)
		h.renderError(w, r, http.StatusInternalServerError, "処理に失敗しました。")
		return db.Job{}, false
	}
	u := userFrom(r.Context())
	plain := bulk.EncodeTargets(imsis)
	defer clear(plain)
	ctx, cancel := dbContext(r)
	job, err := h.db.CreateJob(ctx, db.JobCreate{Kind: string(kind), Settings: raw, KEKID: h.kek.ID(), Total: len(imsis), CreatedBy: u.Email,
		CreatedRole: string(u.Role), TenantID: s.TenantID, UndoOf: undoOf, Queue: true},
		func(id int64) ([]byte, error) { return h.kek.Seal(plain, bulk.AAD(id)) })
	cancel()
	switch {
	case errors.Is(err, db.ErrTenantJobOpen):
		h.renderErrorLink(w, r, http.StatusConflict, "このテナントには、待ちか実行中の一括変更があります。終わってからもう一度出してください。",
			"/jobs", "ジョブの一覧へ")
		return db.Job{}, false
	case errors.Is(err, db.ErrUndone):
		h.renderErrorLink(w, r, http.StatusConflict, "このジョブは既に元に戻しています（戻しが待ちか実行中か完了しています）。",
			"/jobs/"+strconv.FormatInt(undoOf, 10), "ジョブへ")
		return db.Job{}, false
	case err != nil:
		h.dbUnavailable(w, r, err)
		return db.Job{}, false
	}
	detail := map[string]any{"kind": string(kind), "total": len(imsis)}
	switch {
	case s.State != "":
		detail["state"] = s.State
	case s.Rules != nil:
		detail["rules"] = s.Rules
	}
	if s.Reason != "" {
		detail["reason"] = s.Reason
	}
	if undoOf != 0 {
		detail["undoOf"], detail["undoKind"] = undoOf, string(s.UndoKind)
	}
	h.recordJob(r, job, s.TenantID, audit.ActionJobCreate, detail)
	h.jobs.Wake(db.TargetTenant)
	return job, true
}

// undoOp は、テナント単位のジョブを元に戻すのに要る権限（解約を戻すのはシステム管理者だけ）。
func undoOp(kind bulk.Kind) authz.Op {
	if kind == bulk.TenantTerminate {
		return authz.TenantBulkTerminate
	}
	return authz.TenantBulkChange
}

// canUndo は、利用者がそのジョブを元に戻すジョブを出せるか（ジョブの状態と、戻しの有無は呼び出し側で見る）。
func canUndo(r *http.Request, job db.Job) bool {
	kind := bulk.Kind(job.Kind)
	if !job.TenantJob() || kind == bulk.TenantUndo {
		return false
	}
	return authz.Allowed(userFrom(r.Context()).Actor(), undoOp(kind), job.TenantID)
}

// jobUndo は、テナント単位のジョブが実際に変えた加入者を、変える前の値に戻すジョブを出す（TB15）。
func (h *Handler) jobUndo(w http.ResponseWriter, r *http.Request) {
	job, ok := h.loadJob(w, r)
	if !ok || !h.jobVisible(w, r, job) {
		return
	}
	if !canUndo(r, job) {
		h.forbidden(w, r)
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "入力を読み取れませんでした。")
		return
	}
	reason := strings.TrimSpace(r.PostForm.Get("reason"))
	fail := func(status int, msg string) {
		d, ok := h.newJobData(w, r, job)
		if !ok {
			return
		}
		d.Error, d.Reason = msg, reason
		h.render(w, r, status, "job", "ジョブ "+job.JobID(), d)
	}
	kind := bulk.Kind(job.Kind)
	switch {
	case job.State != db.JobCompleted && job.State != db.JobInterrupted:
		fail(http.StatusConflict, "終わったジョブだけを元に戻せます。")
		return
	case len([]rune(reason)) > maxReasonLen:
		fail(http.StatusBadRequest, "理由は 500 文字までで入力してください。")
		return
	case kind == bulk.TenantTerminate && reason == "":
		fail(http.StatusBadRequest, "解約を戻す理由を入力してください。")
		return
	}
	t, err := h.tenants(r)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	if !t.Has(job.TenantID) {
		fail(http.StatusConflict, "対象のテナントは削除されています。")
		return
	}
	ctx, cancel := dbContext(r)
	imsis, err := h.db.JobChangeIMSIs(ctx, job.ID)
	cancel()
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	if len(imsis) == 0 {
		fail(http.StatusConflict, "このジョブが変えた加入者はいないので、戻すものはありません。")
		return
	}
	s := bulk.Settings{TenantID: job.TenantID, Reason: reason, UndoKind: kind}
	undo, ok := h.createTenantJob(w, r, bulk.TenantUndo, s, imsis, job.ID)
	if !ok {
		return
	}
	seeOther(w, r, "/jobs/"+undo.JobID())
}
