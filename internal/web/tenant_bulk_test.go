package web

import (
	"encoding/json/v2"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/oyaguma3/aka-ossbss/internal/audit"
	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/bulk"
	"github.com/oyaguma3/aka-ossbss/internal/db"
)

// テナント単位の一括変更の画面（v1.2.0 の TB1〜TB17）。

func TestTenantBulkRoutesByRole(t *testing.T) {
	e := newJobEnv(t)
	// A は使えない。
	if w := get(e.handler(t, "a@example.com"), "/tenants/10/bulk"); w.Code != http.StatusForbidden {
		t.Errorf("A = %d", w.Code)
	}
	if w := post(e.handler(t, "a@example.com"), "/tenants/10/bulk", form("bulk_op", "state", "state", "inactive")); w.Code != http.StatusForbidden {
		t.Errorf("A create = %d", w.Code)
	}
	// B は自分のテナントだけ。解約のタブは出ない。
	hb := e.handler(t, "b@example.com")
	body := get(hb, "/tenants/10/bulk").Body.String()
	mustContain(t, body, "テナント全員の一括変更", "状態（使用中・停止中）", "認可ポリシー", "対象の加入者")
	mustNotContain(t, body, "?op=terminate")
	if w := get(hb, "/tenants/20/bulk"); w.Code != http.StatusNotFound {
		t.Errorf("B other tenant = %d", w.Code)
	}
	if w := post(hb, "/tenants/10/bulk", form("bulk_op", "terminate", "reason", "x", "confirm_name", "テナントA")); w.Code != http.StatusBadRequest ||
		len(e.db.jobs) != 0 {
		t.Errorf("B terminate = %d", w.Code)
	}
	// 加入者の一覧に入口（B だけ）、テナントの詳細に入口（C・D）。
	mustContain(t, get(hb, "/subscribers").Body.String(), `href="/tenants/10/bulk"`)
	mustNotContain(t, get(e.handler(t, "a@example.com"), "/subscribers").Body.String(), "/bulk")
	mustContain(t, get(e.handler(t, "c@example.com"), "/tenants/10").Body.String(), `href="/tenants/10/bulk"`)
	// D は解約のタブも出る。C は出ない。
	mustContain(t, get(e.handler(t, "d@example.com"), "/tenants/20/bulk").Body.String(), "?op=terminate")
	mustNotContain(t, get(e.handler(t, "c@example.com"), "/tenants/20/bulk").Body.String(), "?op=terminate")
	if w := get(e.handler(t, "d@example.com"), "/tenants/99/bulk"); w.Code != http.StatusNotFound {
		t.Errorf("unknown tenant = %d", w.Code)
	}
}

func TestTenantBulkState(t *testing.T) {
	e := newJobEnv(t)
	hb := e.handler(t, "b@example.com")
	// 確認の画面: 対象 2 人（削除済みを除く）、変わる見込みは使用中の 1 人（vecgen 側だけの加入者は停止中）。
	w := post(hb, "/tenants/10/bulk/preview", form("bulk_op", "state", "state", "inactive", "reason", "保守"))
	if w.Code != http.StatusOK {
		t.Fatalf("preview = %d %s", w.Code, w.Body)
	}
	mustContain(t, w.Body.String(), "対象: 2 人", "<strong>1 人</strong>", "全員を止める（停止中）", "接続中のセッションはその場では切れません",
		`commandfor="tenant-bulk-dialog"`)
	if len(e.db.jobs) != 0 || len(e.pv.writes()) != 0 {
		t.Fatal("the preview created a job or wrote downstream")
	}
	// 投入: 対象の IMSI を台帳から作って固め、暗号化して待ち行列に入れる。
	w = post(hb, "/tenants/10/bulk", form("bulk_op", "state", "state", "inactive", "reason", "保守"))
	if w.Code != http.StatusOK || w.Header().Get("HX-Redirect") != "/jobs/1" {
		t.Fatalf("create = %d %q %s", w.Code, w.Header().Get("HX-Redirect"), w.Body)
	}
	j := e.db.jobs[1]
	if j.Kind != string(bulk.TenantState) || j.State != db.JobQueued || j.TenantID != 10 || j.Total != 2 || j.CreatedRole != string(authz.TenantAdmin) ||
		j.Target != db.TargetTenant {
		t.Errorf("job = %+v", j)
	}
	plain, err := e.kek.Open(e.db.jobSealed[1], bulk.AAD(1))
	rows, ok := bulk.DecodeTargets(plain)
	if err != nil || !ok || len(rows) != 2 || rows[0].IMSI != imsiOwn || rows[1].IMSI != imsiVecgenOnly {
		t.Errorf("targets = %q, %v", plain, err)
	}
	var s bulk.Settings
	if err := json.Unmarshal(j.Settings, &s); err != nil || s.State != db.StateInactive || s.Reason != "保守" || s.TenantID != 10 {
		t.Errorf("settings = %+v, %v", s, err)
	}
	if !slices.Equal(e.jobs.woken, []db.Side{db.TargetTenant}) {
		t.Errorf("woken = %v", e.jobs.woken)
	}
	if a := e.db.lastAudit(); a.Action != audit.ActionJobCreate || a.TenantID != 10 || a.ActorRole != authz.TenantAdmin || a.JobID != "1" {
		t.Errorf("audit = %+v", a)
	}
	// 同じテナントに待ちのジョブがあれば出せない。
	if w := post(hb, "/tenants/10/bulk", form("bulk_op", "state", "state", "active")); w.Code != http.StatusConflict || len(e.db.jobs) != 1 {
		t.Errorf("second = %d", w.Code)
	}
	mustContain(t, get(hb, "/tenants/10/bulk").Body.String(), "待ちか実行中の一括変更があります")
	// B はジョブの一覧と詳細を見て、自分の出したジョブを中断できる。A は見られない。
	mustContain(t, get(hb, "/jobs").Body.String(), `href="/jobs/1"`, "テナントA")
	body := get(hb, "/jobs/1").Body.String()
	mustContain(t, body, "テナント全員の状態の変更", "停止中", "保守", "中断する")
	if w := post(hb, "/jobs/1/interrupt", nil); w.Code != http.StatusOK || !slices.Equal(e.jobs.interrupted, []int64{1}) {
		t.Errorf("interrupt = %d", w.Code)
	}
	if w := get(e.handler(t, "a@example.com"), "/jobs/1"); w.Code != http.StatusForbidden {
		t.Errorf("A job = %d", w.Code)
	}
	// 入力の誤り。
	if w := post(hb, "/tenants/10/bulk/preview", form("bulk_op", "state", "state", "terminated")); w.Code != http.StatusBadRequest {
		t.Errorf("bad state = %d", w.Code)
	}
}

func TestTenantBulkPolicy(t *testing.T) {
	e := newJobEnv(t)
	hc := e.handler(t, "c@example.com")
	fields := form("bulk_op", "policy", "nas_id", "ap-*", "ssids", "corp", "vlan_id", "100", "session_timeout", "3600")
	w := post(hc, "/tenants/10/bulk/preview", fields)
	if w.Code != http.StatusOK {
		t.Fatalf("preview = %d %s", w.Code, w.Body)
	}
	// 今のルールの組（radius 側の 1 人）と、変わる見込み。
	mustContain(t, w.Body.String(), "今のルールの組", "書き換えるルールの組", "NAS ap-* / SSID corp / VLAN 100 / 3600 秒", "<strong>1 人</strong>",
		`name="nas_id" value="ap-*"`)
	w = post(hc, "/tenants/10/bulk", fields)
	if w.Code != http.StatusOK || w.Header().Get("HX-Redirect") != "/jobs/1" {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	var s bulk.Settings
	if err := json.Unmarshal(e.db.jobs[1].Settings, &s); err != nil || len(s.Rules) != 1 || s.Rules[0].TenantID != 10 || s.Rules[0].VLANID != 100 {
		t.Errorf("settings = %+v, %v", s, err)
	}
	// ルールの編集の口。
	w = post(hc, "/tenants/10/bulk/rules", form("bulk_op", "policy", "op", "add", "nas_id", "*", "ssids", "*", "vlan_id", "", "session_timeout", ""))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ルール 2") || !strings.Contains(w.Body.String(), `hx-post="/tenants/10/bulk/rules"`) {
		t.Errorf("rules = %d %s", w.Code, w.Body)
	}
	// ルールがなければ断る。
	if w := post(hc, "/tenants/20/bulk/preview", form("bulk_op", "policy")); w.Code != http.StatusBadRequest {
		t.Errorf("no rules = %d", w.Code)
	}
}

func TestTenantBulkTerminate(t *testing.T) {
	e := newJobEnv(t)
	hd := e.handler(t, "d@example.com")
	// 理由は必須。
	if w := post(hd, "/tenants/10/bulk/preview", form("bulk_op", "terminate")); w.Code != http.StatusBadRequest {
		t.Errorf("no reason = %d", w.Code)
	}
	w := post(hd, "/tenants/10/bulk/preview", form("bulk_op", "terminate", "reason", "契約の終了"))
	mustContain(t, w.Body.String(), "テナントの名前「テナントA」を入力してください", "<strong>2 人</strong>")
	// 名前が違えば確認の画面のまま断る。
	w = post(hd, "/tenants/10/bulk", form("bulk_op", "terminate", "reason", "契約の終了", "confirm_name", "テナントB"))
	if w.Code != http.StatusBadRequest || len(e.db.jobs) != 0 || !strings.Contains(w.Body.String(), "テナントの名前が一致しません") {
		t.Errorf("wrong name = %d", w.Code)
	}
	w = post(hd, "/tenants/10/bulk", form("bulk_op", "terminate", "reason", "契約の終了", "confirm_name", "テナントA"))
	if w.Code != http.StatusOK || e.db.jobs[1].Kind != string(bulk.TenantTerminate) {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
}

func TestJobUndo(t *testing.T) {
	e := newJobEnv(t)
	hb := e.handler(t, "b@example.com")
	if w := post(hb, "/tenants/10/bulk", form("bulk_op", "state", "state", "inactive")); w.Code != http.StatusOK {
		t.Fatalf("create = %d", w.Code)
	}
	// 終わる前は戻せない（変えた加入者の記録があっても）。
	e.db.jobChanges = map[int64][]string{1: {imsiOwn}}
	if w := post(hb, "/jobs/1/undo", nil); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "終わったジョブだけ") {
		t.Errorf("undo running = %d", w.Code)
	}
	e.db.jobs[1].State = db.JobCompleted
	e.db.jobs[1].OK = 1
	body := get(hb, "/jobs/1").Body.String()
	mustContain(t, body, "このジョブの前に戻す", "実際に変えた加入者は 1 人", `commandfor="job-undo-dialog"`)
	mustNotContain(t, get(e.handler(t, "a@example.com"), "/subscribers").Body.String(), "job-undo")
	w := post(hb, "/jobs/1/undo", form("reason", "誤り"))
	if w.Code != http.StatusOK || w.Header().Get("HX-Redirect") != "/jobs/2" {
		t.Fatalf("undo = %d %s", w.Code, w.Body)
	}
	u := e.db.jobs[2]
	var s bulk.Settings
	_ = json.Unmarshal(u.Settings, &s)
	if u.Kind != string(bulk.TenantUndo) || u.UndoOf != 1 || u.Total != 1 || s.UndoKind != bulk.TenantState || s.Reason != "誤り" {
		t.Errorf("undo job = %+v %+v", u, s)
	}
	// 戻しは 1 回だけ（戻しが終わった後も）。
	u.State = db.JobCompleted
	if w := post(hb, "/jobs/1/undo", nil); w.Code != http.StatusConflict {
		t.Errorf("second undo = %d", w.Code)
	}
	mustContain(t, get(hb, "/jobs/2").Body.String(), "元のジョブ", `href="/jobs/1"`)
	mustNotContain(t, get(hb, "/jobs/1").Body.String(), `commandfor="job-undo-dialog"`)

	// 解約を戻すのはシステム管理者だけで、理由が要る。
	e.db.jobs[3] = &db.Job{ID: 3, Kind: string(bulk.TenantTerminate), Target: db.TargetTenant, State: db.JobCompleted, TenantID: 10,
		Settings: []byte(`{"tenantId":10}`), CreatedBy: "d@example.com"}
	e.db.jobChanges[3] = []string{imsiOwn}
	if w := post(hb, "/jobs/3/undo", form("reason", "x")); w.Code != http.StatusForbidden {
		t.Errorf("B undo terminate = %d", w.Code)
	}
	hd := e.handler(t, "d@example.com")
	if w := post(hd, "/jobs/3/undo", nil); w.Code != http.StatusBadRequest {
		t.Errorf("no reason = %d", w.Code)
	}
	if w := post(hd, "/jobs/3/undo", form("reason", "誤り")); w.Code != http.StatusOK {
		t.Errorf("D undo terminate = %d %s", w.Code, w.Body)
	}
}
