package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

// 「CUI から探す」の試験（v1.6.0 の CG9〜CG11）。試験の値と環境（cuiEnv）は cui_test.go。

// postPage は、htmx を使わないフォームの POST（ページ全体が返る）。
func postPage(h http.Handler, path string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "http://ossbss.example"+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// CUI から探す（CG9〜CG11）。全役割。テナントの利用者には、自分のテナントの加入者だけを出し、ほかのテナントの加入者に
// 当たっても、当たらなかったときと同じ表示にする。探すたびに監査ログに残す。
func TestCUILookup(t *testing.T) {
	e := cuiEnv()
	e.pv.setCUI(imsiOwn, cuiShared)
	e.pv.setCUI(imsiOther, cuiShared)
	const p = "/subscribers/cui"
	lookup := func(email, cui, operator string) (string, db.AuditEntry) {
		t.Helper()
		n := len(e.db.audit)
		w := post(e.handler(t, email), p, form("cui", cui, "operator", operator))
		if w.Code != 200 || len(e.db.audit) != n+1 {
			t.Fatalf("%s lookup %q = %d, audit %d → %d: %s", email, cui, w.Code, n, len(e.db.audit), w.Body)
		}
		return w.Body.String(), e.db.lastAudit()
	}
	// 一覧の画面に欄がある（値は POST で送る）。
	for _, email := range testRoles {
		mustContain(t, get(e.handler(t, email), "/subscribers").Body.String(), `hx-post="/subscribers/cui"`, `method="post" action="/subscribers/cui"`, "探した値は監査ログに残ります")
	}

	// 固定の値: 今その値を持つ加入者。テナントの利用者には自分のテナントの加入者だけ。
	body, a := lookup("a@example.com", cuiShared, "")
	mustContain(t, body, `href="/subscribers/`+imsiOwn+`"`, "固定の値では、今その値を持つ加入者を出します。")
	mustNotContain(t, body, imsiOther, "テナントB", "<th>テナント</th>", "監査ログ（操作", "aka-")
	if a.Action != auditCUILookup || a.Target != cuiShared || a.TenantID != 10 || a.ActorEmail != "a@example.com" ||
		detailText(a.Detail) != `cui: `+cuiShared+`、hits: 1、imsis: ["`+imsiOwn+`"]、kind: fixed` {
		t.Errorf("audit = %+v (%s)", a, detailText(a.Detail))
	}
	body, _ = lookup("b@example.com", cuiShared, "")
	mustContain(t, body, "前に付けていた値と、削除した加入者の値は、監査ログ（操作「CUI の変更」）で探してください。")
	mustNotContain(t, body, imsiOther, "aka-")
	// 運用担当: 全テナント。当たった加入者が 2 つのテナントにまたがるので、記録はテナントなし。
	body, a = lookup("c@example.com", cuiShared, "")
	mustContain(t, body, imsiOwn, imsiOther, "<th>テナント</th>", "テナントA", "テナントB")
	if a.TenantID != 0 || a.Detail["hits"] != 2 {
		t.Errorf("audit = %+v", a)
	}
	// 上限を超えていれば、先頭の分だけを調べたことを出す。
	e.pv.cuiTotal = 300
	body, _ = lookup("d@example.com", cuiShared, "")
	mustContain(t, body, "IMSI の順に先頭の 100 件だけを調べました。")
	e.pv.cuiTotal = 0

	// 回転の値: 加入者と、返していた期間、範囲。
	body, a = lookup("a@example.com", cuiRotOwn, "")
	mustContain(t, body, `href="/subscribers/`+imsiOwn+`"`, "この値を返していた期間", datetime(time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)),
		datetime(time.Date(2027, 1, 1, 15, 0, 0, 0, time.UTC)), "確かめました")
	mustNotContain(t, body, "確かめられません", "固定の値では", "aka-")
	if a.TenantID != 10 || a.Detail["kind"] != "rotate" || a.Detail["hits"] != 1 {
		t.Errorf("audit = %+v", a)
	}
	// Operator-Name を付けて探すと、範囲が合わない（注意を出す）。記録に Operator-Name を残す。
	body, a = lookup("b@example.com", cuiRotOwn, "1example.net")
	mustContain(t, body, imsiOwn, "確かめられません", "この値の範囲（テナントと Operator-Name の組）を確かめられませんでした。", `value="1example.net"`)
	if a.Detail["operatorName"] != "1example.net" || e.pv.cuiLookups[len(e.pv.cuiLookups)-1] != cuiRotOwn+" 1example.net" {
		t.Errorf("audit = %+v, lookups = %v", a, e.pv.cuiLookups)
	}
	// ほかのテナントの加入者に当たっても、当たらなかったときと同じ表示（値の文字だけが違う）。記録は当たりなし。
	other, a := lookup("a@example.com", cuiRotOther, "")
	none, _ := lookup("a@example.com", cuiRotNone, "")
	if strings.ReplaceAll(other, cuiRotOther, "X") != strings.ReplaceAll(none, cuiRotNone, "X") {
		t.Errorf("a hit in another tenant looks different:\n%s\n---\n%s", other, none)
	}
	mustContain(t, other, "見つかりません。")
	mustNotContain(t, other, imsiOther)
	if a.TenantID != 10 || a.Detail["hits"] != 0 || a.Detail["imsis"] != nil {
		t.Errorf("audit = %+v", a)
	}
	// 運用担当には出す。記録のテナントは、当たった加入者のテナント。
	body, a = lookup("c@example.com", cuiRotOther, "")
	mustContain(t, body, imsiOther, "テナントB")
	if a.TenantID != 20 {
		t.Errorf("audit tenant = %d", a.TenantID)
	}
	// 削除済みの加入者の値も戻せる（台帳のテナントで範囲を確かめる）。台帳にない IMSI は、運用担当・システム管理者にだけ出す。
	body, _ = lookup("a@example.com", cuiRotGone, "")
	mustContain(t, body, imsiDeleted, "削除済み", "確かめられません")
	body, a = lookup("b@example.com", cuiRotLost, "")
	mustContain(t, body, "見つかりません。")
	mustNotContain(t, body, imsiNew)
	if a.Detail["hits"] != 0 {
		t.Errorf("audit = %+v", a)
	}
	body, a = lookup("d@example.com", cuiRotLost, "")
	mustContain(t, body, imsiNew, "台帳にない", "削除済み")
	mustNotContain(t, body, `href="/subscribers/`+imsiNew+`"`)
	if a.TenantID != 0 || a.Detail["hits"] != 1 {
		t.Errorf("audit = %+v", a)
	}

	// 鍵を読んでいない: 理由は運用担当・システム管理者にだけ。
	e.pv.cuiNoKeys = true
	body, a = lookup("a@example.com", cuiRotOwn, "")
	mustContain(t, body, "この値は、今は調べられません。")
	mustNotContain(t, body, "鍵", "aka-", "見つかりません。", imsiOwn)
	if a.Detail["keysLoaded"] != false || a.Detail["hits"] != 0 {
		t.Errorf("audit = %+v", a)
	}
	body, _ = lookup("c@example.com", cuiRotOwn, "")
	mustContain(t, body, "aka-radius の管理API が CUI の鍵を読んでいないので、回転の値は調べられません")
	// 固定の値は、鍵がなくても探せる。
	body, _ = lookup("a@example.com", cuiShared, "")
	mustContain(t, body, imsiOwn)
	e.pv.cuiNoKeys = false

	// 入力の誤り: 下流を呼ばず、監査ログにも残さない。
	nl, na := len(e.pv.cuiLookups), len(e.db.audit)
	for _, c := range []struct{ cui, operator, want string }{
		{"", "", "CUI の値の形が違います。"},
		{"bad value", "", "CUI の値の形が違います。"},
		{"~short", "", "CUI の値の形が違います。"},
		{strings.Repeat("a", 65), "", "CUI の値の形が違います。"},
		{cuiShared, "has space", "Operator-Name は、空白を含まない半角の 253 文字までで入力してください。"},
	} {
		w := post(e.handler(t, "a@example.com"), p, form("cui", c.cui, "operator", c.operator))
		if w.Code != 400 || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%q %q = %d", c.cui, c.operator, w.Code)
		}
	}
	if len(e.pv.cuiLookups) != nl || len(e.db.audit) != na {
		t.Errorf("invalid input reached downstream: %v", e.pv.cuiLookups[nl:])
	}
	// 下流が形を断った（400）ときも入力の誤り。下流に届かないときは、その文（テナントの利用者には部品の名前を出さない）。
	e.pv.errs["radius.cui.lookup"] = pvError(400, provisioner.CauseInvalidQueryParam)
	if w := post(e.handler(t, "a@example.com"), p, form("cui", cuiShared)); w.Code != 400 || !strings.Contains(w.Body.String(), "CUI の値の形が違います。") {
		t.Errorf("downstream 400 = %d", w.Code)
	}
	e.pv.errs["radius.cui.lookup"] = pvError(503, provisioner.CauseDownstreamUnavailable)
	w := post(e.handler(t, "a@example.com"), p, form("cui", cuiShared))
	if w.Code != 503 || !strings.Contains(w.Body.String(), "radius 側に接続できません。") || strings.Contains(w.Body.String(), "aka-") || len(e.db.audit) != na {
		t.Errorf("unavailable = %d %s", w.Code, w.Body)
	}
	delete(e.pv.errs, "radius.cui.lookup")

	// htmx を使わない POST はページ全体を返す。GET は欄だけ（値は URL に載らない）。
	wp := postPage(e.handler(t, "a@example.com"), p, form("cui", cuiShared))
	if wp.Code != 200 {
		t.Fatalf("page = %d", wp.Code)
	}
	mustContain(t, wp.Body.String(), "<title>CUI から探す", imsiOwn, `<li><a href="/subscribers">加入者</a></li>`)
	wg := get(e.handler(t, "a@example.com"), p)
	if wg.Code != 200 || strings.Contains(wg.Body.String(), "の結果") || !strings.Contains(wg.Body.String(), `hx-post="/subscribers/cui"`) {
		t.Errorf("GET = %d", wg.Code)
	}
	// htmx の応答は、欄と結果の部分だけ。
	if body, _ := lookup("a@example.com", cuiShared, ""); strings.Contains(body, "<html") || !strings.HasPrefix(strings.TrimSpace(body), `<div id="cui-lookup"`) {
		t.Errorf("htmx body = %s", body)
	}
}

// 監査ログの操作の名前（CG11）。テナント管理者の絞り込みの選択肢にも出す。
func TestCUILookupAuditLabel(t *testing.T) {
	if actionLabel(auditCUILookup) != "CUI から探す" || !knownAction(tenantAuditActions, auditCUILookup) {
		t.Errorf("label = %q", actionLabel(auditCUILookup))
	}
}
