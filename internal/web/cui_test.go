package web

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

// CUI（Chargeable-User-Identity）の画面の試験（v1.6.0 の CG1〜CG13）。

const (
	// imsiOwn2 はテナントA のもう 1 人の加入者（同じ固定の値を持たせる）。
	imsiOwn2 = "001010000000005"
	// 試験の固定の値と、回転の値（自分のテナント・他のテナント・削除済み・台帳にない・だれにも当たらない）。
	cuiShared   = "shared.user@example.net"
	cuiRotOwn   = "~AAAAAAAAAAAAAAAAAAAAAA"
	cuiRotOther = "~BBBBBBBBBBBBBBBBBBBBBB"
	cuiRotGone  = "~CCCCCCCCCCCCCCCCCCCCCC"
	cuiRotLost  = "~DDDDDDDDDDDDDDDDDDDDDD"
	cuiRotNone  = "~ZZZZZZZZZZZZZZZZZZZZZZ"
)

// cuiEnv は、テナントA にもう 1 人の加入者と、回転の値の逆引きの結果を用意した環境。
func cuiEnv() *testEnv {
	e := newTestEnv()
	e.db.put(db.Entry{IMSI: imsiOwn2, TenantID: 10, RadiusPresent: true, RadiusState: "active", RadiusSourceID: "vecgen"})
	e.pv.addRadius(imsiOwn2, "active", 10)
	start := time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)
	item := func(imsi string, tenant int64, found bool) provisioner.CUILookupItem {
		return provisioner.CUILookupItem{IMSI: imsi, PeriodStart: start, PeriodEnd: start.Add(24 * time.Hour), TenantID: tenant,
			ScopeMatched: found, SubscriberFound: found}
	}
	e.pv.cuiRotating = map[string]provisioner.CUILookupItem{
		cuiRotOwn: item(imsiOwn, 10, true), cuiRotOther: item(imsiOther, 20, true),
		// 削除した加入者の値も戻せる（範囲は確かめられない）。台帳にない IMSI に戻ることもある（台帳の外で登録して消した加入者）。
		cuiRotGone: item(imsiDeleted, 0, false), cuiRotLost: item(imsiNew, 0, false),
	}
	return e
}

// 加入者の詳細の CUI の行（CG3・CG6）。全役割に出し、今の値を出せない理由は運用担当・システム管理者にだけ出す。
func TestCUIDetail(t *testing.T) {
	e := cuiEnv()
	p := "/subscribers/" + imsiOwn
	// 回転: 今の値と、次に変わる時刻。編集の欄はテナント管理者・運用担当・システム管理者にだけ出す。
	for _, email := range testRoles {
		body := get(e.handler(t, email), p).Body.String()
		mustContain(t, body, "<th>CUI</th>", `badge-outline">回転</span>`, `text-base font-semibold break-all block mt-1">~rotating-now-000000001</span>`, "より後の最初の認証から、次の値に変わります。",
			"利用者を見分けるための ID（Chargeable-User-Identity）", "返すかどうかは、AP とサーバーの設定によります。")
		if got, want := strings.Contains(body, `hx-post="`+p+`/cui"`), email[:1] != "a"; got != want {
			t.Errorf("%s: the edit form is shown = %v, want %v", email, got, want)
		}
		if email[:1] != "a" {
			mustContain(t, body, "秘密の値を入れないでください。", "次の認証から使い、接続は切れません。", `<option value="rotate" selected>`)
		}
	}
	// 回転の値を読むだけなら、逆引きは呼ばない。
	if len(e.pv.cuiLookups) != 0 {
		t.Errorf("lookups = %v", e.pv.cuiLookups)
	}

	// 今の値を出せない: 「—」。理由は運用担当・システム管理者にだけ（鍵を読んでいない／ルールのテナントが 1 つでない）。
	e.pv.setCUI(imsiOwn, "")
	body := get(e.handler(t, "b@example.com"), p).Body.String()
	mustContain(t, body, `badge-outline">回転</span> —`)
	mustNotContain(t, body, "鍵を読んでいない", "aka-radius")
	mustContain(t, get(e.handler(t, "c@example.com"), p).Body.String(), `回転</span> —`, "aka-radius の管理API が CUI の鍵を読んでいないので、今の値を出せません")
	rs := e.pv.radius[imsiOwn]
	rs.Rules = append(rs.Rules, provisioner.Rule{TenantID: 20, NASID: "*", SSIDs: []string{"*"}})
	e.pv.radius[imsiOwn] = rs
	mustContain(t, get(e.handler(t, "d@example.com"), p).Body.String(), "ルールのテナントが 1 つに決まらないので、今の値を出せません。")

	// 固定: 値と、同じ値を持つ同じテナントのほかの加入者の数（ほかのテナントの加入者は数えない。監査ログには残さない）。
	e = cuiEnv()
	e.pv.setCUI(imsiOwn, cuiShared)
	body = get(e.handler(t, "a@example.com"), p).Body.String()
	mustContain(t, body, `badge-outline">固定</span>`, `text-base font-semibold break-all block mt-1">`+cuiShared+`</span>`)
	mustNotContain(t, body, "同じ値の加入者", "~rotating-now", `">回転</span>`)
	e.pv.setCUI(imsiOther, cuiShared)
	mustNotContain(t, get(e.handler(t, "a@example.com"), p).Body.String(), "同じ値の加入者")
	e.pv.setCUI(imsiOwn2, cuiShared)
	for _, email := range testRoles {
		mustContain(t, get(e.handler(t, email), p).Body.String(), "同じ値の加入者: ほか 1 件")
	}
	// 逆引きの上限を超えていれば、数えずに「100 件以上」。
	e.pv.cuiTotal = 200
	mustContain(t, get(e.handler(t, "b@example.com"), p).Body.String(), "同じ値の加入者: 100 件以上")
	if !slices.Contains(e.pv.cuiLookups, cuiShared) || len(e.db.audit) != 0 {
		t.Errorf("lookups = %v, audit = %+v", e.pv.cuiLookups, e.db.audit)
	}
	// 逆引きを読めなくても、詳細は出す（数を出さないだけ）。
	e.pv.errs["radius.cui.lookup"] = pvError(503, provisioner.CauseDownstreamUnavailable)
	if w := get(e.handler(t, "b@example.com"), p); w.Code != 200 || strings.Contains(w.Body.String(), "同じ値の加入者") {
		t.Errorf("lookup failed = %d", w.Code)
	}

	// CUI を返さない版の aka-radius（項目がない）: 行も編集の欄も出さない。解約なら、行は出すが編集の欄は出さない。
	e = cuiEnv()
	rs = e.pv.radius[imsiOwn]
	rs.CUI = provisioner.CUI{}
	e.pv.radius[imsiOwn] = rs
	mustNotContain(t, get(e.handler(t, "d@example.com"), p).Body.String(), "<th>CUI</th>", `/cui"`)
	e = cuiEnv()
	e.pv.setState(provisioner.Radius, imsiOwn, "terminated")
	body = get(e.handler(t, "d@example.com"), p).Body.String()
	mustContain(t, body, "<th>CUI</th>")
	mustNotContain(t, body, `hx-post="`+p+`/cui"`)
}

// CUI の編集（CG4・CG5）。台帳は書かず、結果が分からなくても印を立てない。
func TestCUIUpdate(t *testing.T) {
	e := cuiEnv()
	hb := e.handler(t, "b@example.com")
	p := "/subscribers/" + imsiOwn + "/cui"
	fixed := form("mode", "fixed", "value", " "+cuiShared+" ", "idem", testKey+"-cui")

	// 固定にする: cui だけを送る（ルールと取得先は送らない）。監査ログに前後の設定を残す。
	w := post(hb, p, fixed)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "CUI を固定（"+cuiShared+"）にしました。次の認証から使います（接続中のセッションは切れません）。") {
		t.Fatalf("fixed = %d %s", w.Code, w.Body)
	}
	u := e.pv.lastRadiusUpdate
	if u.CUI == nil || *u.CUI != (provisioner.CUIUpdate{Mode: "fixed", Value: cuiShared}) || u.Rules != nil || u.SourceID != "" {
		t.Errorf("update = %+v", u)
	}
	if op := e.pv.lastOp(); op != "radius.update b@example.com "+testKey+"-cui" {
		t.Errorf("op = %q", op)
	}
	a := e.db.lastAudit()
	if a.Action != auditCUIUpdate || a.Target != imsiOwn || a.TenantID != 10 || a.Detail["result"] != "ok" ||
		detailText(a.Detail) != `cui: {"mode":"rotate"} → {"mode":"fixed","value":"`+cuiShared+`"}、result: ok` {
		t.Errorf("audit = %+v (%s)", a, detailText(a.Detail))
	}
	if en, _ := e.db.entry(imsiOwn); en.CheckNeeded || len(e.db.events) != 0 {
		t.Errorf("ledger = %+v %v", en, e.db.eventTexts())
	}
	mustContain(t, w.Body.String(), "固定", `<option value="fixed" selected>`, `value="`+cuiShared+`"`)

	// 同じ設定は断る（下流に送らない）。
	n, na := len(e.pv.writes()), len(e.db.audit)
	if w := post(hb, p, fixed); w.Code != 409 || !strings.Contains(w.Body.String(), "CUI は既にその設定です。") || len(e.pv.writes()) != n || len(e.db.audit) != na {
		t.Errorf("same = %d", w.Code)
	}
	// 回転に戻す（欄に残った値は送らない）。
	w = post(hb, p, form("mode", "rotate", "value", cuiShared))
	if u := e.pv.lastRadiusUpdate; w.Code != 200 || u.CUI == nil || *u.CUI != (provisioner.CUIUpdate{Mode: "rotate"}) ||
		!strings.Contains(w.Body.String(), "CUI を回転にしました。") {
		t.Errorf("rotate = %d %+v", w.Code, u)
	}
	if a := e.db.lastAudit(); detailText(a.Detail) != `cui: {"mode":"fixed","value":"`+cuiShared+`"} → {"mode":"rotate"}、result: ok` {
		t.Errorf("audit = %s", detailText(a.Detail))
	}

	// 入力の誤り: 下流に送らず、入力を残す。
	n = len(e.pv.writes())
	for _, c := range []struct{ mode, value, want string }{
		{"fixed", "bad value!", "固定の値は、1〜64 文字の英数字と . _ - @ で入力してください。"},
		{"fixed", "", "固定の値は、1〜64 文字の英数字と . _ - @ で入力してください。"},
		{"fixed", strings.Repeat("a", 65), "固定の値は"},
		{"fixed", cuiRotOwn, "固定の値は"}, // 回転の値の形（~ で始まる）は、固定の値に使えない
		{"both", "x", "方式を選んでください。"},
	} {
		w := post(hb, p, form("mode", c.mode, "value", c.value, "idem", testKey+"-cui"))
		if w.Code != 400 || !strings.Contains(w.Body.String(), c.want) || len(e.pv.writes()) != n {
			t.Errorf("%s %q = %d", c.mode, c.value, w.Code)
		}
		if c.value == "bad value!" {
			mustContain(t, w.Body.String(), `value="bad value!"`, `value="`+testKey+`-cui"`)
		}
	}

	// 解約の加入者は変えられない。radius 側にない加入者も。
	e.pv.setState(provisioner.Radius, imsiOwn, "terminated")
	en, _ := e.db.entry(imsiOwn)
	en.RadiusState = "terminated"
	e.db.put(en)
	if w := post(hb, p, fixed); w.Code != 409 || !strings.Contains(w.Body.String(), "解約（Terminated）の加入者は変更できません。") || len(e.pv.writes()) != n {
		t.Errorf("terminated = %d", w.Code)
	}
	if w := post(hb, "/subscribers/"+imsiVecgenOnly+"/cui", fixed); w.Code != 409 || !strings.Contains(w.Body.String(), "radius 側には登録されていません。") {
		t.Errorf("vecgen only = %d", w.Code)
	}
}

// CUI の保存の結果が分からないとき（CG4）: 「結果未確定」の印を立てず、もう一度保存するか開き直して確かめてもらう。
func TestCUIUpdateUnknown(t *testing.T) {
	unavailable := pvError(503, provisioner.CauseDownstreamUnavailable)
	p := "/subscribers/" + imsiOwn + "/cui"
	fixed := form("mode", "fixed", "value", cuiShared, "idem", testKey+"-cui")

	// 下流に届かなかった: 何も変わっていない。同じキーで送り直せる。
	e := cuiEnv()
	h := e.handler(t, "b@example.com")
	e.pv.errs["radius.update"] = unavailable
	w := post(h, p, fixed)
	if w.Code != 503 || !strings.Contains(w.Body.String(), "CUI の保存の結果が分かりませんでした（下流の応答を受け取れませんでした）。同じ内容でもう一度保存するか、開き直して確かめてください。") {
		t.Fatalf("unknown = %d %s", w.Code, w.Body)
	}
	mustContain(t, w.Body.String(), `value="`+testKey+`-cui"`, `value="`+cuiShared+`"`)
	mustNotContain(t, w.Body.String(), "結果未確定")
	if en, _ := e.db.entry(imsiOwn); en.CheckNeeded || len(e.db.events) != 0 {
		t.Errorf("ledger = %+v", en)
	}
	if a := e.db.lastAudit(); a.Action != auditCUIUpdate || a.Detail["result"] != "unknown" {
		t.Errorf("audit = %+v", a)
	}
	delete(e.pv.errs, "radius.update")
	if w := post(h, p, fixed); w.Code != 200 || e.pv.radius[imsiOwn].CUI.Value != cuiShared {
		t.Errorf("retry = %d", w.Code)
	}

	// 下流は変わっていた（応答だけが失われた）: 送り直すと、既にその設定だと分かる。
	e = cuiEnv()
	h = e.handler(t, "b@example.com")
	e.pv.applyErrs["radius.update"] = pvError(502, provisioner.CauseDownstreamError)
	if w := post(h, p, fixed); w.Code != 503 {
		t.Errorf("applied = %d", w.Code)
	}
	delete(e.pv.applyErrs, "radius.update")
	if w := post(h, p, fixed); w.Code != 409 || !strings.Contains(w.Body.String(), "CUI は既にその設定です。") {
		t.Errorf("after applied = %d", w.Code)
	}

	// 今の設定を読めなかった: 何も送っていないので、監査ログに残さない。テナントの利用者には部品の名前を出さない。
	e = cuiEnv()
	e.pv.errs["radius.get"] = unavailable
	w = post(e.handler(t, "b@example.com"), p, fixed)
	if w.Code != 503 || len(e.pv.writes()) != 0 || len(e.db.audit) != 0 {
		t.Errorf("read failed = %d %v", w.Code, e.pv.writes())
	}
	mustNotContain(t, w.Body.String(), "aka-")

	// aka-radius が断った（400）: 入力の誤りとして出す。
	e = cuiEnv()
	e.pv.errs["radius.update"] = pvError(400, provisioner.CauseOptionalIEIncorrect)
	w = post(e.handler(t, "b@example.com"), p, fixed)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "CUI の設定が受け付けられませんでした。") || len(e.db.audit) != 0 || strings.Contains(w.Body.String(), "aka-") {
		t.Errorf("rejected = %d %s", w.Code, w.Body)
	}
}

// 所属のテナントの付け替えでは、固定の CUI を回転に戻す（CG7。ルールの書き換えと同じ変更で送る）。
func TestTenantMoveResetsCUI(t *testing.T) {
	e := cuiEnv()
	e.pv.setCUI(imsiOwn, cuiShared)
	hd := e.handler(t, "d@example.com")
	mustContain(t, get(hd, "/subscribers/"+imsiOwn).Body.String(), "CUI が固定なら、回転に戻します", "CUI が固定なら回転に戻します。よろしいですか？")
	w := post(hd, "/subscribers/"+imsiOwn+"/tenant", form("tenant", "20", "idem", testKey+"-move"))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "所属を「テナントB」に付け替えました。CUI は固定（"+cuiShared+"）から回転に戻しました。") {
		t.Fatalf("move = %d %s", w.Code, w.Body)
	}
	u := e.pv.lastRadiusUpdate
	if u.CUI == nil || *u.CUI != (provisioner.CUIUpdate{Mode: "rotate"}) || len(u.Rules) != 1 || u.Rules[0].TenantID != 20 || len(e.pv.writes()) != 1 {
		t.Errorf("update = %+v %v", u, e.pv.writes())
	}
	if e.pv.radius[imsiOwn].CUI.Mode != provisioner.CUIRotate {
		t.Errorf("cui = %+v", e.pv.radius[imsiOwn].CUI)
	}
	for _, a := range e.db.audit {
		if a.Action != auditTenantMove || !strings.Contains(detailText(a.Detail), `cui: {"mode":"fixed","value":"`+cuiShared+`"} → {"mode":"rotate"}`) {
			t.Errorf("audit = %+v (%s)", a, detailText(a.Detail))
		}
	}
	// 回転の加入者では、CUI を送らない。
	e = cuiEnv()
	w = post(e.handler(t, "d@example.com"), "/subscribers/"+imsiOwn+"/tenant", form("tenant", "20"))
	if w.Code != 200 || e.pv.lastRadiusUpdate.CUI != nil || strings.Contains(w.Body.String(), "回転に戻しました") {
		t.Errorf("rotate move = %d %+v", w.Code, e.pv.lastRadiusUpdate.CUI)
	}
	if _, ok := e.db.lastAudit().Detail["cui"]; ok {
		t.Errorf("audit = %+v", e.db.lastAudit())
	}
}

// 加入者の一覧とセッションの一覧の CUI の列（CG8）。一覧の列は、もう行っている一括取得の値から出す。
func TestCUIColumns(t *testing.T) {
	e := cuiEnv()
	e.pv.setCUI(imsiOwn, cuiShared)
	for _, email := range []string{"a@example.com", "c@example.com"} {
		before := e.pv.batchCalls
		body := get(e.handler(t, email), "/subscribers").Body.String()
		mustContain(t, body, "<th>CUI</th>", `title="`+cuiShared+`"`, "<td>回転</td>", "回転なら「回転」")
		// テナントの利用者は radius 側の一括取得だけ、運用担当は両側（今までと同じ回数）。逆引きは呼ばない。
		if got, want := e.pv.batchCalls-before, map[string]int{"a": 1, "c": 2}[email[:1]]; got != want || len(e.pv.cuiLookups) != 0 {
			t.Errorf("%s: batch calls = %d, want %d (lookups %v)", email, got, want, e.pv.cuiLookups)
		}
	}
	// radius 側にない加入者と、CUI を返さない版の aka-radius は「-」。
	rs := e.pv.radius[imsiOwn2]
	rs.CUI = provisioner.CUI{}
	e.pv.radius[imsiOwn2] = rs
	body := get(e.handler(t, "a@example.com"), "/subscribers").Body.String()
	if n := strings.Count(body, "<td>-</td>"); n < 3 {
		t.Errorf("dashes = %d", n)
	}

	e.pv.sessions = []provisioner.Session{
		{ID: "s1", IMSI: imsiOwn, TenantID: 10, NASIdentifier: "ap-01", CUI: cuiRotOwn, OperatorName: "1example.net"},
		{ID: "s2", IMSI: imsiOwn, TenantID: 10, NASIdentifier: "ap-02"},
	}
	for _, email := range []string{"a@example.com", "c@example.com"} {
		body := get(e.handler(t, email), "/sessions?imsi="+imsiOwn).Body.String()
		mustContain(t, body, "<th>CUI</th>", ">"+cuiRotOwn+"</span>", `title="Operator-Name: 1example.net">1example.net</span>`, `title="">-</span>`,
			"利用者を見分けるための ID（Chargeable-User-Identity）")
	}
	// セッションがないときの行は、列の数に合わせる。
	mustContain(t, get(e.handler(t, "a@example.com"), "/sessions?imsi="+imsiOwn2).Body.String(), `<td colspan="9"`)
	mustContain(t, get(e.handler(t, "c@example.com"), "/sessions?imsi="+imsiOwn2).Body.String(), `<td colspan="10"`)
}

// 監査ログの操作の名前（CG5）。テナント管理者の絞り込みの選択肢にも出す。
func TestCUIAuditLabels(t *testing.T) {
	if actionLabel(auditCUIUpdate) != "CUI の変更" || !knownAction(tenantAuditActions, auditCUIUpdate) {
		t.Errorf("label = %q", actionLabel(auditCUIUpdate))
	}
}
