package web

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

// 一覧の絞り込み（画面の改修の UI7・UI12）の試験。

func TestReadTimeRange(t *testing.T) {
	at := func(h, m, s int) time.Time { return time.Date(2026, 12, 1, h, m, s, 0, time.Local) }
	for _, c := range []struct {
		from, to  string
		wantFrom  time.Time
		wantEnd   time.Time
		wantError string
	}{
		{"", "", time.Time{}, time.Time{}, ""},
		// 「まで」は、指定した分の終わりまでを含む（秒まで指定したときはその秒）。
		{"2026-12-01T10:00", "2026-12-01T10:00", at(10, 0, 0), at(10, 1, 0), ""},
		{"2026-12-01T10:00:30", "2026-12-01T11:00:30", at(10, 0, 30), at(11, 0, 31), ""},
		{"2026-12-01T10:00", "", at(10, 0, 0), time.Time{}, ""},
		{"", "2026-12-01T10:00", time.Time{}, at(10, 1, 0), ""},
		{"2026-12-01T10:01", "2026-12-01T10:00", time.Time{}, time.Time{}, msgBadTimeOrder},
		{"2026-12-01", "", time.Time{}, time.Time{}, msgBadTime},
		{"", "2026-12-01 10:00", time.Time{}, time.Time{}, msgBadTime},
		{"2026-13-01T10:00", "", time.Time{}, time.Time{}, msgBadTime},
	} {
		got, msg := readTimeRange(url.Values{"from": {c.from}, "to": {c.to}})
		if msg != c.wantError || !got.From.Equal(c.wantFrom) || !got.End.Equal(c.wantEnd) || got.Set() != (!c.wantFrom.IsZero() || !c.wantEnd.IsZero()) {
			t.Errorf("%q〜%q = %v〜%v %q, want %v〜%v %q", c.from, c.to, got.From, got.End, msg, c.wantFrom, c.wantEnd, c.wantError)
		}
	}
	// 読めなかった値は入力欄に戻さない。読めた値は残す。
	if got, _ := readTimeRange(url.Values{"from": {"x"}, "to": {"2026-12-01T10:00"}}); got.FromValue != "" || got.ToValue != "2026-12-01T10:00" {
		t.Errorf("values = %+v", got)
	}
	r := timeRange{From: at(10, 0, 0), End: at(10, 1, 0)}
	for v, want := range map[time.Time]bool{at(9, 59, 59): false, at(10, 0, 0): true, at(10, 0, 59): true, at(10, 1, 0): false, {}: false} {
		if r.contains(v) != want {
			t.Errorf("contains(%v) = %v", v, !want)
		}
	}
	if !(timeRange{}).contains(time.Time{}) {
		t.Error("no range must contain everything")
	}
}

func TestAuditFilter(t *testing.T) {
	e := newTestEnv()
	at := func(h, m, s int) time.Time { return time.Date(2026, 12, 1, h, m, s, 0, time.Local) }
	add := func(actor string, tenant int64, when time.Time, target string) {
		e.db.audit = append(e.db.audit, db.AuditEntry{ActorEmail: actor, ActorRole: authz.Operator, TenantID: tenant, Action: auditTenantCreate, Target: target})
		e.db.auditAt = append(e.db.auditAt, when)
	}
	add("c@example.com", 10, at(9, 59, 59), "just-before")
	add("c@example.com", 10, at(10, 0, 0), "at-from")
	add("Dana@Example.ORG", 10, at(10, 0, 30), "by-dana")
	add("c@example.com", 20, at(10, 1, 59), "end-of-minute")
	add("c@example.com", 10, at(10, 2, 0), "just-after")
	h := e.handler(t, "d@example.com")

	// 条件の欄。条件がなければ「条件を消す」を出さない。
	body := get(h, "/audit").Body.String()
	mustContain(t, body, `<input type="datetime-local" name="from" value=""`, `<input type="datetime-local" name="to" value=""`,
		`<input name="actor" value=""`, "just-before", "just-after")
	mustNotContain(t, body, "条件を消す")

	// 日時: 「から」はその時刻を含み、「まで」はその分の終わりまでを含む。
	body = get(h, "/audit?from=2026-12-01T10:00&to=2026-12-01T10:01").Body.String()
	mustContain(t, body, "at-from", "by-dana", "end-of-minute", `name="from" value="2026-12-01T10:00"`, `name="to" value="2026-12-01T10:01"`,
		`<a href="/audit" class="link pb-3">条件を消す</a>`)
	mustNotContain(t, body, "just-before", "just-after")
	body = get(h, "/audit?from=2026-12-01T10:00:30&to=2026-12-01T10:00:30").Body.String()
	mustContain(t, body, "by-dana", `name="from" value="2026-12-01T10:00:30"`)
	mustNotContain(t, body, "at-from", "end-of-minute")
	// 片方だけ。
	body = get(h, "/audit?to=2026-12-01T09:59").Body.String()
	mustContain(t, body, "just-before")
	mustNotContain(t, body, "at-from")
	body = get(h, "/audit?from=2026-12-01T10:02").Body.String()
	mustContain(t, body, "just-after")
	mustNotContain(t, body, "end-of-minute")

	// 操作者: メールアドレスの部分一致（大文字と小文字を区別しない）。ほかの条件と組み合わせられる。
	body = get(h, "/audit?actor=+dana%40example+").Body.String()
	mustContain(t, body, "by-dana", `name="actor" value="dana@example"`)
	mustNotContain(t, body, "at-from")
	body = get(h, "/audit?actor=example.com&tenant=20&from=2026-12-01T10:00").Body.String()
	mustContain(t, body, "end-of-minute")
	mustNotContain(t, body, "at-from", "just-after", "by-dana")
	body = get(h, "/audit?actor=nobody").Body.String()
	mustContain(t, body, "条件に合う記録はありません。", "条件を消す")

	// 条件の誤り。読めた値は入力欄に残す。
	for q, msg := range map[string]string{
		"from=2026-12-01": msgBadTime,
		"to=abc":          msgBadTime,
		"from=2026-12-01T10:01&to=2026-12-01T10:00":     msgBadTimeOrder,
		"actor=" + strings.Repeat("a", auditActorMax+1): "操作者の指定が正しくありません",
		"actor=a%00b": "操作者の指定が正しくありません",
	} {
		w := get(h, "/audit?"+q)
		if w.Code != 400 || !strings.Contains(w.Body.String(), msg) || strings.Contains(w.Body.String(), "at-from") {
			t.Errorf("%s = %d", q, w.Code)
		}
	}
	mustContain(t, get(h, "/audit?from=x&to=2026-12-01T10:00").Body.String(), `name="from" value=""`, `name="to" value="2026-12-01T10:00"`)

	// テナント管理者にも同じ条件を出す（自分のテナントの分だけが対象）。
	hb := e.handler(t, "b@example.com")
	body = get(hb, "/audit?actor=example&from=2026-12-01T10:00&to=2026-12-01T10:01").Body.String()
	mustContain(t, body, "at-from", "by-dana", `name="actor" value="example"`)
	mustNotContain(t, body, "end-of-minute", "just-before")
}

// ページを送っても、条件が残る。
func TestAuditFilterPaging(t *testing.T) {
	e := newTestEnv()
	n := auditPerPage + 5
	for i := 1; i <= n; i++ {
		for _, actor := range []string{"c@example.com", "x@example.net"} {
			e.db.audit = append(e.db.audit, db.AuditEntry{ActorEmail: actor, ActorRole: authz.Operator, TenantID: 10, Action: auditTenantCreate,
				Target: fmt.Sprintf("%s-%03d", actor[:1], i)})
			e.db.auditAt = append(e.db.auditAt, time.Date(2026, 12, 1, 10, 0, i, 0, time.Local))
		}
	}
	h := e.handler(t, "d@example.com")
	cond := "action=" + auditTenantCreate + "&actor=c%40example&from=2026-12-01T10%3A00&tenant=10&to=2026-12-01T10%3A05"
	// c@ の行は奇数の ID（新しい順に 2n-1, 2n-3, …）。先頭のページの最後は 2(n-49)-1。
	last := 2*(n-49) - 1
	body := get(h, "/audit?"+cond).Body.String()
	mustContain(t, body, fmt.Sprintf("c-%03d", n), fmt.Sprintf("c-%03d", n-49),
		nextLink(fmt.Sprintf("/audit?action=%s&actor=c%%40example&after=%d&from=2026-12-01T10%%3A00&tenant=10&to=2026-12-01T10%%3A05", auditTenantCreate, last)))
	mustNotContain(t, body, "x-0", `rel="prev"`)
	body = get(h, fmt.Sprintf("/audit?%s&after=%d", cond, last)).Body.String()
	mustContain(t, body, "c-005", "c-001", firstLink("/audit?"+cond),
		prevLink(fmt.Sprintf("/audit?action=%s&actor=c%%40example&before=%d&from=2026-12-01T10%%3A00&tenant=10&to=2026-12-01T10%%3A05", auditTenantCreate, last-2)))
	mustNotContain(t, body, "x-0", "c-006", `rel="next"`)
}

// セッションの「開始」の絞り込み（UI7）。下流は期限の順にしか読めないので、続きを読み進めて開始の日時で拾う。
func TestSessionStartFilter(t *testing.T) {
	e := newTestEnv()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	// 2,500 件。i 番目（0 始まり）は、i が 7 の倍数なら範囲の中（10:00 台）、ほかは範囲の外（9:00 台）。中は 358 件。
	inRange := func(i int) bool { return i%7 == 0 }
	for i := range 2500 {
		start := base.Add(-time.Hour + time.Duration(i)*time.Second)
		if inRange(i) {
			start = base.Add(time.Duration(i) * time.Second)
		}
		e.pv.sessions = append(e.pv.sessions, provisioner.Session{ID: fmt.Sprintf("s%04d", i), IMSI: imsiOwn, TenantID: 10,
			NASIdentifier: fmt.Sprintf("nas-%04d", i), StartTime: start})
	}
	h := e.handler(t, "c@example.com")
	cond := "from=2026-12-01T10%3A00&tenant=10&to=2026-12-01T10%3A59"
	nas := func(i int) string { return fmt.Sprintf("nas-%04d<", i) }

	// 1 ページ目: 中の 100 件（i = 0, 7, …, 693）。次は 101 件目（i = 700）から。下流は 1,000 件ずつ読む。
	e.pv.sessionCalls = nil
	body := get(h, "/sessions?"+cond).Body.String()
	mustContain(t, body, nas(0), nas(693), nextLink("/sessions?from=2026-12-01T10%3A00&skip=700&tenant=10&to=2026-12-01T10%3A59"),
		`name="from" value="2026-12-01T10:00"`, `name="to" value="2026-12-01T10:59"`,
		`<a href="/sessions?tenant=10" class="link pb-3">開始の条件を消す</a>`)
	mustNotContain(t, body, nas(1), nas(700), "先頭へ</a>", "件の中から探しました")
	if n := strings.Count(body, `<td class="whitespace-nowrap col-pin">`); n != sessionsPerPage {
		t.Errorf("rows = %d", n)
	}
	if len(e.pv.sessionCalls) != 1 || e.pv.sessionCalls[0].Limit != sessionScanChunk || e.pv.sessionCalls[0].Cursor != "" || e.pv.sessionCalls[0].TenantID != 10 {
		t.Errorf("calls = %+v", e.pv.sessionCalls)
	}
	// 2 ページ目: i = 700〜1393。下流の 2 回目（cursor=1000）に進み、次は cursor=1000 の 400 件目（i = 1400）から。
	e.pv.sessionCalls = nil
	body = get(h, "/sessions?"+cond+"&skip=700").Body.String()
	mustContain(t, body, nas(700), nas(1393), nextLink("/sessions?cursor=1000&from=2026-12-01T10%3A00&skip=400&tenant=10&to=2026-12-01T10%3A59"), firstLink("/sessions?"+cond))
	mustNotContain(t, body, nas(693), nas(1400))
	if len(e.pv.sessionCalls) != 2 || e.pv.sessionCalls[1].Cursor != "1000" {
		t.Errorf("calls = %+v", e.pv.sessionCalls)
	}
	// 3 ページ目、最後のページ（i = 2100〜2499 の中の 58 件。次はない）。
	body = get(h, "/sessions?cursor=1000&"+cond+"&skip=400").Body.String()
	mustContain(t, body, nas(1400), nas(2093), nextLink("/sessions?cursor=2000&from=2026-12-01T10%3A00&skip=100&tenant=10&to=2026-12-01T10%3A59"))
	body = get(h, "/sessions?cursor=2000&"+cond+"&skip=100").Body.String()
	mustContain(t, body, nas(2100), nas(2499), firstLink("/sessions?"+cond))
	mustNotContain(t, body, nas(2093), `rel="next"`)
	if n := strings.Count(body, `<td class="whitespace-nowrap col-pin">`); n != 58 {
		t.Errorf("last rows = %d", n)
	}
	// 1 ページがちょうど埋まって続きがないときは、「次のページ」を出さない。
	body = get(h, "/sessions?tenant=10&from=2026-12-01T10%3A00&to=2026-12-01T10%3A11%3A33").Body.String()
	mustContain(t, body, nas(0), nas(693))
	mustNotContain(t, body, `rel="next"`, nas(700))

	// 条件に合うものがない。
	body = get(h, "/sessions?tenant=10&from=2026-12-02T00%3A00").Body.String()
	mustContain(t, body, "開始の条件に合うセッションはありません。")
	mustNotContain(t, body, `rel="next"`)

	// IMSI とも組み合わせられる。
	body = get(h, "/sessions?imsi="+imsiOwn+"&to=2026-12-01T09%3A59").Body.String()
	mustContain(t, body, nas(1), nextLink("/sessions?imsi="+imsiOwn+"&skip=117&to=2026-12-01T09%3A59"))
	mustNotContain(t, body, nas(0))

	// 誤り: 日時、skip（「開始」の条件がないとき・範囲の外）。
	for q, msg := range map[string]string{
		"tenant=10&from=abc": msgBadTime,
		"tenant=10&from=2026-12-01T10:01&to=2026-12-01T10:00": msgBadTimeOrder,
		"tenant=10&skip=5":                          msgBadPos,
		"tenant=10&from=2026-12-01T10:00&skip=0":    msgBadPos,
		"tenant=10&from=2026-12-01T10:00&skip=1000": msgBadPos,
		"tenant=10&from=2026-12-01T10:00&skip=-1":   msgBadPos,
		"tenant=10&from=2026-12-01T10:00&cursor=x":  msgBadPos,
	} {
		if w := get(h, "/sessions?"+q); w.Code != 400 || !strings.Contains(w.Body.String(), msg) {
			t.Errorf("%s = %d", q, w.Code)
		}
	}
	// 「開始」の条件がなければ、今までどおり 100 件ずつ下流の続きの位置で送る。
	e.pv.sessionCalls = nil
	body = get(h, "/sessions?tenant=10").Body.String()
	mustContain(t, body, nas(0), nas(99), nextLink("/sessions?cursor=100&tenant=10"))
	if len(e.pv.sessionCalls) != 1 || e.pv.sessionCalls[0].Limit != sessionsPerPage {
		t.Errorf("calls = %+v", e.pv.sessionCalls)
	}
	// 下流を読めないとき。
	e.pv.errs["radius.sessions"] = fmt.Errorf("down")
	if w := get(h, "/sessions?"+cond); w.Code < 500 {
		t.Errorf("downstream error = %d", w.Code)
	}
}

// 読む件数の上限（2 万件）に届いたら、そこまでの分を出して、続きを「次のページ」で探させる。
func TestSessionStartFilterScanLimit(t *testing.T) {
	e := newTestEnv()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	limit := sessionScanChunk * sessionScanChunks
	total := limit + 1500
	for i := range total {
		start := base.Add(-time.Hour)
		// 範囲の中は、先頭の 3 件と、上限より先の 2 件だけ。
		if i < 3 || i == limit+200 || i == limit+1400 {
			start = base
		}
		e.pv.sessions = append(e.pv.sessions, provisioner.Session{ID: fmt.Sprintf("s%04d", i), IMSI: imsiOwn, TenantID: 10,
			NASIdentifier: fmt.Sprintf("nas-%04d", i), StartTime: start})
	}
	h := e.handler(t, "c@example.com")
	cond := "from=2026-12-01T10%3A00&tenant=10"
	e.pv.sessionCalls = nil
	body := get(h, "/sessions?"+cond).Body.String()
	next := fmt.Sprintf("/sessions?cursor=%d&", limit)
	mustContain(t, body, "nas-0000<", "nas-0002<", "20000 件の中から探しました（1 回に読むのは 20000 件まで）", "IMSI を指定すると",
		nextLink(next+cond))
	mustNotContain(t, body, "nas-20200<")
	if len(e.pv.sessionCalls) != sessionScanChunks {
		t.Errorf("calls = %d", len(e.pv.sessionCalls))
	}
	// 続き: 残りの 1,500 件を読み切る。
	body = get(h, next+cond).Body.String()
	mustContain(t, body, "nas-20200<", "nas-21400<", firstLink("/sessions?"+cond))
	mustNotContain(t, body, "件の中から探しました", `rel="next"`)
	// 合うものが 1 件もないまま上限に届いたとき。
	body = get(h, "/sessions?tenant=10&from=2026-12-02T00%3A00").Body.String()
	mustContain(t, body, "ここまでに読んだ中には、開始の条件に合うセッションはありません。", nextLink(next+"from=2026-12-02T00%3A00&tenant=10"))
}

// テナントユーザーには、「開始」で絞っても、自分のテナントの刻印のセッションだけを出す。
func TestSessionStartFilterScope(t *testing.T) {
	e := newTestEnv()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	e.pv.sessions = []provisioner.Session{
		{ID: "s1", IMSI: imsiOwn, TenantID: 10, NASIdentifier: "ap-01", StartTime: at},
		{ID: "s2", IMSI: imsiOwn, TenantID: 20, NASIdentifier: "ap-other", StartTime: at},
		{ID: "s3", IMSI: imsiOwn, TenantID: 10, NASIdentifier: "ap-early", StartTime: at.Add(-time.Hour)},
		{ID: "s4", IMSI: imsiOwn, TenantID: 10, NASIdentifier: "ap-nostart"},
	}
	ha := e.handler(t, "a@example.com")
	for _, q := range []string{"from=2026-12-01T10:00", "imsi=" + imsiOwn + "&from=2026-12-01T10:00"} {
		body := get(ha, "/sessions?"+q).Body.String()
		mustContain(t, body, "ap-01", "開始の条件を消す")
		mustNotContain(t, body, "ap-other", "ap-early", "ap-nostart")
	}
	if w := get(ha, "/sessions?imsi="+imsiOther+"&from=2026-12-01T10:00"); w.Code != 404 {
		t.Errorf("other imsi = %d", w.Code)
	}
}
