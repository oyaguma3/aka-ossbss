package web

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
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
