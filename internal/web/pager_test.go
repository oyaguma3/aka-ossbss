package web

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

// TestReadPage は、続きの位置からのページの読み方を、両方向の境目で確かめる（画面の改修の UI3）。
func TestReadPage(t *testing.T) {
	// 1〜n の行を持つ一覧。calls は read を呼んだ読み方。
	list := func(n int, calls *[]db.Seek[int]) func(db.Seek[int]) ([]int, error) {
		var all []int
		for i := range n {
			all = append(all, i+1)
		}
		return func(s db.Seek[int]) ([]int, error) {
			*calls = append(*calls, s)
			return seekSorted(all, s, false, func(v int) int { return v }), nil
		}
	}
	for _, c := range []struct {
		name          string
		n             int
		after, before int
		want          []int
		prev, next    bool
		reads         int
	}{
		{"空の一覧", 0, 0, 0, nil, false, false, 1},
		{"1 ページに収まる", 3, 0, 0, []int{1, 2, 3}, false, false, 1},
		{"ちょうど 1 ページ", 3, 0, 0, []int{1, 2, 3}, false, false, 1},
		{"先頭のページ", 7, 0, 0, []int{1, 2, 3}, false, true, 1},
		{"次のページ", 7, 3, 0, []int{4, 5, 6}, true, true, 1},
		{"最後のページ（半端）", 7, 6, 0, []int{7}, true, false, 1},
		{"最後のページ（ちょうど）", 6, 3, 0, []int{4, 5, 6}, true, false, 1},
		{"最後の行の後ろ", 6, 6, 0, nil, true, false, 1},
		{"前のページ", 7, 0, 7, []int{4, 5, 6}, true, true, 1},
		{"前のページがちょうど先頭", 7, 0, 4, []int{1, 2, 3}, false, true, 1},
		// 先頭に届いて 1 ページに満たないときは、先頭のページとして読み直す（半端なページを出さない）。
		{"前のページが先頭に満たない", 7, 0, 3, []int{1, 2, 3}, false, true, 2},
		{"先頭の行の前", 7, 0, 1, []int{1, 2, 3}, false, true, 2},
		{"先頭に満たず、一覧も 1 ページに収まる", 2, 0, 2, []int{1, 2}, false, false, 2},
	} {
		var calls []db.Seek[int]
		p, err := readPage(c.after, c.before, 3, list(c.n, &calls))
		if err != nil || !slices.Equal(p.Rows, c.want) || p.HasPrev != c.prev || p.HasNext != c.next || len(calls) != c.reads {
			t.Errorf("%s: rows %v prev %v next %v (%d reads, %v), want %v %v %v (%d reads)", c.name, p.Rows, p.HasPrev, p.HasNext, len(calls), err,
				c.want, c.prev, c.next, c.reads)
		}
		for _, s := range calls {
			if s.Limit != 4 {
				t.Errorf("%s: read %d rows, want one more than the page", c.name, s.Limit)
			}
		}
	}
	// 読めなければ誤りを返す。
	boom := errors.New("boom")
	if _, err := readPage(0, 5, 3, func(db.Seek[int]) ([]int, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Errorf("error = %v", err)
	}
}

func TestPagerURLs(t *testing.T) {
	key := strconv.Itoa
	q := url.Values{"tenant": {"10"}, "action": {""}}
	for _, c := range []struct {
		p    page[int]
		want pager
	}{
		{page[int]{Rows: []int{1, 2}}, pager{}},
		{page[int]{Rows: []int{1, 2}, HasNext: true}, pager{Next: "/x?after=2&tenant=10"}},
		{page[int]{Rows: []int{3, 4}, HasPrev: true, HasNext: true}, pager{First: "/x?tenant=10", Prev: "/x?before=3&tenant=10", Next: "/x?after=4&tenant=10"}},
		{page[int]{Rows: []int{5}, HasPrev: true}, pager{First: "/x?tenant=10", Prev: "/x?before=5&tenant=10"}},
		// 続きの位置の行がなくなって空になったページからも、先頭へ戻れる。
		{page[int]{HasPrev: true}, pager{First: "/x?tenant=10"}},
	} {
		if got := c.p.pager("/x", q, key); got != c.want {
			t.Errorf("%+v = %+v, want %+v", c.p, got, c.want)
		}
	}
	if got := (page[int]{Rows: []int{1}, HasPrev: true}).pager("/x", nil, key); got.First != "/x" {
		t.Errorf("first without conditions = %q", got.First)
	}
	if (pager{}).Any() || !(pager{Next: "/x"}).Any() {
		t.Error("Any")
	}
	// 位置は after か before のどちらか一方で、1 以上の番号。
	for v, ok := range map[string]bool{"": true, "after=3": true, "before=3": true, "after=3&before=5": false, "after=0": false, "before=x": false} {
		q, _ := url.ParseQuery(v)
		if _, _, got := readPos(q); got != ok {
			t.Errorf("readPos(%q) = %v", v, got)
		}
	}
}

// prevLink・nextLink・firstLink は、ページ送りの押せるボタン。
func prevLink(u string) string {
	return fmt.Sprintf(`href="%s" rel="prev"`, strings.ReplaceAll(u, "&", "&amp;"))
}
func nextLink(u string) string {
	return fmt.Sprintf(`href="%s" rel="next"`, strings.ReplaceAll(u, "&", "&amp;"))
}
func firstLink(u string) string {
	return fmt.Sprintf(`href="%s">先頭へ`, strings.ReplaceAll(u, "&", "&amp;"))
}

func TestSubscriberListPaging(t *testing.T) {
	e := newTestEnv()
	imsi := func(i int) string { return fmt.Sprintf("00101%010d", 100+i) }
	for i := range subscribersPerPage*2 + 5 {
		e.db.put(db.Entry{IMSI: imsi(i), TenantID: 20, VecgenPresent: true, VecgenState: "inactive"})
	}
	h := e.handler(t, "c@example.com")
	base := "/subscribers?tenant=20&vecgen=inactive"
	// 先頭: 次だけ。表の上と下に出す。
	body := get(h, base).Body.String()
	mustContain(t, body, imsi(0), imsi(49), nextLink("/subscribers?after="+imsi(49)+"&tenant=20&vecgen=inactive"), `<th class="col-pin">IMSI</th>`)
	mustNotContain(t, body, imsi(50), `rel="prev"`)
	if n := strings.Count(body, `aria-label="ページ送り"`); n != 2 {
		t.Errorf("pagers = %d", n)
	}
	// 2 ページ目: 先頭へ・前・次。
	body = get(h, base+"&after="+imsi(49)).Body.String()
	mustContain(t, body, imsi(50), imsi(99), firstLink(base), prevLink("/subscribers?before="+imsi(50)+"&tenant=20&vecgen=inactive"),
		nextLink("/subscribers?after="+imsi(99)+"&tenant=20&vecgen=inactive"))
	mustNotContain(t, body, imsi(49), imsi(100))
	// 最後のページ: 次はない。
	body = get(h, base+"&after="+imsi(99)).Body.String()
	mustContain(t, body, imsi(100), imsi(104), prevLink("/subscribers?before="+imsi(100)+"&tenant=20&vecgen=inactive"))
	mustNotContain(t, body, `rel="next"`)
	// 前のページへ戻る（2 ページ目、先頭のページ）。
	body = get(h, base+"&before="+imsi(100)).Body.String()
	mustContain(t, body, imsi(50), imsi(99), `rel="prev"`, `rel="next"`)
	mustNotContain(t, body, imsi(49), imsi(100))
	body = get(h, base+"&before="+imsi(50)).Body.String()
	mustContain(t, body, imsi(0), imsi(49), `rel="next"`)
	mustNotContain(t, body, `rel="prev"`, imsi(50))
	// 先頭に届いて 1 ページに満たなければ、先頭のページを出す。
	body = get(h, base+"&before="+imsi(10)).Body.String()
	mustContain(t, body, imsi(0), imsi(49))
	mustNotContain(t, body, `rel="prev"`)
	// 1 ページに収まる一覧には、ページ送りを出さない。
	mustNotContain(t, get(h, "/subscribers?tenant=10").Body.String(), `aria-label="ページ送り"`)
	// 位置の指定の誤り。
	for _, q := range []string{"after=1", "before=abc", "after=" + imsi(1) + "&before=" + imsi(2)} {
		if w := get(h, "/subscribers?"+q); w.Code != 400 || !strings.Contains(w.Body.String(), msgBadPos) {
			t.Errorf("%s = %d", q, w.Code)
		}
	}
}

func TestAuditPaging(t *testing.T) {
	e := newTestEnv()
	n := auditPerPage*2 + 3
	for i := 1; i <= n; i++ {
		e.db.audit = append(e.db.audit, db.AuditEntry{ActorEmail: "c@example.com", ActorRole: authz.Operator, TenantID: 10, Action: auditTenantCreate,
			Target: fmt.Sprintf("target-%03d", i), Detail: map[string]any{"name": "x"}, TraceID: fmt.Sprintf("trace-%03d", i)})
	}
	h := e.handler(t, "d@example.com")
	// 新しい順。先頭のページは ID n〜n-49。次（古い側）へ進める。
	body := get(h, "/audit?tenant=10").Body.String()
	mustContain(t, body, fmt.Sprintf("target-%03d", n), fmt.Sprintf("target-%03d", n-49), nextLink(fmt.Sprintf("/audit?after=%d&tenant=10", n-49)))
	mustNotContain(t, body, fmt.Sprintf("target-%03d", n-50), `rel="prev"`, "さらに古いものを表示", "hx-get")
	// 1 件を 2 段で出す: 1 段目に 6 つの項目、2 段目に内容とトレースID を表の幅いっぱいに。
	mustContain(t, body, `<tr><th class="col-pin">日時</th><th>操作者</th><th>接続元</th><th>操作</th><th>対象</th><th>テナント</th></tr>`,
		`<td colspan="6"`, "トレースID</span>", fmt.Sprintf("trace-%03d", n))
	if rows := strings.Count(body, `<tr class="border-b-0">`); rows != auditPerPage {
		t.Errorf("first rows = %d", rows)
	}
	// 2 ページ目から、前（新しい側）と次（古い側）へ。
	body = get(h, fmt.Sprintf("/audit?tenant=10&after=%d", n-49)).Body.String()
	mustContain(t, body, fmt.Sprintf("target-%03d", n-50), fmt.Sprintf("target-%03d", n-99), firstLink("/audit?tenant=10"),
		prevLink(fmt.Sprintf("/audit?before=%d&tenant=10", n-50)), nextLink(fmt.Sprintf("/audit?after=%d&tenant=10", n-99)))
	// 最後のページ。
	body = get(h, fmt.Sprintf("/audit?tenant=10&after=%d", n-99)).Body.String()
	mustContain(t, body, "target-003", "target-001", `rel="prev"`)
	mustNotContain(t, body, `rel="next"`, "target-004")
	// 前のページへ戻る。
	body = get(h, "/audit?tenant=10&before=3").Body.String()
	mustContain(t, body, fmt.Sprintf("target-%03d", 53), "target-004", `rel="prev"`, `rel="next"`)
	mustNotContain(t, body, "target-003", fmt.Sprintf("target-%03d", 54))
	body = get(h, fmt.Sprintf("/audit?tenant=10&before=%d", n-50)).Body.String()
	mustContain(t, body, fmt.Sprintf("target-%03d", n), fmt.Sprintf("target-%03d", n-49))
	mustNotContain(t, body, `rel="prev"`)
	if w := get(h, "/audit?after=0"); w.Code != 400 || !strings.Contains(w.Body.String(), msgBadPos) {
		t.Errorf("bad position = %d", w.Code)
	}
}

func TestTenantAndAccountPaging(t *testing.T) {
	e := newTestEnv()
	// テナントは名前の順（ID の順ではない）。
	for i := range tenantsPerPage + 5 {
		e.db.tenants = append(e.db.tenants, db.Tenant{ID: int64(1000 - i), Name: fmt.Sprintf("追加 %03d", i)})
	}
	h := e.handler(t, "d@example.com")
	body := get(h, "/tenants").Body.String()
	// テナントA・テナントB の後に「追加 000」〜「追加 047」。
	mustContain(t, body, "テナントA", "追加 047", nextLink("/tenants?after=953"), `<th class="col-pin">ID</th>`)
	mustNotContain(t, body, "追加 048", `rel="prev"`)
	body = get(h, "/tenants?after=953").Body.String()
	mustContain(t, body, "追加 048", "追加 054", firstLink("/tenants"), prevLink("/tenants?before=952"))
	mustNotContain(t, body, "追加 047", `rel="next"`)
	body = get(h, "/tenants?before=952").Body.String()
	mustContain(t, body, "テナントA", "追加 047")
	mustNotContain(t, body, "追加 048", `rel="prev"`)
	if w := get(h, "/tenants?after=x"); w.Code != 400 || !strings.Contains(w.Body.String(), msgBadPos) || !strings.Contains(w.Body.String(), "テナントA") {
		t.Errorf("bad position = %d", w.Code)
	}
	// 作成の後は先頭のページを出す。
	if w := post(h, "/tenants", url.Values{"name": {"新しいテナント"}}); w.Code != 200 || !strings.Contains(w.Body.String(), "テナントA") {
		t.Errorf("create = %d", w.Code)
	}

	// アカウントはメールアドレスの順。位置はアカウントの ID。
	for i := range accountsPerPage + 5 {
		email := fmt.Sprintf("m%03d@example.com", i)
		e.db.accounts[email] = db.Account{ID: int64(2000 - i), Email: email, Role: authz.TenantUser, TenantID: 20}
	}
	body = get(h, "/accounts?tenant=20").Body.String()
	mustContain(t, body, "m000@example.com", "m049@example.com", nextLink("/accounts?after=1951&tenant=20"), `<th class="col-pin">メールアドレス</th>`)
	mustNotContain(t, body, "m050@example.com", `rel="prev"`)
	body = get(h, "/accounts?tenant=20&after=1951").Body.String()
	mustContain(t, body, "m050@example.com", "m054@example.com", firstLink("/accounts?tenant=20"), prevLink("/accounts?before=1950&tenant=20"))
	mustNotContain(t, body, "m049@example.com", `rel="next"`)
	body = get(h, "/accounts?tenant=20&before=1950").Body.String()
	mustContain(t, body, "m000@example.com", "m049@example.com")
	mustNotContain(t, body, "m050@example.com", `rel="prev"`)
	// 絞り込みなし: a〜d の後に m… が続き、x は次のページ。
	body = get(h, "/accounts").Body.String()
	mustContain(t, body, "a@example.com", "m045@example.com", `rel="next"`)
	mustNotContain(t, body, "m046@example.com", "x@example.com")
	if w := get(h, "/accounts?before=-1"); w.Code != 400 || !strings.Contains(w.Body.String(), msgBadPos) {
		t.Errorf("bad position = %d", w.Code)
	}
}

// 下流から読む一覧は、前向きにしか読めないので「先頭へ」と「次のページ」だけを出す。
func TestForwardOnlyPagers(t *testing.T) {
	e := newTestEnv()
	e.pv.sessions = []provisioner.Session{{ID: "s1", IMSI: imsiOwn, TenantID: 10, NASIdentifier: "ap-01"}}
	h := e.handler(t, "c@example.com")
	// 続きがなければ出さない。
	mustNotContain(t, get(h, "/sessions?tenant=10").Body.String(), `aria-label="ページ送り"`)
	e.pv.sessionsNext = "100"
	body := get(h, "/sessions?tenant=10").Body.String()
	mustContain(t, body, nextLink("/sessions?cursor=100&tenant=10"), `aria-disabled="true">先頭へ`, `<th class="col-pin">開始</th>`)
	mustNotContain(t, body, "前のページ")
	e.pv.sessionsNext = ""
	body = get(h, "/sessions?tenant=10&cursor=100").Body.String()
	mustContain(t, body, firstLink("/sessions?tenant=10"), `aria-disabled="true">次のページ`)
	mustNotContain(t, body, "前のページ")
	if e.pv.lastSessions.Cursor != "100" {
		t.Errorf("cursor = %q", e.pv.lastSessions.Cursor)
	}

	e.pv.audit = map[provisioner.AuditSource][]provisioner.AuditLogEntry{provisioner.AuditVecgen: {{ID: "1700000000000-0", Action: "subscriber.create", Target: imsiOwn, TraceID: "trace-v"}}}
	mustNotContain(t, get(h, "/audit/vecgen").Body.String(), `aria-label="ページ送り"`)
	e.pv.auditNext = "1700000000000-0"
	body = get(h, "/audit/vecgen").Body.String()
	mustContain(t, body, nextLink("/audit/vecgen?before=1700000000000-0"), `<td colspan="5"`, "trace-v")
	mustNotContain(t, body, "前のページ", "さらに古いものを表示", "hx-get")
	e.pv.auditNext = ""
	body = get(h, "/audit/vecgen?before=1700000000000-0").Body.String()
	mustContain(t, body, firstLink("/audit/vecgen"))
	if w := get(h, "/audit/vecgen?before=x"); w.Code != 400 || !strings.Contains(w.Body.String(), firstLink("/audit/vecgen")) {
		t.Errorf("bad position = %d", w.Code)
	}
}

// 一覧のページは幅の上限を外し、ほかのページは残す。横スクロールのバーのスクリプトは全部のページで読む。
func TestWidePages(t *testing.T) {
	e := newTestEnv()
	h := e.handler(t, "d@example.com")
	script := `src="` + assetURL("tablescroll.js") + `"`
	for path, wide := range map[string]bool{"/subscribers": true, "/tenants": true, "/accounts": true, "/audit": true, "/jobs": true,
		"/sessions": true, "/reconcile": true, "/": false, "/subscribers/" + imsiOwn: false, "/subscribers/new?side=radius": false, "/tenants/10": false} {
		body := get(h, path).Body.String()
		if got := strings.Contains(body, `<main class="w-full flex-1 px-4 py-6">`); got != wide || strings.Contains(body, "max-w-6xl flex-1") == wide {
			t.Errorf("%s: wide = %v, want %v", path, got, wide)
		}
		mustContain(t, body, script)
	}
	if w := get(h, assetURL("tablescroll.js")); w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "javascript") {
		t.Errorf("script = %d %s", w.Code, w.Header().Get("Content-Type"))
	}
}
