package e2e

import (
	"fmt"
	"strings"
	"testing"
)

// TestListScroll は、一覧の表の横スクロールのバー（static/tablescroll.js）が、本物のブラウザーで、画面の CSP
// （default-src 'self'）のもとで動くことを確かめる（画面仕様 §1.8）。表がはみ出したらバーが出て画面の下の端に貼り付き、
// バーと表の横の位置が互いに連動し、先頭の列は左に残る。あわせて、ダッシュボードの数字の箱がはみ出さないことと、
// 入力欄の横のボタンが入力欄とそろうこと（加入者の一覧の「CUI から探す」の欄を含む）と、絞り込みの日時の欄をブラウザーが受けることを見る。
func TestListScroll(t *testing.T) {
	ops, cust := targets(t)
	root := startChrome(t)
	admin := newBrowser(t, root)
	// 監査ログに行を作る（テナントとアカウントの作成）。
	newTenantUser(t, admin, ops, cust)

	// ダッシュボードの数字の箱は、説明の文を折り返して幅に収める（箱の中に横スクロールのバーを出さない）。
	admin.do("open the dashboard", open(ops+"/"), visible(`.stats`))
	admin.waitEval("the counters fit in the box", `(() => { const s = document.querySelector('.stats');
		return s.scrollWidth <= s.clientWidth + 1 ? "ok" : "overflow " + (s.scrollWidth - s.clientWidth); })()`, "ok")

	// 入力欄の横のボタンは、入力欄と上下の端がそろう（絞り込みの行と、下に説明の文が付く作成の欄）。
	const aligned = `(() => { const f = document.querySelector(%q); if (!f) return "no form";
		const c = f.querySelector('input:not([type=hidden]), select').getBoundingClientRect(), b = f.querySelector('button[type="submit"]').getBoundingClientRect();
		return Math.abs(b.top - c.top) < 0.6 && Math.abs(b.bottom - c.bottom) < 0.6 ? "ok" : "top " + (b.top - c.top) + " bottom " + (b.bottom - c.bottom); })()`
	// 欄の多い絞り込みの行は、窓の幅と字の幅によって折り返す（ボタンだけが次の行に落ちることもある）。
	// 測る間だけ行を折り返さない形にして、ボタンと、同じ行のいちばん近い入力欄を比べる（スクリプトから style を書くのは CSP が許す）。
	const alignedInRow = `(() => { const f = document.querySelector(%q); if (!f) return "no form";
		const btn = f.querySelector('button[type="submit"]'), row = btn.closest('.flex-wrap') || f, wrap = row.style.flexWrap;
		row.style.flexWrap = "nowrap";
		const b = btn.getBoundingClientRect(); let best = null;
		for (const e of f.querySelectorAll('input:not([type=hidden]), select')) { const c = e.getBoundingClientRect();
			if (Math.min(b.bottom, c.bottom) - Math.max(b.top, c.top) < c.height / 2) continue;
			if (!best || Math.abs(b.left - c.right) < Math.abs(b.left - best.right)) best = c; }
		row.style.flexWrap = wrap;
		if (!best) return "no field in the row of the button";
		return Math.abs(b.top - best.top) < 0.6 && Math.abs(b.bottom - best.bottom) < 0.6 ? "ok" : "top " + (b.top - best.top) + " bottom " + (b.bottom - best.bottom); })()`
	admin.do("open the tenants", open(ops+"/tenants"), visible(`form[hx-post="/tenants"]`))
	admin.waitEval("the create button is aligned", fmt.Sprintf(aligned, `form[hx-post="/tenants"]`), "ok")
	// 入力欄の下の説明の文は、段落として流れる（画面仕様 §1.1）。daisyUI の label のまま（横に並べる箱・折り返さない）だと、
	// 文の途中に <code> があるときに「文・要素・文」の 3 つの箱に割れ、長い文は箱からはみ出す。
	admin.waitEval("the hint under a field flows as a paragraph", `(() => { const p = document.querySelector('form[hx-post="/tenants"] p.label');
		if (!p) return "no hint"; const cs = getComputedStyle(p); return cs.display + " " + cs.whiteSpace; })()`, "block normal")

	// 加入者の一覧の「CUI から探す」の欄（v1.6.0 の CG9・CG12。下流がないので、探す操作はしない）。
	admin.do("open the subscribers", open(ops+"/subscribers"), visible(`#cui-lookup form`))
	admin.waitEval("the CUI lookup button is aligned", fmt.Sprintf(alignedInRow, `#cui-lookup form`), "ok")
	admin.waitEval("the hint of the CUI lookup flows as a paragraph", `(() => { const p = document.querySelector('#cui-lookup p.label');
		if (!p) return "no hint"; const cs = getComputedStyle(p); return cs.display + " " + cs.whiteSpace; })()`, "block normal")

	// 絞り込みの日時の欄（type="datetime-local"）は、URL の値（分まで・秒まで）をブラウザーが受けて入力欄に戻す（画面仕様 §1.9）。
	admin.do("open the sessions", open(ops+"/sessions?from=2026-12-01T10:00&to=2026-12-01T10:30:15"), visible(`form[action="/sessions"]`))
	admin.waitEval("the sessions button is aligned", fmt.Sprintf(alignedInRow, `form[action="/sessions"]`), "ok")
	admin.waitEval("the browser keeps the start range", `document.querySelector('input[name="from"]').value + " " + document.querySelector('input[name="to"]').value`,
		"2026-12-01T10:00 2026-12-01T10:30:15")
	admin.do("open the filtered audit log", open(ops+"/audit?from=2020-01-01T00:00&actor=%40"), visible(`table`))
	admin.waitEval("the browser keeps the audit conditions", `document.querySelector('input[name="from"]').value + " " + document.querySelector('input[name="actor"]').value +
		" " + (document.querySelector('a[href="/audit"].link') ? "clear" : "no clear")`, "2020-01-01T00:00 @ clear")
	admin.waitEval("the filter button is aligned with the conditions", fmt.Sprintf(alignedInRow, `form[action="/audit"]`), "ok")

	admin.do("open the audit log", open(ops+"/audit"), visible(`table`))
	admin.waitEval("the filter button is aligned", fmt.Sprintf(alignedInRow, `form[action="/audit"]`), "ok")
	// スクリプトが表の箱を包み、バーを足している。バーは、表がはみ出しているときだけ出す（はみ出すかは行の中身による）。
	admin.waitEval("the script wraps the table", `(() => { const w = document.querySelector('.hscroll-wrap');
		if (!w) return "no wrap";
		const box = w.querySelector(':scope > .overflow-x-auto'), bar = w.querySelector(':scope > .hscroll-bar');
		if (!box || !box.querySelector(':scope > table') || !bar) return "no box or bar";
		return bar.hidden === !(box.scrollWidth > box.clientWidth + 1) ? "ok" : "the bar does not match the overflow"; })()`, "ok")
	if got := admin.eval("the page uses the full width", `document.querySelector('main').className`); !strings.Contains(got, "w-full") || strings.Contains(got, "max-w-6xl") {
		t.Errorf("main class = %q", got)
	}

	// 幅を狭めて表をはみ出させ、行を増やして表の下の端を画面の外に出す（スクリプトから style を書くのは CSP が許す）。
	if got := admin.eval("narrow the page", `(() => { const m = document.querySelector('main'); m.style.maxWidth = "420px";
		const body = document.querySelector('table tbody'); const rows = [...body.children];
		for (let i = 0; i < 30; i++) rows.forEach(r => body.appendChild(r.cloneNode(true)));
		return "ok"; })()`); got != "ok" {
		t.Fatal(got)
	}
	const pick = `const w = document.querySelector('.hscroll-wrap'), box = w.querySelector(':scope > .overflow-x-auto'), bar = w.querySelector(':scope > .hscroll-bar');`
	admin.waitEval("the bar appears", `(() => { `+pick+` return bar.hidden ? "hidden" : (box.scrollWidth > box.clientWidth ? "shown" : "no overflow"); })()`, "shown")
	// 表の下の端は画面の外にあり、バーは画面の下の端に貼り付く。箱の自前のバーは隠す。
	admin.waitEval("the bar sticks to the bottom of the window", `(() => { `+pick+`
		// 表の上の端を画面の中に入れる（幅を狭めると、絞り込みの欄が折り返して表が画面の下に出ることがある）。
		window.scrollTo(0, 0); window.scrollTo(0, Math.max(0, w.getBoundingClientRect().top - 100));
		const b = bar.getBoundingClientRect(), x = box.getBoundingClientRect();
		if (x.bottom <= window.innerHeight) return "the table fits in the window";
		if (Math.abs(b.bottom - window.innerHeight) > 1.5) return "bar bottom " + b.bottom + " window " + window.innerHeight;
		if (getComputedStyle(box).scrollbarWidth !== "none") return "the native bar is shown";
		return bar.scrollWidth - bar.clientWidth === box.scrollWidth - box.clientWidth ? "ok" : "ranges differ"; })()`, "ok")
	// バーを動かすと表が動き、表を動かすとバーが動く。
	if got := admin.eval("move the bar", `(() => { `+pick+` bar.scrollLeft = 80; return "ok"; })()`); got != "ok" {
		t.Fatal(got)
	}
	admin.waitEval("the table follows the bar", `(() => { `+pick+` return String(box.scrollLeft); })()`, "80")
	// 先頭の列（日時）は左に残る。
	admin.waitEval("the first column stays", `(() => { `+pick+` const c = box.querySelector('td.col-pin');
		return c && Math.abs(c.getBoundingClientRect().left - box.getBoundingClientRect().left) < 1.5 ? "ok" : "moved"; })()`, "ok")
	if got := admin.eval("move the table", `(() => { `+pick+` box.scrollLeft = 30; return "ok"; })()`); got != "ok" {
		t.Fatal(got)
	}
	admin.waitEval("the bar follows the table", `(() => { `+pick+` return String(bar.scrollLeft); })()`, "30")
}
