package web

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/audit"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/dnscheck"
)

// fakeDNSCheck は「今すぐ確かめる」の偽物。
type fakeDNSCheck struct {
	res   dnscheck.Result
	err   error
	calls int
}

func (f *fakeDNSCheck) Run(context.Context) (dnscheck.Result, error) {
	f.calls++
	return f.res, f.err
}

// dnsEnv は、テナント 10（slug acme）を edge-01（primary）と edge-02（secondary）に置いた環境を作る。
func dnsEnv(t *testing.T) *radsecEnv {
	t.Helper()
	e := newRadsecEnv(t)
	e.enable(10, "acme")
	e.addEdge("edge-01", 5)
	e.addEdge("edge-02", 5)
	h := e.as("c@example.com")
	for slot, edge := range map[string]string{"primary": "edge-01", "secondary": "edge-02"} {
		w := post(h, "/tenants/10/radsec/placements", url.Values{"slot": {slot}, "edge": {edge}})
		wantStatus(t, "placement "+slot, w.Code, 200, w.Body.String())
	}
	return e
}

func dnsRow(name, state, detail string, created time.Time) db.DNSCheck {
	now := time.Now()
	return db.DNSCheck{Name: name, Kind: db.DNSKindSlot, State: state, Detail: detail, CheckedAt: now, Since: created, CreatedAt: created}
}

// TestRadsecDNSStates は、DNS のタブとテナントの画面に確かめた結果を出すこと、問題のある行だけに絞れること、
// ダッシュボードの警告（登録待ちは数えない）を確かめる（v1.5.1 の DN6・DN8）。
func TestRadsecDNSStates(t *testing.T) {
	e := dnsEnv(t)
	h := e.as("c@example.com")
	// まだ確かめていない。
	body := get(h, "/radsec/dns").Body.String()
	mustContain(t, body, "まだ確かめていません", "primary.acme.radsec.example.net")
	mustNotContain(t, body, "今すぐ確かめる", "未登録・食い違いだけを出す")
	mustNotContain(t, get(h, "/").Body.String(), "DNS のレコードに未登録")

	old := time.Now().Add(-2 * time.Hour)
	e.rs.dns = []db.DNSCheck{
		dnsRow("edge-01.radsec.example.net", db.DNSOK, "203.0.113.1", old),
		dnsRow("edge-02.radsec.example.net", db.DNSMismatch, "198.51.100.9", old),
		dnsRow("primary.acme.radsec.example.net", db.DNSMissing, "", old),
		// 足したばかりの名前は登録待ち（警告に数えない）。
		dnsRow("secondary.acme.radsec.example.net", db.DNSMissing, "", time.Now().Add(-5*time.Minute)),
	}
	body = get(h, "/radsec/dns").Body.String()
	mustContain(t, body, ">一致<", ">食い違い<", "198.51.100.9", ">未登録<", ">登録待ち<", "未登録・食い違い 2 件", `href="/radsec/dns?state=problem"`)
	// 絞り込み: 一致と登録待ちの行は出さない。
	body = get(h, "/radsec/dns?state=problem").Body.String()
	mustContain(t, body, "edge-02.radsec.example.net", "primary.acme.radsec.example.net", "全部を出す")
	mustNotContain(t, body, "<td>edge-01.radsec.example.net</td><td>A</td>", "<td>secondary.acme.radsec.example.net</td>", ">登録待ち<", ">一致<")
	// テナントの画面（スタッフ）のレコードの表にも状態を出す。
	body = get(h, "/tenants/10/radsec").Body.String()
	mustContain(t, body, ">未登録<", ">登録待ち<")
	// ダッシュボード: 登録待ちを除いた数。
	mustContain(t, get(h, "/").Body.String(), "DNS のレコードに未登録・食い違いがあります: 2 件", `href="/radsec/dns?state=problem"`)
	// 確かめられない行は警告に数えず、別に数を出す。
	e.rs.dns = []db.DNSCheck{dnsRow("edge-01.radsec.example.net", db.DNSUnknown, "i/o timeout", old)}
	body = get(h, "/radsec/dns").Body.String()
	mustContain(t, body, "未登録・食い違いなし", "確かめられない 1 件", "i/o timeout")
	mustNotContain(t, get(h, "/").Body.String(), "DNS のレコードに未登録")
}

// TestRadsecDNSNotReady は、名前がまだ引けないスロットを、テナントの利用者の接続の案内に出すことを確かめる（DN7）。
// 食い違いと、確かめた結果そのもの（状態の列、引けたアドレス）は、テナントの利用者に出さない。
func TestRadsecDNSNotReady(t *testing.T) {
	e := dnsEnv(t)
	old := time.Now().Add(-2 * time.Hour)
	e.rs.dns = []db.DNSCheck{
		dnsRow("primary.acme.radsec.example.net", db.DNSMissing, "", old),
		dnsRow("secondary.acme.radsec.example.net", db.DNSMismatch, "198.51.100.9", old),
	}
	for _, who := range []string{"a@example.com", "b@example.com"} {
		body := get(e.as(who), "/tenants/10/radsec").Body.String()
		if n := strings.Count(body, "この名前はまだ使えません"); n != 1 {
			t.Errorf("%s: the note appears %d times, want 1", who, n)
		}
		mustNotContain(t, body, "198.51.100.9", ">食い違い<", ">未登録<", "edge-01")
	}
	// 一致になれば消える。
	e.rs.dns[0].State = db.DNSOK
	mustNotContain(t, get(e.as("a@example.com"), "/tenants/10/radsec").Body.String(), "この名前はまだ使えません")
}

// TestRadsecDNSCheckNow は「今すぐ確かめる」の権限・結果の文・監査ログを確かめる（DN4）。
func TestRadsecDNSCheckNow(t *testing.T) {
	e := dnsEnv(t)
	fc := &fakeDNSCheck{res: dnscheck.Result{Domain: "radsec.example.net", Total: 4, OK: 3, Missing: 1, Changed: 1}}
	e.dns = fc
	mustContain(t, get(e.as("c@example.com"), "/radsec/dns").Body.String(), "今すぐ確かめる", `action="/radsec/dns/check"`)
	// テナントの利用者とテナント管理者は使えない。
	for _, who := range []string{"a@example.com", "b@example.com"} {
		if w := post(e.as(who), "/radsec/dns/check", nil); w.Code != 403 {
			t.Errorf("%s: status %d, want 403", who, w.Code)
		}
	}
	if fc.calls != 0 {
		t.Fatalf("the check ran for a tenant user (%d)", fc.calls)
	}
	w := post(e.as("c@example.com"), "/radsec/dns/check", nil)
	wantStatus(t, "check", w.Code, 200, w.Body.String())
	mustContain(t, w.Body.String(), "DNS の名前 4 件を確かめました", "未登録 1")
	if a := e.db.lastAudit(); a.Action != audit.ActionRadsecDNSCheck || fc.calls != 1 {
		t.Errorf("audit = %+v, calls = %d", a, fc.calls)
	}
	// ほかの確かめが動いている途中なら、その旨を出し、監査ログは残さない。
	n := len(e.db.audit)
	fc.res = dnscheck.Result{Busy: true}
	w = post(e.as("d@example.com"), "/radsec/dns/check", nil)
	wantStatus(t, "busy", w.Code, 200, w.Body.String())
	mustContain(t, w.Body.String(), "ほかの確かめが動いている途中")
	if len(e.db.audit) != n {
		t.Error("an audit record was written for a check that did not run")
	}
	// 失敗。
	fc.err = errors.New("provisioner: unavailable")
	w = post(e.as("c@example.com"), "/radsec/dns/check", nil)
	wantStatus(t, "error", w.Code, 502, w.Body.String())
	mustContain(t, w.Body.String(), "確かめられませんでした")
	// 確かめの処理がなければ口もない。
	e.dns = nil
	if w := post(e.as("c@example.com"), "/radsec/dns/check", nil); w.Code != 404 {
		t.Errorf("without a checker: status %d, want 404", w.Code)
	}
}
