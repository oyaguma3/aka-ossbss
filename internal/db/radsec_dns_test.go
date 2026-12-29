package db

import (
	"testing"
	"time"
)

// TestDNSChecks は DNS の名前を確かめた結果の入れ替えを確かめる（v1.5.1。移行 0012）。
// 状態が変わらなければ Since を保ち、初めて確かめた時刻は書き換えず、渡さなかった名前の行は消す。
func TestDNSChecks(t *testing.T) {
	d := openTestDB(t)
	ctx := t.Context()
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	row := func(name, kind, state, detail string, at time.Time) DNSCheck {
		return DNSCheck{Name: name, Kind: kind, State: state, Detail: detail, CheckedAt: at}
	}
	get := func() map[string]DNSCheck {
		t.Helper()
		cs, err := d.DNSChecks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]DNSCheck{}
		for _, c := range cs {
			out[c.Name] = c
		}
		return out
	}
	if err := d.ReplaceDNSChecks(ctx, []DNSCheck{
		row("edge-01.radsec.example.net", DNSKindEdge, DNSOK, "203.0.113.1", t0),
		row("primary.acme.radsec.example.net", DNSKindSlot, DNSMissing, "", t0),
		row("secondary.acme.radsec.example.net", DNSKindSlot, DNSMismatch, "198.51.100.9", t0),
	}); err != nil {
		t.Fatal(err)
	}
	got := get()
	if c := got["primary.acme.radsec.example.net"]; len(got) != 3 || c.Kind != DNSKindSlot || c.State != DNSMissing || !c.Since.Equal(t0) || !c.CreatedAt.Equal(t0) || !c.CheckedAt.Equal(t0) {
		t.Fatalf("first = %+v", got)
	}

	// 40 分後: primary は未登録のまま（Since を保つ）、edge-01 は別のアドレスに（Since が変わる）、secondary は渡さない（消える）。
	t1 := t0.Add(40 * time.Minute)
	if err := d.ReplaceDNSChecks(ctx, []DNSCheck{
		row("edge-01.radsec.example.net", DNSKindEdge, DNSMismatch, "198.51.100.1", t1),
		row("primary.acme.radsec.example.net", DNSKindSlot, DNSMissing, "", t1),
	}); err != nil {
		t.Fatal(err)
	}
	got = get()
	if len(got) != 2 {
		t.Fatalf("second = %+v", got)
	}
	if c := got["primary.acme.radsec.example.net"]; !c.Since.Equal(t0) || !c.CreatedAt.Equal(t0) || !c.CheckedAt.Equal(t1) {
		t.Errorf("unchanged = %+v", c)
	}
	if c := got["edge-01.radsec.example.net"]; c.State != DNSMismatch || c.Detail != "198.51.100.1" || !c.Since.Equal(t1) || !c.CreatedAt.Equal(t0) {
		t.Errorf("changed = %+v", c)
	}
	// 登録待ちと警告の判定。
	if c := got["primary.acme.radsec.example.net"]; !c.Pending(t0.Add(29*time.Minute)) || c.Pending(t1) || c.Problem(t0.Add(29*time.Minute)) || !c.Problem(t1) {
		t.Errorf("pending/problem of %+v", c)
	}
	if c := got["edge-01.radsec.example.net"]; c.Pending(t1) || !c.Problem(t1) {
		t.Errorf("mismatch: pending/problem of %+v", c)
	}

	// 名前を 1 つも渡さなければ、全部消える（RadSec を使うテナントとエッジがなくなったとき）。
	if err := d.ReplaceDNSChecks(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if got = get(); len(got) != 0 {
		t.Errorf("after empty = %+v", got)
	}
}
