package dnscheck

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

const domain = "radsec.example.net"

func edges() []db.Edge {
	return []db.Edge{{ID: "edge-01", PublicAddr: "203.0.113.1"}, {ID: "edge-02", PublicAddr: "203.0.113.2"}}
}

func tenant(id int64, slug string, ps ...db.Placement) db.RadsecOverview {
	return db.RadsecOverview{TenantRadsec: db.TenantRadsec{TenantID: id, Slug: slug}, Placements: ps}
}

func TestTargets(t *testing.T) {
	removing := db.Placement{ID: 4, EdgeID: "edge-01", Slot: "tertiary", DeletedAt: time.Now()}
	got := Targets(domain+".", edges(), []db.RadsecOverview{
		tenant(10, "Acme", db.Placement{ID: 1, EdgeID: "edge-01", Slot: "primary"}, db.Placement{ID: 2, EdgeID: "edge-02", Slot: "secondary"}, removing),
		// 移動の途中: 古いエッジと新しいエッジのどちらを指していてもよい。
		tenant(20, "move", db.Placement{ID: 5, EdgeID: "edge-01", Slot: "primary"}, db.Placement{ID: 6, EdgeID: "edge-02", Slot: "primary", Replaces: 5}),
	})
	want := []Target{
		{Name: "edge-01.radsec.example.net", Kind: db.DNSKindEdge, Addrs: []string{"203.0.113.1"}, Edges: []string{"edge-01"}},
		{Name: "edge-02.radsec.example.net", Kind: db.DNSKindEdge, Addrs: []string{"203.0.113.2"}, Edges: []string{"edge-02"}},
		{Name: "primary.acme.radsec.example.net", Kind: db.DNSKindSlot, Addrs: []string{"203.0.113.1"}, TenantID: 10, Edges: []string{"edge-01"}},
		{Name: "secondary.acme.radsec.example.net", Kind: db.DNSKindSlot, Addrs: []string{"203.0.113.2"}, TenantID: 10, Edges: []string{"edge-02"}},
		{Name: "primary.move.radsec.example.net", Kind: db.DNSKindSlot, Addrs: []string{"203.0.113.1", "203.0.113.2"}, TenantID: 20, Edges: []string{"edge-01", "edge-02"}},
	}
	if len(got) != len(want) {
		t.Fatalf("targets = %+v", got)
	}
	for i := range want {
		if got[i].Name != want[i].Name || got[i].Kind != want[i].Kind || got[i].TenantID != want[i].TenantID ||
			!slices.Equal(got[i].Addrs, want[i].Addrs) || !slices.Equal(got[i].Edges, want[i].Edges) {
			t.Errorf("target %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if got := Targets("", edges(), nil); got != nil {
		t.Errorf("no domain: %+v", got)
	}
}

func TestJudge(t *testing.T) {
	tg := Target{Addrs: []string{"203.0.113.1", "203.0.113.2"}}
	ip := netip.MustParseAddr
	for _, c := range []struct {
		name          string
		addrs         []netip.Addr
		err           error
		state, detail string
	}{
		{"一致", []netip.Addr{ip("203.0.113.1")}, nil, db.DNSOK, "203.0.113.1"},
		{"新旧の両方", []netip.Addr{ip("203.0.113.2"), ip("203.0.113.1")}, nil, db.DNSOK, "203.0.113.1, 203.0.113.2"},
		{"別のアドレス", []netip.Addr{ip("198.51.100.9")}, nil, db.DNSMismatch, "198.51.100.9"},
		{"1 つだけ別のアドレス", []netip.Addr{ip("203.0.113.1"), ip("198.51.100.9")}, nil, db.DNSMismatch, "198.51.100.9, 203.0.113.1"},
		{"名前なし", nil, ErrNotFound, db.DNSMissing, ""},
		{"アドレスなし", nil, nil, db.DNSMissing, ""},
		{"届かない", nil, errors.New("i/o timeout"), db.DNSUnknown, "i/o timeout"},
	} {
		if state, detail := Judge(tg, c.addrs, c.err); state != c.state || detail != c.detail {
			t.Errorf("%s: %q %q, want %q %q", c.name, state, detail, c.state, c.detail)
		}
	}
}

// fakeStore はメモリーの DB。ReplaceDNSChecks は本物と同じく、状態が変わらなければ Since を保ち、ない名前を消す。
type fakeStore struct {
	mu      sync.Mutex
	edges   []db.Edge
	tenants []db.RadsecOverview
	checks  map[string]db.DNSCheck
	locked  bool
}

func (f *fakeStore) Edges(context.Context) ([]db.Edge, error) { return f.edges, nil }
func (f *fakeStore) RadsecOverviews(context.Context) ([]db.RadsecOverview, error) {
	return f.tenants, nil
}
func (f *fakeStore) DNSChecks(context.Context) ([]db.DNSCheck, error) {
	var out []db.DNSCheck
	for _, c := range f.checks {
		out = append(out, c)
	}
	return out, nil
}
func (f *fakeStore) ReplaceDNSChecks(_ context.Context, checks []db.DNSCheck) error {
	next := map[string]db.DNSCheck{}
	for _, c := range checks {
		c.Since, c.CreatedAt = c.CheckedAt, c.CheckedAt
		if old, ok := f.checks[c.Name]; ok {
			c.CreatedAt = old.CreatedAt
			if old.State == c.State {
				c.Since = old.Since
			}
		}
		next[c.Name] = c
	}
	f.checks = next
	return nil
}
func (f *fakeStore) TryNamedLock(context.Context, string) (func(), bool, error) {
	if f.locked {
		return nil, false, nil
	}
	return func() {}, true, nil
}

type fakeStatus struct{ domain string }

func (f fakeStatus) Status(context.Context) (provisioner.Status, error) {
	var st provisioner.Status
	if f.domain != "" {
		st.Downstreams = []provisioner.DownstreamStatus{{Name: provisioner.DownstreamCA, Reachable: true, Status: jsontext.Value(`{"dnsDomain":"` + f.domain + `"}`)}}
	}
	return st, nil
}

// fakeResolver は名前からアドレス（か誤り）を返す。表にない名前は ErrNotFound。
type fakeResolver struct {
	mu       sync.Mutex
	addrs    map[string][]string
	errs     map[string]error
	prepared []string
}

func (f *fakeResolver) Prepare(_ context.Context, domain string) {
	f.prepared = append(f.prepared, domain)
}
func (f *fakeResolver) LookupIP(_ context.Context, name string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.errs[name]; err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range f.addrs[name] {
		out = append(out, netip.MustParseAddr(a))
	}
	if len(out) == 0 {
		return nil, ErrNotFound
	}
	return out, nil
}

type env struct {
	store *fakeStore
	res   *fakeResolver
	log   *bytes.Buffer
	now   time.Time
	c     *Checker
}

func newEnv() *env {
	e := &env{store: &fakeStore{edges: edges(), checks: map[string]db.DNSCheck{}}, res: &fakeResolver{addrs: map[string][]string{}, errs: map[string]error{}},
		log: &bytes.Buffer{}, now: time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)}
	e.c = New(Options{Log: slog.New(slog.NewTextHandler(e.log, nil)), DB: e.store, Status: fakeStatus{domain}, Resolver: e.res, Now: func() time.Time { return e.now }})
	return e
}

func (e *env) run(t *testing.T) Result {
	t.Helper()
	e.log.Reset()
	res, err := e.c.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// TestCheckerFlow は、未登録 → 登録待ちを過ぎて警告 → 登録されて解消、の流れと、食い違い・確かめられない・名前がなくなったときを確かめる。
func TestCheckerFlow(t *testing.T) {
	e := newEnv()
	e.store.tenants = []db.RadsecOverview{tenant(10, "acme", db.Placement{ID: 1, EdgeID: "edge-01", Slot: "primary"})}
	e.res.addrs["edge-01.radsec.example.net"] = []string{"203.0.113.1"}
	e.res.addrs["edge-02.radsec.example.net"] = []string{"198.51.100.9"}
	const slot = "primary.acme.radsec.example.net"

	// 1 回目: エッジの名前は一致と食い違い、スロットの名前は登録待ち（警告を出さない）。
	res := e.run(t)
	if res.Total != 3 || res.OK != 1 || res.Mismatch != 1 || res.Pending != 1 || res.Missing != 0 || res.Changed != 3 {
		t.Errorf("first = %+v", res)
	}
	if got := e.log.String(); !strings.Contains(got, "RADSEC_DNS_MISMATCH") || !strings.Contains(got, "edge-02.radsec.example.net") || strings.Contains(got, "RADSEC_DNS_MISSING") {
		t.Errorf("first log = %s", got)
	}
	if got := e.res.prepared; !slices.Equal(got, []string{domain}) {
		t.Errorf("prepared = %v", got)
	}
	if sum := res.Summary(); !strings.Contains(sum, "3 件") || !strings.Contains(sum, "登録待ち 1") {
		t.Errorf("summary = %s", sum)
	}

	// 20 分後: まだ登録待ち。状態は変わらず、ログも出ない（食い違いの警告を出し直さない）。
	e.now = e.now.Add(20 * time.Minute)
	if res = e.run(t); res.Pending != 1 || res.Changed != 0 || e.log.Len() != 0 {
		t.Errorf("pending = %+v, log = %s", res, e.log)
	}
	if detail, err := e.c.RunScheduled(context.Background()); detail != "" || err != nil {
		t.Errorf("scheduled without a change = %q, %v", detail, err)
	}

	// 30 分を過ぎた: 未登録として警告を 1 回出す。DB の状態は missing のまま（変わった数は 0）。
	e.now = e.now.Add(15 * time.Minute)
	if res = e.run(t); res.Missing != 1 || res.Pending != 0 || res.Changed != 0 {
		t.Errorf("missing = %+v", res)
	}
	if got := e.log.String(); strings.Count(got, "RADSEC_DNS_MISSING") != 1 || !strings.Contains(got, "tenant=10") || !strings.Contains(got, "expected=203.0.113.1") {
		t.Errorf("missing log = %s", got)
	}
	if c := e.store.checks[slot]; !c.Problem(e.now) || c.Pending(e.now) {
		t.Errorf("check = %+v", c)
	}
	if res = e.run(t); e.log.Len() != 0 {
		t.Errorf("the warning was repeated: %s", e.log)
	}

	// 登録された: 一致に戻り、解消のログを 1 回出す。定期の処理は結果の文を残す。
	e.res.addrs[slot] = []string{"203.0.113.1"}
	e.now = e.now.Add(10 * time.Minute)
	e.log.Reset()
	detail, err := e.c.RunScheduled(context.Background())
	if err != nil || !strings.Contains(detail, "一致 2") {
		t.Errorf("scheduled = %q, %v", detail, err)
	}
	if got := e.log.String(); strings.Count(got, "RADSEC_DNS_OK") != 1 || !strings.Contains(got, slot) {
		t.Errorf("ok log = %s", got)
	}
	if c := e.store.checks[slot]; c.State != db.DNSOK || !c.Since.Equal(e.now) || c.Detail != "203.0.113.1" {
		t.Errorf("check = %+v", c)
	}

	// DNS に届かない: 確かめられない、のログは周回に 1 回（続く間は出し直さない）。
	e.res.errs[slot] = errors.New("i/o timeout")
	if res = e.run(t); res.Unknown != 1 || strings.Count(e.log.String(), "RADSEC_DNS_CHECK_ERR") != 1 {
		t.Errorf("unknown = %+v, log = %s", res, e.log)
	}
	if res = e.run(t); res.Unknown != 1 || e.log.Len() != 0 {
		t.Errorf("unknown again = %+v, log = %s", res, e.log)
	}
	delete(e.res.errs, slot)

	// 配置を外した: 名前の行が消える。
	e.store.tenants = nil
	if res = e.run(t); res.Total != 2 {
		t.Errorf("after removal = %+v", res)
	}
	if _, ok := e.store.checks[slot]; ok {
		t.Error("the row of a removed name was kept")
	}
}

// TestCheckerAfterRestart は、プロセスを起動し直した後（警告を出した覚えがない）でも、警告の状態だった名前の解消を 1 回出すことと、
// 登録待ちのうちに登録された名前では何も出さないことを確かめる。
func TestCheckerAfterRestart(t *testing.T) {
	e := newEnv()
	old := e.now.Add(-2 * time.Hour)
	e.store.checks["edge-01.radsec.example.net"] = db.DNSCheck{Name: "edge-01.radsec.example.net", Kind: db.DNSKindEdge, State: db.DNSMissing, CheckedAt: e.now.Add(-time.Minute), Since: old, CreatedAt: old}
	e.store.checks["edge-02.radsec.example.net"] = db.DNSCheck{Name: "edge-02.radsec.example.net", Kind: db.DNSKindEdge, State: db.DNSMissing, CheckedAt: e.now.Add(-time.Minute), Since: e.now.Add(-5 * time.Minute), CreatedAt: e.now.Add(-5 * time.Minute)}
	e.res.addrs["edge-01.radsec.example.net"] = []string{"203.0.113.1"}
	e.res.addrs["edge-02.radsec.example.net"] = []string{"203.0.113.2"}
	if res := e.run(t); res.OK != 2 || res.Changed != 2 {
		t.Errorf("result = %+v", res)
	}
	if got := e.log.String(); strings.Count(got, "RADSEC_DNS_OK") != 1 || !strings.Contains(got, "edge-01.radsec.example.net") {
		t.Errorf("log = %s", got)
	}
	if e.run(t); e.log.Len() != 0 {
		t.Errorf("repeated: %s", e.log)
	}
}

// TestCheckerOneTimestamp は、1 回の周回で確かめた名前の時刻が全部同じであることを確かめる
// （名前ごとに時刻を取ると、登録待ちの終わりが名前ごとにずれ、同じときに足した名前の警告が 2 回の周回に分かれる）。
func TestCheckerOneTimestamp(t *testing.T) {
	e := newEnv()
	e.store.tenants = []db.RadsecOverview{tenant(10, "acme", db.Placement{ID: 1, EdgeID: "edge-01", Slot: "primary"}, db.Placement{ID: 2, EdgeID: "edge-02", Slot: "secondary"})}
	// 時計は読むたびに 40 ミリ秒進む。
	tick := e.now
	e.c = New(Options{Log: slog.New(slog.NewTextHandler(e.log, nil)), DB: e.store, Status: fakeStatus{domain}, Resolver: e.res, Concurrency: 1,
		Now: func() time.Time { tick = tick.Add(40 * time.Millisecond); return tick }})
	e.run(t)
	var first time.Time
	for _, c := range e.store.checks {
		if first.IsZero() {
			first = c.CheckedAt
		}
		if !c.CheckedAt.Equal(first) || !c.CreatedAt.Equal(first) {
			t.Errorf("%s: checked %v, created %v, want %v", c.Name, c.CheckedAt, c.CreatedAt, first)
		}
	}
	if len(e.store.checks) != 4 {
		t.Fatalf("checks = %d", len(e.store.checks))
	}
}

func TestCheckerSkips(t *testing.T) {
	// ドメインが読めなければ確かめず、DB も変えない。
	e := newEnv()
	e.store.checks["old.radsec.example.net"] = db.DNSCheck{Name: "old.radsec.example.net", State: db.DNSOK}
	e.c = New(Options{Log: slog.New(slog.NewTextHandler(e.log, nil)), DB: e.store, Status: fakeStatus{}, Resolver: e.res})
	res := e.run(t)
	if res.Domain != "" || res.Total != 0 || len(e.store.checks) != 1 || len(e.res.prepared) != 0 {
		t.Errorf("no domain = %+v, checks = %v", res, e.store.checks)
	}
	if !strings.Contains(res.Summary(), "ドメインを読めなかった") {
		t.Errorf("summary = %s", res.Summary())
	}
	// ほかのインスタンスが動いていれば何もしない。
	e = newEnv()
	e.store.locked = true
	if res := e.run(t); !res.Busy || len(e.res.prepared) != 0 {
		t.Errorf("busy = %+v", res)
	}
}
