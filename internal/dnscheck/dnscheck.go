// Package dnscheck は、DNS に登録するレコード（エッジの名前とスロットの名前）が登録されているかを確かめる（v1.5.1。設計概要 §19.2）。
// 登録は人が行う。ここでは名前を引いて、台帳のエッジの公開のアドレスと同じかを見るだけで、DNS は書き換えない。
package dnscheck

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

// EdgeName はエッジの DNS の名前（A レコード）、SlotName はスロットの DNS の名前（エッジの名前への CNAME）。
func EdgeName(edge, domain string) string { return strings.ToLower(edge + "." + domain) }
func SlotName(slot, slug, domain string) string {
	return strings.ToLower(slot + "." + slug + "." + domain)
}

// Target は確かめる名前 1 つ。
type Target struct {
	Name string
	Kind string
	// Addrs は引けてよいアドレス（台帳のエッジの公開のアドレス）。スロットの移動の途中は、古いエッジと新しいエッジの両方。
	Addrs []string
	// TenantID はスロットの名前のテナント（エッジの名前では 0）。Edges はそのエッジの ID。
	TenantID int64
	Edges    []string
}

// Targets は確かめる名前を返す（エッジの名前、テナントの名前の順のスロットの名前）。消している途中の配置は入れない。
func Targets(domain string, edges []db.Edge, tenants []db.RadsecOverview) []Target {
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return nil
	}
	addr := make(map[string]string, len(edges))
	out := make([]Target, 0, len(edges)+2*len(tenants))
	for _, e := range edges {
		addr[e.ID] = e.PublicAddr
		out = append(out, Target{Name: EdgeName(e.ID, domain), Kind: db.DNSKindEdge, Addrs: []string{e.PublicAddr}, Edges: []string{e.ID}})
	}
	for _, t := range tenants {
		for _, slot := range db.RadsecSlots() {
			tg := Target{Name: SlotName(slot, t.Slug, domain), Kind: db.DNSKindSlot, TenantID: t.TenantID}
			for _, p := range t.Placements {
				if p.Slot != slot || p.Removing() {
					continue
				}
				tg.Edges = append(tg.Edges, p.EdgeID)
				if a := addr[p.EdgeID]; a != "" && !slices.Contains(tg.Addrs, a) {
					tg.Addrs = append(tg.Addrs, a)
				}
			}
			if len(tg.Edges) > 0 {
				out = append(out, tg)
			}
		}
	}
	return out
}

// Judge は引いた結果から状態と内容を決める。引けたアドレスが 1 つ以上あり、どれも引けてよいアドレスなら一致。
func Judge(t Target, addrs []netip.Addr, err error) (state, detail string) {
	switch {
	case errors.Is(err, ErrNotFound):
		return db.DNSMissing, ""
	case err != nil:
		return db.DNSUnknown, truncate(err.Error())
	case len(addrs) == 0:
		return db.DNSMissing, ""
	}
	got := make([]string, len(addrs))
	state = db.DNSOK
	for i, a := range addrs {
		got[i] = a.String()
		ok := slices.ContainsFunc(t.Addrs, func(want string) bool {
			w, err := netip.ParseAddr(want)
			return err == nil && w.Unmap() == a
		})
		if !ok {
			state = db.DNSMismatch
		}
	}
	slices.Sort(got)
	return state, truncate(strings.Join(got, ", "))
}

func truncate(s string) string {
	const limit = 200
	if r := []rune(s); len(r) > limit {
		return string(r[:limit]) + "…"
	}
	return s
}

// Store は Checker が使う DB の操作。*db.DB が満たす。
type Store interface {
	Edges(ctx context.Context) ([]db.Edge, error)
	RadsecOverviews(ctx context.Context) ([]db.RadsecOverview, error)
	DNSChecks(ctx context.Context) ([]db.DNSCheck, error)
	ReplaceDNSChecks(ctx context.Context, checks []db.DNSCheck) error
	TryNamedLock(ctx context.Context, name string) (release func(), ok bool, err error)
}

// StatusReader は aka-provisioner の状態を読む（名前のドメインは radsec-ca の /status にある）。
type StatusReader interface {
	Status(ctx context.Context) (provisioner.Status, error)
}

// Options は Checker の設定。
type Options struct {
	Log      *slog.Logger
	DB       Store
	Status   StatusReader
	Resolver Resolver
	// Concurrency は同時に引く名前の数（既定 10）。Timeout は名前 1 つの上限（既定 3 秒）。
	Concurrency int
	Timeout     time.Duration
	Now         func() time.Time
}

// Checker は DNS の名前を確かめる。
type Checker struct {
	opts    Options
	running atomic.Bool

	mu sync.Mutex
	// warned は、警告のログを出した名前とそのときの状態（同じ状態が続く間は出し直さない。プロセスを起動し直すと 1 回ずつ出し直す）。
	warned map[string]string
	// unknown は、前の周回に確かめられない名前があったか。
	unknown bool
}

// lockName は周回の advisory lock の名前。
const lockName = "radsec-dns"

// New は Checker を作る。
func New(opts Options) *Checker {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 10
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Checker{opts: opts, warned: map[string]string{}}
}

// Result は 1 回確かめた結果。
type Result struct {
	// Busy はほかの周回が動いていて確かめなかったか。Domain は名前のドメイン（読めなければ空で、確かめていない）。
	Busy   bool
	Domain string
	// Total は確かめた名前の数。OK・Pending・Missing・Mismatch・Unknown は状態ごとの数（Pending は登録待ち。Missing には入れない）。
	Total, OK, Pending, Missing, Mismatch, Unknown int
	// Changed は状態が変わった名前の数（初めて確かめた名前を含む）。
	Changed int
}

// Summary は結果の文。
func (r Result) Summary() string {
	switch {
	case r.Busy:
		return "ほかの確かめが動いている途中です。"
	case r.Domain == "":
		return "名前のドメインを読めなかったので、確かめていません（radsec-ca に届くかを確かめてください）。"
	}
	return fmt.Sprintf("DNS の名前 %d 件を確かめました（一致 %d、登録待ち %d、未登録 %d、食い違い %d、確かめられない %d）。",
		r.Total, r.OK, r.Pending, r.Missing, r.Mismatch, r.Unknown)
}

// RunScheduled は定期の処理として 1 回確かめる。状態が変わらなければ記録に残さない（空を返す）。
func (c *Checker) RunScheduled(ctx context.Context) (string, error) {
	res, err := c.Run(ctx)
	if err != nil || res.Busy || res.Changed == 0 {
		return "", err
	}
	return res.Summary(), nil
}

// Run は 1 回確かめる。ほかの周回が動いていれば何もしない（Busy）。
func (c *Checker) Run(ctx context.Context) (Result, error) {
	if !c.running.CompareAndSwap(false, true) {
		return Result{Busy: true}, nil
	}
	defer c.running.Store(false)
	release, ok, err := c.opts.DB.TryNamedLock(ctx, lockName)
	if err != nil {
		return Result{}, err
	}
	if !ok {
		return Result{Busy: true}, nil
	}
	defer release()

	st, err := c.opts.Status.Status(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("dns check: read the domain: %w", err)
	}
	domain := st.DNSDomain()
	if domain == "" {
		return Result{}, nil
	}
	edges, err := c.opts.DB.Edges(ctx)
	if err != nil {
		return Result{}, err
	}
	tenants, err := c.opts.DB.RadsecOverviews(ctx)
	if err != nil {
		return Result{}, err
	}
	before, err := c.opts.DB.DNSChecks(ctx)
	if err != nil {
		return Result{}, err
	}
	prev := make(map[string]db.DNSCheck, len(before))
	for _, b := range before {
		prev[b.Name] = b
	}

	targets := Targets(domain, edges, tenants)
	checks := c.lookup(ctx, domain, targets)
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if err := c.opts.DB.ReplaceDNSChecks(ctx, checks); err != nil {
		return Result{}, err
	}
	return c.report(domain, targets, checks, prev), nil
}

// lookup は名前を引く（同時に Concurrency 件まで）。結果は targets と同じ順。
func (c *Checker) lookup(ctx context.Context, domain string, targets []Target) []db.DNSCheck {
	c.opts.Resolver.Prepare(ctx, domain)
	// 確かめた時刻は周回で 1 つにする（名前ごとに取ると、登録待ちの 30 分が名前ごとに数十ミリ秒ずれ、
	// 同じ周回で足した名前が 2 回の周回に分かれて未登録に変わる）。
	at := c.opts.Now()
	checks := make([]db.DNSCheck, len(targets))
	sem := make(chan struct{}, c.opts.Concurrency)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			lctx, cancel := context.WithTimeout(ctx, c.opts.Timeout)
			addrs, err := c.opts.Resolver.LookupIP(lctx, t.Name)
			cancel()
			state, detail := Judge(t, addrs, err)
			checks[i] = db.DNSCheck{Name: t.Name, Kind: t.Kind, State: state, Detail: detail, CheckedAt: at}
		}()
	}
	wg.Wait()
	return checks
}

// report は結果を数え、状態が変わった名前をログに出す。
// 警告（WARN）は、登録待ちを過ぎた未登録と食い違いになったときに 1 回、解消（INFO）は、警告の状態だった名前が一致に戻ったときに 1 回出す。
func (c *Checker) report(domain string, targets []Target, checks []db.DNSCheck, prev map[string]db.DNSCheck) Result {
	now := c.opts.Now()
	res := Result{Domain: domain, Total: len(checks)}
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := make(map[string]bool, len(checks))
	var unknownSample string
	for i, ch := range checks {
		t := targets[i]
		seen[ch.Name] = true
		p, had := prev[ch.Name]
		if !had || p.State != ch.State {
			res.Changed++
		}
		// 登録待ちの判定は、初めて確かめた時刻から（初めてなら今）。
		ch.CreatedAt = now
		if had {
			ch.CreatedAt = p.CreatedAt
		}
		attrs := []any{"name", ch.Name, "kind", ch.Kind, "expected", strings.Join(t.Addrs, ","), "resolved", ch.Detail, "edges", strings.Join(t.Edges, ",")}
		if t.TenantID != 0 {
			attrs = append(attrs, "tenant", t.TenantID)
		}
		switch {
		case ch.State == db.DNSOK:
			res.OK++
			// 前に確かめたときに警告の状態だったか（DB の記録から見るので、プロセスを起動し直した後でも解消を出せる）。
			_, warned := c.warned[ch.Name]
			if warned || (had && p.Problem(p.CheckedAt)) {
				c.opts.Log.Info("dns: the record is registered", append([]any{"event_id", "RADSEC_DNS_OK"}, attrs...)...)
				delete(c.warned, ch.Name)
			}
		case ch.State == db.DNSUnknown:
			res.Unknown++
			if unknownSample == "" {
				unknownSample = ch.Name + ": " + ch.Detail
			}
		case ch.Pending(now):
			res.Pending++
		case ch.State == db.DNSMissing:
			res.Missing++
			if c.warned[ch.Name] != ch.State {
				c.opts.Log.Warn("dns: the record is not registered", append([]any{"event_id", "RADSEC_DNS_MISSING"}, attrs...)...)
				c.warned[ch.Name] = ch.State
			}
		default:
			res.Mismatch++
			if c.warned[ch.Name] != ch.State {
				c.opts.Log.Warn("dns: the record points to another address", append([]any{"event_id", "RADSEC_DNS_MISMATCH"}, attrs...)...)
				c.warned[ch.Name] = ch.State
			}
		}
	}
	for name := range c.warned {
		if !seen[name] {
			delete(c.warned, name)
		}
	}
	if res.Unknown > 0 && !c.unknown {
		c.opts.Log.Warn("dns: some names could not be checked", "event_id", "RADSEC_DNS_CHECK_ERR", "count", res.Unknown, "example", unknownSample)
	}
	c.unknown = res.Unknown > 0
	return res
}
