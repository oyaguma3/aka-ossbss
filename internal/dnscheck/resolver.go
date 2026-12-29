package dnscheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrNotFound は名前が引けない（名前がない、または A レコードがない）こと。
var ErrNotFound = errors.New("dnscheck: name not found")

// Resolver は名前の IPv4 のアドレスを引く。名前がなければ ErrNotFound を返す。ほかの誤りは「確かめられない」。
type Resolver interface {
	// Prepare は周回の最初に 1 回呼ぶ（domain は名前のドメイン）。聞く先を決める。
	Prepare(ctx context.Context, domain string)
	LookupIP(ctx context.Context, name string) ([]netip.Addr, error)
}

const (
	// maxServers は聞く権威サーバーの数の上限。
	maxServers = 4
	// failLimit は、権威サーバーへの問い合わせがこの回数続けて失敗したら、その周回の残りをシステムのリゾルバーに聞く回数。
	// 権威サーバーに届かない環境で、名前ごとに時間切れを待たないようにする。
	failLimit = 5
)

// Authoritative は、ドメインの権威サーバーに直接聞く Resolver。リゾルバーは「名前なし」の答えを覚える（長いと 30 分）ので、
// 登録した直後のレコードを早く見つけるために、覚えない権威サーバーに聞く（確認事項 DN3）。
// 権威サーバーが分からない・届かないときは、システムのリゾルバーに聞く。
type Authoritative struct {
	// Servers は聞く先を固定するときのアドレス（"203.0.113.1:53" の形）。空ならドメインの NS から決める。
	Servers []string
	// Attempt は 1 つのサーバーへの問い合わせ 1 回の上限。
	Attempt time.Duration
	// System はシステムのリゾルバー（nil なら net.DefaultResolver）。
	System *net.Resolver

	mu      sync.Mutex
	servers []string
	next    atomic.Uint64
	fails   atomic.Int64
}

func (a *Authoritative) system() *net.Resolver {
	if a.System != nil {
		return a.System
	}
	return net.DefaultResolver
}

func (a *Authoritative) attempt() time.Duration {
	if a.Attempt > 0 {
		return a.Attempt
	}
	return time.Second
}

// Prepare は聞く先を決める。Servers が空なら、ドメインから上へたどって最初に NS が引けた名前の権威サーバーを使う。
func (a *Authoritative) Prepare(ctx context.Context, domain string) {
	servers := a.Servers
	if len(servers) == 0 {
		servers = a.discover(ctx, domain)
	}
	a.mu.Lock()
	a.servers = servers
	a.mu.Unlock()
	a.fails.Store(0)
}

// Via は今の周回で聞いている先（ログ用）。権威サーバーが分からなければ空。
func (a *Authoritative) Via() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.servers...)
}

// discover はドメインの権威サーバーのアドレスを返す（分からなければ空）。
func (a *Authoritative) discover(ctx context.Context, domain string) []string {
	zone := strings.TrimSuffix(strings.ToLower(domain), ".")
	for strings.Count(zone, ".") >= 1 {
		ctx2, cancel := context.WithTimeout(ctx, 3*a.attempt())
		nss, err := a.system().LookupNS(ctx2, zone+".")
		cancel()
		if err == nil && len(nss) > 0 {
			var out []string
			for _, ns := range nss {
				ctx3, cancel := context.WithTimeout(ctx, 3*a.attempt())
				addrs, err := a.system().LookupNetIP(ctx3, "ip4", ns.Host)
				cancel()
				if err != nil {
					continue
				}
				for _, ip := range addrs {
					out = append(out, netip.AddrPortFrom(ip.Unmap(), 53).String())
					if len(out) == maxServers {
						return out
					}
				}
			}
			return out
		}
		_, zone, _ = strings.Cut(zone, ".")
	}
	return nil
}

// LookupIP は名前の IPv4 のアドレスを返す。
func (a *Authoritative) LookupIP(ctx context.Context, name string) ([]netip.Addr, error) {
	a.mu.Lock()
	servers := a.servers
	a.mu.Unlock()
	if len(servers) > 0 && a.fails.Load() < failLimit {
		start := int(a.next.Add(1))
		for i := range min(2, len(servers)) {
			addrs, err := a.ask(ctx, at(servers[(start+i)%len(servers)]), name)
			if err == nil || errors.Is(err, ErrNotFound) {
				a.fails.Store(0)
				return addrs, err
			}
			a.fails.Add(1)
			if ctx.Err() != nil {
				return nil, err
			}
		}
	}
	return a.ask(ctx, a.system(), name)
}

// at は 1 つのサーバーにだけ聞くリゾルバーを返す。
func at(server string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, server)
	}}
}

// ask は 1 つのリゾルバーに聞く。A レコードがなく CNAME だけが返ったとき（向け先が別のゾーンにある）は、向け先をシステムのリゾルバーで引く。
func (a *Authoritative) ask(ctx context.Context, r *net.Resolver, name string) ([]netip.Addr, error) {
	fqdn := strings.TrimSuffix(name, ".") + "."
	ctx, cancel := context.WithTimeout(ctx, a.attempt())
	defer cancel()
	addrs, err := r.LookupNetIP(ctx, "ip4", fqdn)
	if err == nil && len(addrs) > 0 {
		return unmap(addrs), nil
	}
	if err != nil && !notFound(err) {
		return nil, fmt.Errorf("lookup %s: %w", name, err)
	}
	cname, cerr := r.LookupCNAME(ctx, fqdn)
	if cerr != nil || cname == "" || strings.EqualFold(cname, fqdn) {
		return nil, ErrNotFound
	}
	addrs, err = a.system().LookupNetIP(ctx, "ip4", cname)
	switch {
	case err == nil && len(addrs) > 0:
		return unmap(addrs), nil
	case err == nil || notFound(err):
		return nil, ErrNotFound
	}
	return nil, fmt.Errorf("lookup %s (the target of %s): %w", cname, name, err)
}

func notFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func unmap(addrs []netip.Addr) []netip.Addr {
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	return addrs
}
