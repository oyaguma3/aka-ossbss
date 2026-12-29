package dnscheck

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeDNS は試験用の小さな DNS のサーバー（UDP）。名前ごとに答えを返す。
type fakeDNS struct {
	conn net.PacketConn
	// a は名前（小文字、末尾の点なし）から A レコードのアドレス、cname は名前から CNAME の向け先。
	// cname の向け先に a があれば、同じ応答に CNAME と A を入れる（同じゾーンの中の向け先を権威サーバーが返す形）。
	a     map[string][]string
	cname map[string]string
	// silent なら応答しない（時間切れ）。queries は受けた問い合わせの数。
	silent  atomic.Bool
	queries atomic.Int64
	mu      sync.Mutex
}

func (f *fakeDNS) setA(name string, addrs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.a[name] = addrs
}

func (f *fakeDNS) setCNAME(name, target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cname[name] = target
}

func newFakeDNS(t *testing.T) *fakeDNS {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDNS{conn: conn, a: map[string][]string{}, cname: map[string]string{}}
	t.Cleanup(func() { _ = conn.Close() })
	go f.serve()
	return f
}

func (f *fakeDNS) addr() string { return f.conn.LocalAddr().String() }

func (f *fakeDNS) serve() {
	buf := make([]byte, 1500)
	for {
		n, from, err := f.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		f.queries.Add(1)
		if f.silent.Load() || n < 12 {
			continue
		}
		q := buf[:n]
		// 問い合わせの名前と種類を読む。
		var labels []string
		i := 12
		for i < n && q[i] != 0 {
			l := int(q[i])
			labels = append(labels, string(q[i+1:i+1+l]))
			i += 1 + l
		}
		qend := i + 5
		if qend > n {
			continue
		}
		name := strings.ToLower(strings.Join(labels, "."))
		qtype := binary.BigEndian.Uint16(q[i+1:])

		f.mu.Lock()
		var answers []byte
		count := 0
		owner := name
		if target, ok := f.cname[name]; ok {
			answers = append(answers, record(owner, 5, encodeName(target))...)
			count++
			owner = target
		}
		if qtype == 1 {
			for _, a := range f.a[owner] {
				ip := netip.MustParseAddr(a).As4()
				answers = append(answers, record(owner, 1, ip[:])...)
				count++
			}
		}
		rcode := byte(0)
		if _, known := f.a[name]; !known && count == 0 {
			rcode = 3 // 名前なし
		}
		f.mu.Unlock()
		resp := make([]byte, 0, 512)
		resp = append(resp, q[0], q[1], 0x84, rcode) // 応答、権威あり
		resp = append(resp, 0, 1, 0, byte(count), 0, 0, 0, 0)
		resp = append(resp, q[12:qend]...)
		resp = append(resp, answers...)
		_, _ = f.conn.WriteTo(resp, from)
	}
}

func encodeName(name string) []byte {
	var out []byte
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	return append(out, 0)
}

// record は資源レコード 1 つ（クラス IN、TTL 60 秒）。
func record(owner string, typ uint16, rdata []byte) []byte {
	out := encodeName(owner)
	out = binary.BigEndian.AppendUint16(out, typ)
	out = binary.BigEndian.AppendUint16(out, 1)
	out = binary.BigEndian.AppendUint32(out, 60)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	return append(out, rdata...)
}

func addrsOf(addrs []netip.Addr) string {
	var out []string
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return strings.Join(out, ",")
}

// TestAuthoritativeLookup は、決めたサーバーに直接聞いて、A・CNAME と A・名前なしを見分けることを、本物の DNS の形の応答で確かめる。
func TestAuthoritativeLookup(t *testing.T) {
	srv := newFakeDNS(t)
	srv.setA("edge-01.radsec.example.net", "203.0.113.1")
	srv.setCNAME("primary.acme.radsec.example.net", "edge-01.radsec.example.net")
	srv.setCNAME("dangling.acme.radsec.example.net", "edge-09.radsec.example.net")
	r := &Authoritative{Servers: []string{srv.addr()}, Attempt: 2 * time.Second, System: at(srv.addr())}
	ctx := context.Background()
	r.Prepare(ctx, "radsec.example.net")

	if got, err := r.LookupIP(ctx, "edge-01.radsec.example.net"); err != nil || addrsOf(got) != "203.0.113.1" {
		t.Errorf("A = %v, %v", got, err)
	}
	if got, err := r.LookupIP(ctx, "primary.acme.radsec.example.net"); err != nil || addrsOf(got) != "203.0.113.1" {
		t.Errorf("CNAME = %v, %v", got, err)
	}
	if _, err := r.LookupIP(ctx, "secondary.acme.radsec.example.net"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no name: %v", err)
	}
	// 向け先のない CNAME は、名前が引けないのと同じ（AP はつながらない）。
	if _, err := r.LookupIP(ctx, "dangling.acme.radsec.example.net"); !errors.Is(err, ErrNotFound) {
		t.Errorf("dangling CNAME: %v", err)
	}
}

// TestAuthoritativeFallback は、決めたサーバーが応えないときにシステムのリゾルバーに聞くことと、
// 続けて失敗したら、その周回の残りは最初からシステムのリゾルバーに聞くことを確かめる。
func TestAuthoritativeFallback(t *testing.T) {
	dead := newFakeDNS(t)
	dead.silent.Store(true)
	sys := newFakeDNS(t)
	sys.setA("edge-01.radsec.example.net", "203.0.113.1")
	r := &Authoritative{Servers: []string{dead.addr()}, Attempt: 150 * time.Millisecond, System: at(sys.addr())}
	ctx := context.Background()
	r.Prepare(ctx, "radsec.example.net")
	for range failLimit {
		if got, err := r.LookupIP(ctx, "edge-01.radsec.example.net"); err != nil || addrsOf(got) != "203.0.113.1" {
			t.Fatalf("fallback = %v, %v", got, err)
		}
	}
	before := dead.queries.Load()
	if before == 0 {
		t.Fatal("the fixed server was never asked")
	}
	if got, err := r.LookupIP(ctx, "edge-01.radsec.example.net"); err != nil || addrsOf(got) != "203.0.113.1" {
		t.Errorf("after the limit = %v, %v", got, err)
	}
	if after := dead.queries.Load(); after != before {
		t.Errorf("the dead server was asked again after %d failures (%d → %d)", failLimit, before, after)
	}
	// 次の周回では、もう一度決めたサーバーから聞く。
	r.Prepare(ctx, "radsec.example.net")
	if _, err := r.LookupIP(ctx, "edge-01.radsec.example.net"); err != nil || dead.queries.Load() == before {
		t.Errorf("the next round did not ask the fixed server again: %v", err)
	}
	// どちらも応えなければ、名前なしではなく誤り（確かめられない）。
	sys.silent.Store(true)
	if _, err := r.LookupIP(ctx, "edge-01.radsec.example.net"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("both silent: %v", err)
	}
}
