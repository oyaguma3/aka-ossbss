package server

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"
)

// 起動して応答し、ctx の終了で止まる。
func TestServe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, ln, Options{Log: slog.New(slog.DiscardHandler), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "hello")
		})})
	}()
	resp, err := http.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "hello" {
		t.Errorf("body = %q", b)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop")
	}
}

// freeAddr は、空いているループバックのアドレスを返す。
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// 2 つの待ち受け（運用の入口と顧客の入口）が別々のハンドラーで応答し、ctx の終了で両方止まる。
func TestRunAll(t *testing.T) {
	say := func(s string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, s) })
	}
	a, b := freeAddr(t), freeAddr(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- RunAll(ctx, Options{Addr: a, Log: slog.New(slog.DiscardHandler), Handler: say("ops")},
			Options{Addr: b, Log: slog.New(slog.DiscardHandler), Handler: say("customer")})
	}()
	for addr, want := range map[string]string{a: "ops", b: "customer"} {
		var body string
		for range 50 {
			resp, err := http.Get("http://" + addr + "/")
			if err != nil {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			bs, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body = string(bs)
			break
		}
		if body != want {
			t.Errorf("%s: body = %q, want %q", addr, body, want)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("RunAll = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop")
	}
}

// 片方が待ち受けられなければ、もう片方も止めて誤りを返す。
func TestRunAllListenError(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	done := make(chan error, 1)
	go func() {
		done <- RunAll(t.Context(), Options{Addr: freeAddr(t), Log: slog.New(slog.DiscardHandler), Handler: h},
			Options{Addr: busy.Addr().String(), Log: slog.New(slog.DiscardHandler), Handler: h})
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("RunAll should fail when an address is in use")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop")
	}
}
