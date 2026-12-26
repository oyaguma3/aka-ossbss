package web

import (
	"testing"

	"github.com/oyaguma3/aka-ossbss/internal/audit"
	"github.com/oyaguma3/aka-ossbss/internal/auth"
)

// siteHandler は、画面の題を設定した画面を作る。
func siteHandler(t *testing.T, d *fakeDB, email, site string) *Handler {
	t.Helper()
	h, err := New(Options{Radsec: newFakeRadsec(), Log: discard, Version: "test", SiteName: site, DB: d, Identifier: auth.Dev(email),
		Provisioner: newFakePV(), AuditFiles: audit.NewFiles(t.TempDir(), 14)})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// TestSiteName は、画面の題（OSSBSS_SITE_NAME）がブラウザーのタブとヘッダーに出て、フッターの製品名と版は変わらないことを確かめる
// （v1.5.0 の V5-2）。誤りの画面も同じレイアウトなので同じ題になる。
func TestSiteName(t *testing.T) {
	h := siteHandler(t, newFakeDB(), "a@example.com", `検証 <ポータル> & "入口"`).Routes()
	const escaped = `検証 &lt;ポータル&gt; &amp; &#34;入口&#34;`
	body := get(h, "/").Body.String()
	mustContain(t, body, "<title>ダッシュボード | "+escaped+"</title>", `<a href="/" class="text-lg font-bold">`+escaped+`</a>`,
		"<p>aka-ossbss test</p>")
	mustNotContain(t, body, "| aka-ossbss</title>", "<ポータル>")
	w := get(h, "/no-such-page")
	if w.Code != 404 {
		t.Fatalf("not found = %d", w.Code)
	}
	mustContain(t, w.Body.String(), " | "+escaped+"</title>")
	// 設定しなければ、今までどおり aka-ossbss。
	mustContain(t, get(newDevHandler(t, newFakeDB(), "a@example.com"), "/").Body.String(), "<title>ダッシュボード | aka-ossbss</title>",
		`<a href="/" class="text-lg font-bold">aka-ossbss</a>`)
}
