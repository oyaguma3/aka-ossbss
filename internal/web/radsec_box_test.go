package web

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// TestRadsecBoxGuide は、用途 box のグループの接続の案内が、Box（OpenWrt の radsecproxy）のクイック設定の欄の並びになり、
// 名前だけを出す（IP アドレスを出さない）ことを確かめる（V5-7）。ほかの用途のグループは今までどおり。
func TestRadsecBoxGuide(t *testing.T) {
	e := newRadsecEnv(t)
	e.enable(10, "acme")
	e.addEdge("edge-01", 5)
	e.addEdge("edge-02", 5)
	if _, err := e.rs.AddPlacement(context.Background(), 10, "edge-01", "primary", "op"); err != nil {
		t.Fatal(err)
	}
	h := e.as("b@example.com")
	add := func(name, purpose string) string {
		t.Helper()
		w := post(h, "/tenants/10/aps", url.Values{"name": {name}, "kind": {"group"}, "purpose": {purpose}, "csr": {testCSRPEM}})
		if w.Code != 200 || !strings.Contains(w.Header().Get("HX-Redirect"), "/tenants/10/aps/") {
			t.Fatalf("create %s = %d %s", name, w.Code, w.Body)
		}
		return "/tenants/10/aps/" + strconv.FormatInt(e.rs.aps[len(e.rs.aps)-1].ID, 10)
	}
	box, unifi := add("box-1", "box"), add("site-1", "unifi")

	// primary だけ: 2 台目のサーバーはオフ。
	body := get(h, box).Body.String()
	mustContain(t, body, `id="box-guide"`, "クイック設定", "3. 上流サーバー（RadSec）", "primary.acme.radsec.example.net", ">20000<", "Status-Server",
		"オフ（secondary の配置がありません）", "空欄のまま", "4. TLS", "/tenants/10/radsec/server-ca.pem", "鍵と CSR を作成",
		"ホストは名前で入れます", "Box は 1 台ごとにグループを 1 つ登録します。", "証明書の更新")
	mustNotContain(t, body, "203.0.113.", "クイック設定に入れられる上流は 2 台まで", "AP に次を設定します。", "2 台目のサーバーのホスト", "2 台目のサーバーのポート")
	mustContain(t, body, `<th rowspan="5">3. 上流サーバー（RadSec）</th>`)

	// secondary と tertiary を足す: 2 台目の名前を出し、3 台目は入れられないと言う。
	for slot, edge := range map[string]string{"secondary": "edge-02", "tertiary": "edge-03"} {
		if edge == "edge-03" {
			e.addEdge(edge, 5)
		}
		if _, err := e.rs.AddPlacement(context.Background(), 10, edge, slot, "op"); err != nil {
			t.Fatal(err)
		}
	}
	body = get(h, box).Body.String()
	mustContain(t, body, "primary.acme.radsec.example.net", `<td>2 台目のサーバー</td><td>オン</td>`, `<td>2 台目のサーバーのホスト</td><td><span class="copy-value"><span class="copy-text">secondary.acme.radsec.example.net</span>`,
		`<td>2 台目のサーバーのポート</td><td><span class="copy-value"><span class="copy-text">20000</span>`, `<th rowspan="7">3. 上流サーバー（RadSec）</th>`,
		"クイック設定に入れられる上流は 2 台までです。")
	// 写す値（ホスト 2 つとポート）には「コピー」のボタンが付く（UX-1）。ボタンは copy.js が出すまで隠れている。
	mustContain(t, body, `data-copy="primary.acme.radsec.example.net" hidden>コピー</button>`, `data-copy="secondary.acme.radsec.example.net" hidden>`,
		`<span class="copy-text">20000</span><button type="button" class="btn btn-xs btn-outline copy-btn" data-copy="20000" hidden>`, "初期値（2083）が設定されている場合、ポート番号を表示のものに変更してください。",
		`src="`+assetURL("copy.js")+`"`)
	if n := strings.Count(body, `data-copy="20000"`); n != 2 {
		t.Errorf("port copy buttons = %d, want 2 (1 台目と 2 台目)", n)
	}
	mustNotContain(t, body, "203.0.113.", "tertiary.acme.radsec.example.net", "secondary の配置がありません")

	// ほかの用途のグループは、今までどおり（名前と IP アドレスの表）。
	body = get(h, unifi).Body.String()
	mustContain(t, body, "AP に次を設定します。", "primary.acme.radsec.example.net", "203.0.113.1", "203.0.113.2",
		`data-copy="primary.acme.radsec.example.net"`, `data-copy="203.0.113.1"`, `data-copy="20000"`, `data-copy="radsec"`)
	mustNotContain(t, body, `id="box-guide"`)

	// A（テナントユーザー）には案内を出さない（今までどおり）。
	mustNotContain(t, get(e.as("a@example.com"), box).Body.String(), `id="box-guide"`, "接続の案内")

	// 登録の画面の案内。
	mustContain(t, get(h, "/tenants/10/aps").Body.String(), "Box の画面の「証明書 → 鍵と CSR を作成」で作った CSR を貼ります")
}
