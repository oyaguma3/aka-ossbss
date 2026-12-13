// Package e2e は、顧客の入口のログイン（設計概要 §5.4・§5.5）を、本物のブラウザー（Chrome）で通す試験。
//
// 動いている aka-ossbss（運用の入口は開発用の設定のシステム管理者、顧客の入口は http://localhost の origin）を相手にする。
// 相手の URL を環境変数で与えたときだけ動く（CI のジョブ「ブラウザーの通し」。手元の動かし方は README）。
//
//	E2E_OPS_URL=http://127.0.0.1:18446 E2E_LOGIN_URL=http://localhost:18447 go test -count=1 ./...
//
// aka-ossbss の本体とは別のモジュールにしてある（本体の依存を増やさない。LI2-9）。確認コード（TOTP）の計算も、本体の実装を使わずに
// ここで書いている（本体と別の実装で確かめる）。
package e2e

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

// totp は、時刻 t の確認コード（RFC 6238。SHA-1・6 桁・30 秒）を返す。
func totp(secret []byte, t time.Time) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(t.Unix()/30))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1_000_000)
}

// browser は、1 人の利用者のブラウザー（クッキーを分けた、別々のブラウザーのコンテキスト）。
type browser struct {
	t   *testing.T
	ctx context.Context
}

// newBrowser は、起動済みのブラウザー root の中に、クッキーを分けた新しいコンテキストを作る。
func newBrowser(t *testing.T, root context.Context) *browser {
	t.Helper()
	ctx, cancel := chromedp.NewContext(root, chromedp.WithNewBrowserContext())
	t.Cleanup(cancel)
	if err := chromedp.Do(ctx, chromedp.Navigate("about:blank")); err != nil {
		t.Fatalf("open a browser context: %v", err)
	}
	return &browser{t: t, ctx: ctx}
}

// stepTimeout は 1 つの操作の上限。
const stepTimeout = 30 * time.Second

// fail は、そのときの URL と画面の文を出して試験を止める。
func (b *browser) fail(what string, err error) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, 5*time.Second)
	defer cancel()
	url, _ := chromedp.Run(ctx, chromedp.Location())
	text, _ := chromedp.Run(ctx, chromedp.Evaluate[string](`document.body ? document.body.innerText : ""`))
	b.t.Fatalf("%s: %v\nURL: %s\n画面: %.600s", what, err, url, strings.Join(strings.Fields(text), " "))
}

// do は操作を順に行う。
func (b *browser) do(what string, actions ...chromedp.Action[chromedp.Void]) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, stepTimeout)
	defer cancel()
	if err := chromedp.Do(ctx, actions...); err != nil {
		b.fail(what, err)
	}
}

// eval は JavaScript の式の値（文字列）を返す。
func (b *browser) eval(what, expr string) string {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, stepTimeout)
	defer cancel()
	v, err := chromedp.Run(ctx, chromedp.Evaluate[string](expr))
	if err != nil {
		b.fail(what, err)
	}
	return v
}

// value は、CSS のセレクター sel の入力欄の値を返す（出るまで待つ）。
func (b *browser) value(sel string) string {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, stepTimeout)
	defer cancel()
	v, err := chromedp.Run(ctx, chromedp.Value(chromedp.CSS(sel)))
	if err != nil {
		b.fail("read "+sel, err)
	}
	return v
}

// text は画面の本文、location は今の URL。
func (b *browser) text() string {
	b.t.Helper()
	return b.eval("read the page", `document.body.innerText`)
}

func (b *browser) location() string {
	b.t.Helper()
	return b.eval("read the location", `location.href`)
}

// waitText は、画面の本文に want が出るまで待つ。フォームの送信で画面が移る途中は読めないことがあるので、読めるまで繰り返す。
func (b *browser) waitText(want string) {
	b.t.Helper()
	deadline := time.Now().Add(stepTimeout)
	var last error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(b.ctx, 5*time.Second)
		// 読み込みが済んだ画面だけを読む（途中の画面に入力しないため）。
		text, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.readyState === "complete" && document.body ? document.body.innerText : ""`))
		cancel()
		if err == nil && strings.Contains(text, want) {
			return
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	b.fail("wait for "+want, fmt.Errorf("the text did not appear (last error: %v)", last))
}

// waitEval は、JavaScript の式の値（文字列）が want になるまで待つ。
func (b *browser) waitEval(what, expr, want string) {
	b.t.Helper()
	deadline := time.Now().Add(stepTimeout)
	var got string
	var last error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(b.ctx, 5*time.Second)
		got, last = chromedp.Run(ctx, chromedp.Evaluate[string](expr))
		cancel()
		if last == nil && got == want {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	b.fail(what, fmt.Errorf("got %q, want %q (last error: %v)", got, want, last))
}

// 操作の短い書き方（どれも CSS のセレクター）。
func open(url string) chromedp.Action[chromedp.Void] { return chromedp.Navigate(url) }
func visible(sel string) chromedp.Action[chromedp.Void] {
	return chromedp.WaitVisible(chromedp.CSS(sel))
}
func click(sel string) chromedp.Action[chromedp.Void] { return chromedp.Click(chromedp.CSS(sel)) }

// typeIn は、入力欄 sel に v を入れる。キーを 1 つずつ送ると、画面の読み込みや autofocus と重なって文字が別の欄に入ったり
// 落ちたりすることがあるので、値を直接入れて、入力のイベントを起こす（入ったことも確かめる）。
func typeIn(sel, v string) chromedp.Action[chromedp.Void] {
	return func(ctx context.Context, t *chromedp.Target) (chromedp.Void, error) {
		if _, err := chromedp.WaitVisible(chromedp.CSS(sel))(ctx, t); err != nil {
			return chromedp.Void{}, err
		}
		ok, err := chromedp.Evaluate[bool](fmt.Sprintf(`(() => { const e = document.querySelector(%q); if (!e) return false;
			e.focus(); e.value = %q; e.dispatchEvent(new Event("input", {bubbles: true})); e.dispatchEvent(new Event("change", {bubbles: true}));
			return e.value === %q; })()`, sel, v, v))(ctx, t)
		if err == nil && !ok {
			err = fmt.Errorf("cannot fill %s", sel)
		}
		return chromedp.Void{}, err
	}
}

// submit は、フォーム sel を、その送信のボタンで送る（ボタンを押したのと同じ送信。画面の配置が動いている途中でも押し損ねないよう、
// 座標で押さずに requestSubmit を使う）。
func submit(sel string) chromedp.Action[chromedp.Void] {
	return func(ctx context.Context, t *chromedp.Target) (chromedp.Void, error) {
		if _, err := chromedp.WaitVisible(chromedp.CSS(sel+` button[type="submit"]`))(ctx, t); err != nil {
			return chromedp.Void{}, err
		}
		ok, err := chromedp.Evaluate[bool](fmt.Sprintf(`(() => { const f = document.querySelector(%q); if (!f) return false;
			f.requestSubmit(f.querySelector('button[type="submit"]')); return true; })()`, sel))(ctx, t)
		if err == nil && !ok {
			err = fmt.Errorf("form %s is not on the page", sel)
		}
		return chromedp.Void{}, err
	}
}

func decodeSecret(t *testing.T, text string) []byte {
	t.Helper()
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(text, " ", ""))
	if err != nil || len(b) != 20 {
		t.Fatalf("secret %q: %v", text, err)
	}
	return b
}

// targets は、試験の相手の URL（運用の入口と顧客の入口）。与えられていなければ試験を飛ばす。
func targets(t *testing.T) (ops, cust string) {
	t.Helper()
	ops, cust = os.Getenv("E2E_OPS_URL"), os.Getenv("E2E_LOGIN_URL")
	if ops == "" || cust == "" {
		t.Skip("E2E_OPS_URL and E2E_LOGIN_URL are not set")
	}
	return ops, cust
}

// startChrome は Chrome を起動し、その最初の文脈を返す（利用者ごとのブラウザーは newBrowser でこの中に作る）。
func startChrome(t *testing.T) context.Context {
	t.Helper()
	opts := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.Flag("lang", "ja"), chromedp.WindowSize(1100, 900))
	// CI のランナーでは、Chrome のサンドボックスを使えないことがある（開くのは手元の aka-ossbss だけなので、外しても差し支えない）。
	if os.Getenv("E2E_CHROME_NO_SANDBOX") != "" {
		opts = append(opts, chromedp.NoSandbox)
	}
	alloc, cancel := chromedp.NewExecAllocator(context.Background(), opts...)
	t.Cleanup(cancel)
	// 最初の実行でブラウザーを起動する（この文脈には時間の上限を付けない。付けるとブラウザーごと止まる）。
	root, cancelRoot := chromedp.NewContext(alloc)
	t.Cleanup(cancelRoot)
	if err := chromedp.Do(root, chromedp.Navigate("about:blank")); err != nil {
		t.Fatalf("start the browser: %v", err)
	}
	return root
}

// newTenantUser は、システム管理者（運用の入口）の画面で、テナントとそのテナントユーザーを作り、招待のリンクを受け取る。
func newTenantUser(t *testing.T, admin *browser, ops, cust string) (tenant, email, link string) {
	t.Helper()
	return newTenantAccount(t, admin, ops, cust, "tenant_user")
}

// newTenantAccount は newTenantUser の役割（tenant_user / tenant_admin）を選べる形。
func newTenantAccount(t *testing.T, admin *browser, ops, cust, role string) (tenant, email, link string) {
	t.Helper()
	suffix := make([]byte, 4)
	rand.Read(suffix)
	tag := hex.EncodeToString(suffix)
	tenant, email = "e2e-"+tag, "e2e-"+tag+"@example.com"
	admin.do("create a tenant", open(ops+"/tenants"),
		typeIn(`form[hx-post="/tenants"] input[name="name"]`, tenant), submit(`form[hx-post="/tenants"]`))
	admin.waitText(tenant)
	// 作成の欄は畳んであるので、見出しを押して開く。
	admin.do("open the accounts", open(ops+"/accounts"), visible(`#account-create > summary`))
	if got := admin.eval("open the form", `(() => { document.querySelector('#account-create > summary').click(); return "ok"; })()`); got != "ok" {
		t.Fatal(got)
	}
	admin.do("see the form", visible(`form[hx-post="/accounts"]`))
	if got := admin.eval("choose the role and the tenant", fmt.Sprintf(`(() => {
		const f = document.querySelector('form[hx-post="/accounts"]');
		f.querySelector('select[name="role"]').value = %q;
		const s = f.querySelector('select[name="tenant"]');
		const o = [...s.options].find(o => o.text === %q);
		if (!o) return "no tenant option";
		s.value = o.value;
		return "ok";
	})()`, role, tenant)); got != "ok" {
		t.Fatal(got)
	}
	admin.do("create an account", typeIn(`form[hx-post="/accounts"] input[name="email"]`, email), submit(`form[hx-post="/accounts"]`),
		visible(`#invite-link input`))
	link = admin.value(`#invite-link input`)
	if !strings.HasPrefix(link, cust+"/invite?t=") {
		t.Fatalf("invite link = %q", link)
	}
	return tenant, email, link
}

// openAccount は、システム管理者の画面で email のアカウントの詳細を開く。一覧は 50 件ずつなので、見つかるまで「次のページ」を
// たどる（ページ送りの確かめを兼ねる）。
func openAccount(t *testing.T, admin *browser, ops, email string) {
	t.Helper()
	path := "/accounts"
	for range 40 {
		admin.do("open the accounts again", open(ops+path), visible(`#accounts`))
		href := admin.eval("find the account", fmt.Sprintf(`(() => { const a = [...document.querySelectorAll('#accounts a')].find(a => a.innerText.trim() === %q); return a ? a.getAttribute("href") : ""; })()`, email))
		if strings.HasPrefix(href, "/accounts/") {
			admin.do("open the account", open(ops+href), visible(`#account`))
			return
		}
		path = admin.eval("find the next page", `(() => { const a = document.querySelector('#accounts a[rel="next"]'); return a ? a.getAttribute("href") : ""; })()`)
		if !strings.HasPrefix(path, "/accounts?") {
			break
		}
	}
	t.Fatalf("the account %s is not in the list", email)
}

// confirmDialog は、詳細の画面のボタン（確認のダイアログつき）を押して確かめる操作。
func confirmDialog(id, form string) []chromedp.Action[chromedp.Void] {
	return []chromedp.Action[chromedp.Void]{visible(`button[commandfor="` + id + `"]`), click(`button[commandfor="` + id + `"]`),
		visible(`#` + id + ` button[form="` + form + `"]`), click(`#` + id + ` button[form="` + form + `"]`)}
}

// redoInvite は、システム管理者の画面で email の招待をやり直し、新しいリンクを返す。
func redoInvite(t *testing.T, admin *browser, ops, cust, email string) string {
	t.Helper()
	openAccount(t, admin, ops, email)
	admin.do("redo the invite", append(confirmDialog("dialog-invite", "account-invite"), visible(`#invite-link input`))...)
	redo := admin.value(`#invite-link input`)
	if !strings.HasPrefix(redo, cust+"/invite?t=") {
		t.Fatalf("new invite link = %q", redo)
	}
	return redo
}

func TestLogin(t *testing.T) {
	ops, cust := targets(t)
	root := startChrome(t)
	const password, wrong = "kumo-tsuki-hoshi 42", "wrong password 123"

	// ---- システム管理者（運用の入口）: テナントとテナントユーザーを作り、招待のリンクを受け取る ----
	admin := newBrowser(t, root)
	tenant, email, link := newTenantUser(t, admin, ops, cust)
	// 画面を開き直すと、リンクはもう出ない。
	admin.do("reload the accounts", open(ops+"/accounts"), visible(`#accounts`))
	if strings.Contains(admin.eval("read the page source", `document.documentElement.outerHTML`), "/invite?t=") {
		t.Error("the invite link is shown again")
	}

	// ---- 招待された利用者（顧客の入口）: 招待 → パスワード → 確認コード → ログイン ----
	user := newBrowser(t, root)
	user.do("open the invite", open(link))
	user.waitText(email)
	user.do("start enrolling", submit(`form[action="/invite"]`), visible(`form[action="/enroll/password"]`))
	// 弱いパスワードは断る。
	user.do("a weak password", typeIn(`input[name="password"]`, "password1234"), typeIn(`input[name="confirm"]`, "password1234"),
		submit(`form[action="/enroll/password"]`))
	// 画面の説明の文（「よく使われているパスワードと、…」）と区別できる、誤りの文で待つ。
	user.waitText("よく使われているパスワードです")
	user.do("set the password", typeIn(`input[name="password"]`, password), typeIn(`input[name="confirm"]`, password),
		submit(`form[action="/enroll/password"]`), visible(`img[alt*="QR"]`))
	secret := decodeSecret(t, user.value(`#totp-secret`))
	// QR コードは、このサーバーが作った PNG（外から読み込まない）で、絵として読み込めている。
	if qr := user.eval("read the QR code", `(() => { const i = document.querySelector('img[alt*="QR"]'); return i.src.slice(0, 22) + " " + i.naturalWidth; })()`); !strings.HasPrefix(qr, "data:image/png;base64, ") ||
		strings.HasSuffix(qr, " 0") {
		t.Errorf("QR code = %q", qr)
	}
	user.do("a wrong code", typeIn(`input[name="code"]`, "000000"), submit(`form[action="/enroll/totp"]`))
	user.waitText("確認コードが正しくありません")
	// 間違えても、同じ秘密の値のままやり直せる。
	if again := decodeSecret(t, user.value(`#totp-secret`)); string(again) != string(secret) {
		t.Error("the secret changed after a wrong code")
	}
	enrolledAt := time.Now()
	user.do("confirm the code", typeIn(`input[name="code"]`, totp(secret, enrolledAt)), submit(`form[action="/enroll/totp"]`), visible(`form[action="/login"]`))
	user.waitText("登録が済みました")
	if got, loc := user.value(`input[name="email"]`), user.location(); got != email || !strings.Contains(loc, "/login?enrolled=1") {
		t.Errorf("after enrolling: email %q, location %s", got, loc)
	}
	// 登録の後は、改めてログインする。登録の確認に使った符号は使えない。
	user.do("the first step", typeIn(`input[name="password"]`, password), submit(`form[action="/login"]`), visible(`form[action="/login/totp"]`))
	user.do("the code used for enrolling", typeIn(`input[name="code"]`, totp(secret, enrolledAt)), submit(`form[action="/login/totp"]`))
	user.waitText("いずれかが正しくありません")
	// 次の時間の枠の符号（前後 1 つまで受ける）で入れる。
	user.do("the next code", typeIn(`input[name="code"]`, totp(secret, enrolledAt.Add(30*time.Second))), submit(`form[action="/login/totp"]`),
		visible(`form[action="/logout"]`))
	if header := user.eval("read the header", `document.querySelector("header").innerText`); !strings.Contains(header, email) ||
		!strings.Contains(header, "テナントユーザー") || !strings.Contains(header, tenant) {
		t.Errorf("header after login = %q", header)
	}
	// テナントの利用者の権限のまま（テナントの画面は開けない）。
	user.do("a page without permission", open(cust+"/tenants"))
	user.waitText("権限がありません")

	// ---- ログアウト ----
	user.do("log out", open(cust+"/"), submit(`form[action="/logout"]`), visible(`form[action="/login"]`))
	user.waitText("ログアウトしました")
	user.do("a page after logout", open(cust+"/subscribers"), visible(`form[action="/login"]`))
	if loc := user.location(); !strings.Contains(loc, "/login?next=%2Fsubscribers") {
		t.Errorf("location after logout = %s", loc)
	}

	// ---- 招待のやり直し: 前の招待と前のパスワードは使えなくなる ----
	redo := redoInvite(t, admin, ops, cust, email)
	if redo == link {
		t.Fatal("the invite link did not change")
	}
	user.do("the used invite", open(link))
	user.waitText("この招待は使えません")
	login := func(pw string) {
		t.Helper()
		user.do("log in", open(cust+"/login"), typeIn(`input[name="email"]`, email), typeIn(`input[name="password"]`, pw), submit(`form[action="/login"]`))
		user.waitText("いずれかが正しくありません")
	}
	login(password)

	// ---- 締め出し: 5 回間違えると、正しいパスワードでも同じ誤りになる ----
	user.do("enroll again", open(redo), submit(`form[action="/invite"]`), visible(`form[action="/enroll/password"]`),
		typeIn(`input[name="password"]`, password), typeIn(`input[name="confirm"]`, password), submit(`form[action="/enroll/password"]`), visible(`#totp-secret`))
	secret = decodeSecret(t, user.value(`#totp-secret`))
	user.do("confirm the code again", typeIn(`input[name="code"]`, totp(secret, time.Now())), submit(`form[action="/enroll/totp"]`), visible(`form[action="/login"]`))
	user.waitText("登録が済みました")
	// この 10 分の失敗（確認コードの誤り 1 回、やり直しの後の前のパスワード 1 回）と合わせて、3 回目で 5 回になる。
	for range 3 {
		login(wrong)
	}
	login(password)
	if strings.Contains(user.location(), "/login/totp") {
		t.Error("the correct password was accepted during the lock")
	}
}
