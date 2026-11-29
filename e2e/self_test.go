package e2e

import (
	"strings"
	"testing"
	"time"
)

// 自分の画面と再確認、管理者の画面のログインの操作（設計概要 §5.6・§5.7。手順 ④。確認事項 LI4-11）のブラウザーの通し。

// codes は、ある利用者の確認コードを、使った時間の枠を覚えて出す（同じ枠は二度通らないので、必要なら次の枠まで待つ）。
type codes struct {
	secret []byte
	last   int64
}

// next は、まだ使っていない時間の枠の確認コードを返す（前後 1 つまで受けるので、今の枠が最後に使った枠に届くまで待つ）。
func (c *codes) next() string {
	for time.Now().Unix()/30 < c.last {
		time.Sleep(500 * time.Millisecond)
	}
	step := max(c.last+1, time.Now().Unix()/30-1)
	c.last = step
	return totp(c.secret, time.Unix(step*30, 0))
}

// enrollPassword は、招待のリンクからパスワード＋確認コードを登録する（ログインの画面に戻るまで）。
func enrollPassword(t *testing.T, user *browser, link, password string) *codes {
	t.Helper()
	user.do("open the invite", open(link), submit(`form[action="/invite"]`), visible(`form[action="/enroll/password"]`),
		typeIn(`input[name="password"]`, password), typeIn(`input[name="confirm"]`, password), submit(`form[action="/enroll/password"]`), visible(`#totp-secret`))
	c := &codes{secret: decodeSecret(t, user.value(`#totp-secret`))}
	user.do("confirm the code", typeIn(`input[name="code"]`, c.next()), submit(`form[action="/enroll/totp"]`), visible(`form[action="/login"]`))
	user.waitText("登録が済みました")
	return c
}

// passwordLogin は、パスワード＋確認コードでログインする。
func passwordLogin(user *browser, cust, email, password string, c *codes) {
	user.t.Helper()
	user.do("log in", open(cust+"/login"), typeIn(`input[name="email"]`, email), typeIn(`input[name="password"]`, password),
		submit(`form[action="/login"]`), visible(`form[action="/login/totp"]`), typeIn(`input[name="code"]`, c.next()),
		submit(`form[action="/login/totp"]`), visible(`form[action="/logout"]`))
}

func TestSelf(t *testing.T) {
	ops, cust := targets(t)
	root := startChrome(t)
	const password, changed = "kumo-tsuki-hoshi 42", "umi-yama-kawa 2026"

	admin := newBrowser(t, root)
	_, email, link := newTenantUser(t, admin, ops, cust)
	user := newBrowser(t, root)
	c := enrollPassword(t, user, link, password)
	passwordLogin(user, cust, email, password, c)

	// ---- ヘッダーのメールアドレスから自分の画面へ ----
	user.do("open my page from the header", click(`header a[href="/me"]`), visible(`form[data-passkey-enroll="/me/passkey"]`))
	user.waitText("自分のログインの設定")
	// パスワード＋確認コードしかないので、削除のボタンはない。サーバーも断る（最後の方式）。
	if n := user.eval("count the remove buttons", `String(document.querySelectorAll('form[action="/me/password/remove"]').length)`); n != "0" {
		t.Errorf("remove buttons for the last method: %s", n)
	}
	if st := user.await("remove the last method", postStatus("/me/password/remove", `""`)); st != "409" {
		t.Errorf("remove the last method: %s", st)
	}

	// ---- パスキーの追加（ログインの直後なので再確認は要らない）と、同じ認証器での二重の登録 ----
	authID := user.authenticator(platform)
	user.do("add a passkey", typeIn(`form[data-passkey-enroll] input[name="name"]`, "e2e の鍵"), submit(`form[data-passkey-enroll]`),
		visible(`form[action$="/rename"]`))
	user.waitText("パスキーを登録しました")
	if n := user.credentials(authID); n != 1 {
		t.Errorf("the authenticator holds %d credentials", n)
	}
	user.do("add the same authenticator again", submit(`form[data-passkey-enroll]`))
	user.waitText("この端末（認証器）には、このアカウントのパスキーがもう登録されています。")
	if n := user.credentials(authID); n != 1 {
		t.Errorf("the authenticator holds %d credentials after the second try", n)
	}
	// 名前の変更。
	user.do("rename the passkey", typeIn(`form[action$="/rename"] input[name="name"]`, "仕事の PC"), submit(`form[action$="/rename"]`))
	user.waitText("パスキーの名前を変えました")
	if v := user.value(`form[action$="/rename"] input[name="name"]`); v != "仕事の PC" {
		t.Errorf("name = %q", v)
	}

	// ---- 再確認の画面: パスキーでも、パスワード＋確認コードでも確かめられ、元の画面に戻る ----
	user.do("reauthenticate with the passkey", open(cust+"/me/reauth?next=%2Fme%2Fpassword"), visible(`button[data-passkey-login]`),
		visible(`form[action="/me/reauth"]`), click(`button[data-passkey-login]`), visible(`form[action="/me/password"]`))
	user.do("reauthenticate with the password", open(cust+"/me/reauth?next=%2Fme%2Ftotp"), typeIn(`form[action="/me/reauth"] input[name="password"]`, password),
		typeIn(`form[action="/me/reauth"] input[name="code"]`, c.next()), submit(`form[action="/me/reauth"]`), visible(`#totp-secret`))
	user.waitText("確認コードの付け直し")

	// ---- 確認コードの付け直し ----
	fresh := &codes{secret: decodeSecret(t, user.value(`#totp-secret`))}
	user.do("a wrong code", typeIn(`input[name="code"]`, "000000"), submit(`form[action="/me/totp"]`))
	user.waitText("確認コードが正しくありません")
	user.do("replace the code", typeIn(`input[name="code"]`, fresh.next()), submit(`form[action="/me/totp"]`), visible(`form[data-passkey-enroll]`))
	user.waitText("確認コードを付け直しました")
	c = fresh

	// ---- ほかの端末のセッションと、その打ち切り ----
	phone := newBrowser(t, root)
	passwordLogin(phone, cust, email, password, c)
	user.do("reload my page", open(cust+"/me"), visible(`form[action^="/me/sessions/"][action$="/revoke"]`))
	if n := user.eval("count the sessions", `String(document.querySelectorAll('form[action^="/me/sessions/"][action$="/revoke"]').length)`); n != "1" {
		t.Errorf("revoke buttons = %s", n)
	}
	user.do("end the other session", submit(`form[action^="/me/sessions/"][action$="/revoke"]`))
	user.waitText("セッションを終えました")
	phone.do("the ended session", open(cust+"/me"), visible(`form[action="/login"]`))

	// ---- パスワードの変更（ほかのセッションは終わる）----
	passwordLogin(phone, cust, email, password, c)
	// 今のパスワードを間違えると変えられない（いつも求める）。
	user.do("a wrong current password", open(cust+"/me/password"), typeIn(`input[name="current"]`, "wrong password 123"),
		typeIn(`input[name="password"]`, changed), typeIn(`input[name="confirm"]`, changed), submit(`form[action="/me/password"]`))
	user.waitText("今のパスワードが正しくありません")
	user.do("change the password", open(cust+"/me/password"), typeIn(`input[name="current"]`, password),
		typeIn(`input[name="password"]`, changed), typeIn(`input[name="confirm"]`, changed), submit(`form[action="/me/password"]`))
	user.waitText("パスワードを変えました")
	phone.do("the session after the change", open(cust+"/me"), visible(`form[action="/login"]`))
	passwordLogin(phone, cust, email, changed, c)

	// ---- パスキーの削除（確認のダイアログ。認証器の側にも知らせる）----
	id := strings.TrimSuffix(strings.TrimPrefix(user.eval("find the passkey", `document.querySelector('form[action$="/rename"]').getAttribute("action")`), "/me/passkeys/"), "/rename")
	user.do("remove the passkey", open(cust+"/me"), visible(`button[commandfor="dialog-passkey-`+id+`"]`))
	user.do("confirm the removal", confirmDialog("dialog-passkey-"+id, "me-passkey-remove-"+id)...)
	user.waitText("パスキーを削除しました")
	if sig := user.eval("read the signal", `(document.querySelector("[data-passkey-signal]") || {dataset: {}}).dataset.passkeySignal || ""`); !strings.Contains(sig, `"credentialId"`) {
		t.Errorf("signal = %q", sig)
	}
	// 対応するブラウザーでは、認証器の側からも消える（Signal API。知らせは非同期なので少し待つ）。
	for i := 0; user.credentials(authID) != 0; i++ {
		if i == 50 {
			t.Errorf("the authenticator still holds the removed passkey")
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	phone.do("the session after removing a passkey", open(cust+"/me"), visible(`form[action="/login"]`))

	// ---- 管理者: 締め出しの解除と、セッションの打ち切り ----
	for range 5 {
		phone.do("a wrong password", open(cust+"/login"), typeIn(`input[name="email"]`, email), typeIn(`input[name="password"]`, "wrong password 123"),
			submit(`form[action="/login"]`))
		phone.waitText("いずれかが正しくありません")
	}
	openAccount(t, admin, ops, email)
	admin.waitText("締め出し中")
	admin.do("unlock", submit(`form[hx-post$="/unlock"]`))
	admin.waitText("締め出しを解除しました")
	passwordLogin(phone, cust, email, changed, c)
	openAccount(t, admin, ops, email)
	admin.do("end the sessions", confirmDialog("dialog-sessions", "account-sessions")...)
	admin.waitText("ログイン中のセッションを全部終えました")
	for _, b := range []*browser{user, phone} {
		b.do("a page after the sessions ended", open(cust+"/me"), visible(`form[action="/login"]`))
	}
	if body := admin.text(); !strings.Contains(body, "登録済み") {
		t.Errorf("account page: %s", body)
	}
}
