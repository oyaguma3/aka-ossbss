package e2e

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
)

// パスキー（設計概要 §5.3・§5.5。手順 ③）のブラウザーの通し。Chrome の仮想の認証器（CDP の WebAuthn）を使う（LI3-6）。

// authenticator は、ブラウザー b の画面に仮想の認証器を付け、その ID を返す。
func (b *browser) authenticator(opts webauthn.VirtualAuthenticatorOptions) webauthn.AuthenticatorID {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, stepTimeout)
	defer cancel()
	if _, err := chromedp.Call(ctx, webauthn.Enable, webauthn.EnableParams{}); err != nil {
		b.fail("enable the virtual authenticators", err)
	}
	res, err := chromedp.Call(ctx, webauthn.AddVirtualAuthenticator, webauthn.AddVirtualAuthenticatorParams{Options: &opts})
	if err != nil {
		b.fail("add a virtual authenticator", err)
	}
	return res.AuthenticatorID
}

func (b *browser) removeAuthenticator(id webauthn.AuthenticatorID) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, stepTimeout)
	defer cancel()
	if _, err := chromedp.Call(ctx, webauthn.RemoveVirtualAuthenticator, webauthn.RemoveVirtualAuthenticatorParams{AuthenticatorID: id}); err != nil {
		b.fail("remove the virtual authenticator", err)
	}
}

// credentials は、認証器 id が持つパスキーの数を返す。
func (b *browser) credentials(id webauthn.AuthenticatorID) int {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, stepTimeout)
	defer cancel()
	res, err := chromedp.Call(ctx, webauthn.GetCredentials, webauthn.GetCredentialsParams{AuthenticatorID: id})
	if err != nil {
		b.fail("read the credentials", err)
	}
	return len(res.Credentials)
}

// badUV は、認証器 id の応答の本人確認の旗を落とす（細工したクライアントの代わり）か、元に戻す。
func (b *browser) badUV(id webauthn.AuthenticatorID, on bool) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, stepTimeout)
	defer cancel()
	if _, err := chromedp.Call(ctx, webauthn.SetResponseOverrideBits, webauthn.SetResponseOverrideBitsParams{AuthenticatorID: id, IsBadUV: &on}); err != nil {
		b.fail("override the user verification bit", err)
	}
}

// platform は、本人確認つきで利用者名なしのログインに使える、端末の中の認証器（Windows Hello や Touch ID の代わり）。
var platform = webauthn.VirtualAuthenticatorOptions{Protocol: webauthn.AuthenticatorProtocolCtap2, Ctap2version: webauthn.Ctap2versionCtap21,
	Transport: webauthn.AuthenticatorTransportInternal, HasResidentKey: true, HasUserVerification: true, IsUserVerified: true,
	AutomaticPresenceSimulation: true}

// recordFinish は、passkey.js がログインの finish に送る本文を、画面を移っても残る sessionStorage に写しておく（同じ応答の 2 回目を試すため）。
const recordFinish = `(() => {
	const orig = window.fetch;
	window.fetch = (url, opts) => {
		if (String(url).endsWith("/login/passkey/finish") && opts && opts.body) sessionStorage.setItem("finish", opts.body);
		return orig(url, opts);
	};
	return "ok";
})()`

// await は、Promise を返す JavaScript の式の値（文字列）を、解決を待って返す。
func (b *browser) await(what, expr string) string {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, stepTimeout)
	defer cancel()
	v, err := chromedp.Run(ctx, chromedp.Evaluate[string](expr, chromedp.EvalAwaitPromise))
	if err != nil {
		b.fail(what, err)
	}
	return v
}

// postStatus は、画面の中から JSON を POST して、応答の状態の番号を返す。
func postStatus(path, bodyExpr string) string {
	return fmt.Sprintf(`fetch(%q, {method: "POST", credentials: "same-origin", headers: {"Content-Type": "application/json"}, body: %s})
		.then(r => String(r.status))`, path, bodyExpr)
}

func TestPasskey(t *testing.T) {
	ops, cust := targets(t)
	root := startChrome(t)

	admin := newBrowser(t, root)
	_, email, link := newTenantUser(t, admin, ops, cust)
	user := newBrowser(t, root)

	// ---- 本人確認のない認証器では登録できない（ブラウザーが断る）----
	weak := platform
	weak.HasUserVerification, weak.IsUserVerified = false, false
	weakID := user.authenticator(weak)
	user.do("open the invite", open(link))
	user.waitText(email)
	user.do("start enrolling", submit(`form[action="/invite"]`), visible(`form[data-passkey-enroll]`), visible(`form[action="/enroll/password"]`))
	user.do("a passkey without user verification", submit(`form[data-passkey-enroll]`))
	user.waitText("パスキーを作れませんでした")
	if n := user.credentials(weakID); n != 0 {
		t.Errorf("the weak authenticator holds %d credentials", n)
	}
	user.removeAuthenticator(weakID)

	// ---- 本人確認の旗を落とした応答は、サーバーが断る ----
	authID := user.authenticator(platform)
	user.badUV(authID, true)
	user.do("a response without the user verification bit", submit(`form[data-passkey-enroll]`))
	user.waitText("パスキーを登録できませんでした")
	user.badUV(authID, false)

	// ---- パスキーを登録し、改めてログインする ----
	user.do("name the passkey", typeIn(`form[data-passkey-enroll] input[name="name"]`, "e2e の鍵"), submit(`form[data-passkey-enroll]`),
		visible(`button[data-passkey-login]`))
	user.waitText("「パスキーでログイン」からログインしてください")
	if loc := user.location(); !strings.Contains(loc, "/login?enrolled=passkey") {
		t.Errorf("after enrolling: %s", loc)
	}
	if n := user.credentials(authID); n != 1 {
		t.Errorf("the authenticator holds %d credentials", n)
	}
	// 招待のセッションは終わっている（登録の画面はもう開けない）。
	user.do("the enroll page after enrolling", open(cust+"/enroll"), visible(`form[action="/login"]`))

	// この回の応答の本人確認の旗がなければ、ログインできない。
	user.badUV(authID, true)
	user.do("log in without the user verification bit", visible(`button[data-passkey-login]`), click(`button[data-passkey-login]`))
	user.waitText("パスキーでログインできませんでした。")
	user.badUV(authID, false)

	if got := user.eval("record the finish request", recordFinish); got != "ok" {
		t.Fatal(got)
	}
	user.do("log in with the passkey", click(`button[data-passkey-login]`), visible(`form[action="/logout"]`))
	if header := user.eval("read the header", `document.querySelector("header").innerText`); !strings.Contains(header, email) || !strings.Contains(header, "テナントユーザー") {
		t.Errorf("header after login = %q", header)
	}

	// ---- 同じ応答の 2 回目は通らない（儀式は 1 回限り、新しい儀式でも challenge が違う）----
	user.do("log out", submit(`form[action="/logout"]`), visible(`form[action="/login"]`))
	if st := user.await("replay without a ceremony", postStatus("/login/passkey/finish", `sessionStorage.getItem("finish")`)); st != "401" {
		t.Errorf("replay without a ceremony: %s", st)
	}
	if st := user.await("replay with a new ceremony", `fetch("/login/passkey/begin", {method: "POST", credentials: "same-origin", headers: {"Content-Type": "application/json"}, body: "{}"})
		.then(() => `+postStatus("/login/passkey/finish", `sessionStorage.getItem("finish")`)+`)`); st != "401" {
		t.Errorf("replay with a new ceremony: %s", st)
	}

	// ---- 無効のアカウント: パスキーが正しければ、無効の案内を出す ----
	openAccount(t, admin, ops, email)
	admin.do("disable the account", confirmDialog("dialog-disable", "account-disable")...)
	admin.waitText("有効にする")
	user.do("log in to a disabled account", open(cust+"/login"), visible(`button[data-passkey-login]`), click(`button[data-passkey-login]`))
	user.waitText("このアカウントは無効になっています")
	admin.do("enable the account", submit(`form[hx-post$="/enable"]`))
	admin.waitText("無効にする")

	// ---- 招待のやり直し: 前のパスキーは使えなくなり、同じ認証器に登録し直すと上書きされて 1 つのまま ----
	redo := redoInvite(t, admin, ops, cust, email)
	user.do("log in with the old passkey", open(cust+"/login"), visible(`button[data-passkey-login]`), click(`button[data-passkey-login]`))
	user.waitText("パスキーでログインできませんでした。")
	user.do("enroll again", open(redo), submit(`form[action="/invite"]`), visible(`form[data-passkey-enroll]`), submit(`form[data-passkey-enroll]`),
		visible(`button[data-passkey-login]`))
	user.waitText("登録が済みました")
	if n := user.credentials(authID); n != 1 {
		t.Errorf("the authenticator holds %d credentials after the redo", n)
	}
	user.do("log in with the new passkey", click(`button[data-passkey-login]`), visible(`form[action="/logout"]`))

	// ---- パスキーのない端末: ブラウザーの誤りを日本語の文に引き直す ----
	other := newBrowser(t, root)
	other.authenticator(platform)
	other.do("a device without the passkey", open(cust+"/login"), visible(`button[data-passkey-login]`), click(`button[data-passkey-login]`))
	other.waitText("パスキーを使えませんでした")
}
