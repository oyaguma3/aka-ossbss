package e2e

import (
	"strings"
	"testing"
)

// TestTenantBulk は、テナント全員の一括変更の画面（v1.2.0 の TB1〜TB17）を、テナントの管理者が顧客の入口から通す。
// この通しには下流（aka-provisioner）がないので加入者を登録できず、投入は「加入者がいません」で断られるところまでを確かめる
// （ジョブの実行は単体の試験と、手元の本物の下流での確かめ）。
func TestTenantBulk(t *testing.T) {
	ops, cust := targets(t)
	root := startChrome(t)
	const password = "kumo-tsuki-hoshi 42"

	admin := newBrowser(t, root)
	_, email, link := newTenantAccount(t, admin, ops, cust, "tenant_admin")
	user := newBrowser(t, root)
	c := enrollPassword(t, user, link, password)
	passwordLogin(user, cust, email, password, c)

	// ---- 加入者の一覧の入口から開く。解約のタブはない（システム管理者だけ） ----
	user.do("open the subscribers", open(cust+"/subscribers"), visible(`a[href$="/bulk"]`))
	href := user.eval("read the entrance", `document.querySelector('a[href$="/bulk"]').getAttribute("href")`)
	if !strings.HasPrefix(href, "/tenants/") {
		t.Fatalf("entrance = %q", href)
	}
	user.do("open the bulk page", click(`a[href$="/bulk"]`), visible(`input[name="state"][value="inactive"]`))
	user.waitText("対象の加入者")
	if user.eval("look for the terminate tab", `String(!!document.querySelector('a[href$="op=terminate"]'))`) == "true" {
		t.Error("a tenant admin can see the terminate tab")
	}

	// ---- 認可ポリシー: ルールの追加は htmx でルールの部分だけを差し替える ----
	user.do("open the policy tab", open(cust+href+"?op=policy"), visible(`#job-rules`), click(`#job-rules button[value="add"]`),
		visible(`#job-rules input[name="nas_id"]:nth-of-type(1)`))
	user.waitText("ルール 2")

	// ---- 状態: 確かめる → 確認の画面 → 投入する（確認のダイアログ）→ 加入者がいないので断る ----
	user.do("check the state change", open(cust+href+"?op=state"), click(`input[name="state"][value="inactive"]`),
		submit(`form[action$="/bulk/preview"]`), visible(`#tenant-bulk-submit`))
	user.waitText("対象: 0 人")
	user.waitText("接続中のセッションはその場では切れません")
	user.do("submit", confirmDialog("tenant-bulk-dialog", "tenant-bulk-submit")...)
	user.waitText("このテナントには加入者がいません")

	// ---- ジョブの一覧はメニューから（自分のテナントのものだけ） ----
	user.do("open the jobs", open(cust+"/"), click(`nav a[href="/jobs"]`), visible(`#job-table`))
	user.waitText("一括変更のジョブ")

	// ---- システム管理者は運用の入口で解約のタブを使える。確認の画面でテナントの名前を求める ----
	admin.do("open the terminate tab", open(ops+href+"?op=terminate"), visible(`input[name="reason"]`),
		typeIn(`input[name="reason"]`, "e2e"), submit(`form[action$="/bulk/preview"]`), visible(`input[name="confirm_name"]`))
	admin.waitText("テナントの名前")
}
