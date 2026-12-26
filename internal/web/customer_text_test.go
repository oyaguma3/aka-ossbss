package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/oyaguma3/aka-ossbss/internal/audit"
	"github.com/oyaguma3/aka-ossbss/internal/auth"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/ledger"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

// TestCustomerPagesHideProductName は、テナントの利用者（A・B）の画面の本文に、製品と部品の名前（aka-ossbss・aka-provisioner・
// aka-vecgen・aka-radius）を出さないことを確かめる（V5-5・V5-11。フッターの製品名と版だけは残す）。運用担当には、今までどおり
// 部品の名前で説明する。
func TestCustomerPagesHideProductName(t *testing.T) {
	const footer = "<p>aka-ossbss test</p>"
	site := func(e *testEnv, email string) http.Handler {
		t.Helper()
		h, err := New(Options{Radsec: newFakeRadsec(), Log: discard, Version: "test", SiteName: "検証ポータル", DB: e.db, Identifier: auth.Dev(email),
			Provisioner: e.pv, AuditFiles: audit.NewFiles(t.TempDir(), 14)})
		if err != nil {
			t.Fatal(err)
		}
		return h.Routes()
	}
	// 結果未確定の加入者（下流に届かず、開いても確かめ直せない）と、ふつうの加入者。
	env := func() *testEnv {
		e := newTestEnv()
		e.db.put(db.Entry{IMSI: imsiVecgenOnly, TenantID: 10, VecgenPresent: true, VecgenState: "inactive", CheckNeeded: true})
		e.pv.errs["vecgen.batch"] = &provisioner.Error{Status: 503, Problem: provisioner.Problem{Cause: "DOWNSTREAM_UNAVAILABLE"}}
		e.pv.errs["radius.batch"] = e.pv.errs["vecgen.batch"]
		return e
	}
	common := []string{"/", "/subscribers", "/sessions", "/subscribers/" + imsiOwn, "/subscribers/" + imsiVecgenOnly}
	for email, paths := range map[string][]string{
		"a@example.com": common,
		"b@example.com": append(slices.Clone(common), "/audit", "/accounts", "/jobs", "/tenants/10/bulk"),
	} {
		// ダッシュボードの「データベース」の欄が切断のときの案内も見る（スキーマのバージョンだけ読めない場面）。
		for _, down := range []bool{false, true} {
			e := env()
			if down {
				e.db.versionErr = context.DeadlineExceeded
			}
			h := site(e, email)
			for _, p := range paths {
				w := get(h, p)
				if w.Code != 200 {
					t.Errorf("%s %s = %d", email, p, w.Code)
					continue
				}
				body := w.Body.String()
				if !strings.Contains(body, footer) {
					t.Errorf("%s %s (db down %v): no footer", email, p, down)
				}
				if down && p == "/" {
					mustContain(t, body, "切断", "しばらくしても直らなければ、管理者に連絡してください")
				}
				if p == "/" && !down {
					mustContain(t, body, "<th>vecgen 側</th>", "<th>radius 側</th>", "下流の監査ログの閲覧")
				}
				if p == "/subscribers/"+imsiVecgenOnly {
					mustContain(t, body, "結果未確定です（応答を受け取れなかった操作があります。", "このページを開き直しても再確認します")
				}
				if p == "/sessions" {
					mustContain(t, body, "セッションは認証の成功（Access-Accept）で作られ、")
				}
				if rest := strings.ReplaceAll(body, footer, ""); strings.Contains(rest, "aka-") {
					i := strings.Index(rest, "aka-")
					t.Errorf("%s %s (db down %v): the body mentions a component: …%s…", email, p, down, rest[max(0, i-80):min(len(rest), i+60)])
				}
			}
		}
	}
	b := get(site(env(), "b@example.com"), "/audit").Body.String()
	mustContain(t, b, "この画面での変更操作の記録です。", "あなたのテナントが対象のものだけを出します。", "result が unknown")

	// 運用担当には、部品の名前で説明する。
	e := env()
	e.db.versionErr = context.DeadlineExceeded
	c := site(e, "c@example.com")
	mustContain(t, get(c, "/audit").Body.String(), "aka-ossbss の監査ログ（利用者の変更操作）", "トレースID は、aka-provisioner と下流の監査ログと同じ値です。")
	mustContain(t, get(c, "/subscribers").Body.String(), "aka-ossbss が下流の成功のたびに書く写し")
	mustContain(t, get(c, "/").Body.String(), "切断", "aka-ossbss のログを確かめてください")
	mustContain(t, get(site(env(), "c@example.com"), "/").Body.String(), "vecgen 側（aka-vecgen）", "radius 側（aka-radius）")
	mustContain(t, get(c, "/subscribers/"+imsiVecgenOnly).Body.String(), "aka-provisioner と下流が応答するようになったら")
	mustContain(t, get(c, "/sessions").Body.String(), "セッションは aka-radius が Access-Accept で作り、")
}

// TestCustomerErrorsHideComponents は、テナントの利用者（A・B）に出す aka-provisioner の誤りの文に、部品の名前を出さないことを
// 確かめる（V5-11）。運用担当・システム管理者には、今までどおり部品の名前で出す。
func TestCustomerErrorsHideComponents(t *testing.T) {
	causes := []string{provisioner.CauseUserNotFound, provisioner.CauseSubscriberExists, provisioner.CauseSubscriberActive,
		provisioner.CauseSubscriberTerminated, provisioner.CauseStateTransitionNotAllowed, provisioner.CauseOperationInProgress,
		provisioner.CauseIdempotencyKeyMismatch, provisioner.CauseDownstreamUnavailable, provisioner.CauseDownstreamError,
		provisioner.CauseRouteNotAllowed, provisioner.CauseEdgeNotFound, provisioner.CauseSystemFailure, "SOMETHING_NEW"}
	var errs []error
	for _, c := range causes {
		for _, status := range []int{404, 409, 502, 503} {
			for _, down := range []string{"", "vecgen", "radius", "ca", "edge:edge-01"} {
				errs = append(errs, &provisioner.Error{Status: status, Problem: provisioner.Problem{Status: status, Cause: c, Downstream: down, DownstreamStatus: 500}})
			}
		}
	}
	errs = append(errs, context.DeadlineExceeded, errors.New("x509: certificate signed by unknown authority"))
	for _, err := range errs {
		for _, side := range []db.Side{db.SideVecgen, db.SideRadius, ""} {
			if m := apiErrorFor(err, side, false).Message; m == "" || strings.Contains(m, "aka-") || strings.Contains(m, "radsec-ca") || strings.Contains(m, "edge-01") {
				t.Errorf("customer message for %v (side %q): %q", err, side, m)
			}
		}
	}
	for _, m := range []string{unknownMessage("radius 側の状態の変更", ledger.Outcome{}), unknownMessage("radius 側の状態の変更", ledger.Outcome{Fixed: true}),
		sideLabel(db.SideVecgen), sideLabel(db.SideRadius), sideLabel("")} {
		if strings.Contains(m, "aka-") {
			t.Errorf("message mentions a component: %q", m)
		}
	}
	// A・B: 側の名前で出す。C・D: 部品の名前と、接続の見当。
	down := &provisioner.Error{Status: 503, Problem: provisioner.Problem{Status: 503, Cause: provisioner.CauseDownstreamUnavailable, Downstream: "radius"}}
	if m := apiErrorFor(down, db.SideRadius, false).Message; m != "radius 側に接続できません。"+retryLater {
		t.Errorf("customer downstream unavailable: %q", m)
	}
	if m := apiErrorFor(down, db.SideRadius, true).Message; m != "aka-provisioner から aka-radius に接続できません。ダッシュボードで接続の状態を確かめてください。" {
		t.Errorf("staff downstream unavailable: %q", m)
	}
	if m := apiErrorFor(context.DeadlineExceeded, db.SideRadius, false).Message; m != "下流に接続できません。"+retryLater {
		t.Errorf("customer unavailable: %q", m)
	}
	if m := apiErrorFor(context.DeadlineExceeded, db.SideRadius, true).Message; !strings.Contains(m, "aka-provisioner") {
		t.Errorf("staff unavailable: %q", m)
	}
	if sideProduct(db.SideVecgen) != "aka-vecgen" || sideProduct(db.SideRadius) != "aka-radius" || sideProduct("") != "" {
		t.Error("sideProduct")
	}
}
