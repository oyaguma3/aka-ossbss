package web

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/ledger"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

// CUI（Chargeable-User-Identity。RFC 4372）の画面（設計概要 §19.2「v1.6.0 で決めたこと」の CG1〜CG13）。
// CUI は、認証の成功のときに AP に返し、AP が Accounting に付ける、利用者を見分けるための ID。加入者ごとに、一定の期間ごとに
// 変わる値（回転。既定）か、決めた値（固定）を選ぶ。設定は aka-radius が持ち、台帳には持たない（認可ポリシーのルールと同じ）。
// 画面は、加入者の詳細の欄と編集（このファイル）、加入者の一覧とセッションの列、CUI の値から加入者を探す口（cui_lookup.go）。

// cuiFixedPattern は固定の値の形式（1〜64 文字。英数字と . _ - @。aka-radius の検証と同じ）。
var cuiFixedPattern = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

// auditCUIUpdate は CUI の変更の監査ログの操作の名前。
const auditCUIUpdate = "subscriber.cui.update"

// ---- 加入者の詳細の欄 ----

// cuiView は加入者の詳細に出す CUI の設定。
type cuiView struct {
	// Mode は rotate か fixed。Value は固定の値。Current は回転の今の値で、CurrentUntil を過ぎた後の最初の認証から変わる。
	Mode, Value, Current string
	CurrentUntil         time.Time
	// NoCurrent は、回転の今の値を出せない理由（運用担当・システム管理者にだけ出す）。
	NoCurrent string
	// Same は、同じ固定の値を持つ、同じテナントのほかの加入者の数（ほかのテナントの加入者は数えない）。
	// SameMany は、その値を持つ加入者が逆引きの上限を超えていて、数え切れないこと。
	Same     int
	SameMany bool
}

// Fixed は固定か。
func (c cuiView) Fixed() bool { return c.Mode == provisioner.CUIFixed }

// cuiForm は CUI の編集の入力（誤りのとき入力を残す）。
type cuiForm struct {
	Mode, Value string
	Set         bool
}

// loadCUI は、下流から読んだ加入者の CUI の設定を、詳細に出す形にする。CUI を返さない版の aka-radius なら nil。
func (h *Handler) loadCUI(ctx context.Context, e db.Entry, rs provisioner.RadiusSubscriber) *cuiView {
	c := rs.CUI
	if c.Mode != provisioner.CUIRotate && c.Mode != provisioner.CUIFixed {
		return nil
	}
	v := &cuiView{Mode: c.Mode, Value: c.Value, Current: c.Current, CurrentUntil: c.CurrentUntil}
	switch {
	case v.Fixed():
		v.Same, v.SameMany = h.sameCUI(ctx, e, c.Value)
	case c.Current == "":
		// aka-radius は、ルールのテナントが 1 つに決まり、管理API が鍵を読んでいるときだけ今の値を返す。
		tenants := map[int64]bool{}
		for _, r := range rs.Rules {
			tenants[r.TenantID] = true
		}
		if len(tenants) != 1 {
			v.NoCurrent = "ルールのテナントが 1 つに決まらないので、今の値を出せません。"
		} else {
			v.NoCurrent = "aka-radius の管理API が CUI の鍵を読んでいないので、今の値を出せません（鍵がなければ、回転の CUI は返りません）。"
		}
	}
	return v
}

// sameCUI は、加入者 e と同じ固定の値を持つ、同じテナントのほかの加入者を数える（CG6）。aka-radius の逆引きはテナントで
// 絞らないので、当たった IMSI を台帳で確かめ、同じテナントの加入者だけを数える。逆引きの上限（100 件）を超えていれば
// many を返す。読めなければ数を出さない（ログに出す）。この読み出しは監査ログに残さない。
func (h *Handler) sameCUI(ctx context.Context, e db.Entry, value string) (n int, many bool) {
	l, err := h.pv.LookupCUI(ctx, value, "")
	if err != nil {
		h.log.Warn("count subscribers with the same CUI", "imsi", e.IMSI, "error", err)
		return 0, false
	}
	var imsis []string
	for _, it := range l.Items {
		if it.IMSI != e.IMSI {
			imsis = append(imsis, it.IMSI)
		}
	}
	many = l.Total > int64(len(l.Items))
	if len(imsis) == 0 {
		return 0, many
	}
	dctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()
	entries, err := h.db.SubscribersByIMSI(dctx, imsis)
	if err != nil {
		h.log.Warn("count subscribers with the same CUI", "imsi", e.IMSI, "error", err)
		return 0, false
	}
	for _, x := range entries {
		if x.TenantID == e.TenantID && !x.Deleted() {
			n++
		}
	}
	return n, many
}

// ---- 編集 ----

// cuiAudit は監査ログに残す CUI の設定（方式と、固定なら値）。
func cuiAudit(mode, value string) map[string]any {
	m := map[string]any{"mode": mode}
	if mode == provisioner.CUIFixed {
		m["value"] = value
	}
	return m
}

// cuiUpdate は加入者の CUI の返し方（回転・固定の値）を変える（テナント管理者・運用担当・システム管理者。CG4）。
// 設定は aka-radius だけが持つので、台帳は書かない。結果が分からなくても「結果未確定」の印は立てず、もう一度保存するか
// 開き直して確かめてもらう（認可ポリシーの保存と同じ）。次の認証（高速再認証を含む）から使い、接続は切れない。
func (h *Handler) cuiUpdate(w http.ResponseWriter, r *http.Request) {
	e, ok := h.opStart(w, r, authz.CUIUpdate)
	if !ok {
		return
	}
	pf := r.PostForm
	f := cuiForm{Mode: pf.Get("mode"), Value: strings.TrimSpace(pf.Get("value")), Set: true}
	key := formIdemKey(r, "idem")
	errs := fieldErrors{}
	want := provisioner.CUIUpdate{Mode: f.Mode}
	switch f.Mode {
	case provisioner.CUIRotate:
		// 回転では、欄に残っている値は使わない。
	case provisioner.CUIFixed:
		errs.check(cuiFixedPattern.MatchString(f.Value), "cuiValue", "固定の値は、1〜64 文字の英数字と . _ - @ で入力してください。")
		want.Value = f.Value
	default:
		errs.check(false, "cuiMode", "方式を選んでください。")
	}
	if len(errs) > 0 {
		h.renderSubscriber(w, r, e.IMSI, http.StatusBadRequest, func(d *subscriberData) {
			d.Errors, d.Error, d.CUIForm, d.Key = errs, "入力を確かめてください。", f, baseKey(key)
		})
		return
	}
	// from は変える前の設定。same は、今の設定と同じで、変えなかったこと。sent は、変更を下流に送ったか。
	var from provisioner.CUI
	var same, sent bool
	o, err := h.runLedger(r, e.IMSI, ledger.Step{
		Check: func(cur db.Entry, exists bool) string {
			switch {
			case !exists || !cur.RadiusPresent:
				return sideLabel(db.SideRadius) + "には登録されていません。"
			case cur.RadiusState == db.StateTerminated:
				return "解約（Terminated）の加入者は変更できません。"
			}
			return ""
		},
		Call: func(ctx context.Context, _ db.Entry) error {
			rs, err := h.pv.RadiusSubscriber(ctx, e.IMSI)
			if err != nil {
				return err
			}
			from = rs.CUI
			if from.Mode == want.Mode && (want.Mode != provisioner.CUIFixed || from.Value == want.Value) {
				same = true
				return nil
			}
			sent = true
			_, err = h.pv.UpdateRadiusSubscriber(ctx, e.IMSI, provisioner.RadiusSubscriberUpdate{CUI: &want}, key)
			return err
		},
	})
	fail := func(status int, msg string, keep bool) {
		h.renderSubscriber(w, r, e.IMSI, status, func(d *subscriberData) {
			d.Error, d.CUIForm = msg, f
			if keep {
				d.Key = baseKey(key)
			}
		})
	}
	detail := func(result string) map[string]any {
		return map[string]any{"cui": map[string]any{"from": cuiAudit(from.Mode, from.Value), "to": cuiAudit(want.Mode, want.Value)}, "result": result}
	}
	switch {
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	case o.Refused != "":
		fail(http.StatusConflict, o.Refused, false)
		return
	case same:
		fail(http.StatusConflict, "CUI は既にその設定です。", false)
		return
	case o.Err != nil && !sent:
		// 今の設定を読めなかった（何も変えていない）。
		h.log.Warn("get radius subscriber", "imsi", e.IMSI, "error", o.Err)
		af := h.apiError(r, o.Err, db.SideRadius)
		fail(af.Status, af.Message, true)
		return
	case o.Unknown:
		h.record(r, auditCUIUpdate, e.IMSI, e.TenantID, detail("unknown"))
		fail(http.StatusServiceUnavailable, "CUI の保存の結果が分かりませんでした（下流の応答を受け取れませんでした）。同じ内容でもう一度保存するか、開き直して確かめてください。", true)
		return
	case o.Err != nil:
		h.log.Warn("save cui", "imsi", e.IMSI, "error", o.Err)
		af := h.apiError(r, o.Err, db.SideRadius)
		if provisioner.StatusOf(o.Err) == http.StatusBadRequest {
			af.Status = http.StatusBadRequest
			af.Message = "CUI の設定を aka-radius が受け付けませんでした。入力を確かめてください。"
			if !isStaff(r) {
				af.Message = "CUI の設定が受け付けられませんでした。入力を確かめてください。"
			}
		}
		fail(af.Status, af.Message, false)
		return
	}
	h.record(r, auditCUIUpdate, e.IMSI, e.TenantID, detail("ok"))
	msg := "CUI を回転にしました。"
	if want.Mode == provisioner.CUIFixed {
		msg = "CUI を固定（" + want.Value + "）にしました。"
	}
	h.renderSubscriber(w, r, e.IMSI, http.StatusOK, func(d *subscriberData) {
		d.Message = msg + "次の認証から使います（接続中のセッションは切れません）。"
	})
}

// cuiResetForMove は、所属のテナントを付け替えるときに、固定の CUI を回転に戻す変更を返す（CG7。固定の値はテナントの
// 管理者が決めた値で、付け替え先のテナントには引き継がない）。回転なら nil（何も送らない）。
func cuiResetForMove(cur provisioner.CUI) *provisioner.CUIUpdate {
	if cur.Mode != provisioner.CUIFixed {
		return nil
	}
	return &provisioner.CUIUpdate{Mode: provisioner.CUIRotate}
}
