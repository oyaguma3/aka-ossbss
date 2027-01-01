package web

import (
	"cmp"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/audit"
	"github.com/oyaguma3/aka-ossbss/internal/db"
)

// 画面に出す名前と、値の表示の形。

// stateLabels は加入者の状態の名前。
var stateLabels = map[string]string{
	db.StateActive:     "利用中",
	db.StateInactive:   "停止中",
	db.StateTerminated: "解約",
	db.FilterAbsent:    "なし",
}

// stateLabel は加入者の状態の名前を返す（空は「なし」）。
func stateLabel(s string) string {
	if s == "" {
		return stateLabels[db.FilterAbsent]
	}
	return cmp.Or(stateLabels[s], s)
}

// sideLabel は加入者のデータの側の名前を返す。テナントの利用者（A・B）にも出す文に使うので、部品の名前（aka-vecgen・
// aka-radius）は入れない（v1.5.0 の V5-11）。運用担当・システム管理者に部品との対応を見せる所は、sideProduct を添える。
func sideLabel(s db.Side) string {
	switch s {
	case db.SideVecgen:
		return "vecgen 側"
	case db.SideRadius:
		return "radius 側"
	}
	return "下流"
}

// sideProduct は、側のデータを持つ部品の名前を返す（C・D の画面だけに出す）。
func sideProduct(s db.Side) string {
	switch s {
	case db.SideVecgen:
		return "aka-vecgen"
	case db.SideRadius:
		return "aka-radius"
	}
	return ""
}

// formatOctets は通信量（octets）を、単位をつけた読みやすい形にする（例: 512 B、1.5 KiB、20.0 MiB）。
func formatOctets(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	v, i := float64(n)/unit, 0
	for v >= unit && i < 4 {
		v /= unit
		i++
	}
	return strconv.FormatFloat(v, 'f', 1, 64) + " " + "KMGTP"[i:i+1] + "iB"
}

// datetime は日時を画面の形（ローカル時刻）にする。ゼロ値は「-」。
// t は time.Time か *time.Time（nil なら "-"）。
func datetime(v any) string {
	var t time.Time
	switch x := v.(type) {
	case time.Time:
		t = x
	case *time.Time:
		if x != nil {
			t = *x
		}
	}
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

// auditActions は aka-ossbss の監査ログの操作と名前（画面の操作の種類の絞り込みの順）。
var auditActions = []struct{ Action, Label string }{
	{auditVecgenCreate, "vecgen 側の登録"},
	{auditRadiusCreate, "radius 側の登録"},
	{auditReregister, "削除済みの IMSI の登録し直しの承認"},
	{auditVecgenUpdate, "vecgen 側の変更"},
	{auditSourceUpdate, "取得先の変更"},
	{auditPolicyUpdate, "認可ポリシーの変更"},
	{auditCUIUpdate, "CUI の変更"},
	{auditCUILookup, "CUI から探す"},
	{auditStateChange, "状態の変更"},
	{auditReinstate, "解約からの戻し"},
	{auditSubscriberDelete, "物理削除"},
	{auditTenantMove, "所属のテナントの付け替え"},
	{auditCheck, "結果の確かめ（台帳の補い）"},
	{auditTenantCreate, "テナントの作成"},
	{auditTenantUpdate, "テナントの名前の変更"},
	{auditTenantDelete, "テナントの削除"},
	{auditAccountCreate, "アカウントの作成"},
	{auditAccountUpdate, "アカウントの変更"},
	{auditAccountDisable, "アカウントの無効化"},
	{auditAccountEnable, "アカウントの有効化"},
	{auditAccountDelete, "アカウントの削除"},
	{auditLoginLogout, "ログアウト"},
	{audit.ActionJobCreate, "ジョブの登録（検証）"},
	{audit.ActionJobStart, "ジョブの開始"},
	{audit.ActionJobFinish, "ジョブの完了"},
	{audit.ActionJobCancel, "ジョブの取り消し"},
	{audit.ActionJobInterrupt, "ジョブの中断"},
	{audit.ActionJobReregister, "ジョブの削除済みの IMSI の承認"},
	{audit.ActionSubscriberReconcile, "突き合わせでの台帳の修正"},
	{audit.ActionReconcileStart, "突き合わせの開始"},
	{audit.ActionReconcileFinish, "突き合わせの終了"},
	{audit.ActionReconcileHold, "突き合わせの保留"},
	{audit.ActionReconcileApprove, "突き合わせの修正の承認"},
	{audit.ActionReconcileImport, "突き合わせでの取り込み"},
	{audit.ActionReconcileDelete, "突き合わせでの下流からの削除"},
	{audit.ActionChargingImport, "利用集計の取り込み"},
	{audit.ActionChargingClose, "課金レコードの締め"},
	{audit.ActionChargingFile, "課金レコードのファイルの生成"},
	{audit.ActionChargingDownload, "課金レコードのダウンロード"},
	{audit.ActionChargingKey, "PGP 公開鍵の登録"},
	{audit.ActionTenantExternal, "テナントの外部の顧客番号の変更"},
	{audit.ActionLineExternal, "回線の外部の番号の変更"},
	{audit.ActionEdgeCreate, "エッジの登録"},
	{audit.ActionEdgeUpdate, "エッジの変更"},
	{audit.ActionEdgeDelete, "エッジの削除"},
	{audit.ActionEdgeRestart, "エッジのコンテナの再起動"},
	{audit.ActionRadsecEnable, "RadSec の有効化"},
	{audit.ActionRadsecSources, "送信元の範囲の変更"},
	{audit.ActionRadsecMatch, "共通のブロックの照合の形の変更"},
	{audit.ActionRadsecApply, "RadSec の反映の要求"},
	{audit.ActionRadsecCADisable, "テナントの CA の停止"},
	{audit.ActionPlacementAdd, "配置の追加"},
	{audit.ActionPlacementRemove, "配置を外す"},
	{audit.ActionPlacementMove, "スロットの移動の開始"},
	{audit.ActionPlacementMoveDone, "スロットの移動の完了"},
	{audit.ActionPlacementMoveStop, "スロットの移動の取り消し"},
	{audit.ActionAPCreate, "AP・グループの登録"},
	{audit.ActionAPRenew, "AP・グループの証明書の更新"},
	{audit.ActionAPRevoke, "AP・グループの証明書の失効"},
	{audit.ActionAPDelete, "AP・グループの削除"},
	{audit.ActionBroughtCreate, "持ち込みの CA の登録"},
	{audit.ActionBroughtSource, "CRL の取得先の変更"},
	{audit.ActionBroughtUploadCRL, "CRL のアップロード"},
	{audit.ActionBroughtRefreshCRL, "CRL の取り直し"},
	{audit.ActionRadsecRetry, "反映のやり直しの要求"},
	{audit.ActionRadsecDNSCheck, "DNS のレコードの確かめ"},
	{audit.ActionEdgeOrphanDelete, "エッジにしかないテナントの削除"},
	{audit.ActionLoopDeclare, "エッジへの宣言の送信"},
	{audit.ActionLoopApplyStart, "エッジの反映の開始"},
	{audit.ActionLoopApplyResult, "エッジの反映の結果"},
	{audit.ActionLoopCertPlace, "エッジの証明書の配置"},
	{audit.ActionLoopCertRevoke, "古いエッジの証明書の失効"},
	{audit.ActionLoopCRLRefresh, "エッジの CRL の取り直し"},
	{audit.ActionLoopRemoved, "エッジからテナントを消した"},
	{audit.ActionLoopBroughtOff, "外した持ち込みの CA の停止"},
	{audit.ActionBroughtRemove, "持ち込みの CA を外す"},
}

// otherActionLabels は、aka-provisioner と下流の監査ログにだけ出る操作の名前。
var otherActionLabels = map[string]string{
	"subscriber.create":    "加入者の登録",
	"subscriber.update":    "加入者の変更",
	"subscriber.delete":    "加入者の削除",
	"subscriber.state":     "状態の変更",
	"subscriber.reinstate": "解約からの戻し",
	"subscriber.keys.read": "Ki / OPc の読み出し",
	"reload":               "設定の読み直し",
}

// actionLabel は監査ログの操作の名前を返す。aka-provisioner の「<下流>.<口>」（例 vecgen.subscriber.create）は、
// 下流の名前を添える。
func actionLabel(action string) string {
	for _, a := range auditActions {
		if a.Action == action {
			return a.Label
		}
	}
	if l, ok := otherActionLabels[action]; ok {
		return l
	}
	if d, rest, ok := strings.Cut(action, "."); ok && (d == "vecgen" || d == "radius") {
		if l, ok := otherActionLabels[rest]; ok {
			return downstreamLabel(d) + ": " + l
		}
	}
	return action
}

// externalIDActions は外部の番号の変更の操作。外部の番号は運用担当とシステム管理者だけの項目で（段階 3-4 の Z15）、監査ログの内容に
// 値が入るので、テナント管理者の監査ログには出さない。
var externalIDActions = []string{audit.ActionTenantExternal, audit.ActionLineExternal,
	// エッジの ID を含むので、A・B には見せない（OB16）。
	audit.ActionPlacementAdd, audit.ActionPlacementRemove, audit.ActionPlacementMove, audit.ActionPlacementMoveDone, audit.ActionPlacementMoveStop, audit.ActionEdgeRestart,
	audit.ActionRadsecRetry, audit.ActionLoopDeclare, audit.ActionLoopApplyStart, audit.ActionLoopApplyResult, audit.ActionLoopCertPlace, audit.ActionLoopCertRevoke,
	audit.ActionLoopCRLRefresh, audit.ActionLoopRemoved}

// tenantAuditActions は、テナント管理者の操作の種類の絞り込みの選択肢（テナントに結び付かない突き合わせの実行と課金レコードの操作、
// 外部の番号の変更を除く）。
var tenantAuditActions = slices.DeleteFunc(slices.Clone(auditActions), func(a struct{ Action, Label string }) bool {
	return slices.Contains(externalIDActions, a.Action) || slices.Contains([]string{audit.ActionReconcileStart, audit.ActionReconcileFinish,
		audit.ActionReconcileHold, audit.ActionReconcileApprove, audit.ActionChargingImport, audit.ActionChargingClose,
		audit.ActionChargingFile, audit.ActionChargingDownload, audit.ActionChargingKey}, a.Action)
})

// knownAction は、actions の中の操作の名前か。
func knownAction(actions []struct{ Action, Label string }, action string) bool {
	return slices.ContainsFunc(actions, func(a struct{ Action, Label string }) bool { return a.Action == action })
}

// detailText は監査ログの内容（JSON のオブジェクト）を、項目の名前の順に「名前: 値」で並べた 1 行にする。
// 下流の変更の { "from": …, "to": … } は「変更前 → 変更後」にする。
func detailText(m map[string]any) string {
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		v := m[k]
		if fromTo, ok := v.(map[string]any); ok && len(fromTo) == 2 && fromTo["from"] != nil && fromTo["to"] != nil {
			parts = append(parts, fmt.Sprintf("%s: %v → %v", k, jsonValue(fromTo["from"]), jsonValue(fromTo["to"])))
			continue
		}
		parts = append(parts, k+": "+jsonValue(v))
	}
	return strings.Join(parts, "、")
}

// jsonValue は値を表示用の文字列にする（文字列はそのまま、それ以外は JSON）。
func jsonValue(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// formatID は番号を 10 進の文字列にする。
func formatID(id int64) string { return strconv.FormatInt(id, 10) }
