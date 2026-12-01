package bulk

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"

	"github.com/oyaguma3/aka-ossbss/internal/audit"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/ledger"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

// テナント単位の一括変更（v1.2.0 の確認事項 TB1〜TB17）。テナントを選んで、その所属の加入者全員の状態（使用中・停止中）、解約、
// 認可ポリシーを変える。対象の IMSI の一覧は投入のときに台帳から作って固め（TB8）、一括投入のファイルと同じく暗号化して置く。
// 1 件の処理は画面の操作と同じ手順（台帳のロック、成功で台帳と事実、結果が分からなければ印と読み直し）。既にその値の加入者は
// 「変更なし」、解約の側や、その後に変わった加入者は「飛ばした」として数える（TB4・TB6）。実際に変えた加入者は、変える前と後の値を
// bulk_job_changes に残し、元に戻すジョブ（TB15）がそれを読む。

// テナント単位のジョブの種類。
const (
	// TenantState は全員を使用中か停止中にする（両側）。
	TenantState Kind = "tenant.state"
	// TenantPolicy は radius 側にいる全員の認可ポリシーのルールを置き換える。
	TenantPolicy Kind = "tenant.policy"
	// TenantTerminate は全員を解約にする（両側。システム管理者だけ）。
	TenantTerminate Kind = "tenant.terminate"
	// TenantUndo はテナント単位のジョブを元に戻す。
	TenantUndo Kind = "tenant.undo"
)

// TenantKinds はテナント単位のジョブの種類。
var TenantKinds = []Kind{TenantState, TenantPolicy, TenantTerminate, TenantUndo}

// Tenant はテナント単位のジョブか。
func (k Kind) Tenant() bool { return slices.Contains(TenantKinds, k) }

// MaxTenantRows はテナント単位のジョブの加入者の数の上限（1 テナントの上限と同じ。TB9）。
const MaxTenantRows = 20000

// EncodeTargets は、投入のときに固めた IMSI の一覧を、暗号化して置く形（1 行に 1 つ）にする。
func EncodeTargets(imsis []string) []byte { return []byte(strings.Join(imsis, "\n")) }

// DecodeTargets は EncodeTargets の形を読む（行番号は 1 から）。
func DecodeTargets(b []byte) ([]Row, bool) {
	if len(b) == 0 {
		return nil, true
	}
	lines := bytes.Split(b, []byte("\n"))
	rows := make([]Row, 0, len(lines))
	for i, l := range lines {
		imsi := string(l)
		if !imsiPattern.MatchString(imsi) {
			return nil, false
		}
		rows = append(rows, Row{Line: i + 1, IMSI: imsi})
	}
	return rows, true
}

// StateSet は側ごとの状態（bulk_job_changes の before・after。変えた側だけ）。
type StateSet map[db.Side]string

// 飛ばした・失敗の理由。
const (
	msgOutOfTenant = "所属が変わったか、削除されました。"
	msgCheck       = "下流の結果を確かめている途中です（確かめ中）。突き合わせで解消してからもう一度出してください。"
	msgTerminated  = "解約（Terminated）なので変えません。"
	msgNoSides     = "どちらの側にも登録がありません。"
	msgNoRadius    = "radius 側に登録がありません。"
	msgChanged     = "このジョブの後に別の操作で変わったので、戻しません。"
	msgNoRecord    = "元のジョブの記録がありません。"
)

var (
	// errUnchanged は、読んだ値が既に望む値だった（呼び出しをやめる）ことを表す。
	errUnchanged = errors.New("bulk: already the wanted value")
	// errChangedSince は、元に戻すときに今の値が元のジョブの書いた値でなかったことを表す。
	errChangedSince = errors.New("bulk: changed since the job")
)

// sideOp は 1 つの側の状態の変更。reinstate は解約からの戻し（停止中になる）。
type sideOp struct {
	side      db.Side
	from, to  string
	reinstate bool
}

// tenantRow は 1 件の処理の途中の結果。
type tenantRow struct {
	fails, skips        []string
	unknown             bool
	called, connFailure bool
	before, after       StateSet
}

func (t *tenantRow) fail(msg string) { t.fails = append(t.fails, msg) }
func (t *tenantRow) skip(msg string) { t.skips = append(t.skips, msg) }
func (t *tenantRow) changed() bool   { return len(t.after) > 0 }
func (t *tenantRow) result(row Row) rowResult {
	var res rowResult
	switch {
	case len(t.fails) > 0:
		res = result(row, db.RowFailed, strings.Join(slices.Compact(t.fails), " "))
		res.row.Unknown = t.unknown
	case t.changed():
		res = rowResult{class: rowOK}
	case len(t.skips) > 0:
		res = result(row, db.RowSkipped, strings.Join(slices.Compact(t.skips), " "))
	default:
		res = rowResult{class: rowUnchanged}
	}
	res.called, res.connFailure = t.called, t.connFailure
	return res
}

// processTenant はテナント単位のジョブの 1 件を処理する。
func (j *jobRun) processTenant(row Row, meta db.Meta) rowResult {
	tenant := j.job.TenantID
	var snap db.Entry
	var exists bool
	if _, err := j.r.ops.Run(j.base, meta, row.IMSI, ledger.Step{Check: func(e db.Entry, ok bool) string {
		snap, exists = e, ok
		return "read"
	}}); err != nil {
		res := result(row, db.RowFailed, "台帳を読めませんでした。")
		res.connFailure = true
		return res
	}
	t := &tenantRow{}
	switch {
	case !exists || snap.Deleted() || snap.TenantID != tenant:
		t.skip(msgOutOfTenant)
		return t.result(row)
	case snap.CheckNeeded:
		t.fail(msgCheck)
		return t.result(row)
	}
	kind := j.kind
	if kind == TenantUndo {
		kind = j.settings.UndoKind
	}
	switch kind {
	case TenantState, TenantTerminate:
		j.processStates(row, meta, snap, t)
		if t.changed() && j.kind != TenantUndo {
			j.recordChange(row, t)
		}
	case TenantPolicy:
		j.processPolicy(row, meta, snap, t)
	default:
		t.fail("ジョブの内容を読めません。")
	}
	return t.result(row)
}

// recordChange は、変えた加入者の変える前と後の値を書く（元に戻すジョブが読む）。書けなければ行の失敗にはせず、ログに出す。
func (j *jobRun) recordChange(row Row, t *tenantRow) {
	before, err1 := json.Marshal(t.before, json.Deterministic(true))
	after, err2 := json.Marshal(t.after, json.Deterministic(true))
	if err := errors.Join(err1, err2); err == nil {
		err = j.r.opts.DB.RecordJobChange(j.base, j.job.ID, row.IMSI, before, after)
		if err == nil {
			return
		}
		j.r.opts.Log.Error("cannot record the job change", "event_id", "JOB_DB_ERR", "job_id", j.job.ID, "imsi", row.IMSI, "error", err)
		return
	}
	j.r.opts.Log.Error("cannot encode the job change", "event_id", "JOB_DB_ERR", "job_id", j.job.ID, "imsi", row.IMSI)
}

// ---- 状態（使用中・停止中・解約） ----

// planStates は、1 件の加入者の側ごとの変更を、行う順に並べて返す。止める・解約する側は radius 側を先に、戻す側と使い始める側は
// vecgen 側を先にする（画面の「両方を止める・使う」と同じ順）。
func (j *jobRun) planStates(row Row, snap db.Entry, t *tenantRow) []sideOp {
	want := StateSet{}
	expect := StateSet{}
	switch j.kind {
	case TenantState:
		for _, s := range db.Sides {
			if snap.Present(s) {
				want[s] = j.settings.State
			}
		}
	case TenantTerminate:
		for _, s := range db.Sides {
			if snap.Present(s) {
				want[s] = db.StateTerminated
			}
		}
	case TenantUndo:
		before, after, ok := j.change(row, t)
		if !ok {
			return nil
		}
		var b, a StateSet
		if json.Unmarshal(before, &b) != nil || json.Unmarshal(after, &a) != nil {
			t.fail(msgNoRecord)
			return nil
		}
		want, expect = b, a
	}
	if len(want) == 0 {
		t.skip(msgNoSides)
		return nil
	}
	var down, reinstate, up []sideOp
	for _, s := range []db.Side{db.SideRadius, db.SideVecgen} {
		to, ok := want[s]
		if !ok {
			continue
		}
		if !snap.Present(s) {
			t.skip(msgChanged)
			continue
		}
		cur := snap.State(s)
		switch {
		case cur == to:
			continue
		case j.kind == TenantUndo && cur != expect[s]:
			t.skip(msgChanged)
			continue
		case cur == db.StateTerminated && j.kind != TenantUndo:
			t.skip(msgTerminated)
			continue
		case cur == db.StateTerminated:
			reinstate = append(reinstate, sideOp{side: s, from: cur, to: db.StateInactive, reinstate: true})
			if to == db.StateActive {
				up = append(up, sideOp{side: s, from: db.StateInactive, to: to})
			}
		case to == db.StateActive:
			up = append(up, sideOp{side: s, from: cur, to: to})
		default:
			down = append(down, sideOp{side: s, from: cur, to: to})
		}
	}
	// 戻す・使い始める側は vecgen 側を先にする。
	slices.Reverse(reinstate)
	slices.Reverse(up)
	return slices.Concat(down, reinstate, up)
}

// change は元に戻すジョブの、元のジョブの記録を読む。
func (j *jobRun) change(row Row, t *tenantRow) (before, after []byte, ok bool) {
	before, after, ok, err := j.r.opts.DB.JobChange(j.base, j.job.UndoOf, row.IMSI)
	switch {
	case err != nil:
		t.fail("台帳を読めませんでした。")
		t.connFailure = true
		return nil, nil, false
	case !ok:
		t.fail(msgNoRecord)
		return nil, nil, false
	}
	return before, after, true
}

func (j *jobRun) processStates(row Row, meta db.Meta, snap db.Entry, t *tenantRow) {
	ops := j.planStates(row, snap, t)
	for _, op := range ops {
		j.runStateOp(row, meta, op, t)
	}
}

// runStateOp は 1 つの側の状態を変える。
func (j *jobRun) runStateOp(row Row, meta db.Meta, op sideOp, t *tenantRow) {
	tenant := j.job.TenantID
	reason := j.settings.Reason
	key := j.idemKey(row.IMSI) + "-" + string(op.side) + "-" + op.to
	if op.reinstate {
		key = j.idemKey(row.IMSI) + "-" + string(op.side) + "-reinstate"
	}
	o, err := j.r.ops.Run(j.base, meta, row.IMSI, ledger.Step{
		Check: func(e db.Entry, exists bool) string {
			switch {
			case !exists || e.Deleted() || e.TenantID != tenant:
				return msgOutOfTenant
			case e.CheckNeeded:
				return msgCheck
			case !e.Present(op.side) || e.State(op.side) != op.from:
				return msgChanged
			}
			return ""
		},
		Call: func(ctx context.Context, _ db.Entry) error {
			if op.reinstate {
				_, err := j.r.opts.PV.Reinstate(ctx, provisioner.Downstream(op.side), row.IMSI, reason, key)
				return err
			}
			_, err := j.r.opts.PV.SetState(ctx, provisioner.Downstream(op.side), row.IMSI, provisioner.StateChange{State: op.to, Reason: reason}, key)
			return err
		},
		Change: func(db.Entry, bool) db.Change {
			return db.Change{Kind: db.ChangeState, Side: op.side, State: op.to, Reason: reason}
		},
	})
	done := j.opOutcome(op.side, o, err, t, func(e db.Entry, exists bool) bool { return exists && e.State(op.side) == op.to })
	if !done {
		return
	}
	if t.before == nil {
		t.before, t.after = StateSet{}, StateSet{}
	}
	if _, ok := t.before[op.side]; !ok {
		t.before[op.side] = op.from
	}
	t.after[op.side] = op.to
	action, detail := audit.ActionSubscriberState, map[string]any{"side": string(op.side), "state": op.to, "from": op.from,
		"reason": reason, "result": resultWord(o)}
	if op.reinstate {
		action, detail = audit.ActionSubscriberReinstate, map[string]any{"side": string(op.side), "reason": reason, "result": resultWord(o)}
	}
	j.recordRow(action, row.IMSI, tenant, detail)
}

// opOutcome は 1 つの手順の結果を t に書き、値を変えたかを返す。done は、結果が分からず読み直したときに変わっていたかを判定する。
func (j *jobRun) opOutcome(side db.Side, o ledger.Outcome, err error, t *tenantRow, done func(db.Entry, bool) bool) bool {
	switch {
	case err != nil:
		t.fail("台帳を読み書きできませんでした。")
		t.unknown = t.unknown || o.Succeeded
		t.connFailure = t.connFailure || !errors.Is(err, db.ErrLedgerConflict) && !errors.Is(err, db.ErrTenantNotFound)
		return o.Succeeded
	case o.Refused == msgCheck:
		t.fail(msgCheck)
		return false
	case o.Refused != "":
		t.skip(o.Refused)
		return false
	case o.Unknown:
		conn := connectionFailure(o.Err)
		t.called, t.connFailure = t.called || !conn, t.connFailure || conn
		if o.Fixed && done(o.Entry, o.Exists) {
			return true
		}
		t.unknown = true
		msg := "結果が分からず、読み直しもできませんでした（台帳に確かめる印を付けました）: " + j.r.describeSide(o.Err, side)
		if o.Fixed {
			msg = "結果が分からなかったので読み直しましたが、下流の側に反映されていませんでした: " + j.r.describeSide(o.Err, side)
		}
		t.fail(msg)
		return false
	case o.Err != nil:
		t.called = true
		t.fail(j.r.describeSide(o.Err, side))
		return false
	}
	t.called = true
	return true
}

// describeSide は aka-provisioner の誤りを結果の行の文にする。
func (r *Runner) describeSide(err error, side db.Side) string {
	if r.opts.Describe != nil {
		return r.opts.Describe(err, side)
	}
	return err.Error()
}

// ---- 認可ポリシー ----

// rulesEqual はルールの組が同じか（並びも含めて）。
func rulesEqual(a, b []provisioner.Rule) bool {
	x, err1 := json.Marshal(a, json.Deterministic(true))
	y, err2 := json.Marshal(b, json.Deterministic(true))
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

func (j *jobRun) processPolicy(row Row, meta db.Meta, snap db.Entry, t *tenantRow) {
	switch {
	case !snap.RadiusPresent:
		t.skip(msgNoRadius)
		return
	case snap.RadiusState == db.StateTerminated:
		t.skip(msgTerminated)
		return
	}
	want, expect := j.settings.Rules, []provisioner.Rule(nil)
	if j.kind == TenantUndo {
		before, after, ok := j.change(row, t)
		if !ok {
			return
		}
		if json.Unmarshal(before, &want) != nil || json.Unmarshal(after, &expect) != nil {
			t.fail(msgNoRecord)
			return
		}
	}
	tenant := j.job.TenantID
	var from []provisioner.Rule
	patched := false
	o, err := j.r.ops.Run(j.base, meta, row.IMSI, ledger.Step{
		Check: func(e db.Entry, exists bool) string {
			switch {
			case !exists || e.Deleted() || e.TenantID != tenant:
				return msgOutOfTenant
			case e.CheckNeeded:
				return msgCheck
			case !e.RadiusPresent:
				return msgNoRadius
			case e.RadiusState == db.StateTerminated:
				return msgTerminated
			}
			return ""
		},
		Call: func(ctx context.Context, _ db.Entry) error {
			cur, err := j.r.opts.PV.RadiusSubscriber(ctx, row.IMSI)
			if err != nil {
				return err
			}
			switch {
			case rulesEqual(cur.Rules, want):
				return errUnchanged
			case expect != nil && !rulesEqual(cur.Rules, expect):
				return errChangedSince
			}
			from, patched = cur.Rules, true
			_, err = j.r.opts.PV.UpdateRadiusSubscriber(ctx, row.IMSI, provisioner.RadiusSubscriberUpdate{Rules: want}, j.idemKey(row.IMSI)+"-rules")
			return err
		},
	})
	switch {
	case errors.Is(o.Err, errUnchanged):
		t.called = true
		return
	case errors.Is(o.Err, errChangedSince):
		t.called = true
		t.skip(msgChanged)
		return
	}
	ok := j.opOutcome(db.SideRadius, o, err, t, func(db.Entry, bool) bool { return false })
	if !ok && !(patched && o.Unknown) {
		return
	}
	// 結果が分からなくても、変える前の値は分かっているので記録する（元に戻すジョブは今の値と比べてから書く）。
	t.before, t.after = StateSet{}, StateSet{}
	j.recordPolicyChange(row, from, want, t)
	if ok {
		j.recordRow(audit.ActionPolicyUpdate, row.IMSI, tenant, map[string]any{"rules": map[string]any{"from": from, "to": want},
			"result": resultWord(o)})
	}
}

// recordPolicyChange は認可ポリシーの変える前と後のルールを書く（元に戻すジョブのときは書かない）。
func (j *jobRun) recordPolicyChange(row Row, from, to []provisioner.Rule, t *tenantRow) {
	// 行の結果の判定（changed）に使う印。状態のジョブと同じ StateSet を使い回すが、中身はルールを JSON で別に書く。
	t.after[db.SideRadius] = "rules"
	if j.kind == TenantUndo {
		return
	}
	before, err1 := json.Marshal(from, json.Deterministic(true))
	after, err2 := json.Marshal(to, json.Deterministic(true))
	if err := errors.Join(err1, err2); err != nil {
		j.r.opts.Log.Error("cannot encode the job change", "event_id", "JOB_DB_ERR", "job_id", j.job.ID, "imsi", row.IMSI)
		return
	}
	if err := j.r.opts.DB.RecordJobChange(j.base, j.job.ID, row.IMSI, before, after); err != nil {
		j.r.opts.Log.Error("cannot record the job change", "event_id", "JOB_DB_ERR", "job_id", j.job.ID, "imsi", row.IMSI, "error", err)
	}
}
