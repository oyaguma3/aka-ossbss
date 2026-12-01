package bulk

import (
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

// queueTenant はテナント単位のジョブを待ちとして置く（テナント 10、テナントの管理者が出した）。
func (e *env) queueTenant(t *testing.T, kind Kind, st Settings, imsis []string, undoOf int64) int64 {
	t.Helper()
	st.TenantID = 10
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	e.s.mu.Lock()
	defer e.s.mu.Unlock()
	e.s.nextID++
	id := e.s.nextID
	sealed, err := e.k.Seal(EncodeTargets(imsis), AAD(id))
	if err != nil {
		t.Fatal(err)
	}
	e.s.jobs[id] = &db.Job{ID: id, Kind: string(kind), Target: db.TargetTenant, State: db.JobQueued, Settings: raw, Total: len(imsis),
		CreatedBy: "b@example.com", CreatedRole: string(authz.TenantAdmin), TenantID: 10, UndoOf: undoOf}
	e.s.sealed[id] = sealed
	return id
}

// both は両側にある加入者を台帳と下流に置く。
func (e *env) both(n int, tenant int64, v, r string) {
	e.s.subs[imsi(n)] = db.Entry{IMSI: imsi(n), TenantID: tenant, VecgenPresent: true, VecgenState: v, RadiusPresent: true, RadiusState: r,
		RadiusSourceID: "vecgen"}
	e.p.vecgen[imsi(n)], e.p.radius[imsi(n)] = v, r
}

// writes は下流の書き込みの呼び出し（操作と IMSI だけ）を返す。
func (e *env) writes() []string {
	var out []string
	for _, c := range e.p.callList() {
		f := strings.Fields(c)
		out = append(out, f[0]+" "+f[1])
	}
	return out
}

func imsis(ns ...int) []string {
	var out []string
	for _, n := range ns {
		out = append(out, imsi(n))
	}
	return out
}

func TestTenantStateStop(t *testing.T) {
	e := newEnv(t, 1)
	e.both(1, 10, db.StateActive, db.StateActive)
	e.both(2, 10, db.StateInactive, db.StateInactive)                                                           // 変更なし
	e.both(3, 10, db.StateTerminated, db.StateActive)                                                           // radius 側だけ止める（vecgen 側は解約）
	e.s.subs[imsi(4)] = db.Entry{IMSI: imsi(4), TenantID: 10, VecgenPresent: true, VecgenState: db.StateActive} // 片側だけ
	e.p.vecgen[imsi(4)] = db.StateActive
	e.both(5, 20, db.StateActive, db.StateActive) // 投入の後に別のテナントに属した
	e.both(6, 10, db.StateActive, db.StateActive)
	e.s.subs[imsi(6)] = func(x db.Entry) db.Entry { x.CheckNeeded = true; return x }(e.s.subs[imsi(6)])
	e.both(7, 10, db.StateTerminated, db.StateTerminated) // 両側とも解約

	id := e.queueTenant(t, TenantState, Settings{State: db.StateInactive, Reason: "保守"}, imsis(1, 2, 3, 4, 5, 6, 7), 0)
	e.run(t, db.TargetTenant)

	j := e.s.job(id)
	if j.State != db.JobCompleted {
		t.Fatalf("state = %s (%s)", j.State, j.Reason)
	}
	wantCounts(t, j, db.JobCounts{OK: 3, Unchanged: 1, Skipped: 2, Failed: 1})
	// 止めるときは radius 側を先に。変えない側は呼ばない。
	want := []string{"radius.state.inactive " + imsi(1), "vecgen.state.inactive " + imsi(1), "radius.state.inactive " + imsi(3),
		"vecgen.state.inactive " + imsi(4)}
	if got := e.writes(); !slices.Equal(got, want) {
		t.Errorf("writes = %q, want %q", got, want)
	}
	if got, _ := e.s.entry(imsi(1)); got.VecgenState != db.StateInactive || got.RadiusState != db.StateInactive {
		t.Errorf("ledger 1 = %+v", got)
	}
	// 変えた加入者だけ、変える前と後の値を残す。
	if len(e.s.changes[id]) != 3 {
		t.Errorf("changes = %d", len(e.s.changes[id]))
	}
	c := e.s.changes[id][imsi(3)]
	if string(c[0]) != `{"radius":"active"}` || string(c[1]) != `{"radius":"inactive"}` {
		t.Errorf("change 3 = %s → %s", c[0], c[1])
	}
	// 飛ばした・失敗の行は理由つきで残し、変更なしは残さない。
	rows := e.s.jobRows(id)
	var got []string
	for _, r := range rows {
		got = append(got, r.IMSI[len(r.IMSI)-1:]+":"+r.Result)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"5:skipped", "6:failed", "7:skipped"}) {
		t.Errorf("rows = %v", got)
	}
	// 監査ログの役割は出した利用者の役割（TB2）、行の操作は subscriber.state に job_id。
	var states int
	for _, a := range e.s.audit {
		if a.ActorRole != authz.TenantAdmin || a.TenantID != 10 {
			t.Errorf("audit %s: role %s tenant %d", a.Action, a.ActorRole, a.TenantID)
		}
		if a.Action == "subscriber.state" && a.JobID == "1" {
			states++
		}
	}
	if states != 4 {
		t.Errorf("subscriber.state = %d", states)
	}
}

func TestTenantStateActivateOrder(t *testing.T) {
	e := newEnv(t, 1)
	e.both(1, 10, db.StateInactive, db.StateInactive)
	e.queueTenant(t, TenantState, Settings{State: db.StateActive}, imsis(1), 0)
	e.run(t, db.TargetTenant)
	want := []string{"vecgen.state.active " + imsi(1), "radius.state.active " + imsi(1)}
	if got := e.writes(); !slices.Equal(got, want) {
		t.Errorf("writes = %q, want %q", got, want)
	}
}

func TestTenantTerminateAndUndo(t *testing.T) {
	e := newEnv(t, 1)
	e.both(1, 10, db.StateActive, db.StateActive)
	e.both(2, 10, db.StateInactive, db.StateActive)
	e.both(3, 10, db.StateActive, db.StateActive)
	e.both(4, 10, db.StateTerminated, db.StateTerminated) // もともと解約（変更なし。戻しの対象にならない）
	id := e.queueTenant(t, TenantTerminate, Settings{Reason: "契約の終了"}, imsis(1, 2, 3, 4), 0)
	e.run(t, db.TargetTenant)
	wantCounts(t, e.s.job(id), db.JobCounts{OK: 3, Unchanged: 1})
	if got, _ := e.s.entry(imsi(2)); got.VecgenState != db.StateTerminated || got.RadiusState != db.StateTerminated {
		t.Fatalf("ledger 2 = %+v", got)
	}

	// 3 はその後に radius 側を戻された（このジョブの書いた値でない）。
	x := e.s.subs[imsi(3)]
	x.RadiusState = db.StateInactive
	e.s.subs[imsi(3)], e.p.radius[imsi(3)] = x, db.StateInactive

	e.p.calls = nil
	undo := e.queueTenant(t, TenantUndo, Settings{UndoKind: TenantTerminate, Reason: "誤り"}, imsis(1, 2, 3), id)
	e.run(t, db.TargetTenant)
	wantCounts(t, e.s.job(undo), db.JobCounts{OK: 3})
	for n, want := range map[int][2]string{1: {db.StateActive, db.StateActive}, 2: {db.StateInactive, db.StateActive},
		3: {db.StateActive, db.StateInactive}} {
		got, _ := e.s.entry(imsi(n))
		if got.VecgenState != want[0] || got.RadiusState != want[1] {
			t.Errorf("ledger %d = %s/%s, want %v", n, got.VecgenState, got.RadiusState, want)
		}
	}
	// 解約からは戻してから使い始める。戻す・使い始めるは vecgen 側を先に。
	want := []string{"vecgen.reinstate " + imsi(1), "radius.reinstate " + imsi(1), "vecgen.state.active " + imsi(1), "radius.state.active " + imsi(1)}
	if got := e.writes(); !slices.Equal(got[:4], want) {
		t.Errorf("writes = %q", got)
	}
	// 3 の radius 側は「その後に変わった」として飛ばし、vecgen 側だけ戻した（行は変えたとして数える）。
	if e.s.changes[undo] != nil {
		t.Error("an undo job recorded changes")
	}
}

func TestTenantUndoSkipsChanged(t *testing.T) {
	e := newEnv(t, 1)
	e.both(1, 10, db.StateActive, db.StateActive)
	id := e.queueTenant(t, TenantState, Settings{State: db.StateInactive}, imsis(1), 0)
	e.run(t, db.TargetTenant)
	// その後に別の操作で両側を解約にした。
	x := e.s.subs[imsi(1)]
	x.VecgenState, x.RadiusState = db.StateTerminated, db.StateTerminated
	e.s.subs[imsi(1)] = x
	undo := e.queueTenant(t, TenantUndo, Settings{UndoKind: TenantState}, imsis(1), id)
	e.run(t, db.TargetTenant)
	wantCounts(t, e.s.job(undo), db.JobCounts{Skipped: 1})
	if rows := e.s.jobRows(undo); len(rows) != 1 || !strings.Contains(rows[0].Reason, "別の操作で変わった") {
		t.Errorf("rows = %+v", rows)
	}
}

func TestTenantPolicyAndUndo(t *testing.T) {
	e := newEnv(t, 1)
	old := []provisioner.Rule{{TenantID: 10, NASID: "*", SSIDs: []string{"*"}}}
	want := []provisioner.Rule{{TenantID: 10, NASID: "ap-*", SSIDs: []string{"corp"}, VLANID: 100}}
	for n := 1; n <= 3; n++ {
		e.both(n, 10, db.StateActive, db.StateActive)
		e.p.rulesOf[imsi(n)] = old
	}
	e.p.rulesOf[imsi(2)] = want                                                                                 // 変更なし
	e.both(4, 10, db.StateActive, db.StateTerminated)                                                           // 解約なので飛ばす
	e.s.subs[imsi(5)] = db.Entry{IMSI: imsi(5), TenantID: 10, VecgenPresent: true, VecgenState: db.StateActive} // radius 側なし
	id := e.queueTenant(t, TenantPolicy, Settings{Rules: want}, imsis(1, 2, 3, 4, 5), 0)
	e.run(t, db.TargetTenant)
	wantCounts(t, e.s.job(id), db.JobCounts{OK: 2, Unchanged: 1, Skipped: 2})
	if !rulesEqual(e.p.rulesOf[imsi(1)], want) || !rulesEqual(e.p.rulesOf[imsi(3)], want) {
		t.Errorf("rules = %+v", e.p.rulesOf)
	}
	if len(e.s.changes[id]) != 2 {
		t.Fatalf("changes = %d", len(e.s.changes[id]))
	}
	var detail map[string]any
	for _, a := range e.s.audit {
		if a.Action == auditPolicy && a.Target == imsi(1) {
			detail = a.Detail
		}
	}
	if r, ok := detail["rules"].(map[string]any); !ok || r["from"] == nil || r["to"] == nil {
		t.Errorf("audit detail = %v", detail)
	}

	// 3 はその後に別のルールにされた。1 だけ戻す。
	e.p.rulesOf[imsi(3)] = []provisioner.Rule{{TenantID: 10, NASID: "x", SSIDs: []string{"y"}}}
	undo := e.queueTenant(t, TenantUndo, Settings{UndoKind: TenantPolicy}, imsis(1, 3), id)
	e.run(t, db.TargetTenant)
	wantCounts(t, e.s.job(undo), db.JobCounts{OK: 1, Skipped: 1})
	if !rulesEqual(e.p.rulesOf[imsi(1)], old) || rulesEqual(e.p.rulesOf[imsi(3)], old) {
		t.Errorf("rules after undo = %+v", e.p.rulesOf)
	}
}

const auditPolicy = "subscriber.radius.rules"

func TestDecodeTargets(t *testing.T) {
	rows, ok := DecodeTargets(EncodeTargets(imsis(1, 2)))
	if !ok || len(rows) != 2 || rows[1].Line != 2 || rows[1].IMSI != imsi(2) {
		t.Errorf("rows = %+v, %v", rows, ok)
	}
	if _, ok := DecodeTargets([]byte("123\n")); ok {
		t.Error("accepted a bad IMSI")
	}
}
