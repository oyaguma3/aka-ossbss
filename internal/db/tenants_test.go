package db

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
)

func TestTenantManagement(t *testing.T) {
	d := openTestDB(t)
	ctx := t.Context()
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	meta := Meta{Operator: "d@example.com", TraceID: "t1"}
	a, err := d.CreateTenant(ctx, "テナントA", meta)
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.CreateTenant(ctx, "テナントB", meta)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateTenant(ctx, "テナントA", meta); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate = %v", err)
	}
	if _, err := d.RenameTenant(ctx, b.ID, "テナントA", meta); !errors.Is(err, ErrConflict) {
		t.Errorf("rename to duplicate = %v", err)
	}
	if before, err := d.RenameTenant(ctx, b.ID, "テナント甲", meta); err != nil || before != "テナントB" {
		t.Fatalf("rename = %q, %v", before, err)
	}
	// 名前が変わらなければ状態の事実を書かない。
	if _, err := d.RenameTenant(ctx, b.ID, "テナント甲", meta); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RenameTenant(ctx, 999, "x", meta); !errors.Is(err, ErrNotFound) {
		t.Errorf("rename missing = %v", err)
	}
	// 件数つきの一覧（台帳の加入者は削除済みを数えない）。
	register(t, d, "001010000000001", a.ID)
	register(t, d, "001010000000002", a.ID)
	if err := d.WithSubscriber(ctx, "001010000000002", meta, func(l Ledger) error {
		return l.Apply(Change{Kind: ChangeDelete, Side: SideVecgen})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateAccount(ctx, "u@example.com", authz.TenantUser, a.ID, "d@example.com"); err != nil {
		t.Fatal(err)
	}
	list, err := d.ListTenantSummaries(ctx, Seek[int64]{Limit: 10})
	if err != nil || len(list) != 2 || list[0].Name != "テナントA" || list[0].Subscribers != 1 || list[0].Accounts != 1 ||
		list[1].Name != "テナント甲" || list[1].Subscribers != 0 || list[1].CreatedAt.IsZero() {
		t.Errorf("summaries = %+v, %v", list, err)
	}
	// 続きの位置（テナントの ID。並びは名前と ID の組）。後ろ向きは位置より前の行を返す。位置のテナントがなければ行を返さない。
	for i, c := range []struct {
		s    Seek[int64]
		want []int64
	}{
		{Seek[int64]{Limit: 1}, []int64{list[0].ID}},
		{Seek[int64]{Pos: list[0].ID, Limit: 10}, []int64{list[1].ID}},
		{Seek[int64]{Pos: list[1].ID, Limit: 10}, nil},
		{Seek[int64]{Pos: list[1].ID, Back: true, Limit: 10}, []int64{list[0].ID}},
		{Seek[int64]{Pos: list[0].ID, Back: true, Limit: 10}, nil},
		{Seek[int64]{Pos: 999, Limit: 10}, nil},
	} {
		l, err := d.ListTenantSummaries(ctx, c.s)
		var ids []int64
		for _, x := range l {
			ids = append(ids, x.ID)
		}
		if err != nil || !slices.Equal(ids, c.want) {
			t.Errorf("%d: seek %+v = %v, %v, want %v", i, c.s, ids, err, c.want)
		}
	}
	if s, err := d.TenantSummary(ctx, a.ID); err != nil || s.Accounts != 1 {
		t.Errorf("summary = %+v, %v", s, err)
	}
	if _, err := d.TenantSummary(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("summary missing = %v", err)
	}
	// 属するものが残っていれば削除できない。
	if err := d.DeleteTenant(ctx, a.ID, meta); !errors.Is(err, ErrInUse) {
		t.Errorf("delete in use = %v", err)
	}
	if err := d.DeleteTenant(ctx, b.ID, meta); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTenant(ctx, b.ID, meta); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete missing = %v", err)
	}
	// 削除したテナントは一覧に出さず、ID は使い回さない。名前は使い直せる。
	if l, _ := d.Tenants(ctx); len(l) != 1 || l[0].ID != a.ID {
		t.Errorf("tenants after delete = %+v", l)
	}
	if _, err := d.TenantSummary(ctx, b.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("summary of deleted = %v", err)
	}
	c, err := d.CreateTenant(ctx, "テナント甲", meta)
	if err != nil || c.ID <= b.ID {
		t.Errorf("recreate = %+v, %v", c, err)
	}
	// 削除したテナントには加入者を属させない。
	err = d.WithSubscriber(ctx, "001010000000009", meta, func(l Ledger) error {
		return l.Apply(Change{Kind: ChangeRegister, Side: SideVecgen, TenantID: b.ID, State: StateActive})
	})
	if !errors.Is(err, ErrTenantNotFound) {
		t.Errorf("register to deleted tenant = %v", err)
	}

	// テナントの状態の事実（作成 3、名前の変更 1、削除 1）。
	evs, err := d.ChargingEvents(ctx, "", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ev := range evs {
		if ev.IMSI == "" {
			got = append(got, fmt.Sprintf("%s %d %s→%s %s %s", ev.Event, ev.TenantID, ev.From, ev.To, ev.Operator, ev.TraceID))
		}
	}
	want := []string{
		fmt.Sprintf("tenant_created %d →テナントA d@example.com t1", a.ID),
		fmt.Sprintf("tenant_created %d →テナントB d@example.com t1", b.ID),
		fmt.Sprintf("tenant_updated %d テナントB→テナント甲 d@example.com t1", b.ID),
		fmt.Sprintf("tenant_deleted %d テナント甲→ d@example.com t1", b.ID),
		fmt.Sprintf("tenant_created %d →テナント甲 d@example.com t1", c.ID),
	}
	if !slices.Equal(got, want) {
		t.Errorf("tenant events =\n%v\nwant\n%v", got, want)
	}
}

// register は IMSI を vecgen 側に active で登録する（試験の準備）。
func register(t *testing.T, d *DB, imsi string, tenant int64) {
	t.Helper()
	if err := d.WithSubscriber(t.Context(), imsi, Meta{Operator: "d@example.com"}, func(l Ledger) error {
		return l.Apply(Change{Kind: ChangeRegister, Side: SideVecgen, TenantID: tenant, State: StateActive})
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAccountManagement(t *testing.T) {
	d := openTestDB(t)
	ctx := t.Context()
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	ta, _ := d.CreateTenant(ctx, "テナントA", Meta{})
	tb, _ := d.CreateTenant(ctx, "テナントB", Meta{})
	uid, err := d.CreateAccount(ctx, "u@example.com", authz.TenantUser, ta.ID, "b@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateAccount(ctx, "c@example.com", authz.Operator, 0, "d@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateAccount(ctx, "u@example.com", authz.Operator, 0, "d"); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate = %v", err)
	}
	// 役割とテナントの組み合わせは CHECK 制約でも守る。
	if _, err := d.CreateAccount(ctx, "x@example.com", authz.TenantUser, 0, "d"); err == nil {
		t.Error("tenant user without tenant was created")
	}
	if _, err := d.CreateAccount(ctx, "y@example.com", authz.TenantUser, 999, "d"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown tenant = %v", err)
	}
	u, err := d.AccountByID(ctx, uid)
	if err != nil || u.Email != "u@example.com" || u.TenantName != "テナントA" || u.CreatedBy != "b@example.com" || u.CreatedAt.IsZero() {
		t.Errorf("by id = %+v, %v", u, err)
	}
	if _, err := d.AccountByID(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing = %v", err)
	}
	all, _ := d.ListAccounts(ctx, AccountFilter{All: true}, Seek[int64]{Limit: 10})
	none, _ := d.ListAccounts(ctx, AccountFilter{NoTenant: true}, Seek[int64]{Limit: 10})
	inA, _ := d.ListAccounts(ctx, AccountFilter{TenantID: ta.ID}, Seek[int64]{Limit: 10})
	emails := func(l []Account) []string {
		var out []string
		for _, a := range l {
			out = append(out, a.Email)
		}
		return out
	}
	if !slices.Equal(emails(all), []string{"c@example.com", "u@example.com"}) || !slices.Equal(emails(none), []string{"c@example.com"}) ||
		!slices.Equal(emails(inA), []string{"u@example.com"}) {
		t.Errorf("accounts = %v / %v / %v", emails(all), emails(none), emails(inA))
	}
	// 続きの位置（アカウントの ID。並びはメールアドレス）。絞り込みと一緒にも使える。
	for i, c := range []struct {
		f    AccountFilter
		s    Seek[int64]
		want []string
	}{
		{AccountFilter{All: true}, Seek[int64]{Limit: 1}, []string{"c@example.com"}},
		{AccountFilter{All: true}, Seek[int64]{Pos: all[0].ID, Limit: 10}, []string{"u@example.com"}},
		{AccountFilter{All: true}, Seek[int64]{Pos: all[1].ID, Limit: 10}, nil},
		{AccountFilter{All: true}, Seek[int64]{Pos: all[1].ID, Back: true, Limit: 10}, []string{"c@example.com"}},
		{AccountFilter{All: true}, Seek[int64]{Pos: all[0].ID, Back: true, Limit: 10}, nil},
		{AccountFilter{TenantID: ta.ID}, Seek[int64]{Pos: all[0].ID, Limit: 10}, []string{"u@example.com"}},
		{AccountFilter{NoTenant: true}, Seek[int64]{Pos: all[1].ID, Back: true, Limit: 10}, []string{"c@example.com"}},
		{AccountFilter{All: true}, Seek[int64]{Pos: 99999, Limit: 10}, nil},
	} {
		l, err := d.ListAccounts(ctx, c.f, c.s)
		if err != nil || !slices.Equal(emails(l), c.want) {
			t.Errorf("%d: %+v seek %+v = %v, %v, want %v", i, c.f, c.s, emails(l), err, c.want)
		}
	}

	cur := AccountState{Role: authz.TenantUser, TenantID: ta.ID}
	// 画面を開いた後に変わっていたら何もしない。
	if err := d.UpdateAccount(ctx, uid, AccountState{Role: authz.TenantAdmin, TenantID: ta.ID}, AccountState{Role: authz.Operator}); !errors.Is(err, ErrNotFound) {
		t.Errorf("stale update = %v", err)
	}
	next := AccountState{Role: authz.TenantAdmin, TenantID: tb.ID}
	if err := d.UpdateAccount(ctx, uid, cur, next); err != nil {
		t.Fatal(err)
	}
	if u, _ := d.AccountByID(ctx, uid); u.Role != authz.TenantAdmin || u.TenantID != tb.ID {
		t.Errorf("updated = %+v", u)
	}
	// 運用担当にするとテナントは NULL。
	op := AccountState{Role: authz.Operator}
	if err := d.UpdateAccount(ctx, uid, next, op); err != nil {
		t.Fatal(err)
	}
	if err := d.SetAccountDisabled(ctx, uid, next, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("stale disable = %v", err)
	}
	if err := d.SetAccountDisabled(ctx, uid, op, true); err != nil {
		t.Fatal(err)
	}
	if u, _ := d.AccountByID(ctx, uid); !u.Disabled || u.TenantID != 0 {
		t.Errorf("disabled = %+v", u)
	}
	if err := d.DeleteAccount(ctx, uid, cur); !errors.Is(err, ErrNotFound) {
		t.Errorf("stale delete = %v", err)
	}
	if err := d.DeleteAccount(ctx, uid, op); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AccountByID(ctx, uid); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted = %v", err)
	}
}

func TestAuditList(t *testing.T) {
	d := openTestDB(t)
	ctx := t.Context()
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	ta, _ := d.CreateTenant(ctx, "テナントA", Meta{})

	// 監査ログの読み出し（新しい順、テナント・操作・続きの位置での絞り込み）。
	var times []time.Time
	for i, e := range []AuditEntry{
		{ActorEmail: "c@example.com", ActorRole: authz.Operator, TenantID: ta.ID, Action: "subscriber.create", Target: "001010000000001", Detail: map[string]any{"amf": "8000"}},
		{ActorEmail: "c@example.com", ActorRole: authz.Operator, Action: "client.create", Target: "#3", JobID: "j1"},
		{ActorEmail: "a@example.com", ActorRole: authz.TenantUser, TenantID: ta.ID, Action: "policy.suspend", Target: "001010000000001", TraceID: "t3"},
	} {
		id, at, err := d.InsertAudit(ctx, e)
		if err != nil || id < 1 || at.IsZero() {
			t.Fatalf("%d: %d %v %v", i, id, at, err)
		}
		times = append(times, at)
		// 時刻（now()）が次の行と同じにならないようにする。
		time.Sleep(2 * time.Millisecond)
	}
	all, err := d.ListAudit(ctx, AuditQuery{AllTenants: true}, Seek[int64]{Limit: 10})
	if err != nil || len(all) != 3 || all[0].Action != "policy.suspend" || all[0].TraceID != "t3" || all[0].ActorRole != authz.TenantUser ||
		all[2].Detail["amf"] != "8000" || all[1].TenantID != 0 || all[1].Detail == nil || all[1].JobID != "j1" {
		t.Fatalf("all = %+v, %v", all, err)
	}
	if l, _ := d.ListAudit(ctx, AuditQuery{TenantID: ta.ID}, Seek[int64]{Limit: 10}); len(l) != 2 {
		t.Errorf("tenant = %+v", l)
	}
	if l, _ := d.ListAudit(ctx, AuditQuery{NoTenant: true}, Seek[int64]{Limit: 10}); len(l) != 1 || l[0].Action != "client.create" {
		t.Errorf("no tenant = %+v", l)
	}
	if l, _ := d.ListAudit(ctx, AuditQuery{AllTenants: true, Action: "subscriber.create"}, Seek[int64]{Limit: 10}); len(l) != 1 {
		t.Errorf("action = %+v", l)
	}
	if l, _ := d.ListAudit(ctx, AuditQuery{AllTenants: true, ExcludeActions: []string{"subscriber.create"}}, Seek[int64]{Limit: 10}); len(l) != len(all)-1 {
		t.Errorf("exclude = %+v", l)
	}
	// 続きの位置: 一覧の順（新しい順）で「後ろ」は古い側。
	if l, _ := d.ListAudit(ctx, AuditQuery{AllTenants: true}, Seek[int64]{Pos: all[0].ID, Limit: 1}); len(l) != 1 || l[0].ID != all[1].ID {
		t.Errorf("older = %+v", l)
	}
	// 後ろ向き: 位置より新しいものを、位置に近い側から、新しい順で返す。
	if l, _ := d.ListAudit(ctx, AuditQuery{AllTenants: true}, Seek[int64]{Pos: all[2].ID, Back: true, Limit: 10}); len(l) != 2 || l[0].ID != all[0].ID || l[1].ID != all[1].ID {
		t.Errorf("newer = %+v", l)
	}
	if l, _ := d.ListAudit(ctx, AuditQuery{AllTenants: true}, Seek[int64]{Pos: all[2].ID, Back: true, Limit: 1}); len(l) != 1 || l[0].ID != all[1].ID {
		t.Errorf("newer, limit 1 = %+v", l)
	}
	if l, _ := d.ListAudit(ctx, AuditQuery{TenantID: ta.ID}, Seek[int64]{Pos: all[0].ID, Back: true, Limit: 10}); len(l) != 0 {
		t.Errorf("newer than the newest = %+v", l)
	}
	// 日時の範囲（From は含む、To は含まない）と、操作者の部分一致（大文字と小文字を区別しない。% と _ はその文字として探す）。
	for _, c := range []struct {
		name string
		q    AuditQuery
		want []int64
	}{
		{"from", AuditQuery{AllTenants: true, From: times[1]}, []int64{all[0].ID, all[1].ID}},
		{"to", AuditQuery{AllTenants: true, To: times[1]}, []int64{all[2].ID}},
		{"from and to", AuditQuery{AllTenants: true, From: times[1], To: times[2]}, []int64{all[1].ID}},
		{"empty range", AuditQuery{AllTenants: true, From: times[2].Add(time.Second)}, nil},
		{"actor", AuditQuery{AllTenants: true, Actor: "C@Example"}, []int64{all[1].ID, all[2].ID}},
		{"actor in a tenant", AuditQuery{TenantID: ta.ID, Actor: "example.com"}, []int64{all[0].ID, all[2].ID}},
		{"actor and time", AuditQuery{AllTenants: true, Actor: "c@", From: times[1]}, []int64{all[1].ID}},
		{"actor with a percent sign", AuditQuery{AllTenants: true, Actor: "%"}, nil},
		{"actor with an underscore", AuditQuery{AllTenants: true, Actor: "c_example"}, nil},
		{"actor with a backslash", AuditQuery{AllTenants: true, Actor: `\`}, nil},
	} {
		l, err := d.ListAudit(ctx, c.q, Seek[int64]{Limit: 10})
		var got []int64
		for _, r := range l {
			got = append(got, r.ID)
		}
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s = %v, %v, want %v", c.name, got, err, c.want)
		}
	}
	// 条件つきでも、続きの位置から両方向に読める。
	if l, _ := d.ListAudit(ctx, AuditQuery{AllTenants: true, Actor: "c@"}, Seek[int64]{Pos: all[1].ID, Limit: 10}); len(l) != 1 || l[0].ID != all[2].ID {
		t.Errorf("actor, older = %+v", l)
	}
	if l, _ := d.ListAudit(ctx, AuditQuery{AllTenants: true, From: times[0]}, Seek[int64]{Pos: all[2].ID, Back: true, Limit: 1}); len(l) != 1 || l[0].ID != all[1].ID {
		t.Errorf("from, newer = %+v", l)
	}
}
