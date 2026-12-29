package web

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/oyaguma3/aka-ossbss/internal/audit"
	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/dnscheck"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
	"github.com/oyaguma3/aka-ossbss/internal/radsec"
)

// RadSec の受け口の画面（設計概要 §13。段階 4-3 の OB11〜OB13、OB21）。画面は DB の望む状態を書いて版を上げるだけで、エッジには触らない（OB3）。
// エッジへ送るのは中央の整合のループ（internal/radsec）の役目。例外は読み出し（ログ、最後の接続）と再起動。radsec-ca は発行の結果をすぐ渡すので同期で呼ぶ。

// RadsecStore は RadSec の画面が使う DB の操作。*db.DB が満たす。
type RadsecStore interface {
	Edges(ctx context.Context) ([]db.Edge, error)
	DNSChecks(ctx context.Context) ([]db.DNSCheck, error)
	EdgeByID(ctx context.Context, id string) (db.Edge, error)
	CreateEdge(ctx context.Context, e db.Edge, by string) error
	UpdateEdge(ctx context.Context, e db.Edge) (db.Edge, error)
	DeleteEdge(ctx context.Context, id string) error
	TenantRadsec(ctx context.Context, tenant int64) (db.TenantRadsec, error)
	ReleasedRadsec(ctx context.Context, tenant int64) (db.TenantRadsec, error)
	SlugUsed(ctx context.Context, slug string) (bool, error)
	EnableRadsec(ctx context.Context, tenant int64, slug, caCertificate, by string) (db.TenantRadsec, error)
	SetRadsecSources(ctx context.Context, tenant int64, cidrs []string) ([]string, error)
	SetSharedMatch(ctx context.Context, tenant int64, attr, pattern string) error
	RequestApply(ctx context.Context, tenant int64) (int64, error)
	MarkRadsecCADisabled(ctx context.Context, tenant int64) error
	Placements(ctx context.Context, tenant int64) ([]db.Placement, error)
	EdgePlacements(ctx context.Context, edge string) ([]db.Placement, error)
	AddPlacement(ctx context.Context, tenant int64, edge, slot, by string) (db.Placement, error)
	RemovePlacement(ctx context.Context, tenant, id int64) (db.Placement, error)
	StartMove(ctx context.Context, tenant, id int64, edge, by string) (db.Placement, error)
	FinishMove(ctx context.Context, tenant, id int64) (db.Placement, error)
	CancelMove(ctx context.Context, tenant, id int64) (db.Placement, error)
	RadsecOverviews(ctx context.Context) ([]db.RadsecOverview, error)
	APs(ctx context.Context, tenant int64) ([]db.AP, error)
	APByID(ctx context.Context, tenant, id int64) (db.AP, error)
	CheckAPName(ctx context.Context, tenant int64, name, nasID string) error
	CreateAP(ctx context.Context, a db.AP, cert db.APCert) (db.AP, error)
	AddAPCert(ctx context.Context, tenant, ap int64, cert db.APCert) error
	MarkAPCertRevoked(ctx context.Context, tenant, ap int64, serial, reason string) error
	DeleteAP(ctx context.Context, tenant, id int64) (bool, error)
	NASIDs(ctx context.Context, tenant int64) ([]string, error)
	BroughtCAs(ctx context.Context, tenant int64) ([]db.BroughtCA, error)
	AddBroughtCA(ctx context.Context, b db.BroughtCA, matchAttr, matchPattern string) error
	SetBroughtHasCRL(ctx context.Context, tenant int64, caID string, has bool, matchAttr, matchPattern string) error
	StartRemoveBrought(ctx context.Context, tenant int64, caID string) error
	RequestRetry(ctx context.Context, tenant, id int64) error
	ExpiringAPCerts(ctx context.Context, before time.Time) ([]db.ExpiringAPCert, error)
	// 以下はコンテナのひな形を段階的に届ける反映し直し（段階 6-0 の U6-8）。
	EdgeRollouts(ctx context.Context, edge string, limit int) ([]db.Rollout, error)
	CreateRollout(ctx context.Context, edge, mode, by string, items []db.Placement) (db.Rollout, error)
	ResumeRollout(ctx context.Context, edge string, rollout int64) error
	CancelRollout(ctx context.Context, edge string, rollout int64) error
}

// slugPattern はテナントの slug・エッジの ID・AP の名前の形（radsec-edge §8.1）。
var slugPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)

const (
	msgSlugForm    = "小文字の英数字と - で、32 文字まで（先頭と末尾は英数字）にしてください。"
	maxEdgeNameLen = 100
	// maxRadsecCIDRs は送信元の範囲の数の上限（エッジの宣言の上限）。
	maxRadsecCIDRs = 32
	// radsecStatusTimeout は aka-provisioner の状態を読む上限（DNS のドメインと接続の状態）。
	radsecStatusTimeout = 10 * time.Second
)

// wakeAfter はハンドラーの後に中央の整合のループを起こす（断った要求でも起こすだけで害はない）。
func (h *Handler) wakeAfter(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		next(w, r)
		if h.radsecLoop != nil {
			h.radsecLoop.Wake()
		}
	}
}

// radsecFailure は radsec-ca とエッジの呼び出しの誤りを画面の文にする。下流の 4xx の詳しい文（radsec-ca は日本語で返す）があれば、それを使う。
func (h *Handler) radsecFailure(r *http.Request, err error) string {
	if e, ok := errors.AsType[*provisioner.Error](err); ok && e.Status >= 400 && e.Status < 500 && e.Problem.Detail != "" && e.Problem.Downstream != "" {
		return downstreamLabel(e.Problem.Downstream) + ": " + e.Problem.Detail
	}
	return h.apiError(r, err, "").Message
}

// radsecStatus は aka-provisioner の状態を読む（画面が待ちすぎないよう上限を短くする）。読めなければ false。
func (h *Handler) radsecStatus(r *http.Request) (provisioner.Status, bool) {
	ctx, cancel := context.WithTimeout(r.Context(), radsecStatusTimeout)
	defer cancel()
	st, err := h.pv.Status(ctx)
	if err != nil {
		h.log.Warn("provisioner status", "error", err)
		return provisioner.Status{}, false
	}
	return st, true
}

// dnsDomain は名前のドメインを radsec-ca の /status から読む。
func dnsDomain(st provisioner.Status) string { return st.DNSDomain() }

// edgeDNSName はエッジの DNS の名前（A レコード）、slotDNSName はスロットの DNS の名前（エッジの名前への CNAME）。
func edgeDNSName(edge, domain string) string       { return dnscheck.EdgeName(edge, domain) }
func slotDNSName(slot, slug, domain string) string { return dnscheck.SlotName(slot, slug, domain) }

// dnsRecord は DNS に登録する 1 件。
type dnsRecord struct {
	Name, Type, Value, Note string
	// Check は名前を確かめた結果（まだ確かめていなければ nil。v1.5.1）。
	Check *dnsView
}

// dnsView は DNS の名前を確かめた結果の見せ方。
type dnsView struct {
	db.DNSCheck
	// Label は状態の名前、Badge はバッジの色のクラス。Problem は警告に数えるか（登録待ちでない未登録と、食い違い）。
	Label, Badge string
	Problem      bool
}

// dnsViewOf は確かめた結果を見せ方に直す。
func dnsViewOf(c db.DNSCheck, now time.Time) *dnsView {
	v := &dnsView{DNSCheck: c, Problem: c.Problem(now)}
	switch {
	case c.State == db.DNSOK:
		v.Label, v.Badge = "一致", "badge-success badge-outline"
	case c.Pending(now):
		v.Label, v.Badge = "登録待ち", "badge-ghost"
	case c.State == db.DNSMissing:
		v.Label, v.Badge = "未登録", "badge-error"
	case c.State == db.DNSMismatch:
		v.Label, v.Badge = "食い違い", "badge-error"
	default:
		v.Label, v.Badge = "確かめられない", "badge-warning"
	}
	return v
}

// dnsChecks は DNS の名前を確かめた結果を名前から引けるようにして返す。読めなければ空（画面は結果なしで出す）。
func (h *Handler) dnsChecks(ctx context.Context) map[string]db.DNSCheck {
	cs, err := h.radsec.DNSChecks(ctx)
	if err != nil {
		h.log.Warn("dns checks", "error", err)
		return nil
	}
	out := make(map[string]db.DNSCheck, len(cs))
	for _, c := range cs {
		out[c.Name] = c
	}
	return out
}

// withChecks はレコードに確かめた結果を付ける。
func withChecks(recs []dnsRecord, checks map[string]db.DNSCheck, now time.Time) []dnsRecord {
	for i := range recs {
		if c, ok := checks[recs[i].Name]; ok {
			recs[i].Check = dnsViewOf(c, now)
		}
	}
	return recs
}

// markNotReady は、名前がまだ引けない接続先に印を付ける（テナントの利用者にも出す。DN7）。
func markNotReady(eps []slotEndpoint, checks map[string]db.DNSCheck) []slotEndpoint {
	for i := range eps {
		if c, ok := checks[eps[i].Name]; ok && eps[i].Name != "" && c.State == db.DNSMissing {
			eps[i].NotReady = true
		}
	}
	return eps
}

// slotRecords は配置の DNS のレコードを返す。移動の途中は、新しい配置の行で書き換えの先を示す（古い配置の行は出さない）。
func slotRecords(slug, domain string, ps []db.Placement) []dnsRecord {
	var out []dnsRecord
	movedAway := map[int64]bool{}
	for _, p := range ps {
		if p.Replaces != 0 {
			movedAway[p.Replaces] = true
		}
	}
	for _, p := range ps {
		if p.Removing() || movedAway[p.ID] {
			continue
		}
		rec := dnsRecord{Name: slotDNSName(p.Slot, slug, domain), Type: "CNAME", Value: edgeDNSName(p.EdgeID, domain)}
		if p.Replaces != 0 {
			rec.Note = "移動の途中です。新しいエッジが反映してから、この向け先に書き換えてください。"
		}
		out = append(out, rec)
	}
	return out
}

// slotEndpoint は AP に設定するスロットごとの接続先（段階 6-5 の A6-14）。Name は DNS の名前（ドメインが分からなければ空）、
// Addr はエッジの台帳の公開のアドレス（名前を書けない AP が書く）。移動の途中は、NewAddr に新しいエッジのアドレスを入れる。
// A・B にも出すので、エッジの ID は持たない（OB16）。
type slotEndpoint struct {
	Slot, Name, Addr, NewAddr string
	// NotReady は、名前がまだ DNS で引けないか（登録を待っている。v1.5.1 の DN7）。
	NotReady bool
}

// slotEndpoints は配置からスロットごとの接続先を作る（スロットの順）。addrs はエッジの ID から公開のアドレス。
func slotEndpoints(slug, domain string, ps []db.Placement, addrs map[string]string) []slotEndpoint {
	var out []slotEndpoint
	for _, s := range db.RadsecSlots() {
		var cur, next *db.Placement
		for _, p := range ps {
			switch {
			case p.Slot != s || p.Removing():
			case p.Replaces != 0:
				next = &p
			default:
				cur = &p
			}
		}
		if cur == nil {
			cur, next = next, nil
		}
		if cur == nil {
			continue
		}
		ep := slotEndpoint{Slot: s, Addr: addrs[cur.EdgeID]}
		if domain != "" {
			ep.Name = slotDNSName(s, slug, domain)
		}
		if next != nil {
			ep.NewAddr = addrs[next.EdgeID]
		}
		out = append(out, ep)
	}
	return out
}

// edgeAddrs はエッジの ID から公開のアドレスを返す（AP に設定する接続先に出す）。
func (h *Handler) edgeAddrs(ctx context.Context) (map[string]string, error) {
	edges, err := h.radsec.Edges(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(edges))
	for _, e := range edges {
		out[e.ID] = e.PublicAddr
	}
	return out, nil
}

// ---- エッジの台帳 ----

// edgeForm はエッジのフォームの値と誤り。
type edgeForm struct {
	ID, Name, Capacity, PublicAddr, AuthUpstream, AcctUpstream string
	Errors                                                     fieldErrors
}

func (f edgeForm) edge() db.Edge {
	capacity, _ := strconv.Atoi(f.Capacity)
	return db.Edge{ID: f.ID, Name: f.Name, Capacity: capacity, PublicAddr: f.PublicAddr, AuthUpstream: f.AuthUpstream, AcctUpstream: f.AcctUpstream}
}

func formOfEdge(e db.Edge) edgeForm {
	return edgeForm{ID: e.ID, Name: e.Name, Capacity: strconv.Itoa(e.Capacity), PublicAddr: e.PublicAddr, AuthUpstream: e.AuthUpstream, AcctUpstream: e.AcctUpstream, Errors: fieldErrors{}}
}

// readEdgeForm はエッジのフォームを読んで確かめる（ID は作るときだけ）。
func readEdgeForm(r *http.Request, withID bool) edgeForm {
	pf := r.PostForm
	f := edgeForm{ID: strings.TrimSpace(pf.Get("id")), Name: strings.TrimSpace(pf.Get("name")), Capacity: strings.TrimSpace(pf.Get("capacity")),
		PublicAddr: strings.TrimSpace(pf.Get("publicAddr")), AuthUpstream: strings.TrimSpace(pf.Get("authUpstream")), AcctUpstream: strings.TrimSpace(pf.Get("acctUpstream")),
		Errors: fieldErrors{}}
	if withID && !slugPattern.MatchString(f.ID) {
		f.Errors["id"] = "ID は " + msgSlugForm
	}
	if f.Name == "" || utf8.RuneCountInString(f.Name) > maxEdgeNameLen {
		f.Errors["name"] = fmt.Sprintf("名前は 1〜%d 文字で入力してください。", maxEdgeNameLen)
	}
	if n, err := strconv.Atoi(f.Capacity); err != nil || n < 1 || n > 2000 {
		f.Errors["capacity"] = "容量は 1〜2000 の数で入力してください。"
	}
	if _, err := netip.ParseAddr(f.PublicAddr); err != nil {
		f.Errors["publicAddr"] = "公開のアドレスは IP アドレスで入力してください。"
	}
	for name, v := range map[string]string{"authUpstream": f.AuthUpstream, "acctUpstream": f.AcctUpstream} {
		if _, err := netip.ParseAddrPort(v); err != nil {
			f.Errors[name] = "上流は IP アドレス:ポートで入力してください（ホスト名は使えません）。"
		}
	}
	return f
}

type edgesData struct {
	Edges     []db.Edge
	Form      edgeForm
	Domain    string
	Status    map[string]provisioner.DownstreamStatus
	Message   string
	Error     string
	CanManage bool
}

// edgeStatuses は aka-provisioner の状態から、エッジごとの状態を引く表を作る（キーはエッジの ID）。
func edgeStatuses(st provisioner.Status) map[string]provisioner.DownstreamStatus {
	out := map[string]provisioner.DownstreamStatus{}
	for _, d := range st.Downstreams {
		if id, ok := strings.CutPrefix(string(d.Name), "edge:"); ok {
			out[id] = d
		}
	}
	return out
}

// defaultEdgeForm は新しいエッジのフォームの初期値（上流は今あるエッジと同じ値を入れておく）。
func (h *Handler) defaultEdgeForm(edges []db.Edge) edgeForm {
	f := edgeForm{Capacity: strconv.Itoa(h.edgeCapacity), Errors: fieldErrors{}}
	if len(edges) > 0 {
		f.AuthUpstream, f.AcctUpstream = edges[0].AuthUpstream, edges[0].AcctUpstream
	}
	return f
}

func (h *Handler) renderEdges(w http.ResponseWriter, r *http.Request, status int, d edgesData) {
	ctx, cancel := dbContext(r)
	edges, err := h.radsec.Edges(ctx)
	cancel()
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	d.Edges, d.CanManage = edges, can(r, authz.EdgeManage)
	if d.Form.Errors == nil {
		d.Form = h.defaultEdgeForm(edges)
	}
	if st, ok := h.radsecStatus(r); ok {
		d.Status, d.Domain = edgeStatuses(st), dnsDomain(st)
	}
	h.renderPart(w, r, status, "edges", "edges-section", "エッジ", d)
}

func (h *Handler) edgeList(w http.ResponseWriter, r *http.Request) {
	if !h.requireOp(w, r, authz.EdgeView) {
		return
	}
	d := edgesData{}
	if r.URL.Query().Get("deleted") == "1" {
		d.Message = "エッジを台帳から消しました。"
	}
	h.renderEdges(w, r, http.StatusOK, d)
}

func (h *Handler) edgeCreate(w http.ResponseWriter, r *http.Request) {
	if !h.requireOp(w, r, authz.EdgeManage) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "入力を読み取れませんでした。")
		return
	}
	f := readEdgeForm(r, true)
	if len(f.Errors) > 0 {
		h.renderEdges(w, r, http.StatusBadRequest, edgesData{Form: f})
		return
	}
	// ID は aka-provisioner の登録簿にある値だけを受ける（綴りの誤りを防ぐ。読めないときも断る。OB11）。
	st, ok := h.radsecStatus(r)
	if !ok {
		h.renderEdges(w, r, http.StatusBadGateway, edgesData{Form: f, Error: "aka-provisioner に接続できないので、登録簿を確かめられません。"})
		return
	}
	if _, found := edgeStatuses(st)[f.ID]; !found {
		f.Errors["id"] = "aka-provisioner の登録簿にこの ID のエッジがありません。先に登録簿に足して SIGHUP を送ってください（aka-provisioner の運用ガイド 3.6）。"
		h.renderEdges(w, r, http.StatusBadRequest, edgesData{Form: f})
		return
	}
	ctx, cancel := dbContext(r)
	err := h.radsec.CreateEdge(ctx, f.edge(), userFrom(r.Context()).Email)
	cancel()
	switch {
	case errors.Is(err, db.ErrConflict):
		f.Errors["id"] = "この ID のエッジは既に台帳にあります。"
		h.renderEdges(w, r, http.StatusConflict, edgesData{Form: f})
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	h.record(r, audit.ActionEdgeCreate, f.ID, authz.NoTenant, map[string]any{"name": f.Name, "capacity": f.edge().Capacity, "publicAddr": f.PublicAddr})
	h.renderEdges(w, r, http.StatusOK, edgesData{Message: "エッジ " + f.ID + " を台帳に足しました。"})
}

type edgeData struct {
	// Tab は開いているタブ（edgeTabOverview・edgeTabTenants・edgeTabRollouts。UI11）。
	Tab        string
	Edge       db.Edge
	Form       edgeForm
	Status     provisioner.DownstreamStatus
	Registered bool
	Domain     string
	Tenants    []edgeTenantRow
	Message    string
	Error      string
	CanManage  bool
	// CanOperate は反映し直しを使えるか（運用担当・システム管理者）。Stale はひな形か設定の書き方が古いテナント（段階 6-0 の U6-7）。
	// Choices は反映し直しで選べる行（古いテナントと、その後に今の形で前の形に戻せるテナント。反映し直した後に前の形へ戻せるように。U6-14）。
	// Rollouts はこのエッジの反映し直し（動いている・止まっているものが先頭）。
	CanOperate bool
	Stale      []edgeTenantRow
	Choices    []edgeTenantRow
	Rollouts   []rolloutView
}

// edgeTenantRow はエッジに置いたテナントの 1 行。
type edgeTenantRow struct {
	db.Placement
	TenantName string
	// Failed は反映に失敗したか、宣言や証明書を送れていないか。
	Failed bool
}

// rolloutView は反映し直しの表示（1 件ずつにテナントの名前を付ける）。
type rolloutView struct {
	db.Rollout
	Names map[int64]string
}

// ModeLabel は反映し直しの種類の表示。
func (r rolloutView) ModeLabel() string {
	if r.Mode == provisioner.TemplatePrevious {
		return "前の形に戻す"
	}
	return "今の形で反映し直す"
}

// StateLabel は反映し直しの状態の表示。
func (r rolloutView) StateLabel() string {
	switch r.State {
	case db.RolloutRunning:
		return "進めています"
	case db.RolloutStopped:
		return "止まりました"
	case db.RolloutDone:
		return "終わりました"
	case db.RolloutCanceled:
		return "取り消しました"
	}
	return r.State
}

// rolloutItemLabel は 1 件の状態の表示。
func rolloutItemLabel(state string) string {
	switch state {
	case db.RolloutItemWaiting:
		return "待ち"
	case db.RolloutItemApplying:
		return "反映中"
	case db.RolloutItemOK:
		return "成功"
	case db.RolloutItemFailed:
		return "失敗"
	case db.RolloutItemSkipped:
		return "飛ばした"
	}
	return state
}

// エッジの詳細のタブ（UI11）。操作の結果は、その操作のあるタブを描く。
const (
	edgeTabOverview = "overview" // 状態、エッジにしかないテナント、設定の変更、削除
	edgeTabTenants  = "tenants"  // 置いているテナント
	edgeTabRollouts = "rollouts" // ひな形と反映し直し
)

// rolloutLimit はエッジの詳細に出す反映し直しの数。
const rolloutLimit = 5

func (h *Handler) renderEdge(w http.ResponseWriter, r *http.Request, id, tab string, status int, mutate func(*edgeData)) {
	ctx, cancel := dbContext(r)
	defer cancel()
	e, err := h.radsec.EdgeByID(ctx, id)
	switch {
	case errors.Is(err, db.ErrNotFound):
		h.renderErrorLink(w, r, http.StatusNotFound, "エッジが見つかりません。", "/edges", "エッジの一覧へ")
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	ps, err := h.radsec.EdgePlacements(ctx, id)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	t, err := h.tenants(r)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	d := edgeData{Tab: tab, Edge: e, Form: formOfEdge(e), CanManage: can(r, authz.EdgeManage), CanOperate: can(r, authz.EdgeOperate)}
	var back []edgeTenantRow
	for _, p := range ps {
		row := edgeTenantRow{Placement: p, TenantName: t.Name(p.TenantID), Failed: applyFailed(p.ApplyResult)}
		d.Tenants = append(d.Tenants, row)
		switch {
		case p.Removing():
		case p.TemplateStale():
			d.Stale = append(d.Stale, row)
		case p.CanRollback:
			back = append(back, row)
		}
	}
	d.Choices = slices.Concat(d.Stale, back)
	rs, err := h.radsec.EdgeRollouts(ctx, id, rolloutLimit)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	for _, ro := range rs {
		v := rolloutView{Rollout: ro, Names: map[int64]string{}}
		for _, it := range ro.Items {
			v.Names[it.TenantID] = t.Name(it.TenantID)
		}
		d.Rollouts = append(d.Rollouts, v)
	}
	if st, ok := h.radsecStatus(r); ok {
		d.Status, d.Registered = edgeStatuses(st)[id]
		d.Domain = dnsDomain(st)
	}
	if mutate != nil {
		mutate(&d)
	}
	h.renderPart(w, r, status, "edge", "edge-detail", "エッジ "+id, d)
}

func (h *Handler) edge(w http.ResponseWriter, r *http.Request) {
	if !h.requireOp(w, r, authz.EdgeView) {
		return
	}
	h.renderEdge(w, r, r.PathValue("id"), edgeTabOverview, http.StatusOK, nil)
}

// edgeTab はエッジの詳細の、概要のほかのタブ（置いているテナント、ひな形と反映し直し）。
func (h *Handler) edgeTab(tab string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.requireOp(w, r, authz.EdgeView) {
			return
		}
		h.renderEdge(w, r, r.PathValue("id"), tab, http.StatusOK, nil)
	}
}

func (h *Handler) edgeUpdate(w http.ResponseWriter, r *http.Request) {
	if !h.requireOp(w, r, authz.EdgeManage) {
		return
	}
	id := r.PathValue("id")
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "入力を読み取れませんでした。")
		return
	}
	f := readEdgeForm(r, false)
	f.ID = id
	if len(f.Errors) > 0 {
		h.renderEdge(w, r, id, edgeTabOverview, http.StatusBadRequest, func(d *edgeData) { d.Form = f })
		return
	}
	ctx, cancel := dbContext(r)
	before, err := h.radsec.UpdateEdge(ctx, f.edge())
	cancel()
	switch {
	case errors.Is(err, db.ErrNotFound):
		h.renderErrorLink(w, r, http.StatusNotFound, "エッジが見つかりません。", "/edges", "エッジの一覧へ")
		return
	case errors.Is(err, db.ErrCapacity):
		h.renderEdge(w, r, id, edgeTabOverview, http.StatusConflict, func(d *edgeData) {
			f.Errors["capacity"] = fmt.Sprintf("今の配置の数（%d）より小さくできません。", d.Edge.Placements)
			d.Form = f
		})
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	h.record(r, audit.ActionEdgeUpdate, id, authz.NoTenant, map[string]any{"capacity": f.edge().Capacity, "publicAddr": f.PublicAddr,
		"upstreamChanged": before.AuthUpstream != f.AuthUpstream || before.AcctUpstream != f.AcctUpstream})
	msg := "エッジの設定を変更しました。"
	if before.AuthUpstream != f.AuthUpstream || before.AcctUpstream != f.AcctUpstream {
		msg += "上流を変えたので、このエッジに置いたテナントに反映します。"
	}
	if before.PublicAddr != f.PublicAddr {
		msg += "公開のアドレスを変えたら、DNS の A レコードも書き換えてください。"
	}
	h.renderEdge(w, r, id, edgeTabOverview, http.StatusOK, func(d *edgeData) { d.Message = msg })
}

func (h *Handler) edgeDelete(w http.ResponseWriter, r *http.Request) {
	if !h.requireOp(w, r, authz.EdgeManage) {
		return
	}
	id := r.PathValue("id")
	ctx, cancel := dbContext(r)
	err := h.radsec.DeleteEdge(ctx, id)
	cancel()
	switch {
	case errors.Is(err, db.ErrNotFound):
		h.renderErrorLink(w, r, http.StatusNotFound, "エッジが見つかりません。", "/edges", "エッジの一覧へ")
		return
	case errors.Is(err, db.ErrInUse):
		h.renderEdge(w, r, id, edgeTabOverview, http.StatusConflict, func(d *edgeData) {
			d.Error = "このエッジにテナントの配置が残っているので消せません（消している途中の配置を含みます）。先に配置を外してください。"
		})
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	h.record(r, audit.ActionEdgeDelete, id, authz.NoTenant, nil)
	seeOther(w, r, "/edges?deleted=1")
}

// ---- エッジにしかないテナント ----

// orphanRow はエッジにしかないテナントの 1 行。Other は同じ番号で slug の違うテナントが台帳にあること（DB を戻した後に番号が重なったとき。G11）。
type orphanRow struct {
	provisioner.EdgeTenantSummary
	Other bool
}

type edgeOrphansData struct {
	Edge      string
	Rows      []orphanRow
	Error     string
	Message   string
	CanManage bool
}

// renderOrphans はエッジにしかないテナントを各エッジから読んで出す（読み出しなので同期で呼ぶ。OB3）。
func (h *Handler) renderOrphans(w http.ResponseWriter, r *http.Request, edge string, status int, d edgeOrphansData) {
	d.Edge, d.CanManage = edge, can(r, authz.EdgeManage)
	ctx, cancel := context.WithTimeout(r.Context(), radsecStatusTimeout)
	defer cancel()
	list, err := h.pv.EdgeTenants(ctx, edge)
	if err != nil {
		d.Error = "エッジを読めませんでした: " + h.radsecFailure(r, err)
		h.renderBlock(w, r, status, "edge", "edge-orphans", d)
		return
	}
	for _, s := range list {
		orphan, other, err := h.isOrphan(r, edge, s)
		if err != nil {
			h.dbUnavailable(w, r, err)
			return
		}
		if orphan {
			d.Rows = append(d.Rows, orphanRow{EdgeTenantSummary: s, Other: other})
		}
	}
	h.renderBlock(w, r, status, "edge", "edge-orphans", d)
}

// isOrphan はエッジのテナントが台帳にないかを返す。other は同じ番号で slug の違うテナントが台帳にあること。
func (h *Handler) isOrphan(r *http.Request, edge string, s provisioner.EdgeTenantSummary) (orphan, other bool, err error) {
	ctx, cancel := dbContext(r)
	defer cancel()
	ps, err := h.radsec.EdgePlacements(ctx, edge)
	if err != nil {
		return false, false, err
	}
	i := slices.IndexFunc(ps, func(p db.Placement) bool { return formatID(p.TenantID) == s.ID })
	if i < 0 {
		return true, false, nil
	}
	t, err := h.radsec.TenantRadsec(ctx, ps[i].TenantID)
	switch {
	case errors.Is(err, db.ErrNotFound):
		return true, false, nil
	case err != nil:
		return false, false, err
	}
	return t.Slug != s.Slug, t.Slug != s.Slug, nil
}

func (h *Handler) edgeOrphans(w http.ResponseWriter, r *http.Request) {
	if !h.requireOp(w, r, authz.EdgeView) {
		return
	}
	h.renderOrphans(w, r, r.PathValue("id"), http.StatusOK, edgeOrphansData{})
}

// edgeOrphanDelete はエッジにしかないテナントを消す（D。ループは報告するだけで消さない。OB18）。
func (h *Handler) edgeOrphanDelete(w http.ResponseWriter, r *http.Request) {
	if !h.requireOp(w, r, authz.EdgeManage) {
		return
	}
	edge := r.PathValue("id")
	tenant, err := parseID(r.PathValue("tenant"))
	if err != nil {
		h.notFound(w, r)
		return
	}
	// 消す前にエッジと台帳を読み直す。台帳のテナントそのものは消さない。
	lctx, lcancel := context.WithTimeout(r.Context(), radsecStatusTimeout)
	list, err := h.pv.EdgeTenants(lctx, edge)
	lcancel()
	if err != nil {
		h.renderOrphans(w, r, edge, http.StatusBadGateway, edgeOrphansData{Error: h.radsecFailure(r, err)})
		return
	}
	if i := slices.IndexFunc(list, func(s provisioner.EdgeTenantSummary) bool { return s.ID == formatID(tenant) }); i >= 0 {
		orphan, _, err := h.isOrphan(r, edge, list[i])
		if err != nil {
			h.dbUnavailable(w, r, err)
			return
		}
		if !orphan {
			h.renderOrphans(w, r, edge, http.StatusConflict, edgeOrphansData{Error: "このテナントは台帳に配置があるので、ここからは消せません。"})
			return
		}
	}
	if err := h.pv.DeleteEdgeTenant(r.Context(), edge, tenant, newIdemKey()); err != nil && provisioner.CauseOf(err) != provisioner.CauseTenantNotFound {
		h.renderOrphans(w, r, edge, http.StatusBadGateway, edgeOrphansData{Error: h.radsecFailure(r, err)})
		return
	}
	h.record(r, audit.ActionEdgeOrphanDelete, edge, authz.NoTenant, map[string]any{"edge": edge, "tenant": tenant})
	h.renderOrphans(w, r, edge, http.StatusOK, edgeOrphansData{Message: "エッジからテナント " + formatID(tenant) + " を消しました。"})
}

// ---- 反映し直し（段階 6-0 の U6-8） ----

// edgeRolloutCreate は、選んだテナントを今の形か前の形で反映し直す。整合のループがエッジごとに 1 件ずつ進め、1 件でも失敗したら止まる。
func (h *Handler) edgeRolloutCreate(w http.ResponseWriter, r *http.Request) {
	if !h.requireOp(w, r, authz.EdgeOperate) {
		return
	}
	edge := r.PathValue("id")
	mode := r.PostFormValue("mode")
	if mode != provisioner.TemplateLatest && mode != provisioner.TemplatePrevious {
		h.renderEdge(w, r, edge, edgeTabRollouts, http.StatusUnprocessableEntity, func(d *edgeData) { d.Error = "反映し直しの種類が正しくありません。" })
		return
	}
	ctx, cancel := dbContext(r)
	defer cancel()
	ps, err := h.radsec.EdgePlacements(ctx, edge)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	// 選んだ順（画面の表の順）に並べる。外している配置は除き、前の形に戻せない配置を前の形に、今の形の配置を今の形に選ぶと断る。
	var items []db.Placement
	var tenants []int64
	for _, v := range r.PostForm["placement"] {
		id, err := parseID(v)
		if err != nil {
			continue
		}
		i := slices.IndexFunc(ps, func(p db.Placement) bool { return p.ID == id })
		if i < 0 || ps[i].Removing() || slices.ContainsFunc(items, func(p db.Placement) bool { return p.ID == id }) {
			continue
		}
		if mode == provisioner.TemplatePrevious && !ps[i].CanRollback {
			h.renderEdge(w, r, edge, edgeTabRollouts, http.StatusUnprocessableEntity, func(d *edgeData) {
				d.Error = "前の形に戻せないテナントが入っています（" + formatID(ps[i].TenantID) + "）。前の形に戻せるテナントだけを選んでください。"
			})
			return
		}
		// 今の形のテナントに今の形を送っても、エッジは作り直さず普段の反映になるだけなので、意味のない反映を並べないよう断る（U6-14）。
		if mode == provisioner.TemplateLatest && !ps[i].TemplateStale() {
			h.renderEdge(w, r, edge, edgeTabRollouts, http.StatusUnprocessableEntity, func(d *edgeData) {
				d.Error = "今の形のテナントが入っています（" + formatID(ps[i].TenantID) + "）。今の形で反映し直すときは、古いテナントだけを選んでください。"
			})
			return
		}
		items = append(items, ps[i])
		tenants = append(tenants, ps[i].TenantID)
	}
	if len(items) == 0 {
		h.renderEdge(w, r, edge, edgeTabRollouts, http.StatusUnprocessableEntity, func(d *edgeData) { d.Error = "テナントを選んでください。" })
		return
	}
	ro, err := h.radsec.CreateRollout(ctx, edge, mode, userFrom(r.Context()).Email, items)
	switch {
	case errors.Is(err, db.ErrRolloutActive):
		h.renderEdge(w, r, edge, edgeTabRollouts, http.StatusConflict, func(d *edgeData) {
			d.Error = "このエッジには動いている・止まっている反映し直しがあります。終わるか、取り消してから始めてください。"
		})
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	h.record(r, audit.ActionRolloutStart, edge, authz.NoTenant, map[string]any{"edge": edge, "rollout": ro.ID, "mode": mode, "tenants": tenants})
	h.renderEdge(w, r, edge, edgeTabRollouts, http.StatusOK, func(d *edgeData) {
		d.Message = fmt.Sprintf("反映し直しを始めました（%d 件。1 件ずつ進め、1 件でも失敗したら止まります）。", len(items))
	})
}

// edgeRolloutAct は止まった反映し直しを続けるか（resume）、反映し直しを取り消す（cancel）。
func (h *Handler) edgeRolloutAct(act string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.requireOp(w, r, authz.EdgeOperate) {
			return
		}
		edge := r.PathValue("id")
		id, err := parseID(r.PathValue("rollout"))
		if err != nil {
			h.notFound(w, r)
			return
		}
		ctx, cancel := dbContext(r)
		defer cancel()
		action, msg := audit.ActionRolloutResume, "反映し直しを続けます（失敗した 1 件からやり直します）。"
		if act == "cancel" {
			action, msg = audit.ActionRolloutCancel, "反映し直しを取り消しました（まだのテナントには送りません。反映中の 1 件はエッジで続きます）。"
			err = h.radsec.CancelRollout(ctx, edge, id)
		} else {
			err = h.radsec.ResumeRollout(ctx, edge, id)
		}
		switch {
		case errors.Is(err, db.ErrNotFound):
			h.renderEdge(w, r, edge, edgeTabRollouts, http.StatusConflict, func(d *edgeData) {
				d.Error = "その反映し直しはもう続けられません（終わったか、取り消されたか、止まっていません）。"
			})
			return
		case err != nil:
			h.dbUnavailable(w, r, err)
			return
		}
		h.record(r, action, edge, authz.NoTenant, map[string]any{"edge": edge, "rollout": id})
		h.renderEdge(w, r, edge, edgeTabRollouts, http.StatusOK, func(d *edgeData) { d.Message = msg })
	}
}

// ---- 全テナントの状態 ----

type radsecListData struct {
	// Tab は開いているタブ（空はテナントの一覧、"dns" は DNS に登録するレコード。UI10）。
	Tab    string
	Rows   []radsecRow
	Domain string
	// EdgeRecords はエッジの A レコード、SlotRecords はスロットの CNAME（全テナント）。
	EdgeRecords, SlotRecords []dnsRecord
	// 以下は DNS の名前を確かめた結果（v1.5.1）。Checked は 1 件でも確かめてあるか、CheckedAt は一番新しい確かめの時刻。
	// Problems は警告に数える件数、Unknown は確かめられなかった件数。ProblemsOnly は問題のある行だけに絞っているか。
	// CanCheck は「今すぐ確かめる」を出すか。Message・Error は確かめた結果の文。
	Checked           bool
	CheckedAt         time.Time
	Problems, Unknown int
	ProblemsOnly      bool
	CanCheck          bool
	Message, Error    string
}

// radsecRow は全テナントの一覧の 1 行。
type radsecRow struct {
	db.RadsecOverview
	State radsecState
}

func (h *Handler) radsecList(w http.ResponseWriter, r *http.Request) {
	h.renderRadsecList(w, r, "", http.StatusOK, nil)
}

// radsecDNS は DNS に登録するレコードのタブ。
func (h *Handler) radsecDNS(w http.ResponseWriter, r *http.Request) {
	h.renderRadsecList(w, r, "dns", http.StatusOK, nil)
}

// dnsCheckTimeout は「今すぐ確かめる」の上限。
const dnsCheckTimeout = 60 * time.Second

// radsecDNSCheck は DNS の名前を今すぐ確かめる（運用担当・システム管理者。DN4）。
func (h *Handler) radsecDNSCheck(w http.ResponseWriter, r *http.Request) {
	if !h.requireOp(w, r, authz.RadsecConfig) {
		return
	}
	if h.dnsCheck == nil {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dnsCheckTimeout)
	res, err := h.dnsCheck.Run(ctx)
	cancel()
	if err != nil {
		h.log.Warn("dns check", "error", err)
		h.renderRadsecList(w, r, "dns", http.StatusBadGateway, func(d *radsecListData) {
			d.Error = "確かめられませんでした。aka-provisioner と radsec-ca に届くか、少し待ってからもう一度試してください。"
		})
		return
	}
	if !res.Busy && res.Domain != "" {
		h.record(r, audit.ActionRadsecDNSCheck, "", authz.NoTenant, map[string]any{"total": res.Total, "ok": res.OK, "pending": res.Pending,
			"missing": res.Missing, "mismatch": res.Mismatch, "unknown": res.Unknown})
	}
	h.renderRadsecList(w, r, "dns", http.StatusOK, func(d *radsecListData) { d.Message = res.Summary() })
}

func (h *Handler) renderRadsecList(w http.ResponseWriter, r *http.Request, tab string, status int, mutate func(*radsecListData)) {
	if !h.requireOp(w, r, authz.RadsecConfig) {
		return
	}
	ctx, cancel := dbContext(r)
	rows, err := h.radsec.RadsecOverviews(ctx)
	var edges []db.Edge
	if err == nil {
		edges, err = h.radsec.Edges(ctx)
	}
	var checks map[string]db.DNSCheck
	if err == nil && tab == "dns" {
		checks = h.dnsChecks(ctx)
	}
	cancel()
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	d := radsecListData{Tab: tab, CanCheck: h.dnsCheck != nil, ProblemsOnly: r.URL.Query().Get("state") == "problem"}
	if st, ok := h.radsecStatus(r); ok {
		d.Domain = dnsDomain(st)
	}
	for _, row := range rows {
		d.Rows = append(d.Rows, radsecRow{RadsecOverview: row, State: evaluateRadsec(row.TenantRadsec, row.Placements)})
		if d.Domain != "" {
			d.SlotRecords = append(d.SlotRecords, slotRecords(row.Slug, d.Domain, row.Placements)...)
		}
	}
	if d.Domain != "" {
		for _, e := range edges {
			d.EdgeRecords = append(d.EdgeRecords, dnsRecord{Name: edgeDNSName(e.ID, d.Domain), Type: "A", Value: e.PublicAddr})
		}
	}
	if tab == "dns" {
		now := time.Now()
		d.EdgeRecords, d.SlotRecords = withChecks(d.EdgeRecords, checks, now), withChecks(d.SlotRecords, checks, now)
		for _, recs := range []*[]dnsRecord{&d.EdgeRecords, &d.SlotRecords} {
			for _, rec := range *recs {
				if rec.Check == nil {
					continue
				}
				d.Checked = true
				if rec.Check.CheckedAt.After(d.CheckedAt) {
					d.CheckedAt = rec.Check.CheckedAt
				}
				if rec.Check.Problem {
					d.Problems++
				}
				if rec.Check.State == db.DNSUnknown {
					d.Unknown++
				}
			}
			if d.ProblemsOnly {
				*recs = slices.DeleteFunc(*recs, func(rec dnsRecord) bool { return rec.Check == nil || !rec.Check.Problem })
			}
		}
	}
	if mutate != nil {
		mutate(&d)
	}
	h.render(w, r, status, "radsec", "RadSec", d)
}

// ---- テナントの RadSec の設定と配置 ----

// radsecState はテナントの反映の状態の見出し。
type radsecState struct {
	// Unrequested は反映を求めていない変更があるか。Waiting は求めた版にまだ届いていないエッジがあるか。Failed は反映に失敗したエッジがあるか。
	// Ahead は DB より新しい版を反映しているエッジがあるか（DB を古いバックアップに戻したとき）。
	Unrequested, Waiting, Failed, Ahead bool
}

// Label は状態の短い名前。
func (s radsecState) Label() string {
	switch {
	case s.Failed:
		return "反映の失敗あり"
	case s.Ahead:
		return "DB より新しい版のエッジあり"
	case s.Waiting:
		return "反映待ち"
	case s.Unrequested:
		return "未反映の変更あり"
	}
	return "反映済み"
}

// applyRetryable は人が「やり直す」を押すまで止まる失敗か（同じ版を自動でやり直さない。OB2）。
func applyRetryable(result string) bool { return result == "failed" || result == "rolled_back" }

// applyFailed は反映に失敗したか、宣言や証明書を送れていないか（後者はループが次の周回でやり直す）。
func applyFailed(result string) bool {
	return applyRetryable(result) || result == db.ApplyResultSyncError
}

// evaluateRadsec はテナントの反映の状態を求める。
func evaluateRadsec(t db.TenantRadsec, ps []db.Placement) radsecState {
	s := radsecState{}
	// 反映は宣言をまるごと読むので、求めた版より新しい版まで届くことがある。全配置が今の版に届いていれば、求めていない変更は残っていない。
	allApplied, placed := true, false
	for _, p := range ps {
		if p.Removing() {
			continue
		}
		placed = true
		if applyFailed(p.ApplyResult) {
			s.Failed = true
		}
		if p.AppliedRevision == 0 || p.AppliedRevision < t.RequestedRevision {
			s.Waiting = true
		}
		if p.AppliedRevision < t.Revision {
			allApplied = false
		}
		if p.AppliedRevision > t.Revision {
			s.Ahead = true
		}
	}
	s.Unrequested = t.RequestedRevision < t.Revision && !(placed && allApplied)
	return s
}

// placementRow は配置の 1 行。
type placementRow struct {
	db.Placement
	// Label は状態の文。MovedBy はこの配置を置き換えている配置の ID（移動の途中）。Retryable は「やり直す」を出すか。
	Label     string
	MovedBy   int64
	Retryable bool
}

// Moving は移動の途中か（どちらの側でも）。
func (p placementRow) Moving() bool { return p.Replaces != 0 || p.MovedBy != 0 }

// placementRows は配置の行を作る。unreachable は aka-provisioner から届かないエッジ（読めないときは nil）。
func placementRows(t db.TenantRadsec, ps []db.Placement, unreachable map[string]bool) []placementRow {
	movedBy := map[int64]int64{}
	for _, p := range ps {
		if p.Replaces != 0 {
			movedBy[p.Replaces] = p.ID
		}
	}
	var out []placementRow
	for _, p := range ps {
		row := placementRow{Placement: p, MovedBy: movedBy[p.ID], Retryable: !p.Removing() && (applyRetryable(p.ApplyResult) || p.AppliedRevision > t.Revision)}
		switch {
		case p.Removing():
			row.Label = "エッジから消しています"
		case unreachable[p.EdgeID]:
			row.Label = "エッジに届きません（届いたら続けます）"
		case p.ApplyResult == db.ApplyResultStopped:
			row.Label = "エッジの画面で止めているので、反映を飛ばしています"
		case p.ApplyResult == db.ApplyResultSyncError:
			row.Label = "エッジへ送れていません（自動でやり直します）"
		case applyRetryable(p.ApplyResult):
			row.Label = "反映に失敗しました（順の残りのエッジには送っていません）"
		case p.AppliedRevision > t.Revision:
			row.Label = "エッジのほうが新しい版です（DB を戻した可能性があります。「やり直す」で今の DB の状態に合わせます）"
		case p.AppliedRevision == 0:
			row.Label = "反映待ち（最初の反映）"
		case p.AppliedRevision < t.RequestedRevision:
			row.Label = "反映待ち"
		case p.AppliedRevision < t.Revision:
			row.Label = "未反映の変更あり"
		default:
			row.Label = "反映済み"
		}
		out = append(out, row)
	}
	return out
}

type tenantRadsecData struct {
	Tenant db.TenantSummary
	// Enabled は RadSec を有効にしているか。Radsec はその設定。
	Enabled bool
	Radsec  db.TenantRadsec
	State   radsecState
	Rows    []placementRow
	// Edges は配置の先の選択肢。FreeSlots は空いているスロット。
	Edges     []db.Edge
	FreeSlots []string
	// Domain は DNS のドメイン（読めなければ空）。Endpoints は AP に設定するスロットごとの名前とアドレス（全役割）、
	// Records は DNS に登録するレコード（C・D）。
	Domain    string
	Endpoints []slotEndpoint
	Records   []dnsRecord
	// NoCRL は CRL のない持ち込みの CA があるか（テナント全体が CRLCheck off になる）。
	NoCRL bool
	// フォームの値と誤り。
	Slug, SlugError, Sources, SourcesError, PlacementError string
	IdemKey                                                string
	Message, Error                                         string
	// CanConfig は設定と配置、CanApply は反映、CanOperate は再起動とログ。Staff はエッジの ID を見せるか（A・B はスロットだけ。OB16）。
	CanConfig, CanApply, CanOperate, CanBrought, Staff bool
}

// radsecScope はテナントの RadSec の画面の範囲を確かめる。範囲の外は 404、役割にない操作は 403。
func (h *Handler) radsecScope(w http.ResponseWriter, r *http.Request, op authz.Op) (int64, bool) {
	id, ok := h.pathTenantID(w, r)
	if !ok {
		return 0, false
	}
	a := userFrom(r.Context()).Actor()
	if !authz.Allowed(a, authz.RadsecView, id) {
		h.renderError(w, r, http.StatusNotFound, msgTenantNotFound)
		return 0, false
	}
	if !authz.Allowed(a, op, id) {
		h.forbidden(w, r)
		return 0, false
	}
	return id, true
}

func (h *Handler) renderTenantRadsec(w http.ResponseWriter, r *http.Request, id int64, status int, mutate func(*tenantRadsecData)) {
	ctx, cancel := dbContext(r)
	defer cancel()
	t, err := h.db.TenantSummary(ctx, id)
	switch {
	case errors.Is(err, db.ErrNotFound):
		h.renderError(w, r, http.StatusNotFound, msgTenantNotFound)
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	a := userFrom(r.Context()).Actor()
	d := tenantRadsecData{Tenant: t, IdemKey: newIdemKey(), Staff: !a.Role.TenantScoped(),
		CanConfig: authz.Allowed(a, authz.RadsecConfig, id), CanApply: authz.Allowed(a, authz.RadsecApply, id),
		CanOperate: authz.Allowed(a, authz.EdgeOperate, id), CanBrought: authz.Allowed(a, authz.BroughtCAManage, id)}
	rad, err := h.radsec.TenantRadsec(ctx, id)
	switch {
	case errors.Is(err, db.ErrNotFound):
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	default:
		d.Enabled, d.Radsec, d.Sources = true, rad, strings.Join(rad.SourceCIDRs, "\n")
		ps, err := h.radsec.Placements(ctx, id)
		if err != nil {
			h.dbUnavailable(w, r, err)
			return
		}
		st, stOK := h.radsecStatus(r)
		var unreachable map[string]bool
		if stOK {
			unreachable = map[string]bool{}
			for id, e := range edgeStatuses(st) {
				unreachable[id] = !e.Reachable
			}
		}
		d.Rows, d.State = placementRows(rad, ps, unreachable), evaluateRadsec(rad, ps)
		used := map[string]bool{}
		for _, p := range ps {
			if !p.Removing() {
				used[p.Slot] = true
			}
		}
		for _, s := range db.RadsecSlots() {
			if !used[s] {
				d.FreeSlots = append(d.FreeSlots, s)
			}
		}
		brought, err := h.radsec.BroughtCAs(ctx, id)
		if err != nil {
			h.dbUnavailable(w, r, err)
			return
		}
		d.NoCRL = slices.ContainsFunc(brought, func(b db.BroughtCA) bool { return !b.Removing() && !b.HasCRL })
		if d.CanConfig {
			if d.Edges, err = h.radsec.Edges(ctx); err != nil {
				h.dbUnavailable(w, r, err)
				return
			}
		}
		if stOK {
			d.Domain = dnsDomain(st)
		}
		addrs, err := h.edgeAddrs(ctx)
		if err != nil {
			h.dbUnavailable(w, r, err)
			return
		}
		checks := h.dnsChecks(ctx)
		d.Endpoints = markNotReady(slotEndpoints(rad.Slug, d.Domain, ps, addrs), checks)
		if d.Domain != "" && d.Staff {
			d.Records = withChecks(slotRecords(rad.Slug, d.Domain, ps), checks, time.Now())
		}
	}
	if mutate != nil {
		mutate(&d)
	}
	h.renderPart(w, r, status, "tenant_radsec", "tenant-radsec", "RadSec "+t.Name, d)
}

func (h *Handler) tenantRadsec(w http.ResponseWriter, r *http.Request) {
	id, ok := h.radsecScope(w, r, authz.RadsecView)
	if !ok {
		return
	}
	h.renderTenantRadsec(w, r, id, http.StatusOK, nil)
}

// radsecEnable はテナントの RadSec を有効にする（C・D。OB12）。テナントの CA を作り、その後で DB に書く。
// 同じ slug の CA があれば読み直す（DB に書く前に止まったときにやり直せるように）。
func (h *Handler) radsecEnable(w http.ResponseWriter, r *http.Request) {
	id, ok := h.radsecScope(w, r, authz.RadsecConfig)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "入力を読み取れませんでした。")
		return
	}
	slug := strings.TrimSpace(r.PostForm.Get("slug"))
	failed := func(status int, field, msg string, key string) {
		h.renderTenantRadsec(w, r, id, status, func(d *tenantRadsecData) {
			d.Slug, d.SlugError, d.Error = slug, field, msg
			if key != "" {
				d.IdemKey = key
			}
		})
	}
	if !slugPattern.MatchString(slug) {
		failed(http.StatusBadRequest, "slug は "+msgSlugForm, "", "")
		return
	}
	ctx, cancel := dbContext(r)
	used, err := h.radsec.SlugUsed(ctx, slug)
	cancel()
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	if used {
		failed(http.StatusConflict, "この slug は使われたことがあります（使い回しません）。", "", "")
		return
	}
	key := formIdemKey(r, "idem")
	ca, err := h.pv.CreateTenantCA(r.Context(), slug, key)
	if provisioner.CauseOf(err) == provisioner.CauseCAExists {
		ca, err = h.pv.GetCA(r.Context(), "tenant."+slug)
	}
	if err != nil {
		failed(http.StatusBadGateway, "", h.radsecFailure(r, err), keepIdemKey(err, key))
		return
	}
	ctx, cancel = dbContext(r)
	rad, err := h.radsec.EnableRadsec(ctx, id, slug, ca.Certificate, userFrom(r.Context()).Email)
	cancel()
	switch {
	case errors.Is(err, db.ErrNotFound):
		h.renderError(w, r, http.StatusNotFound, msgTenantNotFound)
		return
	case errors.Is(err, db.ErrConflict):
		failed(http.StatusConflict, "この slug は使われているか、このテナントは有効にしてあります。画面を開き直してください。", "", "")
		return
	case errors.Is(err, db.ErrNoPort):
		failed(http.StatusConflict, "", "テナントのポートの空きがありません（20000〜21999）。", "")
		return
	case err != nil:
		h.dbUnavailable(w, r, err)
		return
	}
	h.record(r, audit.ActionRadsecEnable, slug, id, map[string]any{"slug": slug, "port": rad.Port})
	h.renderTenantRadsec(w, r, id, http.StatusOK, func(d *tenantRadsecData) {
		d.Message = fmt.Sprintf("RadSec を有効にしました（ポート %d）。次にエッジへ配置してください。", rad.Port)
	})
}

// parseCIDRs は送信元の範囲の入力（改行かカンマ区切り）を読む。
func parseCIDRs(v string) ([]string, string) {
	out := []string{}
	for f := range strings.FieldsFuncSeq(v, func(c rune) bool { return c == '\n' || c == '\r' || c == ',' || c == ' ' }) {
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, "「" + f + "」はアドレスの範囲（例 203.0.113.0/24）ではありません。"
		}
		out = append(out, p.Masked().String())
	}
	if len(out) > maxRadsecCIDRs {
		return nil, fmt.Sprintf("範囲は %d 個までです。", maxRadsecCIDRs)
	}
	slices.Sort(out)
	return slices.Compact(out), ""
}

func (h *Handler) radsecSources(w http.ResponseWriter, r *http.Request) {
	id, ok := h.radsecScope(w, r, authz.RadsecConfig)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "入力を読み取れませんでした。")
		return
	}
	raw := r.PostForm.Get("sources")
	cidrs, msg := parseCIDRs(raw)
	if msg != "" {
		h.renderTenantRadsec(w, r, id, http.StatusBadRequest, func(d *tenantRadsecData) { d.Sources, d.SourcesError = raw, msg })
		return
	}
	ctx, cancel := dbContext(r)
	before, err := h.radsec.SetRadsecSources(ctx, id, cidrs)
	cancel()
	if h.radsecDBError(w, r, err) {
		return
	}
	if !slices.Equal(before, cidrs) {
		h.record(r, audit.ActionRadsecSources, formatID(id), id, map[string]any{"from": before, "to": cidrs})
	}
	h.renderTenantRadsec(w, r, id, http.StatusOK, func(d *tenantRadsecData) {
		d.Message = "送信元の範囲を変更しました。各エッジに順に反映します。"
	})
}

// radsecDBError は RadSec の DB の操作の共通の誤りに応える。応えたら true。
func (h *Handler) radsecDBError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, db.ErrNotFound):
		h.renderError(w, r, http.StatusNotFound, "対象が見つかりません。画面を開き直してください。")
	default:
		h.dbUnavailable(w, r, err)
	}
	return true
}

// radsecApply は今の版の反映を求める（B・C・D の「反映」。OB1）。
func (h *Handler) radsecApply(w http.ResponseWriter, r *http.Request) {
	id, ok := h.radsecScope(w, r, authz.RadsecApply)
	if !ok {
		return
	}
	ctx, cancel := dbContext(r)
	rev, err := h.radsec.RequestApply(ctx, id)
	cancel()
	if h.radsecDBError(w, r, err) {
		return
	}
	h.record(r, audit.ActionRadsecApply, formatID(id), id, map[string]any{"revision": rev})
	h.renderTenantRadsec(w, r, id, http.StatusOK, func(d *tenantRadsecData) {
		d.Message = "反映を求めました。配置したエッジに 1 台ずつ順に反映します。設定によっては、そのエッジの AP の接続がいったん切れます。"
	})
}

// radsecRetry は失敗した反映のやり直しを求める（B・C・D。同じ版を自動でやり直さないので、人が押す。OB2）。
func (h *Handler) radsecRetry(w http.ResponseWriter, r *http.Request) {
	id, ok := h.radsecScope(w, r, authz.RadsecApply)
	if !ok {
		return
	}
	p, ok := h.placementOf(w, r, id)
	if !ok {
		return
	}
	ctx, cancel := dbContext(r)
	err := h.radsec.RequestRetry(ctx, id, p.ID)
	cancel()
	if h.radsecDBError(w, r, err) {
		return
	}
	h.record(r, audit.ActionRadsecRetry, p.EdgeID, id, map[string]any{"edge": p.EdgeID, "slot": p.Slot})
	h.renderTenantRadsec(w, r, id, http.StatusOK, func(d *tenantRadsecData) {
		d.Message = "スロット " + p.Slot + " の反映のやり直しを求めました。"
	})
}

// radsecPlacementAdd は配置を足す（C・D。OB13）。
func (h *Handler) radsecPlacementAdd(w http.ResponseWriter, r *http.Request) {
	id, ok := h.radsecScope(w, r, authz.RadsecConfig)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "入力を読み取れませんでした。")
		return
	}
	edge, slot := r.PostForm.Get("edge"), r.PostForm.Get("slot")
	if !slices.Contains(db.RadsecSlots(), slot) {
		h.renderTenantRadsec(w, r, id, http.StatusBadRequest, func(d *tenantRadsecData) { d.PlacementError = "スロットを選んでください。" })
		return
	}
	ctx, cancel := dbContext(r)
	_, err := h.radsec.AddPlacement(ctx, id, edge, slot, userFrom(r.Context()).Email)
	cancel()
	if msg, status := placementError(err); msg != "" {
		h.renderTenantRadsec(w, r, id, status, func(d *tenantRadsecData) { d.PlacementError = msg })
		return
	}
	if h.radsecDBError(w, r, err) {
		return
	}
	h.record(r, audit.ActionPlacementAdd, edge, id, map[string]any{"edge": edge, "slot": slot})
	h.renderTenantRadsec(w, r, id, http.StatusOK, func(d *tenantRadsecData) {
		d.Message = "配置を足しました。エッジへの反映は自動で進みます。下の DNS のレコードを登録してください。"
	})
}

// placementError は配置の操作の誤りの文を返す。
func placementError(err error) (string, int) {
	switch {
	case errors.Is(err, db.ErrCapacity):
		return "このエッジの容量を超えます。別のエッジを選ぶか、エッジの容量を見直してください。", http.StatusConflict
	case errors.Is(err, db.ErrConflict):
		return "このスロットかエッジは、このテナントで使っています（エッジから消している途中のものを含みます）。", http.StatusConflict
	case errors.Is(err, db.ErrInUse):
		return "スロットの移動の途中です。先に移動を完了するか、やめてください。", http.StatusConflict
	case errors.Is(err, db.ErrNotReady):
		return "新しいエッジがまだ反映していません。反映してから DNS を書き換え、完了を押してください。", http.StatusConflict
	}
	return "", 0
}

// placementAction は配置の操作（外す、移動の完了とやめる）の共通の手順。
func (h *Handler) placementAction(w http.ResponseWriter, r *http.Request, action, message string, fn func(ctx context.Context, tenant, id int64) (db.Placement, error)) {
	id, ok := h.radsecScope(w, r, authz.RadsecConfig)
	if !ok {
		return
	}
	pid, err := parseID(r.PathValue("pid"))
	if err != nil {
		h.notFound(w, r)
		return
	}
	ctx, cancel := dbContext(r)
	p, err := fn(ctx, id, pid)
	cancel()
	if msg, status := placementError(err); msg != "" {
		h.renderTenantRadsec(w, r, id, status, func(d *tenantRadsecData) { d.PlacementError = msg })
		return
	}
	if h.radsecDBError(w, r, err) {
		return
	}
	h.record(r, action, p.EdgeID, id, map[string]any{"edge": p.EdgeID, "slot": p.Slot})
	h.renderTenantRadsec(w, r, id, http.StatusOK, func(d *tenantRadsecData) { d.Message = message })
}

func (h *Handler) radsecPlacementRemove(w http.ResponseWriter, r *http.Request) {
	h.placementAction(w, r, audit.ActionPlacementRemove, "配置を外しました。エッジからの削除は自動で進みます。DNS のレコードも消してください。", h.radsec.RemovePlacement)
}

func (h *Handler) radsecMoveFinish(w http.ResponseWriter, r *http.Request) {
	h.placementAction(w, r, audit.ActionPlacementMoveDone, "移動を完了しました。古いエッジからの削除は自動で進みます。", h.radsec.FinishMove)
}

func (h *Handler) radsecMoveCancel(w http.ResponseWriter, r *http.Request) {
	h.placementAction(w, r, audit.ActionPlacementMoveStop, "移動をやめました。新しいエッジからの削除は自動で進みます。DNS を書き換えていたら戻してください。", h.radsec.CancelMove)
}

// radsecMoveStart はスロットの移動を始める（OB7）。
func (h *Handler) radsecMoveStart(w http.ResponseWriter, r *http.Request) {
	id, ok := h.radsecScope(w, r, authz.RadsecConfig)
	if !ok {
		return
	}
	pid, err := parseID(r.PathValue("pid"))
	if err != nil {
		h.notFound(w, r)
		return
	}
	if err := parseForm(w, r); err != nil {
		h.renderError(w, r, http.StatusBadRequest, "入力を読み取れませんでした。")
		return
	}
	edge := r.PostForm.Get("edge")
	ctx, cancel := dbContext(r)
	p, err := h.radsec.StartMove(ctx, id, pid, edge, userFrom(r.Context()).Email)
	cancel()
	if msg, status := placementError(err); msg != "" {
		h.renderTenantRadsec(w, r, id, status, func(d *tenantRadsecData) { d.PlacementError = msg })
		return
	}
	if h.radsecDBError(w, r, err) {
		return
	}
	h.record(r, audit.ActionPlacementMove, edge, id, map[string]any{"edge": edge, "slot": p.Slot})
	h.renderTenantRadsec(w, r, id, http.StatusOK, func(d *tenantRadsecData) {
		d.Message = "移動を始めました。新しいエッジが反映したら DNS の向け先を書き換え、AP が移り終わってから完了を押してください。"
	})
}

// placementOf はテナントの配置を読む（エッジの運用の操作）。ないなら 404 を返して false。
func (h *Handler) placementOf(w http.ResponseWriter, r *http.Request, tenant int64) (db.Placement, bool) {
	pid, err := parseID(r.PathValue("pid"))
	if err != nil {
		h.notFound(w, r)
		return db.Placement{}, false
	}
	ctx, cancel := dbContext(r)
	ps, err := h.radsec.Placements(ctx, tenant)
	cancel()
	if err != nil {
		h.dbUnavailable(w, r, err)
		return db.Placement{}, false
	}
	i := slices.IndexFunc(ps, func(p db.Placement) bool { return p.ID == pid })
	if i < 0 {
		h.notFound(w, r)
		return db.Placement{}, false
	}
	return ps[i], true
}

// radsecRestart はテナントのコンテナを再起動する（C・D。実行のたびに新しいキー）。
func (h *Handler) radsecRestart(w http.ResponseWriter, r *http.Request) {
	id, ok := h.radsecScope(w, r, authz.EdgeOperate)
	if !ok {
		return
	}
	p, ok := h.placementOf(w, r, id)
	if !ok {
		return
	}
	if err := h.pv.RestartEdgeTenant(r.Context(), p.EdgeID, id, newIdemKey()); err != nil {
		h.renderTenantRadsec(w, r, id, http.StatusBadGateway, func(d *tenantRadsecData) { d.Error = h.radsecFailure(r, err) })
		return
	}
	h.record(r, audit.ActionEdgeRestart, p.EdgeID, id, map[string]any{"edge": p.EdgeID, "slot": p.Slot})
	h.renderTenantRadsec(w, r, id, http.StatusOK, func(d *tenantRadsecData) {
		d.Message = "エッジ " + p.EdgeID + " のコンテナを再起動しました。"
	})
}

type radsecLogsData struct {
	Tenant int64
	Edge   string
	Logs   string
	Error  string
}

// radsecLogLines はログの画面に出す行の数。
const radsecLogLines = 500

// radsecLogs は radsecproxy のログの末尾を出す（C・D）。
func (h *Handler) radsecLogs(w http.ResponseWriter, r *http.Request) {
	id, ok := h.radsecScope(w, r, authz.EdgeOperate)
	if !ok {
		return
	}
	p, ok := h.placementOf(w, r, id)
	if !ok {
		return
	}
	d := radsecLogsData{Tenant: id, Edge: p.EdgeID}
	logs, err := h.pv.EdgeTenantLogs(r.Context(), p.EdgeID, id, radsecLogLines)
	if err != nil {
		d.Error = h.radsecFailure(r, err)
	}
	d.Logs = logs
	h.render(w, r, http.StatusOK, "radsec_logs", "ログ "+p.EdgeID, d)
}

// ---- ダッシュボード ----

// radsecSummary はダッシュボードの RadSec の欄の値（OB21）。
type radsecSummary struct {
	// Disconnected は届かないエッジ。Failed は反映に失敗したか、送れていない配置。
	Disconnected []string
	Failed       []radsecSummaryRow
	// EdgeCerts は自動の更新ができないまま期限が近いエッジの証明書。APs は期限の近い AP・グループ（APsTotal はその総数。多ければ先頭だけを出す）。
	EdgeCerts []radsecSummaryRow
	APs       []db.ExpiringAPCert
	APsTotal  int
	// CRLs は CRL の期限が近いか切れた CA。
	CRLs []radsecSummaryRow
	// Stale はコンテナのひな形か設定の書き方が古いテナントのあるエッジと、その数。StoppedRollouts は反映し直しが止まったエッジ（段階 6-0）。
	Stale           []staleEdge
	StoppedRollouts []string
	// DNSProblems は DNS のレコードの未登録・食い違いの数（登録待ちを除く。v1.5.1）。
	DNSProblems int
}

// staleEdge は古いテナントのあるエッジ。
type staleEdge struct {
	EdgeID string
	Count  int
}

// radsecSummaryRow は欄の 1 行。
type radsecSummaryRow struct {
	TenantID   int64
	TenantName string
	EdgeID     string
	Slot       string
	// Detail は誤りの文か、証明書の種類か、CA の ID。NotAfter は期限。Expired は切れているか。
	Detail   string
	NotAfter time.Time
	Expired  bool
}

// Clean は知らせることがないか。
func (s radsecSummary) Clean() bool {
	return len(s.Disconnected)+len(s.Failed)+len(s.EdgeCerts)+s.APsTotal+len(s.CRLs)+len(s.Stale)+len(s.StoppedRollouts)+s.DNSProblems == 0
}

// radsecSummaryAPs は欄に出す AP・グループの数の上限。
const radsecSummaryAPs = 10

// loadRadsecSummary はダッシュボードの欄の値を読む（読めなければ nil。エッジがまだなければ欄を出さない）。接続と CRL は aka-provisioner が 30 秒ごとに集めた状態から読む。
func (h *Handler) loadRadsecSummary(ctx context.Context, st *provisionerData) *radsecSummary {
	edges, err := h.radsec.Edges(ctx)
	if err != nil {
		h.log.Warn("home: edges", "error", err)
		return nil
	}
	if len(edges) == 0 {
		return nil
	}
	tenants, err := h.radsec.RadsecOverviews(ctx)
	if err != nil {
		h.log.Warn("home: radsec overviews", "error", err)
		return nil
	}
	now := time.Now()
	s := &radsecSummary{}
	names := map[string]string{}
	stale := map[string]int{}
	for _, t := range tenants {
		names[formatID(t.TenantID)] = t.TenantName
		for _, p := range t.Placements {
			if p.Removing() {
				continue
			}
			if p.TemplateStale() {
				stale[p.EdgeID]++
			}
			row := radsecSummaryRow{TenantID: t.TenantID, TenantName: t.TenantName, EdgeID: p.EdgeID, Slot: p.Slot}
			switch {
			case applyFailed(p.ApplyResult):
				row.Detail = p.ApplyError
				s.Failed = append(s.Failed, row)
			case p.AppliedRevision > t.Revision:
				row.Detail = "エッジのほうが DB より新しい版です（DB を戻した可能性があります）。"
				s.Failed = append(s.Failed, row)
			}
			for _, c := range []struct {
				kind     string
				notAfter time.Time
			}{{"サーバー証明書", p.ServerNotAfter}, {"ヘルスチェック用の証明書", p.ProbeNotAfter}} {
				if !c.notAfter.IsZero() && c.notAfter.Before(now.Add(radsec.WarnBefore)) {
					row.Detail, row.NotAfter, row.Expired = c.kind, c.notAfter, c.notAfter.Before(now)
					s.EdgeCerts = append(s.EdgeCerts, row)
				}
			}
		}
	}
	aps, err := h.radsec.ExpiringAPCerts(ctx, now.Add(radsec.APWarnBefore))
	if err != nil {
		h.log.Warn("home: expiring ap certs", "error", err)
		return nil
	}
	s.APsTotal, s.APs = len(aps), aps[:min(len(aps), radsecSummaryAPs)]
	for _, c := range h.dnsChecks(ctx) {
		if c.Problem(now) {
			s.DNSProblems++
		}
	}
	for _, e := range edges {
		if n := stale[e.ID]; n > 0 {
			s.Stale = append(s.Stale, staleEdge{EdgeID: e.ID, Count: n})
		}
		rs, err := h.radsec.EdgeRollouts(ctx, e.ID, 1)
		if err != nil {
			h.log.Warn("home: rollouts", "error", err)
			return nil
		}
		if len(rs) > 0 && rs[0].State == db.RolloutStopped {
			s.StoppedRollouts = append(s.StoppedRollouts, e.ID)
		}
	}
	if st == nil || st.Error != "" {
		return s
	}
	status := edgeStatuses(st.Status)
	for _, e := range edges {
		d, ok := status[e.ID]
		if !ok || !d.Reachable {
			s.Disconnected = append(s.Disconnected, e.ID)
			continue
		}
		var es provisioner.EdgeStatus
		if len(d.Status) == 0 || json.Unmarshal(d.Status, &es) != nil {
			continue
		}
		for _, t := range es.Tenants {
			for _, c := range t.CRLs {
				if c.Warn || c.Expired {
					id, _ := parseID(t.ID)
					s.CRLs = append(s.CRLs, radsecSummaryRow{TenantID: id, TenantName: cmp.Or(names[t.ID], t.Slug), EdgeID: e.ID, Detail: c.CAID, NotAfter: c.NextUpdate, Expired: c.Expired})
				}
			}
		}
	}
	return s
}

// disableReleasedCA は削除したテナントの CA を止める（OB12。届かなければ後でループがやり直す）。
func (h *Handler) disableReleasedCA(r *http.Request, tenant int64) {
	ctx, cancel := dbContext(r)
	t, err := h.radsec.ReleasedRadsec(ctx, tenant)
	cancel()
	if err != nil {
		if !errors.Is(err, db.ErrNotFound) {
			h.log.Warn("released radsec", "tenant", tenant, "error", err)
		}
		return
	}
	if _, err := h.pv.DisableCA(r.Context(), "tenant."+t.Slug, "disable-tenant-"+formatID(tenant)); err != nil {
		h.log.Warn("cannot disable the ca of the deleted tenant", "tenant", tenant, "error", err)
		return
	}
	ctx, cancel = dbContext(r)
	err = h.radsec.MarkRadsecCADisabled(ctx, tenant)
	cancel()
	if err != nil {
		h.log.Warn("mark radsec ca disabled", "tenant", tenant, "error", err)
		return
	}
	h.record(r, audit.ActionRadsecCADisable, "tenant."+t.Slug, tenant, nil)
}
