package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

// セッションの画面（設計概要 §11。段階 3-1 の W9）。aka-radius のセッションを、テナント（刻印のテナント）か IMSI で絞って出す。
// テナントユーザーとテナント管理者は自分のテナントのもの。運用担当とシステム管理者は、テナントか IMSI（カンマ区切り 100 件まで）を
// 選ぶ（どちらかが要る）。加入者の詳細からは、その IMSI で開く。読み出しだけで、セッションは切らない。

// sessionsPerPage はセッションの一覧の 1 ページの件数。
const sessionsPerPage = 100

// 「開始」の日時で絞るとき（画面の改修の UI7）の読み方。aka-radius の口はテナントか IMSI でしか絞れず、期限の早い順に前向きに
// しか読めないので、aka-ossbss が続きを読み進めながら、開始の日時が範囲に入るものだけを拾う。
const (
	// sessionScanChunk は下流から 1 回に読む件数（aka-radius の口の上限）。
	sessionScanChunk = 1000
	// sessionScanChunks は 1 回の表示で下流を読む回数の上限（合わせて 2 万件。1 テナントの加入者の上限と同じ）。届いたら、
	// そこまでに見つけた分を出して「次のページ」で続きを探させる。v1.4.0 までは 5 回（5,000 件）だった。
	sessionScanChunks = 20
)

type sessionListData struct {
	// Staff はテナントの選択と、テナントの列を出すか（C・D）。
	Staff   bool
	IMSIs   string
	Filter  tenantFilter
	Tenants tenantInfo
	// Time は「開始」の日時の範囲の絞り込み。
	Time timeRange
	Rows []provisioner.Session
	// Queried は条件を指定して読んだか（C・D は条件がなければ読まない）。
	Queried bool
	// Cursor は続きの位置（aka-radius の nextCursor）。Skip は、「開始」で絞るときに、その位置から読んだ下流の 1 回分の中で
	// 読み飛ばす件数（前のページまでに見た分）。Pager は「先頭へ」と「次のページ」（aka-radius の口は前向きにしか読めない）。
	Cursor string
	Skip   int
	Pager  pager
	// Scanned は「開始」で絞るときに下流から読んで確かめた件数、ScanLimited は読む件数の上限に届いて、続きを残したか。
	Scanned     int
	ScanLimited bool
	Error       string
}

// query は一覧の条件の URL の値（ページ送りの URL に付ける）。
func (d sessionListData) query() url.Values {
	return d.Time.addTo(url.Values{"imsi": {d.IMSIs}, "tenant": {d.Filter.Value}})
}

// ScanMax は、「開始」で絞るときに 1 回の表示で下流から読む件数の上限。
func (d sessionListData) ScanMax() int { return sessionScanChunk * sessionScanChunks }

// StartCleared は「開始」の条件だけを外した一覧の URL。
func (d sessionListData) StartCleared() string {
	return listURL("/sessions", url.Values{"imsi": {d.IMSIs}, "tenant": {d.Filter.Value}}, "", "")
}

// sessionPos は「開始」で絞るときの続きの位置。cursor から読んだ下流の 1 回分の中の、skip 件目から先。
type sessionPos struct {
	cursor string
	skip   int
}

// url は、この位置から続きを読む一覧の URL を返す。
func (p sessionPos) url(q url.Values) string {
	v := url.Values{}
	for k, vals := range q {
		v[k] = vals
	}
	if p.skip > 0 {
		v.Set("skip", strconv.Itoa(p.skip))
	}
	if p.cursor == "" {
		return listURL("/sessions", v, "", "")
	}
	return listURL("/sessions", v, "cursor", p.cursor)
}

// sessionScan は「開始」で絞って読んだ 1 ページ。
type sessionScan struct {
	rows []provisioner.Session
	// next は次のページの位置（なければ nil）。
	next *sessionPos
	// scanned は下流から読んで確かめた件数。limited は、読む件数の上限に届いて止めたか（続きに合うものがあるかは分からない）。
	scanned int
	limited bool
}

// scanSessions は、位置 pos から下流のセッションを読み進め、match に合うものを 1 ページ分（sessionsPerPage 件）集める。
// 1 ページが埋まった後も、次のページがあるかを知るために、合うものをもう 1 件見つけるまで読む。下流を読むのは
// sessionScanChunks 回まで。
func (h *Handler) scanSessions(ctx context.Context, base provisioner.SessionParams, pos sessionPos, match func(provisioner.Session) bool) (sessionScan, error) {
	var out sessionScan
	for range sessionScanChunks {
		base.Cursor, base.Limit = pos.cursor, sessionScanChunk
		l, err := h.pv.Sessions(ctx, base)
		if err != nil {
			return sessionScan{}, err
		}
		for i := min(pos.skip, len(l.Items)); i < len(l.Items); i++ {
			out.scanned++
			if !match(l.Items[i]) {
				continue
			}
			if len(out.rows) == sessionsPerPage {
				// 次のページの最初の 1 件。次はここから読む。
				out.next = &sessionPos{cursor: pos.cursor, skip: i}
				out.scanned--
				return out, nil
			}
			out.rows = append(out.rows, l.Items[i])
		}
		if l.NextCursor == "" {
			return out, nil
		}
		pos = sessionPos{cursor: l.NextCursor}
	}
	// 上限まで読んだ。続きは、読み終えた所から。
	out.next, out.limited = &pos, true
	return out, nil
}

// readIMSIList はカンマ区切りの IMSI を読む（重なりを除く）。正しくなければ文を返す。
func readIMSIList(v string) ([]string, string) {
	var out []string
	for s := range strings.SplitSeq(v, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !imsiPattern.MatchString(s) {
			return nil, "IMSI は 15 桁の数字をカンマで区切って入力してください。"
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if len(out) > provisioner.MaxSessionIMSIs {
		return nil, "IMSI は 100 件までです。"
	}
	return out, ""
}

func (h *Handler) sessions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	d := sessionListData{Staff: isStaff(r), IMSIs: strings.TrimSpace(q.Get("imsi")), Cursor: q.Get("cursor")}
	tr, timeMsg := readTimeRange(q)
	d.Time = tr
	skipOK := true
	if v := q.Get("skip"); v != "" {
		// skip は「開始」で絞るときだけの値（下流の 1 回分の中の位置）。
		n, err := strconv.Atoi(v)
		if skipOK = err == nil && n >= 1 && n < sessionScanChunk && len(v) <= 3 && tr.Set(); skipOK {
			d.Skip = n
		}
	}
	t, err := h.tenants(r)
	if err != nil {
		h.dbUnavailable(w, r, err)
		return
	}
	d.Tenants = t
	f, ok := readTenantFilter(r, t, false)
	d.Filter = f
	imsis, msg := readIMSIList(d.IMSIs)
	switch {
	case !ok:
		d.Error = "テナントの指定が正しくありません。"
	case msg != "":
		d.Error = msg
	case timeMsg != "":
		d.Error = timeMsg
	case d.Cursor != "" && !cursorPattern.MatchString(d.Cursor), !skipOK:
		d.Error = msgBadPos
	case d.Staff && len(imsis) > 0 && !f.All:
		d.Error = "テナントか IMSI のどちらか一方で絞ってください。"
	}
	if d.Error != "" {
		h.render(w, r, http.StatusBadRequest, "sessions", "セッション", d)
		return
	}
	d.Pager.ForwardOnly = true
	if d.Cursor != "" || d.Skip > 0 {
		d.Pager.First = listURL("/sessions", d.query(), "", "")
	}
	a := userFrom(r.Context()).Actor()
	p := provisioner.SessionParams{Cursor: d.Cursor, Limit: sessionsPerPage}
	switch {
	case len(imsis) > 0:
		// IMSI で絞る。A・B は自分のテナントの加入者だけ（範囲の外は存在しないときと同じ 404）。
		if a.Role.TenantScoped() {
			if len(imsis) > 1 {
				d.Error = "IMSI は 1 件だけ指定してください。"
				h.render(w, r, http.StatusBadRequest, "sessions", "セッション", d)
				return
			}
			if _, ok := h.subscriberScope(w, r, imsis[0], authz.SessionView); !ok {
				return
			}
		}
		p.IMSIs = imsis
	case !f.All:
		p.TenantID = f.Tenant
	default:
		// C・D で条件がない: 読まずに選ばせる。
		h.render(w, r, http.StatusOK, "sessions", "セッション", d)
		return
	}
	// A・B には、自分のテナントの刻印のセッションだけを出す（IMSI で絞ったときも、他のテナントのネットワークからの接続は出さない）。
	visible := func(s provisioner.Session) bool { return !a.Role.TenantScoped() || s.TenantID == a.TenantID }
	if tr.Set() {
		// 「開始」で絞る: 続きを読み進めて、開始の日時が範囲に入るものだけを 1 ページ分集める。
		sc, err := h.scanSessions(r.Context(), p, sessionPos{cursor: d.Cursor, skip: d.Skip},
			func(s provisioner.Session) bool { return visible(s) && tr.contains(s.StartTime) })
		if err != nil {
			h.sessionsFailed(w, r, d, err)
			return
		}
		d.Queried, d.Rows, d.Scanned, d.ScanLimited = true, sc.rows, sc.scanned, sc.limited
		if sc.next != nil {
			d.Pager.Next = sc.next.url(d.query())
		}
		h.render(w, r, http.StatusOK, "sessions", "セッション", d)
		return
	}
	l, err := h.pv.Sessions(r.Context(), p)
	if err != nil {
		h.sessionsFailed(w, r, d, err)
		return
	}
	d.Queried = true
	if l.NextCursor != "" {
		d.Pager.Next = listURL("/sessions", d.query(), "cursor", l.NextCursor)
	}
	for _, s := range l.Items {
		if visible(s) {
			d.Rows = append(d.Rows, s)
		}
	}
	h.render(w, r, http.StatusOK, "sessions", "セッション", d)
}

// sessionsFailed は、下流からセッションを読めなかったときの画面を出す。
func (h *Handler) sessionsFailed(w http.ResponseWriter, r *http.Request, d sessionListData, err error) {
	h.log.Warn("list sessions", "error", err)
	fail := h.apiError(r, err, "")
	d.Error = fail.Message
	h.render(w, r, fail.Status, "sessions", "セッション", d)
}
