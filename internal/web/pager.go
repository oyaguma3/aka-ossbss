package web

import (
	"net/url"
	"strconv"

	"github.com/oyaguma3/aka-ossbss/internal/db"
)

// 一覧のページ送り（画面仕様 §1.8。画面の改修の UI3）。「先頭へ・前のページ・次のページ」を表の上と下に出す。
// aka-ossbss の DB から読む一覧（加入者・突き合わせのずれ・監査ログ・テナント・アカウント）は、行のキーを続きの位置にして
// 両方向に読む（?after=<最後の行のキー> で次、?before=<最初の行のキー> で前）。下流から読む一覧（セッション・下流の監査ログ）は、
// 下流の口が前向きにしか読めないので「先頭へ」と「次のページ」だけを出す。

// pager はページ送りの部品（templates/partials/common.html の pager）に渡す値。
type pager struct {
	// First・Prev・Next は移る先の URL（空ならそのボタンは押せない）。
	First, Prev, Next string
	// ForwardOnly は「前のページ」を出さない一覧（下流の口が前向きにしか読めない）。
	ForwardOnly bool
}

// Any は、押せるボタンがあるか（1 ページに収まる一覧では、部品を出さない）。
func (p pager) Any() bool { return p.First != "" || p.Prev != "" || p.Next != "" }

// listURL は path に条件 q（値が空の項目は除く）と続きの位置（key=pos。key が空なら付けない）を付けた URL を返す。
func listURL(path string, q url.Values, key, pos string) string {
	v := url.Values{}
	for k, vals := range q {
		for _, s := range vals {
			if s != "" {
				v.Add(k, s)
			}
		}
	}
	if key != "" {
		v.Set(key, pos)
	}
	if len(v) == 0 {
		return path
	}
	return path + "?" + v.Encode()
}

// page は続きの位置から読んだ一覧の 1 ページ。
type page[T any] struct {
	Rows []T
	// HasPrev と HasNext は、前と次のページがあるか。
	HasPrev, HasNext bool
}

// readPage は一覧の 1 ページを読む。after がゼロ値でなければその後ろ、before がゼロ値でなければその前のページ、どちらもゼロ値なら
// 先頭のページ。read は db.Seek の読み方で行を一覧の順に返す（次のページがあるかを見るので、limit より 1 件多く求める）。
//
// 前のページを読んで 1 ページに満たなければ先頭に届いているので、先頭のページとして読み直す（行が減った後でも、半端な
// ページを出さない）。
func readPage[T any, K comparable](after, before K, limit int, read func(db.Seek[K]) ([]T, error)) (page[T], error) {
	var zero K
	if before != zero {
		rows, err := read(db.Seek[K]{Pos: before, Back: true, Limit: limit + 1})
		if err != nil {
			return page[T]{}, err
		}
		switch {
		case len(rows) > limit:
			// 多く読んだ 1 件は、一覧の順で先頭の側にある。
			return page[T]{Rows: rows[1:], HasPrev: true, HasNext: true}, nil
		case len(rows) == limit:
			return page[T]{Rows: rows, HasNext: true}, nil
		}
		after = zero
	}
	rows, err := read(db.Seek[K]{Pos: after, Limit: limit + 1})
	if err != nil {
		return page[T]{}, err
	}
	p := page[T]{Rows: rows, HasPrev: after != zero}
	if len(rows) > limit {
		p.Rows, p.HasNext = rows[:limit], true
	}
	return p, nil
}

// pager は、このページの前後へ移るページ送りを作る。path と q は一覧の URL と条件、key は行のキーを URL の値にする関数。
func (p page[T]) pager(path string, q url.Values, key func(T) string) pager {
	var out pager
	if len(p.Rows) == 0 {
		// 続きの位置の行がなくなった（削除された）ときなど。先頭へ戻れるようにする。
		if p.HasPrev {
			out.First = listURL(path, q, "", "")
		}
		return out
	}
	if p.HasPrev {
		out.First = listURL(path, q, "", "")
		out.Prev = listURL(path, q, "before", key(p.Rows[0]))
	}
	if p.HasNext {
		out.Next = listURL(path, q, "after", key(p.Rows[len(p.Rows)-1]))
	}
	return out
}

// readPos は URL の続きの位置（after と before。どちらか一方）を番号として読む。正しくなければ false を返す。
func readPos(q url.Values) (after, before int64, ok bool) {
	a, b := q.Get("after"), q.Get("before")
	if a != "" && b != "" {
		return 0, 0, false
	}
	var err error
	if a != "" {
		if after, err = parseID(a); err != nil {
			return 0, 0, false
		}
	}
	if b != "" {
		if before, err = parseID(b); err != nil {
			return 0, 0, false
		}
	}
	return after, before, true
}

// idKey は番号を URL の値にする。
func idKey(id int64) string { return strconv.FormatInt(id, 10) }

const msgBadPos = "ページの位置の指定が正しくありません。"
