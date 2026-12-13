package db

import "slices"

// Seek は、キーの順に並べた一覧を続きの位置から読む読み方（画面のページ送り。「先頭へ・前のページ・次のページ」）。
// ページの番号（OFFSET）でなく行のキーで位置を決めるので、行が増えても減っても、続きが重なったり飛んだりしない。
type Seek[K comparable] struct {
	// Pos は続きの位置（行のキー。IMSI や ID）。ゼロ値なら先頭から読む。
	Pos K
	// Back なら Pos より前の行（Pos に近い側から Limit 件）を、そうでなければ Pos より後ろの行を読む。
	// 「前」「後ろ」は一覧の順での向き。どちらの向きでも、行は一覧の順で返す。
	Back  bool
	Limit int
}

// cmp と order は、昇順の一覧（desc が偽）か降順の一覧で、この向きに読むときの比較の演算子と並びの向きを返す。
// 後ろ向きに読むときは一覧と逆の順に Limit 件を読み、arrange で一覧の順に並べ直す。
func (s Seek[K]) cmp(desc bool) string {
	if s.Back != desc {
		return "<"
	}
	return ">"
}

func (s Seek[K]) order(desc bool) string {
	if s.Back != desc {
		return "DESC"
	}
	return "ASC"
}

// arrange は読んだ行を一覧の順に並べ直す（後ろ向きに読んだときだけ逆にする）。
func arrange[K comparable, T any](s Seek[K], rows []T) []T {
	if s.Back {
		slices.Reverse(rows)
	}
	return rows
}
