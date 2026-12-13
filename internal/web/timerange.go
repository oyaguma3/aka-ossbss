package web

import (
	"net/url"
	"time"
)

// 一覧の日時の範囲の条件（画面仕様 §1.9。画面の改修の UI7・UI12）。入力欄は type="datetime-local" の「から」と「まで」
// （URL の値は from と to）。値は画面に出す日時と同じ時刻帯（環境変数 TZ。配置では日本時間）で読む。
// 「まで」は、指定した分（秒まで指定したときはその秒）の終わりまでを含む。

// timeRange は日時の範囲の条件。
type timeRange struct {
	// FromValue・ToValue は入力欄と URL に戻す値（読めなかった値は空にする）。
	FromValue, ToValue string
	// From は範囲の始め（その時刻を含む）、End は範囲の終わり（その時刻を含まない）。指定がなければゼロ値。
	From, End time.Time
}

// Set は、範囲の指定があるか。
func (t timeRange) Set() bool { return !t.From.IsZero() || !t.End.IsZero() }

// contains は、時刻 v が範囲の中か（v がゼロ値なら、範囲の指定があるときは外）。
func (t timeRange) contains(v time.Time) bool {
	switch {
	case !t.Set():
		return true
	case v.IsZero():
		return false
	}
	return (t.From.IsZero() || !v.Before(t.From)) && (t.End.IsZero() || v.Before(t.End))
}

// addTo は、ページ送りの URL に付ける条件 q に範囲の値を足す。
func (t timeRange) addTo(q url.Values) url.Values {
	q.Set("from", t.FromValue)
	q.Set("to", t.ToValue)
	return q
}

// datetime-local の値の形（分まで、秒まで）と、その形で指定したときに「まで」が含む長さ。
var localTimeLayouts = []struct {
	layout string
	unit   time.Duration
}{
	{"2006-01-02T15:04", time.Minute},
	{"2006-01-02T15:04:05", time.Second},
}

// parseLocalTime は datetime-local の値を読み、時刻と、指定の細かさ（分か秒）を返す。
func parseLocalTime(v string) (time.Time, time.Duration, bool) {
	for _, l := range localTimeLayouts {
		if t, err := time.ParseInLocation(l.layout, v, time.Local); err == nil {
			return t, l.unit, true
		}
	}
	return time.Time{}, 0, false
}

const (
	msgBadTime      = "日時の指定が正しくありません。"
	msgBadTimeOrder = "日時の「から」は「まで」より前にしてください。"
)

// readTimeRange は URL の from と to を読む。正しくなければ文を返す。
func readTimeRange(q url.Values) (timeRange, string) {
	var t timeRange
	var to time.Time
	msg := ""
	if v := q.Get("from"); v != "" {
		at, _, ok := parseLocalTime(v)
		if ok {
			t.FromValue, t.From = v, at
		} else {
			msg = msgBadTime
		}
	}
	if v := q.Get("to"); v != "" {
		at, unit, ok := parseLocalTime(v)
		if ok {
			t.ToValue, to, t.End = v, at, at.Add(unit)
		} else {
			msg = msgBadTime
		}
	}
	if msg == "" && !t.From.IsZero() && !to.IsZero() && t.From.After(to) {
		msg = msgBadTimeOrder
	}
	if msg != "" {
		// 条件として使わない（入力欄には、読めた値を残す）。
		t.From, t.End = time.Time{}, time.Time{}
	}
	return t, msg
}
