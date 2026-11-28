// Package login は、顧客の入口のログイン（設計概要 §5.3）の部品: パスワードの方針とハッシュ、確認コード（TOTP）、QR コード。
// DB と画面に依らない。
package login

import (
	_ "embed"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// パスワードの長さ（NFKC にそろえた後の文字数。LG9）。
const (
	MinPasswordLength = 12
	MaxPasswordLength = 128
)

//go:embed commonpasswords/common12.txt
var commonList string

// common は、よくあるパスワードの一覧（NFKC・小文字。commonpasswords/README.md）。
var common = sync.OnceValue(func() map[string]struct{} {
	m := map[string]struct{}{}
	for line := range strings.SplitSeq(commonList, "\n") {
		if line != "" {
			m[line] = struct{}{}
		}
	}
	return m
})

// PasswordProblem は、パスワードを受けられない理由。
type PasswordProblem int

const (
	PasswordOK PasswordProblem = iota
	// PasswordInvalid は、文字として読めない・制御文字を含む。
	PasswordInvalid
	PasswordTooShort
	PasswordTooLong
	// PasswordCommon は、よくあるパスワードの一覧にある。
	PasswordCommon
	// PasswordHasEmail は、自分のメールアドレスか、その @ の前の部分を含む。
	PasswordHasEmail
)

// Message は利用者に出す文（PasswordOK は空）。
func (p PasswordProblem) Message() string {
	switch p {
	case PasswordInvalid:
		return "パスワードに使えない文字が入っています。"
	case PasswordTooShort:
		return "パスワードは 12 文字以上にしてください。"
	case PasswordTooLong:
		return "パスワードは 128 文字以下にしてください。"
	case PasswordCommon:
		return "よく使われているパスワードです。ほかのパスワードにしてください。"
	case PasswordHasEmail:
		return "メールアドレスを含むパスワードは使えません。ほかのパスワードにしてください。"
	}
	return ""
}

// NormalizePassword は、パスワードを NFKC にそろえる（同じ見た目の文字を、入力のしかたによらず同じバイト列にする）。
// 登録のときとログインのときの両方で、ハッシュの前に通す。文字として読めなければ false。
func NormalizePassword(s string) (string, bool) {
	if !utf8.ValidString(s) {
		return "", false
	}
	return norm.NFKC.String(s), true
}

// emailLocalMin は、@ の前の部分を「含んではいけない」とみなす長さの下限（1〜3 文字の短い名前で、ほとんどのパスワードを断らないため）。
const emailLocalMin = 4

// CheckPassword は、NFKC にそろえたパスワードが方針（設計概要 §5.3）に合うかを確かめる。email は利用者のメールアドレス（小文字）。
// 文字の種類は強制しない。空白と日本語も使える。
func CheckPassword(normalized, email string) PasswordProblem {
	if !utf8.ValidString(normalized) || strings.ContainsFunc(normalized, unicode.IsControl) {
		return PasswordInvalid
	}
	n := utf8.RuneCountInString(normalized)
	switch {
	case n < MinPasswordLength:
		return PasswordTooShort
	case n > MaxPasswordLength:
		return PasswordTooLong
	}
	lower := strings.ToLower(normalized)
	if _, ok := common()[lower]; ok {
		return PasswordCommon
	}
	if email != "" {
		local, _, _ := strings.Cut(email, "@")
		if strings.Contains(lower, email) || (len(local) >= emailLocalMin && strings.Contains(lower, local)) {
			return PasswordHasEmail
		}
	}
	return PasswordOK
}
