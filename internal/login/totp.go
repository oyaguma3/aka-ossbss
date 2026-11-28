package login

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// 確認コード（TOTP。RFC 6238）: SHA-1・6 桁・30 秒（認証アプリの互換のため。設計概要 §5.3。LG8）。
const (
	totpPeriod    = 30
	totpDigits    = 6
	totpSecretLen = 20
)

// TOTPAAD は、確認コードの秘密の値を KEK で暗号化するときの AAD（ほかのアカウントの行に写しても復号できない）。
func TOTPAAD(accountID int64) string { return "aka-ossbss/totp/" + strconv.FormatInt(accountID, 10) }

// NewTOTPSecret は確認コードの秘密の値（乱数 20 バイト）を作る。
func NewTOTPSecret() []byte {
	b := make([]byte, totpSecretLen)
	rand.Read(b)
	return b
}

// TOTPStep は t の時間の枠（30 秒ごとの番号）。
func TOTPStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// TOTPCode は時間の枠 step の符号（6 桁）。
func TOTPCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, v%1_000_000)
}

// CleanTOTPCode は、入力された符号から空白を除く。6 桁の数字でなければ false。
func CleanTOTPCode(s string) (string, bool) {
	s = strings.Join(strings.Fields(s), "")
	if len(s) != totpDigits {
		return "", false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return "", false
		}
	}
	return s, true
}

// VerifyTOTP は、符号 code が now の前後 1 つの時間の枠のどれかに合うかを確かめ、合った枠を返す。
// lastStep（最後に通した枠）以下の枠は見ない（同じ符号も、今の符号の後の 1 つ前の符号も通さない）。
// 呼び出し側は、通した枠を保存する（DB の側でも、枠が進むときだけ通す）。
func VerifyTOTP(secret []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	code, ok := CleanTOTPCode(code)
	if !ok {
		return 0, false
	}
	cur := TOTPStep(now)
	var matched int64
	found := 0
	// 枠ごとの比べ方と回数を、合ったかどうかによらず同じにする。
	for _, step := range []int64{cur - 1, cur, cur + 1} {
		eq := subtle.ConstantTimeCompare([]byte(TOTPCode(secret, step)), []byte(code))
		if eq == 1 && step > lastStep && found == 0 {
			matched, found = step, 1
		}
	}
	return matched, found == 1
}

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// TOTPSecretText は、秘密の値を手入力用の文字列（base32。4 文字ごとに空白）にする。
func TOTPSecretText(secret []byte) string {
	s := base32NoPad.EncodeToString(secret)
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s[i:min(i+4, len(s))])
	}
	return b.String()
}

// TOTPURI は、認証アプリに読ませる otpauth の URI（QR コードの中身）。issuer は画面に出る名前、account は利用者のメールアドレス。
func TOTPURI(issuer, account string, secret []byte) string {
	q := url.Values{}
	q.Set("secret", base32NoPad.EncodeToString(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	// ラベルは「issuer:account」。空白は %20 にする（+ を空白と読まないアプリがある）。
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + strings.ReplaceAll(q.Encode(), "+", "%20")
}
