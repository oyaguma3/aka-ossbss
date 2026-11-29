package login

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCheckPassword(t *testing.T) {
	const email = "tanaka@example.com"
	for pw, want := range map[string]PasswordProblem{
		"correct horse battery":    PasswordOK,
		"これは長いパスワードの例です":           PasswordOK, // 日本語と空白も使える
		"kumo-tsuki-9":             PasswordOK, // ちょうど 12 文字
		"kumo-tsuki-":              PasswordTooShort,
		"短いぱすわーど":                  PasswordTooShort,
		strings.Repeat("a1", 64):   PasswordOK, // ちょうど 128 文字
		strings.Repeat("a", 129):   PasswordTooLong,
		"password1234":             PasswordCommon,
		"PASSWORD1234":             PasswordCommon, // 大文字と小文字を区別しない
		"qwertyuiop123":            PasswordCommon,
		"my tanaka@example.com pw": PasswordHasEmail,
		"xx-Tanaka-2026-xx":        PasswordHasEmail, // @ の前の部分
		"line1\nline2-line3":       PasswordInvalid,
		"tab\tseparated-password":  PasswordInvalid,
		"kumo-tsuki-9\x00":         PasswordInvalid,
	} {
		n, ok := NormalizePassword(pw)
		if !ok {
			t.Errorf("%q: cannot normalize", pw)
			continue
		}
		if got := CheckPassword(n, email); got != want {
			t.Errorf("CheckPassword(%q) = %d, want %d", pw, got, want)
		}
		if (want == PasswordOK) != (want.Message() == "") {
			t.Errorf("message of %d = %q", want, want.Message())
		}
	}
	// 短い名前（@ の前が 3 文字まで）では、その部分を含んでいても断らない。メールアドレスの全体は断る。
	if got := CheckPassword("my abc password!", "abc@example.com"); got != PasswordOK {
		t.Errorf("short local part: %d", got)
	}
	if got := CheckPassword("abc@example.com!", "abc@example.com"); got != PasswordHasEmail {
		t.Errorf("whole address: %d", got)
	}
	// 漏えいしたデータベースから作った一覧（Pwdb）だけにあるものも断る。方針に合う 3,000 件以上を持つ（OWASP ASVS 6.2.4）。
	if got := CheckPassword("aida2013sale", email); got != PasswordCommon {
		t.Errorf("a password only in the Pwdb list: %d", got)
	}
	if n := len(common()); n < 3000 {
		t.Errorf("common passwords: %d", n)
	}
	// 文脈の語（サービスの名前、テナントの名前）は、大文字・全角でも、4 文字以上なら断る（OWASP ASVS 6.2.11）。
	for _, c := range []struct {
		pw   string
		ctx  []string
		want PasswordProblem
	}{
		{"my-OSSBSS-password", ServiceWords, PasswordHasContext},
		{"ｏｓｓｂｓｓ is my portal", ServiceWords, PasswordHasContext},
		{"welcome to Acme Portal 1", []string{"Acme Portal"}, PasswordHasContext},
		{"テナント甲の秘密の言葉です", []string{"テナント甲"}, PasswordHasContext},
		{"abc is a short word here", []string{"abc"}, PasswordOK},
		{"nothing related at all", []string{"Acme Portal", "", "  "}, PasswordOK},
	} {
		n, _ := NormalizePassword(c.pw)
		if got := CheckPassword(n, email, c.ctx...); got != c.want {
			t.Errorf("CheckPassword(%q, %q) = %d, want %d", c.pw, c.ctx, got, c.want)
		}
	}
	// 全角の英数字は、NFKC で半角と同じになる（一覧とも照らせる）。
	if n, _ := NormalizePassword("ｐａｓｓｗｏｒｄ１２３４"); n != "password1234" || CheckPassword(n, email) != PasswordCommon {
		t.Errorf("full-width: %q", n)
	}
	if _, ok := NormalizePassword("bad\xffbytes-in-here"); ok {
		t.Error("invalid UTF-8 was accepted")
	}
	if len(common()) < 1000 {
		t.Errorf("common passwords = %d", len(common()))
	}
	for pw := range common() {
		if n := len([]rune(pw)); n < MinPasswordLength || n > MaxPasswordLength || pw != strings.ToLower(pw) {
			t.Fatalf("list entry %q is not a normalized password of 12 to 128 characters", pw)
		}
	}
}

func TestParams(t *testing.T) {
	p, err := ParseParams("m=65536,t=3,p=4")
	if err != nil || p != DefaultParams || p.String() != "m=65536,t=3,p=4" {
		t.Errorf("default = %+v, %v", p, err)
	}
	if p, err := ParseParams(" t=2 , p=1 , m=19456 "); err != nil || p != (Params{Memory: 19456, Time: 2, Threads: 1}) {
		t.Errorf("another order = %+v, %v", p, err)
	}
	for _, bad := range []string{"", "m=65536,t=3", "m=65536,t=3,p=4,x=1", "m=65536,t=3,p=4,p=4", "m=4,t=3,p=1", "m=16,t=1,p=4",
		"m=2097152,t=3,p=4", "m=65536,t=0,p=4", "m=65536,t=99,p=4", "m=65536,t=3,p=0", "m=65536,t=3,p=300", "m=abc,t=3,p=4", "65536,3,4"} {
		if _, err := ParseParams(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// small は試験用の軽い値（本番の値では 1 回に数百ミリ秒かかる）。
var small = Params{Memory: 64, Time: 1, Threads: 1}

func TestHasher(t *testing.T) {
	ctx := t.Context()
	h, err := NewHasher(small)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := h.Hash(ctx, "correct horse battery")
	if err != nil || !strings.HasPrefix(enc, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("hash = %q, %v", enc, err)
	}
	// ソルトは毎回違う。
	if enc2, _ := h.Hash(ctx, "correct horse battery"); enc2 == enc {
		t.Error("two hashes of the same password are equal")
	}
	if ok, rehash, err := h.Verify(ctx, "correct horse battery", enc); err != nil || !ok || rehash {
		t.Errorf("verify = %v, %v, %v", ok, rehash, err)
	}
	if ok, rehash, err := h.Verify(ctx, "correct horse batterx", enc); err != nil || ok || rehash {
		t.Errorf("wrong password = %v, %v, %v", ok, rehash, err)
	}
	// 設定を変えた後: 前の値のハッシュも確かめられ、合っていれば計算し直しを求める（違っていれば求めない）。
	h2, err := NewHasher(Params{Memory: 128, Time: 2, Threads: 1})
	if err != nil {
		t.Fatal(err)
	}
	if ok, rehash, err := h2.Verify(ctx, "correct horse battery", enc); err != nil || !ok || !rehash {
		t.Errorf("old parameters = %v, %v, %v", ok, rehash, err)
	}
	if ok, rehash, _ := h2.Verify(ctx, "wrong", enc); ok || rehash {
		t.Errorf("old parameters, wrong password = %v, %v", ok, rehash)
	}
	// 形の違うハッシュは誤り。
	for _, bad := range []string{"", "plain", "$argon2i$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA", "$argon2id$v=19$m=4294967295,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=64,t=1,p=1$!!$aGFzaGhhc2hoYXNoaGFzaA", "$argon2id$v=18$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"} {
		if _, _, err := h.Verify(ctx, "x", bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if err := h.Waste(ctx, "anything"); err != nil {
		t.Errorf("waste: %v", err)
	}
	if _, err := NewHasher(Params{Memory: 1, Time: 1, Threads: 1}); err == nil {
		t.Error("out-of-range parameters were accepted")
	}
}

// TestHasherBusy は、同時の計算が上限に達しているとき、待ちの上限で ErrBusy を返すことを確かめる。
func TestHasherBusy(t *testing.T) {
	h, err := NewHasher(small)
	if err != nil {
		t.Fatal(err)
	}
	h.wait = 20 * time.Millisecond
	for range hashConcurrency {
		h.sem <- struct{}{}
	}
	if _, err := h.Hash(t.Context(), "pw"); !errors.Is(err, ErrBusy) {
		t.Errorf("hash while busy: %v", err)
	}
	if err := h.Waste(t.Context(), "pw"); !errors.Is(err, ErrBusy) {
		t.Errorf("waste while busy: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := h.Verify(ctx, "pw", h.dummy); !errors.Is(err, context.Canceled) {
		t.Errorf("verify with a canceled context: %v", err)
	}
	<-h.sem
	if _, err := h.Hash(t.Context(), "pw"); err != nil {
		t.Errorf("hash after a slot is free: %v", err)
	}
}

// TestTOTPVectors は RFC 6238 の付録 B の試験の値（SHA-1。8 桁の下 6 桁）。
func TestTOTPVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924",
		2000000000: "279037", 20000000000: "353130"} {
		if got := TOTPCode(secret, TOTPStep(time.Unix(unix, 0))); got != want {
			t.Errorf("code at %d = %s, want %s", unix, got, want)
		}
	}
}

func TestVerifyTOTP(t *testing.T) {
	secret := NewTOTPSecret()
	if len(secret) != 20 || string(secret) == string(NewTOTPSecret()) {
		t.Fatal("secret is not 20 random bytes")
	}
	now := time.Unix(1_800_000_015, 0)
	cur := TOTPStep(now)
	code := func(step int64) string { return TOTPCode(secret, step) }
	// 前後 1 つの枠まで受ける。その外は受けない。
	for _, d := range []int64{-1, 0, 1} {
		if step, ok := VerifyTOTP(secret, code(cur+d), now, 0); !ok || step != cur+d {
			t.Errorf("offset %d: %d, %v", d, step, ok)
		}
	}
	for _, d := range []int64{-2, 2, 100} {
		if _, ok := VerifyTOTP(secret, code(cur+d), now, 0); ok {
			t.Errorf("offset %d was accepted", d)
		}
	}
	// 使い回し: 最後に通した枠以下の符号は通さない（同じ符号も、今の符号を通した後の 1 つ前の符号も）。
	if _, ok := VerifyTOTP(secret, code(cur), now, cur); ok {
		t.Error("the same code was accepted twice")
	}
	if _, ok := VerifyTOTP(secret, code(cur-1), now, cur); ok {
		t.Error("the previous code was accepted after the current one")
	}
	if step, ok := VerifyTOTP(secret, code(cur+1), now, cur); !ok || step != cur+1 {
		t.Error("the next code was refused")
	}
	// 入力の形: 空白は除く。6 桁の数字でなければ受けない。
	c := code(cur)
	if _, ok := VerifyTOTP(secret, " "+c[:3]+" "+c[3:]+" ", now, 0); !ok {
		t.Error("a code with spaces was refused")
	}
	for _, bad := range []string{"", c[:5], c + "0", "abcdef", "１２３４５６", c[:5] + "x"} {
		if _, ok := VerifyTOTP(secret, bad, now, 0); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
	if _, ok := VerifyTOTP(NewTOTPSecret(), c, now, 0); ok {
		t.Error("a code of another secret was accepted")
	}
}

func TestTOTPURIAndQR(t *testing.T) {
	secret := []byte("12345678901234567890")
	if got := TOTPSecretText(secret); got != "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ" {
		t.Errorf("secret text = %q", got)
	}
	uri := TOTPURI("aka-ossbss 検証", "a@example.com", secret)
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/aka-ossbss 検証:a@example.com" || strings.Contains(uri, "+") {
		t.Fatalf("uri = %q, %v", uri, err)
	}
	q := u.Query()
	if q.Get("secret") != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || q.Get("issuer") != "aka-ossbss 検証" || q.Get("algorithm") != "SHA1" ||
		q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Errorf("query = %v", q)
	}
	data, err := QRDataURI(uri)
	if err != nil || !strings.HasPrefix(data, "data:image/png;base64,") {
		t.Fatalf("qr = %.40q, %v", data, err)
	}
	png, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(data, "data:image/png;base64,"))
	if err != nil || !strings.HasPrefix(string(png), "\x89PNG\r\n\x1a\n") || len(png) < 300 {
		t.Errorf("png = %d bytes, %v", len(png), err)
	}
}
