package login_test

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"github.com/oyaguma3/aka-ossbss/internal/login"
	"github.com/oyaguma3/aka-ossbss/internal/login/passkeytest"
)

func TestNewPasskeys(t *testing.T) {
	for _, origin := range []string{"https://login.example.com", "https://Login.Example.com:8443", "http://localhost:18447"} {
		p, err := login.NewPasskeys(origin, "aka-ossbss")
		if err != nil {
			t.Errorf("%s: %v", origin, err)
			continue
		}
		if want := strings.ToLower(strings.Split(strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://"), ":")[0]); p.RPID() != want {
			t.Errorf("%s: rp id %q, want %q", origin, p.RPID(), want)
		}
	}
	// ライブラリが通してしまう誤った設定を断る。
	for _, origin := range []string{"", "http://login.example.com", "https://192.0.2.1", "https://[2001:db8::1]", "ftp://login.example.com",
		"https://login.example.com/path", "https://login.example.com?x=1", "login.example.com"} {
		if _, err := login.NewPasskeys(origin, "aka-ossbss"); err == nil {
			t.Errorf("%q: accepted", origin)
		}
	}
	if _, err := login.NewPasskeys("https://login.example.com", ""); err == nil {
		t.Error("empty display name accepted")
	}
}

var handle = bytes.Repeat([]byte{7}, 32)

func register(t *testing.T, p *login.Passkeys, a *passkeytest.Authenticator, u login.PasskeyUser) (login.NewPasskey, error) {
	t.Helper()
	options, ceremony, err := p.BeginRegistration(u)
	if err != nil {
		t.Fatal(err)
	}
	body, err := a.Create(options)
	if err != nil {
		return login.NewPasskey{}, err
	}
	return p.FinishRegistration(u, ceremony, body)
}

func loginWith(t *testing.T, p *login.Passkeys, a *passkeytest.Authenticator, u login.PasskeyUser) (login.PasskeyLogin, error) {
	t.Helper()
	options, ceremony, err := p.BeginLogin()
	if err != nil {
		t.Fatal(err)
	}
	body, err := a.Get(options)
	if err != nil {
		t.Fatal(err)
	}
	return p.FinishLogin(ceremony, body, func(h []byte) (login.PasskeyUser, error) {
		if !bytes.Equal(h, u.Handle) {
			return login.PasskeyUser{}, errors.New("no user")
		}
		return u, nil
	})
}

func stored(np login.NewPasskey) login.StoredPasskey { return np.StoredPasskey }

func TestPasskeyRegisterAndLogin(t *testing.T) {
	const origin = "https://login.example.com"
	p, err := login.NewPasskeys(origin, "aka-ossbss")
	if err != nil {
		t.Fatal(err)
	}
	u := login.PasskeyUser{Handle: handle, Name: "a@example.com"}

	// 登録の options: 本人確認と利用者名なしのログインを求め、期限は 5 分、attestation は求めない。
	options, _, err := p.BeginRegistration(u)
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		PublicKey struct {
			RP struct {
				ID string `json:"id"`
			} `json:"rp"`
			Timeout                int    `json:"timeout"`
			Attestation            string `json:"attestation"`
			AuthenticatorSelection struct {
				UserVerification   string `json:"userVerification"`
				ResidentKey        string `json:"residentKey"`
				RequireResidentKey bool   `json:"requireResidentKey"`
				Attachment         string `json:"authenticatorAttachment"`
			} `json:"authenticatorSelection"`
			ExcludeCredentials []struct {
				ID string `json:"id"`
			} `json:"excludeCredentials"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &o); err != nil {
		t.Fatal(err)
	}
	sel := o.PublicKey.AuthenticatorSelection
	if o.PublicKey.RP.ID != "login.example.com" || o.PublicKey.Timeout != 300000 || (o.PublicKey.Attestation != "" && o.PublicKey.Attestation != "none") ||
		sel.UserVerification != "required" || sel.ResidentKey != "required" || !sel.RequireResidentKey || sel.Attachment != "" {
		t.Fatalf("registration options: %s", options)
	}

	a := passkeytest.New(origin)
	np, err := register(t, p, a, u)
	if err != nil {
		t.Fatal(login.PasskeyErrorDetail(err))
	}
	if np.SignCount != 1 || np.Attachment != "platform" || len(np.CredentialID) != 32 || len(np.PublicKey) == 0 || np.Flags&0x04 == 0 {
		t.Fatalf("new passkey: %+v", np)
	}
	if eligible, _ := login.BackupState(np.Flags); eligible {
		t.Error("device-bound passkey reported as synced")
	}
	u.Passkeys = []login.StoredPasskey{stored(np)}

	// 登録済みのパスキーは excludeCredentials に入り、同じ認証器ではもう 1 つ作れない（ブラウザーの InvalidStateError）。
	options, _, _ = p.BeginRegistration(u)
	o.PublicKey.ExcludeCredentials = nil
	_ = json.Unmarshal(options, &o)
	if len(o.PublicKey.ExcludeCredentials) != 1 {
		t.Fatalf("exclude: %s", options)
	}
	if _, err := register(t, p, a, u); !errors.Is(err, passkeytest.ErrExcluded) {
		t.Fatalf("second registration on the same authenticator: %v", err)
	}

	// ログインの options は利用者名なしで、誰に対しても同じ形（allowCredentials がない）。
	lo, _, _ := p.BeginLogin()
	if strings.Contains(string(lo), "allowCredentials") || !strings.Contains(string(lo), `"userVerification":"required"`) {
		t.Fatalf("login options: %s", lo)
	}
	res, err := loginWith(t, p, a, u)
	if err != nil {
		t.Fatal(login.PasskeyErrorDetail(err))
	}
	if !bytes.Equal(res.CredentialID, np.CredentialID) || res.SignCount != 2 || res.Flags&0x04 == 0 {
		t.Fatalf("login: %+v", res)
	}

	// 当たらない userHandle（サーバーで消した利用者）は断る。
	other := u
	other.Handle = bytes.Repeat([]byte{9}, 32)
	if _, err := loginWith(t, p, a, other); err == nil {
		t.Error("login with an unknown user handle accepted")
	}
	// 違う origin（取り違えた URL）から来た応答は断る。
	wrong := passkeytest.New("https://evil.example.com")
	if _, err := register(t, p, wrong, login.PasskeyUser{Handle: bytes.Repeat([]byte{8}, 32), Name: "b@example.com"}); err == nil {
		t.Error("registration from another origin accepted")
	}
	// 儀式のデータが壊れている・空の本文・大きすぎる本文は断る。
	if _, err := p.FinishLogin(login.Ceremony("{}"), []byte("{}"), nil); err == nil {
		t.Error("empty ceremony accepted")
	}
	_, ceremony, _ := p.BeginLogin()
	if _, err := p.FinishLogin(ceremony, nil, nil); !errors.Is(err, login.ErrPasskeyResponse) {
		t.Errorf("empty body: %v", err)
	}
	if _, err := p.FinishLogin(ceremony, make([]byte, login.MaxPasskeyResponse+1), nil); !errors.Is(err, login.ErrPasskeyResponse) {
		t.Errorf("large body: %v", err)
	}
	// 登録の儀式でログインはできない（儀式の種類を取り違えない）。
	_, regCeremony, _ := p.BeginRegistration(u)
	lo, _, _ = p.BeginLogin()
	body, _ := a.Get(lo)
	if _, err := p.FinishLogin(regCeremony, body, func([]byte) (login.PasskeyUser, error) { return u, nil }); err == nil {
		t.Error("login with a registration ceremony accepted")
	}
}

func TestPasskeyUserVerificationRequired(t *testing.T) {
	const origin = "http://localhost:18447"
	p, err := login.NewPasskeys(origin, "aka-ossbss")
	if err != nil {
		t.Fatal(err)
	}
	u := login.PasskeyUser{Handle: handle, Name: "a@example.com"}
	// 本人確認のない認証器（または本人確認の旗を落とした細工したクライアント）では、登録できない。
	noUV := passkeytest.New(origin)
	noUV.NoUV = true
	if _, err := register(t, p, noUV, u); err == nil {
		t.Fatal("registration without user verification accepted")
	}
	// 本人確認つきで登録したパスキーでも、この回の応答に本人確認の旗がなければログインできない。
	a := passkeytest.New(origin)
	np, err := register(t, p, a, u)
	if err != nil {
		t.Fatal(login.PasskeyErrorDetail(err))
	}
	u.Passkeys = []login.StoredPasskey{stored(np)}
	a.NoUV = true
	if _, err := loginWith(t, p, a, u); err == nil {
		t.Fatal("login without user verification accepted")
	}
	a.NoUV = false
	if _, err := loginWith(t, p, a, u); err != nil {
		t.Fatal(login.PasskeyErrorDetail(err))
	}
}

func TestPasskeySynced(t *testing.T) {
	const origin = "https://login.example.com"
	p, _ := login.NewPasskeys(origin, "aka-ossbss")
	u := login.PasskeyUser{Handle: handle, Name: "a@example.com"}
	a := passkeytest.New(origin)
	a.Synced, a.ZeroCounter = true, true
	np, err := register(t, p, a, u)
	if err != nil {
		t.Fatal(login.PasskeyErrorDetail(err))
	}
	if eligible, backedUp := login.BackupState(np.Flags); !eligible || !backedUp || np.SignCount != 0 {
		t.Fatalf("synced passkey: %+v", np)
	}
	u.Passkeys = []login.StoredPasskey{stored(np)}
	// 同期されるパスキー（カウンターが常に 0）は、そのままログインできる。
	for range 2 {
		if res, err := loginWith(t, p, a, u); err != nil || res.SignCount != 0 {
			t.Fatalf("synced login: %+v %v", res, err)
		}
	}
	// 保存した旗を落とす（バックアップの可否の食い違い）と、ログインは断られる。旗は正しく持って渡す必要がある。
	lost := u
	lost.Passkeys = []login.StoredPasskey{u.Passkeys[0]}
	lost.Passkeys[0].Flags = 0x05
	if _, err := loginWith(t, p, a, lost); err == nil {
		t.Fatal("login with a backup-eligibility mismatch accepted")
	}
}

func TestCleanPasskeyName(t *testing.T) {
	for in, want := range map[string]string{"": "", "  仕事の PC  ": "仕事の PC", strings.Repeat("あ", 40): strings.Repeat("あ", 40)} {
		if got, ok := login.CleanPasskeyName(in); !ok || got != want {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
	for _, in := range []string{strings.Repeat("a", 41), "a\nb", "a\x00b", "\xff"} {
		if _, ok := login.CleanPasskeyName(in); ok {
			t.Errorf("%q accepted", in)
		}
	}
}

// TestPasskeyReauth は、再確認がその人のパスキーだけを options に入れ、ほかの人の儀式・パスキーを断ることを確かめる（LI4-2）。
func TestPasskeyReauth(t *testing.T) {
	p, err := login.NewPasskeys("https://login.example.com", "aka-ossbss")
	if err != nil {
		t.Fatal(err)
	}
	a, b := passkeytest.New("https://login.example.com"), passkeytest.New("https://login.example.com")
	u := login.PasskeyUser{Handle: handle, Name: "a@example.com"}
	v := login.PasskeyUser{Handle: bytes.Repeat([]byte{8}, 32), Name: "b@example.com"}
	npu, err := register(t, p, a, u)
	if err != nil {
		t.Fatal(err)
	}
	npv, err := register(t, p, b, v)
	if err != nil {
		t.Fatal(err)
	}
	u.Passkeys, v.Passkeys = []login.StoredPasskey{stored(npu)}, []login.StoredPasskey{stored(npv)}

	if _, _, err := p.BeginReauth(login.PasskeyUser{Handle: handle, Name: "x"}); err == nil {
		t.Error("a user without passkeys")
	}
	options, c, err := p.BeginReauth(u)
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		PublicKey struct {
			AllowCredentials []struct {
				ID string `json:"id"`
			} `json:"allowCredentials"`
			UserVerification string `json:"userVerification"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &o); err != nil || len(o.PublicKey.AllowCredentials) != 1 || o.PublicKey.UserVerification != "required" {
		t.Fatalf("options: %s %v", options, err)
	}
	// ほかの人のパスキーの応答は断る。
	other, _ := b.Get(options)
	if _, err := p.FinishReauth(u, c, other); err == nil {
		t.Error("another user's passkey was accepted")
	}
	// この人の儀式を、ほかの人の再確認に使えない（同じパスキーを持つように見えても）。
	_, c, _ = p.BeginReauth(u)
	body, _ := a.Get(options)
	mixed := login.PasskeyUser{Handle: v.Handle, Name: v.Name, Passkeys: u.Passkeys}
	if _, err := p.FinishReauth(mixed, c, body); err == nil {
		t.Error("the ceremony of another user was accepted")
	}
	// この人のパスキーで通る。
	options, c, _ = p.BeginReauth(u)
	body, _ = a.Get(options)
	res, err := p.FinishReauth(u, c, body)
	if err != nil || !bytes.Equal(res.CredentialID, npu.CredentialID) || res.SignCount == 0 {
		t.Errorf("reauth = %+v, %v", res, err)
	}
	// 本人確認のない応答は断る。
	a.NoUV = true
	options, c, _ = p.BeginReauth(u)
	body, _ = a.Get(options)
	if _, err := p.FinishReauth(u, c, body); err == nil {
		t.Error("no user verification was accepted")
	}
}
