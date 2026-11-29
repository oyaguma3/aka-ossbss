package login

import (
	// ライブラリの型（SessionData、options）は encoding/json（v1）のタグと Marshal の作りで書かれているので、その読み書きだけ v1 を使う。
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// パスキー（設計概要 §5.3。LG10・LG11）。github.com/go-webauthn/webauthn の包み。
// ライブラリの既定には安全でないものがある（本人確認を見ない、儀式の期限がない、二重の登録を防がない、使い回しを防がない、
// 本文の大きさを絞らない、RP ID と origin の食い違いを通す）ので、ここで決まった形にしてから使う。
// ライブラリの型は、この包みの外（DB・画面）に出さない。儀式のデータ（Ceremony）は、版を上げるときに捨ててよい（途中の儀式は 5 分）。

// PasskeyTimeout は、儀式（begin から finish まで）の期限。ブラウザーに渡す timeout と、サーバーの側の期限の両方に使う。
const PasskeyTimeout = 5 * time.Minute

// MaxPasskeyResponse は、finish の本文の大きさの上限（設計概要 §5.3）。
const MaxPasskeyResponse = 64 << 10

// MaxPasskeyName はパスキーの名前の長さの上限（文字）。
const MaxPasskeyName = 40

// Passkeys はパスキーの儀式を行う。
type Passkeys struct {
	wa     *webauthn.WebAuthn
	rpID   string
	origin string
}

// NewPasskeys は、顧客の入口の origin（https://<ホスト名>。手元の確かめ用の http://localhost:<ポート> も可）と、
// 認証器の画面に出る名前で作る。RP ID は origin のホスト名そのもの（親のドメインにしない）。
// ライブラリが通してしまう誤った設定（RP ID が空・IP アドレス、origin が http、RP ID と origin の食い違い）は、ここで断る。
func NewPasskeys(origin, displayName string) (*Passkeys, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("passkey: origin %q must be scheme://host", origin)
	}
	rpID := strings.ToLower(u.Hostname())
	switch {
	case rpID == "":
		return nil, fmt.Errorf("passkey: origin %q has no host name", origin)
	case u.Scheme == "http" && rpID != "localhost":
		return nil, fmt.Errorf("passkey: origin %q must be https (http is only for localhost)", origin)
	case u.Scheme != "https" && u.Scheme != "http":
		return nil, fmt.Errorf("passkey: origin %q must be https", origin)
	}
	if _, err := netip.ParseAddr(strings.Trim(rpID, "[]")); err == nil {
		return nil, fmt.Errorf("passkey: origin %q must use a host name, not an IP address", origin)
	}
	if displayName == "" {
		return nil, errors.New("passkey: the display name is required")
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: displayName,
		RPOrigins:     []string{strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)},
		// 本人確認つきで、利用者名なしのログインに使えるものだけ（LG10）。つなぎ方は指定しない（合わない認証器しかない人が待たされないよう）。
		// attestation は求めない（機種を縛らない）。
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification:   protocol.VerificationRequired,
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: PasskeyTimeout, TimeoutUVD: PasskeyTimeout},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: PasskeyTimeout, TimeoutUVD: PasskeyTimeout},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("passkey: %w", err)
	}
	return &Passkeys{wa: wa, rpID: rpID, origin: origin}, nil
}

// RPID は RP ID（パスキーの結び付き先）を返す。
func (p *Passkeys) RPID() string { return p.rpID }

// StoredPasskey は、保存してあるパスキーのうち、検証に要る値。
type StoredPasskey struct {
	CredentialID []byte
	PublicKey    []byte
	AAGUID       []byte
	SignCount    uint32
	// Flags は登録の時（とその後のログインで書き戻した）認証器のデータの旗。バックアップの可否の食い違いを見るのに使う。
	Flags             uint8
	Transports        []string
	AttestationFormat string
}

// PasskeyUser はパスキーの持ち主。Handle は userHandle（アカウントごとの乱数 32 バイト）、Name はメールアドレス
// （認証器の選ぶ画面に出る。userHandle には入れない）。
type PasskeyUser struct {
	Handle   []byte
	Name     string
	Passkeys []StoredPasskey
}

// waUser は PasskeyUser を、ライブラリの利用者の形にしたもの。
type waUser struct{ u PasskeyUser }

func (w waUser) WebAuthnID() []byte          { return w.u.Handle }
func (w waUser) WebAuthnName() string        { return w.u.Name }
func (w waUser) WebAuthnDisplayName() string { return w.u.Name }
func (w waUser) WebAuthnCredentials() []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(w.u.Passkeys))
	for _, s := range w.u.Passkeys {
		transports := make([]protocol.AuthenticatorTransport, 0, len(s.Transports))
		for _, t := range s.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(t))
		}
		out = append(out, webauthn.Credential{
			ID:                s.CredentialID,
			PublicKey:         s.PublicKey,
			AttestationFormat: s.AttestationFormat,
			Transport:         transports,
			Flags:             webauthn.NewCredentialFlags(protocol.AuthenticatorFlags(s.Flags)),
			Authenticator:     webauthn.Authenticator{AAGUID: s.AAGUID, SignCount: s.SignCount},
		})
	}
	return out
}

// Ceremony は、begin から finish までサーバーの側に持つ儀式のデータ（中身はライブラリの SessionData の JSON）。
// ブラウザーには渡さない（challenge と利用者を差し替えられないように）。
type Ceremony []byte

// ErrPasskeyResponse は、finish の本文が大きすぎる・読めないこと。
var ErrPasskeyResponse = errors.New("passkey: the response cannot be read")

// ErrNoUserVerification は、この回の応答に本人確認の旗がないこと（ライブラリも断るが、念のため自分でも確かめる）。
var ErrNoUserVerification = errors.New("passkey: the authenticator did not verify the user")

// BeginRegistration は登録の儀式を始め、ブラウザーに渡す options（{"publicKey": …} の JSON）と儀式のデータを返す。
// 登録済みのパスキーは全部 excludeCredentials に入れる（同じ認証器の二重の登録で、使えない行が残るのを防ぐ）。
func (p *Passkeys) BeginRegistration(u PasskeyUser) ([]byte, Ceremony, error) {
	wu := waUser{u}
	exclude := webauthn.Credentials(wu.WebAuthnCredentials()).CredentialDescriptors()
	creation, session, err := p.wa.BeginRegistration(wu, webauthn.WithExclusions(exclude),
		webauthn.WithAuthenticatorSelection(p.wa.Config.AuthenticatorSelection))
	if err != nil {
		return nil, nil, fmt.Errorf("passkey: begin registration: %w", err)
	}
	return marshalCeremony(creation, session)
}

// NewPasskey は、登録の儀式で作られたパスキー。
type NewPasskey struct {
	StoredPasskey
	Attachment string
}

// FinishRegistration は登録の応答（ブラウザーの PublicKeyCredential の JSON）を検証し、保存する値を返す。
// 本人確認の旗と、利用者名なしのログインに使えること（ライブラリが確かめる）を求める。
func (p *Passkeys) FinishRegistration(u PasskeyUser, c Ceremony, body []byte) (NewPasskey, error) {
	session, err := unmarshalCeremony(c)
	if err != nil {
		return NewPasskey{}, err
	}
	if len(body) == 0 || len(body) > MaxPasskeyResponse {
		return NewPasskey{}, ErrPasskeyResponse
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return NewPasskey{}, fmt.Errorf("passkey: parse registration: %w", err)
	}
	cred, err := p.wa.CreateCredential(waUser{u}, session, parsed)
	if err != nil {
		return NewPasskey{}, fmt.Errorf("passkey: verify registration: %w", err)
	}
	flags := parsed.Response.AttestationObject.AuthData.Flags
	if !flags.HasUserVerified() {
		return NewPasskey{}, ErrNoUserVerification
	}
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	return NewPasskey{StoredPasskey: StoredPasskey{
		CredentialID:      cred.ID,
		PublicKey:         cred.PublicKey,
		AAGUID:            cred.Authenticator.AAGUID,
		SignCount:         cred.Authenticator.SignCount,
		Flags:             uint8(flags),
		Transports:        transports,
		AttestationFormat: cred.AttestationFormat,
	}, Attachment: string(cred.Authenticator.Attachment)}, nil
}

// BeginLogin は利用者名なし（discoverable）のログインの儀式を始め、options と儀式のデータを返す。
// options は誰に対しても同じ形になる（利用者の有無を見分けさせない）。
func (p *Passkeys) BeginLogin() ([]byte, Ceremony, error) {
	assertion, session, err := p.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, nil, fmt.Errorf("passkey: begin login: %w", err)
	}
	return marshalCeremony(assertion, session)
}

// PasskeyLogin は、検証できたログインの、この回の値。
type PasskeyLogin struct {
	// CredentialID は使ったパスキーの ID。SignCount と Flags は、この回の応答の署名カウンターと旗（書き戻す値）。
	CredentialID []byte
	SignCount    uint32
	Flags        uint8
}

// FinishLogin はログインの応答を検証する。lookup は、応答の userHandle からパスキーの持ち主を引く（いなければ誤りを返す）。
// 署名・challenge・origin・RP ID・本人確認の旗・バックアップの可否の食い違いを確かめる。複製の疑い（署名カウンター）では断らない
// （書き戻しのときに呼び出し側が判定する）。
func (p *Passkeys) FinishLogin(c Ceremony, body []byte, lookup func(userHandle []byte) (PasskeyUser, error)) (PasskeyLogin, error) {
	session, err := unmarshalCeremony(c)
	if err != nil {
		return PasskeyLogin{}, err
	}
	if len(session.UserID) != 0 {
		// 利用者名ありの儀式は作らない。
		return PasskeyLogin{}, errors.New("passkey: the ceremony is not a discoverable login")
	}
	if len(body) == 0 || len(body) > MaxPasskeyResponse {
		return PasskeyLogin{}, ErrPasskeyResponse
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return PasskeyLogin{}, fmt.Errorf("passkey: parse login: %w", err)
	}
	handler := func(_, userHandle []byte) (webauthn.User, error) {
		u, err := lookup(userHandle)
		if err != nil {
			return nil, err
		}
		return waUser{u}, nil
	}
	_, cred, err := p.wa.ValidatePasskeyLogin(handler, session, parsed)
	if err != nil {
		return PasskeyLogin{}, fmt.Errorf("passkey: verify login: %w", err)
	}
	flags := parsed.Response.AuthenticatorData.Flags
	if !flags.HasUserVerified() {
		return PasskeyLogin{}, ErrNoUserVerification
	}
	return PasskeyLogin{CredentialID: cred.ID, SignCount: parsed.Response.AuthenticatorData.Counter, Flags: uint8(flags)}, nil
}

// BeginReauth は、ログイン済みの利用者 u の再確認の儀式を始める（その人のパスキーだけを allowCredentials に入れる。LI4-2）。
func (p *Passkeys) BeginReauth(u PasskeyUser) ([]byte, Ceremony, error) {
	if len(u.Passkeys) == 0 {
		return nil, nil, errors.New("passkey: the user has no passkeys")
	}
	assertion, session, err := p.wa.BeginLogin(waUser{u}, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, nil, fmt.Errorf("passkey: begin reauth: %w", err)
	}
	return marshalCeremony(assertion, session)
}

// FinishReauth は再確認の応答を、u のパスキーで検証する（応答の userHandle が u と違えば断る）。
func (p *Passkeys) FinishReauth(u PasskeyUser, c Ceremony, body []byte) (PasskeyLogin, error) {
	session, err := unmarshalCeremony(c)
	if err != nil {
		return PasskeyLogin{}, err
	}
	if len(session.UserID) == 0 || string(session.UserID) != string(u.Handle) {
		return PasskeyLogin{}, errors.New("passkey: the ceremony is not a reauthentication of this user")
	}
	if len(body) == 0 || len(body) > MaxPasskeyResponse {
		return PasskeyLogin{}, ErrPasskeyResponse
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return PasskeyLogin{}, fmt.Errorf("passkey: parse reauth: %w", err)
	}
	cred, err := p.wa.ValidateLogin(waUser{u}, session, parsed)
	if err != nil {
		return PasskeyLogin{}, fmt.Errorf("passkey: verify reauth: %w", err)
	}
	flags := parsed.Response.AuthenticatorData.Flags
	if !flags.HasUserVerified() {
		return PasskeyLogin{}, ErrNoUserVerification
	}
	return PasskeyLogin{CredentialID: cred.ID, SignCount: parsed.Response.AuthenticatorData.Counter, Flags: uint8(flags)}, nil
}

// SignalUnknown は、消したパスキーを認証器の側にも知らせるための値（ブラウザーの PublicKeyCredential.signalUnknownCredential に渡す JSON）を返す。
func (p *Passkeys) SignalUnknown(credentialID []byte) string {
	b, _ := json.Marshal(map[string]string{"rpId": p.rpID, "credentialId": base64.RawURLEncoding.EncodeToString(credentialID)})
	return string(b)
}

// PasskeyErrorDetail は、記録に残す誤りの詳しい内容（ライブラリの Type と DevInfo を含む）を返す。利用者には返さない
// （期待した challenge や origin の一覧が入る）。
func PasskeyErrorDetail(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) {
		return fmt.Sprintf("%s: %s (%s)", pe.Type, pe.Details, pe.DevInfo)
	}
	return err.Error()
}

// BackupState は、旗のうちバックアップの可否（同期されるパスキー）と、今バックアップされているかを返す。
func BackupState(flags uint8) (eligible, backedUp bool) {
	f := protocol.AuthenticatorFlags(flags)
	return f.HasBackupEligible(), f.HasBackupState()
}

func marshalCeremony(options any, session *webauthn.SessionData) ([]byte, Ceremony, error) {
	o, err := json.Marshal(options)
	if err != nil {
		return nil, nil, fmt.Errorf("passkey: options: %w", err)
	}
	s, err := json.Marshal(session)
	if err != nil {
		return nil, nil, fmt.Errorf("passkey: session: %w", err)
	}
	return o, s, nil
}

func unmarshalCeremony(c Ceremony) (webauthn.SessionData, error) {
	var s webauthn.SessionData
	if err := json.Unmarshal(c, &s); err != nil || s.Challenge == "" {
		return webauthn.SessionData{}, errors.New("passkey: the ceremony data cannot be read")
	}
	return s, nil
}

// CleanPasskeyName は、利用者が付けたパスキーの名前を確かめて整える（前後の空白を除く）。空なら空を返す（既定の名前を付ける）。
// 40 文字を超える・制御文字を含むものは false。
func CleanPasskeyName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > MaxPasskeyName || !utf8.ValidString(s) {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return s, true
}
