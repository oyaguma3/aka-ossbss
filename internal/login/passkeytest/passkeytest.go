// Package passkeytest は、試験のためのソフトウェアの認証器（パスキー）。ブラウザーの代わりに、サーバーが返す options から、
// static/passkey.js が送るのと同じ形の JSON（登録の応答、ログインの応答）を作る。
// attestation は none、鍵は ECDSA P-256（ES256）。製品のコードからは使わない。
package passkeytest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
)

// 認証器のデータの旗（WebAuthn §6.1）。
const (
	flagUP = 0x01
	flagUV = 0x04
	flagBE = 0x08
	flagBS = 0x10
	flagAT = 0x40
)

// ErrExcluded は、excludeCredentials に入っている資格情報をこの認証器が持っていること（ブラウザーの InvalidStateError）。
var ErrExcluded = errors.New("passkeytest: the authenticator already holds an excluded credential")

// ErrNoCredential は、RP ID のパスキーを持っていないこと（ブラウザーの NotAllowedError）。
var ErrNoCredential = errors.New("passkeytest: no credential for the relying party")

// Authenticator はソフトウェアの認証器。
type Authenticator struct {
	// Origin は応答の clientDataJSON に入れる origin（ブラウザーが開いている origin）。
	Origin string
	// NoUV なら本人確認の旗を立てない（本人確認のない認証器、または細工したクライアントの代わり）。
	NoUV bool
	// Synced なら同期されるパスキー（バックアップの可否と、バックアップ済みの旗）を作る。
	Synced bool
	// ZeroCounter なら署名カウンターを常に 0 にする（同期されるパスキーによくある形）。
	ZeroCounter bool
	creds       []*Credential
}

// Credential は認証器が持つ 1 つのパスキー。
type Credential struct {
	ID         []byte
	RPID       string
	UserHandle []byte
	key        *ecdsa.PrivateKey
	// Counter は署名カウンター（ログインのたびに 1 進む。書き換えて複製の疑いを作れる）。
	Counter uint32
	// BE は登録の時のバックアップの可否（ログインの応答にも同じ値を入れる。書き換えて食い違いを作れる）。
	BE bool
}

// New は origin のソフトウェアの認証器を作る。
func New(origin string) *Authenticator { return &Authenticator{Origin: origin} }

// Credentials は持っているパスキーを返す。
func (a *Authenticator) Credentials() []*Credential { return a.creds }

var b64 = base64.RawURLEncoding

// ---- 最小の CBOR（正の整数・負の整数・バイト列・文字列・写像） ----

func cborHead(buf *bytes.Buffer, major byte, n uint64) {
	switch {
	case n < 24:
		buf.WriteByte(major<<5 | byte(n))
	case n < 1<<8:
		buf.WriteByte(major<<5 | 24)
		buf.WriteByte(byte(n))
	case n < 1<<16:
		buf.WriteByte(major<<5 | 25)
		buf.Write(binary.BigEndian.AppendUint16(nil, uint16(n)))
	default:
		buf.WriteByte(major<<5 | 26)
		buf.Write(binary.BigEndian.AppendUint32(nil, uint32(n)))
	}
}

func cborInt(buf *bytes.Buffer, v int) {
	if v >= 0 {
		cborHead(buf, 0, uint64(v))
	} else {
		cborHead(buf, 1, uint64(-1-v))
	}
}

func cborBytes(buf *bytes.Buffer, b []byte) { cborHead(buf, 2, uint64(len(b))); buf.Write(b) }
func cborText(buf *bytes.Buffer, s string)  { cborHead(buf, 3, uint64(len(s))); buf.WriteString(s) }

// coseKey は ES256 の公開鍵の COSE_Key。
func coseKey(pub *ecdsa.PublicKey) []byte {
	var buf bytes.Buffer
	cborHead(&buf, 5, 5)
	cborInt(&buf, 1) // kty: EC2
	cborInt(&buf, 2)
	cborInt(&buf, 3) // alg: ES256
	cborInt(&buf, -7)
	cborInt(&buf, -1) // crv: P-256
	cborInt(&buf, 1)
	x, y := make([]byte, 32), make([]byte, 32)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	cborInt(&buf, -2)
	cborBytes(&buf, x)
	cborInt(&buf, -3)
	cborBytes(&buf, y)
	return buf.Bytes()
}

// ---- options ----

type descriptor struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

type creationOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		ExcludeCredentials []descriptor `json:"excludeCredentials"`
	} `json:"publicKey"`
}

type requestOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RPID      string `json:"rpId"`
	} `json:"publicKey"`
}

func (a *Authenticator) clientData(kind, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": a.Origin, "crossOrigin": false})
	return b
}

func (a *Authenticator) flags(be bool) byte {
	f := byte(flagUP)
	if !a.NoUV {
		f |= flagUV
	}
	if be {
		f |= flagBE | flagBS
	}
	return f
}

// Create は登録の options（サーバーの /…/passkey/begin の応答）からパスキーを作り、登録の応答の JSON を返す。
func (a *Authenticator) Create(options []byte) ([]byte, error) {
	var o creationOptions
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, fmt.Errorf("passkeytest: options: %w", err)
	}
	pk := o.PublicKey
	for _, ex := range pk.ExcludeCredentials {
		id, _ := b64.DecodeString(ex.ID)
		for _, c := range a.creds {
			if c.RPID == pk.RP.ID && bytes.Equal(c.ID, id) {
				return nil, ErrExcluded
			}
		}
	}
	handle, err := b64.DecodeString(pk.User.ID)
	if err != nil {
		return nil, fmt.Errorf("passkeytest: user id: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 32)
	rand.Read(id)
	c := &Credential{ID: id, RPID: pk.RP.ID, UserHandle: handle, key: key, BE: a.Synced}
	if !a.ZeroCounter {
		c.Counter = 1
	}
	// 同じ RP ID・同じ userHandle のパスキーは上書きする（discoverable な資格情報の決まり）。
	kept := a.creds[:0]
	for _, x := range a.creds {
		if !(x.RPID == c.RPID && bytes.Equal(x.UserHandle, c.UserHandle)) {
			kept = append(kept, x)
		}
	}
	a.creds = append(kept, c)

	rpHash := sha256.Sum256([]byte(c.RPID))
	var auth bytes.Buffer
	auth.Write(rpHash[:])
	auth.WriteByte(a.flags(c.BE) | flagAT)
	auth.Write(binary.BigEndian.AppendUint32(nil, c.Counter))
	auth.Write(make([]byte, 16)) // AAGUID（分からない認証器と同じく 0）
	auth.Write(binary.BigEndian.AppendUint16(nil, uint16(len(id))))
	auth.Write(id)
	auth.Write(coseKey(&key.PublicKey))

	var att bytes.Buffer
	cborHead(&att, 5, 3)
	cborText(&att, "fmt")
	cborText(&att, "none")
	cborText(&att, "attStmt")
	cborHead(&att, 5, 0)
	cborText(&att, "authData")
	cborBytes(&att, auth.Bytes())

	return json.Marshal(map[string]any{
		"id": b64.EncodeToString(id), "rawId": b64.EncodeToString(id), "type": "public-key",
		"authenticatorAttachment": "platform", "clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(a.clientData("webauthn.create", pk.Challenge)),
			"attestationObject": b64.EncodeToString(att.Bytes()),
			"transports":        []string{"internal"},
		},
	})
}

// Get はログインの options から、最後に作った RP ID のパスキーで署名したログインの応答の JSON を返す。
func (a *Authenticator) Get(options []byte) ([]byte, error) {
	var o requestOptions
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, fmt.Errorf("passkeytest: options: %w", err)
	}
	var c *Credential
	for _, x := range a.creds {
		if x.RPID == o.PublicKey.RPID {
			c = x
		}
	}
	if c == nil {
		return nil, ErrNoCredential
	}
	return a.Sign(c, o.PublicKey.Challenge), nil
}

// Sign は、c で challenge に署名したログインの応答の JSON を返す（署名カウンターを 1 進める。ZeroCounter なら 0 のまま）。
func (a *Authenticator) Sign(c *Credential, challenge string) []byte {
	if !a.ZeroCounter {
		c.Counter++
	}
	rpHash := sha256.Sum256([]byte(c.RPID))
	var auth bytes.Buffer
	auth.Write(rpHash[:])
	auth.WriteByte(a.flags(c.BE))
	auth.Write(binary.BigEndian.AppendUint32(nil, c.Counter))
	cd := a.clientData("webauthn.get", challenge)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(bytes.Clone(auth.Bytes()), cdHash[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, c.key, digest[:])
	b, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(c.ID), "rawId": b64.EncodeToString(c.ID), "type": "public-key",
		"authenticatorAttachment": "platform", "clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cd),
			"authenticatorData": b64.EncodeToString(auth.Bytes()),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(c.UserHandle),
		},
	})
	return b
}
