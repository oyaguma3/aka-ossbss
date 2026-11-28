package login

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

// Params は argon2id の値（設計概要 §5.3。LG9）。
type Params struct {
	// Memory はメモリー（KiB）、Time は回数、Threads は並列。
	Memory  uint32
	Time    uint32
	Threads uint8
}

// DefaultParams は出発点の値（メモリー 64 MiB・3 回・並列 4）。管理面の VPS で 1 回 0.3〜0.5 秒になるよう合わせる。
var DefaultParams = Params{Memory: 64 * 1024, Time: 3, Threads: 4}

// 受け付ける値の範囲（DB のハッシュを読むときにも確かめる。大きすぎる値でメモリーと時間を使い切らないため）。
const (
	minMemory  = 8           // KiB（並列 1 のときの argon2 の下限）
	maxMemory  = 1024 * 1024 // KiB = 1 GiB
	maxTime    = 16
	maxThreads = 16
)

func (p Params) valid() bool {
	return p.Memory >= minMemory*uint32(max(p.Threads, 1)) && p.Memory <= maxMemory && p.Time >= 1 && p.Time <= maxTime &&
		p.Threads >= 1 && p.Threads <= maxThreads
}

// String は「m=65536,t=3,p=4」の形（設定と PHC の形式に使う）。
func (p Params) String() string {
	return fmt.Sprintf("m=%d,t=%d,p=%d", p.Memory, p.Time, p.Threads)
}

// ParseParams は「m=<KiB>,t=<回>,p=<並列>」を読む（OSSBSS_LOGIN_ARGON2）。
func ParseParams(s string) (Params, error) {
	var p Params
	seen := map[string]bool{}
	for part := range strings.SplitSeq(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		n, err := strconv.ParseUint(v, 10, 32)
		if !ok || err != nil || seen[k] {
			return Params{}, fmt.Errorf("argon2 parameters %q: must be m=<KiB>,t=<passes>,p=<threads>", s)
		}
		seen[k] = true
		switch k {
		case "m":
			p.Memory = uint32(n)
		case "t":
			p.Time = uint32(n)
		case "p":
			if n > maxThreads {
				return Params{}, fmt.Errorf("argon2 parameters %q: p is too large", s)
			}
			p.Threads = uint8(n)
		default:
			return Params{}, fmt.Errorf("argon2 parameters %q: unknown item %q", s, k)
		}
	}
	if len(seen) != 3 || !p.valid() {
		return Params{}, fmt.Errorf("argon2 parameters %q: out of range (m %d KiB to %d KiB and at least 8 KiB per thread, t 1 to %d, p 1 to %d)",
			s, minMemory, maxMemory, maxTime, maxThreads)
	}
	return p, nil
}

const (
	saltLen = 16
	keyLen  = 32
	// hashConcurrency はハッシュの計算を同時に動かす数（メモリーは最大でその数 × Memory）。hashWait は空きを待つ上限。
	hashConcurrency = 4
	hashWait        = 5 * time.Second
)

// ErrBusy は、ハッシュの計算の空きを hashWait の間に取れなかったこと（503 を返す）。
var ErrBusy = errors.New("login: too many password checks in progress")

// Hasher はパスワードのハッシュ（argon2id）を計算する。複数の goroutine から使える。
type Hasher struct {
	params Params
	sem    chan struct{}
	wait   time.Duration
	// dummy は、登録のない利用者などのときに同じ重さの計算を通すための、決まったハッシュ。
	dummy string
}

// NewHasher は Hasher を作る（最初に 1 回ハッシュを計算する）。
func NewHasher(p Params) (*Hasher, error) {
	if !p.valid() {
		return nil, fmt.Errorf("login: argon2 parameters %s are out of range", p)
	}
	h := &Hasher{params: p, sem: make(chan struct{}, hashConcurrency), wait: hashWait}
	var err error
	if h.dummy, err = h.Hash(context.Background(), "aka-ossbss dummy password for timing"); err != nil {
		return nil, err
	}
	return h, nil
}

// Params は設定の値を返す。
func (h *Hasher) Params() Params { return h.params }

func (h *Hasher) acquire(ctx context.Context) error {
	t := time.NewTimer(h.wait)
	defer t.Stop()
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-t.C:
		return ErrBusy
	case <-ctx.Done():
		return ctx.Err()
	}
}

func encode(p Params, salt, key []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$%s$%s$%s", argon2.Version, p,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

// Hash は、パスワード（NFKC にそろえたもの）のハッシュを PHC の形式で返す。
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer func() { <-h.sem }()
	salt := make([]byte, saltLen)
	rand.Read(salt)
	key := argon2.IDKey([]byte(password), salt, h.params.Time, h.params.Memory, h.params.Threads, keyLen)
	return encode(h.params, salt, key), nil
}

// decode は PHC の形式のハッシュを読む。
func decode(encoded string) (Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return Params{}, nil, nil, errors.New("login: not an argon2id hash")
	}
	p, err := ParseParams(parts[3])
	if err != nil {
		return Params{}, nil, nil, err
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return Params{}, nil, nil, errors.New("login: bad salt in the hash")
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < 16 {
		return Params{}, nil, nil, errors.New("login: bad key in the hash")
	}
	return p, salt, key, nil
}

// Verify は、パスワード（NFKC にそろえたもの）が encoded のハッシュに合うかを確かめる。
// rehash は、合っていて、かつハッシュの値が今の設定と違う（次に計算し直す）とき true。
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (ok, rehash bool, err error) {
	p, salt, key, err := decode(encoded)
	if err != nil {
		return false, false, err
	}
	if err := h.acquire(ctx); err != nil {
		return false, false, err
	}
	defer func() { <-h.sem }()
	got := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, uint32(len(key)))
	ok = subtle.ConstantTimeCompare(got, key) == 1
	return ok, ok && (p != h.params || len(key) != keyLen), nil
}

// Waste は、Verify と同じ重さの計算を 1 回通して捨てる（登録がない・パスワードを持たない・締め出し中などでも、
// 応答の時間をそろえるため。設計概要 §5.5。LG7）。
func (h *Hasher) Waste(ctx context.Context, password string) error {
	_, _, err := h.Verify(ctx, password, h.dummy)
	return err
}
