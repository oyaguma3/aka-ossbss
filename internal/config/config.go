// Package config は環境変数（接頭辞 OSSBSS_）から設定を読む。
package config

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/login"
)

// Config は aka-ossbss の設定。
type Config struct {
	// Addr は HTTP の待ち受けアドレス（cloudflared からだけ受ける）。
	Addr     string
	LogLevel slog.Level

	// DB は PostgreSQL への接続。
	DB DB
	// Provisioner は aka-provisioner への接続。
	Provisioner Provisioner
	// EdgeCapacityDefault はエッジの容量の既定（OB22）。
	EdgeCapacityDefault int
	// RadsecReconcileInterval は中央の整合のループの間隔、RadsecRenewAt はエッジの証明書の更新を確かめる毎日の時刻（日本時間の HH:MM。OB22）。
	RadsecReconcileInterval time.Duration
	RadsecRenewAt           string
	// RadsecDNSInterval は DNS のレコードの登録を確かめる間隔（0 なら確かめない。v1.5.1 の DN4）。
	// RadsecDNSServers は聞く先の DNS のサーバー（"アドレス:ポート"。空ならドメインの権威サーバーを自分で探す）。
	RadsecDNSInterval time.Duration
	RadsecDNSServers  []string

	// AccessTeamDomain は Cloudflare Access のチームのドメイン（例 example.cloudflareaccess.com）。
	// AccessAUDs は Access のアプリの AUD タグ（カンマ区切りで複数）。両方を与えると Access の JWT で利用者を識別する。
	AccessTeamDomain string
	AccessAUDs       []string
	// InitialAdminEmail は最初のシステム管理者のメールアドレス（正規化したもの）。
	InitialAdminEmail string
	// AuditDir は監査ログの日ごとのファイル（JSONL）の書き出し先（設計概要 §14・§18）。
	AuditDir string
	// KEKFile は一括投入の待ちのファイルを暗号化する鍵（KEK）のファイル（設計概要 §10.1・§18）。
	KEKFile string
	// BulkConcurrency は一括投入の同時の呼び出しの数（設計概要 §10.3）。
	BulkConcurrency int
	// ReconcileAt は毎日の突き合わせの時刻（日本時間の HH:MM。設計概要 §9）。ReconcileMaxFixes は自動で直す数の上限
	// （超えたら保留にする。Y4）。
	ReconcileAt       string
	ReconcileMaxFixes int
	// UsageImportAt は毎日の利用の集計の取り込みの時刻（日本時間の HH:MM。課金レコード §5.2）。
	UsageImportAt string
	// DevUserEmail は開発用の設定（運用ガイド 4 章）。JWT の検証の代わりに、このメールアドレスの利用者として動かす。
	// Addr がループバックのときだけ使え、Access の設定とは同時に使えない。
	DevUserEmail string

	// SiteName は画面の題（ブラウザーのタブとヘッダーに出す名前。運用の入口と顧客の入口で同じ。v1.5.0）。
	SiteName string

	// LoginOrigin は顧客の入口（テナントの利用者が aka-ossbss のログインで入る入口。設計概要 §5.2）の、外から見える origin
	// （https://<顧客用のホスト名>。正規化したもの）。空なら顧客の入口を開かず、テナントの利用者も Addr の入口から Access で入る。
	// LoginAddr は顧客の入口の待ち受けアドレス（cloudflared からだけ受ける）。
	LoginOrigin string
	LoginAddr   string
	// LoginSessionIdle と LoginSessionMax は、顧客の入口のセッションの無操作の期限と絶対の期限（設計概要 §5.6）。
	LoginSessionIdle time.Duration
	LoginSessionMax  time.Duration
	// LoginDisplayName は、認証アプリ（確認コード）とパスキーの画面に出る名前（設定しなければ SiteName）。LoginArgon2 はパスワードのハッシュ（argon2id）の値
	// （設計概要 §5.3・§5.10）。
	LoginDisplayName string
	LoginArgon2      login.Params
}

// LoginEnabled は顧客の入口を開くか。
func (c Config) LoginEnabled() bool { return c.LoginOrigin != "" }

// DevMode は開発用の設定で動くか。
func (c Config) DevMode() bool { return c.DevUserEmail != "" }

// Provisioner は provisioner への接続の設定。
type Provisioner struct {
	// URL は provisioner のベース URL。既定は同一ホストの共有ネットワーク（aka-provisioner）の名前。
	URL string
	// ClientCertFile は aka-ossbss のクライアント証明書（gen-client-cert の出力。秘密鍵も含めてよい）。
	// ClientKeyFile は秘密鍵（空なら ClientCertFile から読む）。
	ClientCertFile string
	ClientKeyFile  string
	// ServerCertFile は provisioner のサーバー証明書（provisioner の server-cert の出力）。
	ServerCertFile string
	// Timeout は 1 回の呼び出しの上限時間。
	Timeout time.Duration
	// RadsecTimeout は radsec-ca とエッジの 1 回の呼び出しの上限時間（aka-provisioner の 30 秒より長くする。OB17）。
	RadsecTimeout time.Duration
}

// DB は PostgreSQL への接続の設定。
type DB struct {
	// Addr は「ホスト:ポート」。
	Addr     string
	Name     string
	User     string
	Password string
	// MaxConns は接続プールの上限。
	MaxConns int32
}

// maxBulkConcurrency は OSSBSS_BULK_CONCURRENCY の上限（DB の接続を使い切らないように）。
const maxBulkConcurrency = 8

// DefaultSiteName は画面の題の既定（OSSBSS_SITE_NAME を設定しないとき）。
const DefaultSiteName = "aka-ossbss"

// Load は環境変数から設定を読む。誤りはまとめて返す。
func Load() (Config, error) {
	c := Config{
		Addr: cmp.Or(os.Getenv("OSSBSS_ADDR"), ":8446"),
		Provisioner: Provisioner{
			URL:            cmp.Or(os.Getenv("OSSBSS_PROVISIONER_URL"), "https://aka-provisioner:9446/admin/v2"),
			ClientCertFile: cmp.Or(os.Getenv("OSSBSS_PROVISIONER_CLIENT_CERT"), "/certs/provisioner-client.pem"),
			ClientKeyFile:  os.Getenv("OSSBSS_PROVISIONER_CLIENT_KEY"),
			ServerCertFile: cmp.Or(os.Getenv("OSSBSS_PROVISIONER_SERVER_CERT"), "/certs/provisioner-server.pem"),
			Timeout:        15 * time.Second,
		},
		AuditDir:          cmp.Or(os.Getenv("OSSBSS_AUDIT_DIR"), "/data/audit"),
		KEKFile:           cmp.Or(os.Getenv("OSSBSS_KEK_FILE"), "/run/secrets/kek"),
		BulkConcurrency:   5,
		ReconcileAt:       cmp.Or(os.Getenv("OSSBSS_RECONCILE_AT"), "04:00"),
		ReconcileMaxFixes: 1000,
		UsageImportAt:     cmp.Or(os.Getenv("OSSBSS_USAGE_IMPORT_AT"), "03:00"),
		RadsecRenewAt:     cmp.Or(os.Getenv("OSSBSS_RADSEC_RENEW_AT"), "05:00"),
		DB: DB{
			Addr:     cmp.Or(os.Getenv("OSSBSS_DB_ADDR"), "postgres:5432"),
			Name:     cmp.Or(os.Getenv("OSSBSS_DB_NAME"), "ossbss"),
			User:     cmp.Or(os.Getenv("OSSBSS_DB_USER"), "ossbss"),
			Password: os.Getenv("OSSBSS_DB_PASSWORD"),
		},
	}
	var errs []error
	if v := os.Getenv("OSSBSS_LOG_LEVEL"); v != "" {
		if err := c.LogLevel.UnmarshalText([]byte(v)); err != nil {
			errs = append(errs, fmt.Errorf("OSSBSS_LOG_LEVEL: %w", err))
		}
	}
	if _, _, err := net.SplitHostPort(c.Addr); err != nil {
		errs = append(errs, fmt.Errorf("OSSBSS_ADDR: %w", err))
	}
	if _, _, err := net.SplitHostPort(c.DB.Addr); err != nil {
		errs = append(errs, fmt.Errorf("OSSBSS_DB_ADDR: %w", err))
	}
	// 画面に加えて、一括投入の 2 本の待ち行列（対象ごとに同時 5 件。行の処理の間 1 つ使う。ロックに 1 つ）と、
	// 定期の処理（処理ごとのロックに 1 つ、突き合わせはさらにロックと行の処理に 2 つ）が使う。
	c.DB.MaxConns = 30
	if v := os.Getenv("OSSBSS_DB_MAX_CONNS"); v != "" {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || n < 1 || n > 100 {
			errs = append(errs, errors.New("OSSBSS_DB_MAX_CONNS: must be an integer between 1 and 100"))
		}
		c.DB.MaxConns = int32(n)
	}
	if v := os.Getenv("OSSBSS_BULK_CONCURRENCY"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxBulkConcurrency {
			errs = append(errs, fmt.Errorf("OSSBSS_BULK_CONCURRENCY: must be an integer between 1 and %d", maxBulkConcurrency))
		}
		c.BulkConcurrency = n
	}
	if _, err := time.Parse("15:04", c.ReconcileAt); err != nil {
		errs = append(errs, errors.New("OSSBSS_RECONCILE_AT: must be a time such as 04:00"))
	}
	if _, err := time.Parse("15:04", c.UsageImportAt); err != nil {
		errs = append(errs, errors.New("OSSBSS_USAGE_IMPORT_AT: must be a time such as 03:00"))
	}
	if v := os.Getenv("OSSBSS_RECONCILE_MAX_FIXES"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			errs = append(errs, errors.New("OSSBSS_RECONCILE_MAX_FIXES: must be a positive integer"))
		}
		c.ReconcileMaxFixes = n
	}
	if u, err := url.Parse(c.Provisioner.URL); err != nil || u.Scheme != "https" || u.Host == "" {
		errs = append(errs, errors.New("OSSBSS_PROVISIONER_URL: must be an https URL such as https://aka-provisioner:9446/admin/v2"))
	}
	if v := os.Getenv("OSSBSS_PROVISIONER_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Second || d > 5*time.Minute {
			errs = append(errs, errors.New("OSSBSS_PROVISIONER_TIMEOUT: must be a duration between 1s and 5m (e.g. 15s)"))
		}
		c.Provisioner.Timeout = d
	}
	if v := os.Getenv("OSSBSS_PROVISIONER_RADSEC_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Second || d > 5*time.Minute {
			errs = append(errs, errors.New("OSSBSS_PROVISIONER_RADSEC_TIMEOUT: must be a duration between 1s and 5m (e.g. 35s)"))
		}
		c.Provisioner.RadsecTimeout = d
	}
	c.EdgeCapacityDefault = 150
	if v := os.Getenv("OSSBSS_EDGE_CAPACITY_DEFAULT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 2000 {
			errs = append(errs, errors.New("OSSBSS_EDGE_CAPACITY_DEFAULT: must be a number between 1 and 2000"))
		}
		c.EdgeCapacityDefault = n
	}
	c.RadsecReconcileInterval = time.Minute
	if v := os.Getenv("OSSBSS_RADSEC_RECONCILE_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		// スケジューラーが 1 分ごとに確かめるので、1 分より短い間隔は効かない。
		if err != nil || d < time.Minute || d > time.Hour {
			errs = append(errs, errors.New("OSSBSS_RADSEC_RECONCILE_INTERVAL: must be a duration between 1m and 1h (e.g. 1m)"))
		}
		c.RadsecReconcileInterval = d
	}
	c.RadsecDNSInterval = 10 * time.Minute
	if v := os.Getenv("OSSBSS_RADSEC_DNS_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		// 0 は確かめない。スケジューラーが 1 分ごとに確かめるので、1 分より短い間隔は効かない。
		if err != nil || (d != 0 && (d < time.Minute || d > 24*time.Hour)) {
			errs = append(errs, errors.New("OSSBSS_RADSEC_DNS_INTERVAL: must be 0 (off) or a duration between 1m and 24h (e.g. 10m)"))
		}
		c.RadsecDNSInterval = d
	}
	for _, v := range strings.Split(os.Getenv("OSSBSS_RADSEC_DNS_SERVERS"), ",") {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		if _, err := netip.ParseAddrPort(v); err != nil {
			errs = append(errs, errors.New("OSSBSS_RADSEC_DNS_SERVERS: must be a comma-separated list of address:port (e.g. 203.0.113.1:53)"))
			break
		}
		c.RadsecDNSServers = append(c.RadsecDNSServers, v)
	}
	if _, err := time.Parse("15:04", c.RadsecRenewAt); err != nil {
		errs = append(errs, errors.New("OSSBSS_RADSEC_RENEW_AT: must be HH:MM"))
	}
	if c.DB.Password == "" {
		errs = append(errs, errors.New("OSSBSS_DB_PASSWORD is not set"))
	}
	// 画面の題。顧客の入口の表示名の既定にもなるので、loadLogin より先に読む。
	c.SiteName = cmp.Or(strings.TrimSpace(os.Getenv("OSSBSS_SITE_NAME")), DefaultSiteName)
	if utf8.RuneCountInString(c.SiteName) > 40 || strings.ContainsFunc(c.SiteName, unicode.IsControl) {
		errs = append(errs, errors.New("OSSBSS_SITE_NAME: must be up to 40 characters without control characters"))
	}
	errs = append(errs, c.loadAuth()...)
	errs = append(errs, c.loadLogin()...)
	return c, errors.Join(errs...)
}

// hostnamePattern はチームのドメインの形式。
var hostnamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// loadAuth は利用者の識別の設定を読む。Access と開発用の設定のどちらか一方だけを受け付ける。
func (c *Config) loadAuth() []error {
	var errs []error
	c.InitialAdminEmail = authz.NormalizeEmail(os.Getenv("OSSBSS_INITIAL_ADMIN_EMAIL"))
	switch {
	case c.InitialAdminEmail == "":
		errs = append(errs, errors.New("OSSBSS_INITIAL_ADMIN_EMAIL is not set"))
	case !authz.ValidEmail(c.InitialAdminEmail):
		errs = append(errs, errors.New("OSSBSS_INITIAL_ADMIN_EMAIL: must be an email address of up to 64 characters "+
			"using only letters, digits and ._- (it is passed to the provisioner as X-Operator-Id)"))
	}

	c.AccessTeamDomain = strings.ToLower(strings.TrimSpace(os.Getenv("OSSBSS_ACCESS_TEAM_DOMAIN")))
	for v := range strings.SplitSeq(os.Getenv("OSSBSS_ACCESS_AUD"), ",") {
		if v = strings.TrimSpace(v); v != "" {
			c.AccessAUDs = append(c.AccessAUDs, v)
		}
	}
	c.DevUserEmail = authz.NormalizeEmail(os.Getenv("OSSBSS_DEV_USER_EMAIL"))
	access := c.AccessTeamDomain != "" || len(c.AccessAUDs) > 0

	switch {
	case access && c.DevUserEmail != "":
		errs = append(errs, errors.New("OSSBSS_DEV_USER_EMAIL cannot be used with the Cloudflare Access settings (OSSBSS_ACCESS_*)"))
	case access:
		if c.AccessTeamDomain == "" || len(c.AccessAUDs) == 0 {
			errs = append(errs, errors.New("both OSSBSS_ACCESS_TEAM_DOMAIN and OSSBSS_ACCESS_AUD are required"))
		} else if !hostnamePattern.MatchString(c.AccessTeamDomain) {
			errs = append(errs, errors.New("OSSBSS_ACCESS_TEAM_DOMAIN: must be a host name such as example.cloudflareaccess.com"))
		}
	case c.DevUserEmail != "":
		if !authz.ValidEmail(c.DevUserEmail) {
			errs = append(errs, errors.New("OSSBSS_DEV_USER_EMAIL: must be an email address of up to 64 characters using only letters, digits and ._-"))
		}
		// 開発用の設定は、他のホストから届かない待ち受けでだけ使う（運用ガイド 4 章）。
		if host, _, err := net.SplitHostPort(c.Addr); err == nil && !isLoopback(host) {
			errs = append(errs, fmt.Errorf("OSSBSS_DEV_USER_EMAIL can be used only when OSSBSS_ADDR is a loopback address (got %q)", c.Addr))
		}
	default:
		errs = append(errs, errors.New("set OSSBSS_ACCESS_TEAM_DOMAIN and OSSBSS_ACCESS_AUD (Cloudflare Access), "+
			"or OSSBSS_DEV_USER_EMAIL for development"))
	}
	return errs
}

// isLoopback は、待ち受けのホストがループバックか（空や 0.0.0.0 はすべてのアドレスなので違う）。
func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// loadLogin は顧客の入口の設定を読む（設計概要 §5.10）。OSSBSS_LOGIN_ORIGIN がなければ、ほかの項目は見ない。
func (c *Config) loadLogin() []error {
	raw := strings.TrimSpace(os.Getenv("OSSBSS_LOGIN_ORIGIN"))
	if raw == "" {
		return nil
	}
	var errs []error
	c.LoginAddr = cmp.Or(os.Getenv("OSSBSS_LOGIN_ADDR"), ":8447")
	host, port, err := net.SplitHostPort(c.LoginAddr)
	if err != nil {
		errs = append(errs, fmt.Errorf("OSSBSS_LOGIN_ADDR: %w", err))
	} else if _, opsPort, err := net.SplitHostPort(c.Addr); err == nil && port == opsPort {
		errs = append(errs, fmt.Errorf("OSSBSS_LOGIN_ADDR: must use a different port from OSSBSS_ADDR (both are %s)", port))
	}

	// origin はパスキーの結び付き先（RP ID）とクッキーの範囲になるので、形を厳しく確かめる。
	u, perr := url.Parse(raw)
	switch {
	case perr != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/"):
		errs = append(errs, errors.New("OSSBSS_LOGIN_ORIGIN: must be an origin such as https://portal.example.com (scheme and host only)"))
	case u.Scheme == "https" && hostnamePattern.MatchString(strings.ToLower(u.Hostname())) && !isIP(u.Hostname()):
		c.LoginOrigin = "https://" + strings.ToLower(u.Hostname())
		if p := u.Port(); p != "" && p != "443" {
			c.LoginOrigin += ":" + p
		}
	case u.Scheme == "http" && strings.ToLower(u.Hostname()) == "localhost":
		// 手元の確かめ用。他のホストから届かない待ち受けでだけ受ける。
		if err == nil && !isLoopback(host) {
			errs = append(errs, fmt.Errorf("OSSBSS_LOGIN_ORIGIN: an http://localhost origin can be used only when OSSBSS_LOGIN_ADDR is a loopback address (got %q)", c.LoginAddr))
		}
		c.LoginOrigin = "http://localhost"
		if p := u.Port(); p != "" && p != "80" {
			c.LoginOrigin += ":" + p
		}
	default:
		errs = append(errs, errors.New("OSSBSS_LOGIN_ORIGIN: must be https://<host name> (an IP address cannot be used; http is accepted only for localhost)"))
	}

	c.LoginSessionIdle, c.LoginSessionMax = time.Hour, 12*time.Hour
	if v := os.Getenv("OSSBSS_LOGIN_SESSION_IDLE"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Minute || d > 24*time.Hour {
			errs = append(errs, errors.New("OSSBSS_LOGIN_SESSION_IDLE: must be a duration between 1m and 24h (e.g. 1h)"))
		}
		c.LoginSessionIdle = d
	}
	if v := os.Getenv("OSSBSS_LOGIN_SESSION_MAX"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 5*time.Minute || d > 7*24*time.Hour {
			errs = append(errs, errors.New("OSSBSS_LOGIN_SESSION_MAX: must be a duration between 5m and 168h (e.g. 12h)"))
		}
		c.LoginSessionMax = d
	}
	if len(errs) == 0 && c.LoginSessionIdle > c.LoginSessionMax {
		errs = append(errs, errors.New("OSSBSS_LOGIN_SESSION_IDLE: must not be longer than OSSBSS_LOGIN_SESSION_MAX"))
	}

	// 認証アプリの一覧に「名前:メールアドレス」と出るので、: と制御文字は使わせない。設定しなければ画面の題を使う
	// （題に : があるときは、誤って別の名前にならないよう、表示名を明示させる）。
	c.LoginDisplayName = strings.TrimSpace(os.Getenv("OSSBSS_LOGIN_DISPLAY_NAME"))
	switch {
	case c.LoginDisplayName == "" && strings.ContainsRune(c.SiteName, ':'):
		errs = append(errs, errors.New("OSSBSS_LOGIN_DISPLAY_NAME: must be set because OSSBSS_SITE_NAME contains ':' "+
			"(the name shown in authenticator apps cannot contain ':')"))
	case c.LoginDisplayName == "":
		c.LoginDisplayName = c.SiteName
	default:
		if n := utf8.RuneCountInString(c.LoginDisplayName); n > 40 || strings.ContainsRune(c.LoginDisplayName, ':') ||
			strings.ContainsFunc(c.LoginDisplayName, unicode.IsControl) {
			errs = append(errs, errors.New("OSSBSS_LOGIN_DISPLAY_NAME: must be up to 40 characters without ':' or control characters"))
		}
	}
	c.LoginArgon2 = login.DefaultParams
	if v := os.Getenv("OSSBSS_LOGIN_ARGON2"); v != "" {
		p, err := login.ParseParams(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("OSSBSS_LOGIN_ARGON2: %w", err))
		}
		c.LoginArgon2 = p
	}
	return errs
}

// isIP は、ホストが IP アドレスか（数字と点だけの名前は hostnamePattern に合うので、別に確かめる）。
func isIP(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}
