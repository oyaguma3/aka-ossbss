package config

import (
	"log/slog"

	"github.com/oyaguma3/aka-ossbss/internal/login"
	"slices"
	"strings"
	"testing"
	"time"
)

// setAccess は Access で動く最小の設定を入れる。
func setAccess(t *testing.T) {
	t.Setenv("OSSBSS_DB_PASSWORD", "pw")
	t.Setenv("OSSBSS_INITIAL_ADMIN_EMAIL", " Root@Example.com ")
	t.Setenv("OSSBSS_ACCESS_TEAM_DOMAIN", "Steep-Term-C7DA.cloudflareaccess.com")
	t.Setenv("OSSBSS_ACCESS_AUD", "aud-1, aud-2,")
}

func TestLoadDefaults(t *testing.T) {
	setAccess(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8446" || c.LogLevel != slog.LevelInfo || c.DB != (DB{Addr: "postgres:5432", Name: "ossbss", User: "ossbss", Password: "pw", MaxConns: 30}) {
		t.Errorf("config = %+v", c)
	}
	if c.SiteName != "aka-ossbss" {
		t.Errorf("site name = %q", c.SiteName)
	}
	if c.UsageImportAt != "03:00" {
		t.Errorf("usage import at = %q", c.UsageImportAt)
	}
	if c.ReconcileAt != "04:00" || c.ReconcileMaxFixes != 1000 {
		t.Errorf("reconcile at = %q, max fixes = %d", c.ReconcileAt, c.ReconcileMaxFixes)
	}
	if c.KEKFile != "/run/secrets/kek" || c.BulkConcurrency != 5 {
		t.Errorf("kek file = %q, bulk concurrency = %d", c.KEKFile, c.BulkConcurrency)
	}
	if c.Provisioner != (Provisioner{URL: "https://aka-provisioner:9446/admin/v2", ClientCertFile: "/certs/provisioner-client.pem",
		ServerCertFile: "/certs/provisioner-server.pem", Timeout: 15 * time.Second}) {
		t.Errorf("provisioner = %+v", c.Provisioner)
	}
	if c.AuditDir != "/data/audit" {
		t.Errorf("audit dir = %q", c.AuditDir)
	}
	// メールアドレスとチームのドメインは小文字にする。AUD はカンマ区切りで複数。
	if c.InitialAdminEmail != "root@example.com" || c.AccessTeamDomain != "steep-term-c7da.cloudflareaccess.com" ||
		!slices.Equal(c.AccessAUDs, []string{"aud-1", "aud-2"}) || c.DevMode() {
		t.Errorf("auth = %q %q %v %v", c.InitialAdminEmail, c.AccessTeamDomain, c.AccessAUDs, c.DevMode())
	}
}

func TestLoadValues(t *testing.T) {
	setAccess(t)
	for k, v := range map[string]string{
		"OSSBSS_ADDR": "127.0.0.1:18446", "OSSBSS_LOG_LEVEL": "debug", "OSSBSS_DB_ADDR": "127.0.0.1:25432",
		"OSSBSS_DB_NAME": "x", "OSSBSS_DB_USER": "y", "OSSBSS_DB_PASSWORD": "z", "OSSBSS_DB_MAX_CONNS": "3",
		"OSSBSS_PROVISIONER_URL": "https://100.64.0.30:9446/admin/v2", "OSSBSS_PROVISIONER_CLIENT_CERT": "c.pem",
		"OSSBSS_PROVISIONER_CLIENT_KEY": "k.pem", "OSSBSS_PROVISIONER_SERVER_CERT": "s.pem", "OSSBSS_PROVISIONER_TIMEOUT": "90s",
		"OSSBSS_AUDIT_DIR": "/var/lib/ossbss/audit",
	} {
		t.Setenv(k, v)
	}
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Provisioner != (Provisioner{URL: "https://100.64.0.30:9446/admin/v2", ClientCertFile: "c.pem", ClientKeyFile: "k.pem",
		ServerCertFile: "s.pem", Timeout: 90 * time.Second}) {
		t.Errorf("provisioner = %+v", c.Provisioner)
	}
	if c.AuditDir != "/var/lib/ossbss/audit" {
		t.Errorf("audit dir = %q", c.AuditDir)
	}
	if c.Addr != "127.0.0.1:18446" || c.LogLevel != slog.LevelDebug || c.DB != (DB{Addr: "127.0.0.1:25432", Name: "x", User: "y", Password: "z", MaxConns: 3}) {
		t.Errorf("config = %+v", c)
	}
}

// 開発用の設定は、ループバックで待ち受けるときだけ使える。
func TestLoadDevMode(t *testing.T) {
	t.Setenv("OSSBSS_DB_PASSWORD", "pw")
	t.Setenv("OSSBSS_INITIAL_ADMIN_EMAIL", "root@example.com")
	t.Setenv("OSSBSS_DEV_USER_EMAIL", "Dev@Example.com")
	for _, addr := range []string{"127.0.0.1:8446", "[::1]:8446", "localhost:8446"} {
		t.Setenv("OSSBSS_ADDR", addr)
		c, err := Load()
		if err != nil || !c.DevMode() || c.DevUserEmail != "dev@example.com" {
			t.Errorf("%s: %+v, %v", addr, c, err)
		}
	}
	for _, addr := range []string{":8446", "0.0.0.0:8446", "[::]:8446", "192.0.2.1:8446", "100.126.128.93:8446"} {
		t.Setenv("OSSBSS_ADDR", addr)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "only when OSSBSS_ADDR is a loopback address") {
			t.Errorf("%s: %v", addr, err)
		}
	}
}

// 誤りはまとめて返す。
func TestLoadErrors(t *testing.T) {
	t.Setenv("OSSBSS_ADDR", "8446")
	t.Setenv("OSSBSS_LOG_LEVEL", "verbose")
	t.Setenv("OSSBSS_DB_ADDR", "postgres")
	t.Setenv("OSSBSS_DB_MAX_CONNS", "0")
	t.Setenv("OSSBSS_DB_PASSWORD", "")
	t.Setenv("OSSBSS_PROVISIONER_URL", "http://aka-provisioner:9446/admin/v2")
	t.Setenv("OSSBSS_PROVISIONER_TIMEOUT", "0s")
	t.Setenv("OSSBSS_SITE_NAME", strings.Repeat("あ", 41))
	_, err := Load()
	if err == nil {
		t.Fatal("want error")
	}
	for _, want := range []string{"OSSBSS_SITE_NAME", "OSSBSS_ADDR", "OSSBSS_LOG_LEVEL", "OSSBSS_DB_ADDR", "OSSBSS_DB_MAX_CONNS", "OSSBSS_DB_PASSWORD is not set",
		"OSSBSS_INITIAL_ADMIN_EMAIL is not set", "set OSSBSS_ACCESS_TEAM_DOMAIN and OSSBSS_ACCESS_AUD",
		"OSSBSS_PROVISIONER_URL: must be an https URL", "OSSBSS_PROVISIONER_TIMEOUT"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %s: %v", want, err)
		}
	}
}

func TestLoadAuthErrors(t *testing.T) {
	for name, c := range map[string]struct {
		env  map[string]string
		want string
	}{
		"admin with plus":  {map[string]string{"OSSBSS_INITIAL_ADMIN_EMAIL": "root+1@example.com"}, "OSSBSS_INITIAL_ADMIN_EMAIL: must be"},
		"team without aud": {map[string]string{"OSSBSS_ACCESS_AUD": ""}, "both OSSBSS_ACCESS_TEAM_DOMAIN and OSSBSS_ACCESS_AUD are required"},
		"aud without team": {map[string]string{"OSSBSS_ACCESS_TEAM_DOMAIN": ""}, "both OSSBSS_ACCESS_TEAM_DOMAIN and OSSBSS_ACCESS_AUD are required"},
		"team with scheme": {map[string]string{"OSSBSS_ACCESS_TEAM_DOMAIN": "https://x.cloudflareaccess.com"}, "must be a host name"},
		"dev with access":  {map[string]string{"OSSBSS_DEV_USER_EMAIL": "dev@example.com", "OSSBSS_ADDR": "127.0.0.1:8446"}, "cannot be used with the Cloudflare Access settings"},
	} {
		t.Run(name, func(t *testing.T) {
			setAccess(t)
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestBulkConcurrency(t *testing.T) {
	setAccess(t)
	t.Setenv("OSSBSS_BULK_CONCURRENCY", "3")
	t.Setenv("OSSBSS_KEK_FILE", "/tmp/kek")
	c, err := Load()
	if err != nil || c.BulkConcurrency != 3 || c.KEKFile != "/tmp/kek" {
		t.Errorf("config = %+v, %v", c, err)
	}
	for _, v := range []string{"0", "9", "x"} {
		t.Setenv("OSSBSS_BULK_CONCURRENCY", v)
		if _, err := Load(); err == nil {
			t.Errorf("OSSBSS_BULK_CONCURRENCY=%s was accepted", v)
		}
	}
}

func TestRadsecSettings(t *testing.T) {
	setAccess(t)
	c, err := Load()
	if err != nil || c.RadsecReconcileInterval != time.Minute || c.RadsecRenewAt != "05:00" {
		t.Errorf("defaults = %v, %q, %v", c.RadsecReconcileInterval, c.RadsecRenewAt, err)
	}
	t.Setenv("OSSBSS_RADSEC_RECONCILE_INTERVAL", "2m")
	t.Setenv("OSSBSS_RADSEC_RENEW_AT", "02:15")
	if c, err := Load(); err != nil || c.RadsecReconcileInterval != 2*time.Minute || c.RadsecRenewAt != "02:15" {
		t.Errorf("set = %v, %q, %v", c.RadsecReconcileInterval, c.RadsecRenewAt, err)
	}
	t.Setenv("OSSBSS_RADSEC_RECONCILE_INTERVAL", "30s")
	if _, err := Load(); err == nil {
		t.Error("OSSBSS_RADSEC_RECONCILE_INTERVAL=30s was accepted")
	}
	t.Setenv("OSSBSS_RADSEC_RECONCILE_INTERVAL", "")
	t.Setenv("OSSBSS_RADSEC_RENEW_AT", "25:00")
	if _, err := Load(); err == nil {
		t.Error("OSSBSS_RADSEC_RENEW_AT=25:00 was accepted")
	}
}

func TestReconcileSettings(t *testing.T) {
	setAccess(t)
	t.Setenv("OSSBSS_RECONCILE_AT", "05:30")
	t.Setenv("OSSBSS_RECONCILE_MAX_FIXES", "20")
	c, err := Load()
	if err != nil || c.ReconcileAt != "05:30" || c.ReconcileMaxFixes != 20 {
		t.Errorf("config = %+v, %v", c, err)
	}
	t.Setenv("OSSBSS_RECONCILE_AT", "25:00")
	if _, err := Load(); err == nil {
		t.Error("OSSBSS_RECONCILE_AT=25:00 was accepted")
	}
	t.Setenv("OSSBSS_RECONCILE_AT", "04:00")
	t.Setenv("OSSBSS_USAGE_IMPORT_AT", "25:00")
	if _, err := Load(); err == nil {
		t.Error("OSSBSS_USAGE_IMPORT_AT=25:00 was accepted")
	}
	t.Setenv("OSSBSS_USAGE_IMPORT_AT", "02:30")
	if c, err := Load(); err != nil || c.UsageImportAt != "02:30" {
		t.Errorf("usage import at = %q, %v", c.UsageImportAt, err)
	}
	t.Setenv("OSSBSS_USAGE_IMPORT_AT", "")
	t.Setenv("OSSBSS_RECONCILE_MAX_FIXES", "0")
	if _, err := Load(); err == nil {
		t.Error("OSSBSS_RECONCILE_MAX_FIXES=0 was accepted")
	}
}

// TestLoadLogin は顧客の入口の設定（設計概要 §5.10）を確かめる。
func TestLoadLogin(t *testing.T) {
	t.Run("off by default", func(t *testing.T) {
		setAccess(t)
		// origin がなければ、ほかの項目は見ない（誤っていても起動する）。
		t.Setenv("OSSBSS_LOGIN_SESSION_IDLE", "bogus")
		c, err := Load()
		if err != nil || c.LoginEnabled() || c.LoginOrigin != "" {
			t.Errorf("login = %q %q, %v", c.LoginOrigin, c.LoginAddr, err)
		}
	})
	t.Run("defaults", func(t *testing.T) {
		setAccess(t)
		t.Setenv("OSSBSS_LOGIN_ORIGIN", " HTTPS://Portal.Example.com/ ")
		c, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if !c.LoginEnabled() || c.LoginOrigin != "https://portal.example.com" || c.LoginAddr != ":8447" ||
			c.LoginSessionIdle != time.Hour || c.LoginSessionMax != 12*time.Hour {
			t.Errorf("login = %q %q %v %v", c.LoginOrigin, c.LoginAddr, c.LoginSessionIdle, c.LoginSessionMax)
		}
		if c.LoginDisplayName != "aka-ossbss" || c.LoginArgon2 != login.DefaultParams {
			t.Errorf("display name = %q, argon2 = %v", c.LoginDisplayName, c.LoginArgon2)
		}
	})
	t.Run("values", func(t *testing.T) {
		setAccess(t)
		for k, v := range map[string]string{"OSSBSS_LOGIN_ORIGIN": "https://portal.example.com:8443", "OSSBSS_LOGIN_ADDR": "0.0.0.0:9000",
			"OSSBSS_LOGIN_SESSION_IDLE": "15m", "OSSBSS_LOGIN_SESSION_MAX": "8h",
			"OSSBSS_LOGIN_DISPLAY_NAME": " 検証の入口 ", "OSSBSS_LOGIN_ARGON2": "m=19456,t=2,p=1"} {
			t.Setenv(k, v)
		}
		c, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if c.LoginDisplayName != "検証の入口" || c.LoginArgon2 != (login.Params{Memory: 19456, Time: 2, Threads: 1}) {
			t.Errorf("display name = %q, argon2 = %v", c.LoginDisplayName, c.LoginArgon2)
		}
		if c.LoginOrigin != "https://portal.example.com:8443" || c.LoginAddr != "0.0.0.0:9000" ||
			c.LoginSessionIdle != 15*time.Minute || c.LoginSessionMax != 8*time.Hour {
			t.Errorf("login = %q %q %v %v", c.LoginOrigin, c.LoginAddr, c.LoginSessionIdle, c.LoginSessionMax)
		}
	})
	t.Run("display name falls back to the site name", func(t *testing.T) {
		setAccess(t)
		t.Setenv("OSSBSS_LOGIN_ORIGIN", "https://portal.example.com")
		t.Setenv("OSSBSS_SITE_NAME", " 検証ポータル ")
		c, err := Load()
		if err != nil || c.SiteName != "検証ポータル" || c.LoginDisplayName != "検証ポータル" {
			t.Errorf("site = %q, display = %q, %v", c.SiteName, c.LoginDisplayName, err)
		}
		// 表示名を設定すれば、題とは別の名前になる。
		t.Setenv("OSSBSS_LOGIN_DISPLAY_NAME", "検証の入口")
		if c, err = Load(); err != nil || c.SiteName != "検証ポータル" || c.LoginDisplayName != "検証の入口" {
			t.Errorf("site = %q, display = %q, %v", c.SiteName, c.LoginDisplayName, err)
		}
	})
	t.Run("site name with a colon needs a display name", func(t *testing.T) {
		setAccess(t)
		t.Setenv("OSSBSS_SITE_NAME", "検証: ポータル")
		// 顧客の入口を開かなければ、: を使える。
		if c, err := Load(); err != nil || c.SiteName != "検証: ポータル" {
			t.Errorf("no entrance: %q, %v", c.SiteName, err)
		}
		t.Setenv("OSSBSS_LOGIN_ORIGIN", "https://portal.example.com")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "OSSBSS_LOGIN_DISPLAY_NAME: must be set because OSSBSS_SITE_NAME") {
			t.Errorf("colon: %v", err)
		}
		t.Setenv("OSSBSS_LOGIN_DISPLAY_NAME", "検証ポータル")
		if c, err := Load(); err != nil || c.LoginDisplayName != "検証ポータル" {
			t.Errorf("colon with a display name: %q, %v", c.LoginDisplayName, err)
		}
	})
	t.Run("default port is dropped", func(t *testing.T) {
		setAccess(t)
		t.Setenv("OSSBSS_LOGIN_ORIGIN", "https://portal.example.com:443")
		if c, err := Load(); err != nil || c.LoginOrigin != "https://portal.example.com" {
			t.Errorf("origin = %q, %v", c.LoginOrigin, err)
		}
	})
	t.Run("localhost for development", func(t *testing.T) {
		t.Setenv("OSSBSS_DB_PASSWORD", "pw")
		t.Setenv("OSSBSS_INITIAL_ADMIN_EMAIL", "root@example.com")
		t.Setenv("OSSBSS_DEV_USER_EMAIL", "root@example.com")
		t.Setenv("OSSBSS_ADDR", "127.0.0.1:18446")
		t.Setenv("OSSBSS_LOGIN_ORIGIN", "http://localhost:18447")
		t.Setenv("OSSBSS_LOGIN_ADDR", "127.0.0.1:18447")
		if c, err := Load(); err != nil || c.LoginOrigin != "http://localhost:18447" {
			t.Errorf("origin = %q, %v", c.LoginOrigin, err)
		}
		// ループバックでない待ち受けでは受けない。
		t.Setenv("OSSBSS_LOGIN_ADDR", ":18447")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Errorf("non-loopback: %v", err)
		}
	})
	for name, c := range map[string]struct {
		env  map[string]string
		want string
	}{
		"http":                      {map[string]string{"OSSBSS_LOGIN_ORIGIN": "http://portal.example.com"}, "OSSBSS_LOGIN_ORIGIN"},
		"ip address":                {map[string]string{"OSSBSS_LOGIN_ORIGIN": "https://203.0.113.10"}, "OSSBSS_LOGIN_ORIGIN"},
		"single label":              {map[string]string{"OSSBSS_LOGIN_ORIGIN": "https://portal"}, "OSSBSS_LOGIN_ORIGIN"},
		"path":                      {map[string]string{"OSSBSS_LOGIN_ORIGIN": "https://portal.example.com/login"}, "scheme and host only"},
		"query":                     {map[string]string{"OSSBSS_LOGIN_ORIGIN": "https://portal.example.com?x=1"}, "scheme and host only"},
		"userinfo":                  {map[string]string{"OSSBSS_LOGIN_ORIGIN": "https://u@portal.example.com"}, "scheme and host only"},
		"no scheme":                 {map[string]string{"OSSBSS_LOGIN_ORIGIN": "portal.example.com"}, "OSSBSS_LOGIN_ORIGIN"},
		"same port":                 {map[string]string{"OSSBSS_LOGIN_ORIGIN": "https://portal.example.com", "OSSBSS_LOGIN_ADDR": ":8446"}, "different port"},
		"bad addr":                  {map[string]string{"OSSBSS_LOGIN_ORIGIN": "https://portal.example.com", "OSSBSS_LOGIN_ADDR": "8447"}, "OSSBSS_LOGIN_ADDR"},
		"idle too short":            {map[string]string{"OSSBSS_LOGIN_ORIGIN": "https://portal.example.com", "OSSBSS_LOGIN_SESSION_IDLE": "10s"}, "OSSBSS_LOGIN_SESSION_IDLE"},
		"max too long":              {map[string]string{"OSSBSS_LOGIN_ORIGIN": "https://portal.example.com", "OSSBSS_LOGIN_SESSION_MAX": "1000h"}, "OSSBSS_LOGIN_SESSION_MAX"},
		"display name with a colon": {map[string]string{"OSSBSS_LOGIN_ORIGIN": "https://portal.example.com", "OSSBSS_LOGIN_DISPLAY_NAME": "a:b"}, "OSSBSS_LOGIN_DISPLAY_NAME"},
		"display name too long":     {map[string]string{"OSSBSS_LOGIN_ORIGIN": "https://portal.example.com", "OSSBSS_LOGIN_DISPLAY_NAME": strings.Repeat("あ", 41)}, "OSSBSS_LOGIN_DISPLAY_NAME"},
		"argon2":                    {map[string]string{"OSSBSS_LOGIN_ORIGIN": "https://portal.example.com", "OSSBSS_LOGIN_ARGON2": "m=1,t=1,p=1"}, "OSSBSS_LOGIN_ARGON2"},
		"idle beyond max":           {map[string]string{"OSSBSS_LOGIN_ORIGIN": "https://portal.example.com", "OSSBSS_LOGIN_SESSION_IDLE": "2h", "OSSBSS_LOGIN_SESSION_MAX": "1h"}, "must not be longer"},
	} {
		t.Run(name, func(t *testing.T) {
			setAccess(t)
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

// TestRadsecDNSSettings は DNS のレコードの登録を確かめる設定を確かめる（v1.5.1 の DN4）。
func TestRadsecDNSSettings(t *testing.T) {
	setAccess(t)
	c, err := Load()
	if err != nil || c.RadsecDNSInterval != 10*time.Minute || len(c.RadsecDNSServers) != 0 {
		t.Errorf("defaults = %v, %v, %v", c.RadsecDNSInterval, c.RadsecDNSServers, err)
	}
	// 0 は確かめない。
	t.Setenv("OSSBSS_RADSEC_DNS_INTERVAL", "0")
	t.Setenv("OSSBSS_RADSEC_DNS_SERVERS", "203.0.113.1:53, [2001:db8::1]:53")
	if c, err := Load(); err != nil || c.RadsecDNSInterval != 0 || len(c.RadsecDNSServers) != 2 || c.RadsecDNSServers[1] != "[2001:db8::1]:53" {
		t.Errorf("set = %v, %v, %v", c.RadsecDNSInterval, c.RadsecDNSServers, err)
	}
	for _, v := range []string{"30s", "25h", "abc"} {
		t.Setenv("OSSBSS_RADSEC_DNS_INTERVAL", v)
		if _, err := Load(); err == nil {
			t.Errorf("OSSBSS_RADSEC_DNS_INTERVAL=%s was accepted", v)
		}
	}
	t.Setenv("OSSBSS_RADSEC_DNS_INTERVAL", "5m")
	// サーバーは「アドレス:ポート」だけ（名前を書くと、その名前を引くところで同じ問題に当たる）。
	for _, v := range []string{"ns.example.net:53", "203.0.113.1"} {
		t.Setenv("OSSBSS_RADSEC_DNS_SERVERS", v)
		if _, err := Load(); err == nil {
			t.Errorf("OSSBSS_RADSEC_DNS_SERVERS=%s was accepted", v)
		}
	}
}
