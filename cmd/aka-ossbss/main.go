// aka-ossbss は MVP セットの、運用者とテナントの利用者が使う画面と管理面の業務の処理（台帳など）を受け持つノード
// （aka-provisioner の管理クライアント）。
package main

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	// distroless のイメージにはタイムゾーンのデータがないので、埋め込んで環境変数 TZ を効かせる。
	_ "time/tzdata"

	"github.com/oyaguma3/aka-ossbss/internal/access"
	"github.com/oyaguma3/aka-ossbss/internal/audit"
	"github.com/oyaguma3/aka-ossbss/internal/auth"
	"github.com/oyaguma3/aka-ossbss/internal/bulk"
	"github.com/oyaguma3/aka-ossbss/internal/certs"
	"github.com/oyaguma3/aka-ossbss/internal/charging"
	"github.com/oyaguma3/aka-ossbss/internal/config"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/dnscheck"
	"github.com/oyaguma3/aka-ossbss/internal/kek"
	"github.com/oyaguma3/aka-ossbss/internal/login"
	"github.com/oyaguma3/aka-ossbss/internal/radsec"
	"github.com/oyaguma3/aka-ossbss/internal/reconcile"
	"github.com/oyaguma3/aka-ossbss/internal/scheduler"
	"github.com/oyaguma3/aka-ossbss/internal/server"
	"github.com/oyaguma3/aka-ossbss/internal/web"
)

// version はビルド時に -ldflags "-X main.version=..." で埋め込む。
var version = "dev"

const usage = `usage: aka-ossbss <command>

commands:
  serve              サーバーを起動する（コマンド省略時の既定）。起動時に DB のスキーマを移行する
  migrate            DB のスキーマを移行して終わる
  healthcheck        動いている aka-ossbss の /healthz を確かめる（compose の healthcheck 用）
  check-provisioner  aka-provisioner に接続できるか確かめる
  gen-client-cert    aka-provisioner に提示するクライアント証明書と秘密鍵を作る
                     （aka-ossbss gen-client-cert -h で使い方を表示）
  gen-kek [-out ファイル]  一括投入の待ちのファイルと確認コードの秘密の値を暗号化する KEK を作る（-out を省くと標準出力）
  rotate-kek -old ファイル -new ファイル
                     確認コードの秘密の値を、新しい KEK で暗号化し直す（aka-ossbss を止めてから動かす）

設定は環境変数（接頭辞 OSSBSS_）で与える。
`

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		args = []string{"serve"}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch args[0] {
	case "serve":
		err = serve(ctx)
	case "migrate":
		err = migrate(ctx)
	case "healthcheck":
		err = healthcheck(ctx)
	case "check-provisioner":
		err = checkProvisioner(ctx)
	case "gen-client-cert":
		err = genClientCert(args[1:], os.Stdout, os.Stderr)
	case "gen-kek":
		err = genKEK(args[1:], os.Stdout, os.Stderr)
	case "rotate-kek":
		err = rotateKEK(ctx, args[1:], os.Stdout, os.Stderr)
	case "-h", "-help", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", args[0], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// openDB は設定を読み、DB に接続してスキーマを移行する。
func openDB(ctx context.Context) (config.Config, *slog.Logger, *db.DB, error) {
	cfg, err := config.Load()
	if err != nil {
		return cfg, nil, nil, err
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	log.Info("starting", "version", version)

	// DB のコンテナの起動を待つため、接続は少しの間やり直す。
	var d *db.DB
	deadline := time.Now().Add(30 * time.Second)
	for {
		openCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		d, err = db.Open(openCtx, db.Options{Addr: cfg.DB.Addr, Name: cfg.DB.Name, User: cfg.DB.User,
			Password: cfg.DB.Password, MaxConns: cfg.DB.MaxConns})
		cancel()
		if err == nil || time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		log.Warn("db is not reachable; retrying", "addr", cfg.DB.Addr, "error", err)
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
	if err != nil {
		return cfg, log, nil, err
	}
	migCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	applied, err := d.Migrate(migCtx)
	if err != nil {
		d.Close()
		return cfg, log, nil, err
	}
	v, err := d.SchemaVersion(migCtx)
	if err != nil {
		d.Close()
		return cfg, log, nil, err
	}
	log.Info("database", "addr", cfg.DB.Addr, "name", cfg.DB.Name, "schema_version", v, "applied", applied)
	return cfg, log, d, nil
}

func serve(ctx context.Context) error {
	cfg, log, d, err := openDB(ctx)
	if err != nil {
		return err
	}
	defer d.Close()

	// 最初のシステム管理者（運用ガイド 5.2）。役割を変えられていたり無効にされていたりしたら戻す。
	res, err := d.EnsureInitialAdmin(ctx, cfg.InitialAdminEmail)
	if err != nil {
		return err
	}
	if res == db.InitialAdminRestored {
		log.Warn("restored the initial system admin to an enabled system admin", "email", cfg.InitialAdminEmail)
	} else {
		log.Info("initial system admin", "email", cfg.InitialAdminEmail, "result", string(res))
	}

	ident, err := newIdentifier(ctx, cfg, log)
	if err != nil {
		return err
	}

	pv, err := newProvisioner(cfg, log)
	if err != nil {
		return err
	}
	// 監査ログの日ごとのファイル（設計概要 §14）。書けないまま動き出さないよう、起動のときに確かめる。
	if err := audit.CheckWritableDir(cfg.AuditDir); err != nil {
		log.Error("audit directory is not writable", "event_id", "AUDIT_DIR_ERR", "error", err)
		return err
	}
	auditFiles := audit.NewFiles(cfg.AuditDir, auditRetentionDays)
	bgCtx, stopBG := context.WithCancel(ctx)
	defer stopBG()
	log.Info("provisioner client", "url", pv.BaseURL(), "client_cert_fingerprint", certs.Fingerprint(pv.ClientCertificate()),
		"client_cert_not_after", pv.ClientCertificate().NotAfter, "timeout", cfg.Provisioner.Timeout.String())
	checkCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	checkAtStartup(checkCtx, log, pv)
	cancel()

	// 一括投入の待ちのファイルの KEK（設計概要 §10.1。X3）。なければ起動しない。
	key, err := kek.Load(cfg.KEKFile)
	if err != nil {
		log.Error("cannot load the KEK", "event_id", "KEK_ERR", "file", cfg.KEKFile, "error", err)
		return err
	}
	log.Info("kek", "kek_id", key.ID())
	// 一括投入のジョブ（設計概要 §10.3。X9）。動いていたジョブは中断にし、待っていたジョブは続けて動かす。
	jobs := bulk.New(bulk.Options{Log: log, DB: d, PV: pv, KEK: key, Audit: &audit.Recorder{DB: d, Files: auditFiles, Log: log},
		Concurrency: cfg.BulkConcurrency, Describe: web.DescribeProvisionerError})
	if err := jobs.Recover(ctx); err != nil {
		return err
	}
	// 突き合わせと定期の処理（設計概要 §9・§16。Y2）。
	rec := reconcile.New(reconcile.Options{Log: log, DB: d, PV: pv, Audit: &audit.Recorder{DB: d, Files: auditFiles, Log: log},
		MaxFixes: cfg.ReconcileMaxFixes, Base: bgCtx})
	if err := rec.Recover(ctx); err != nil {
		return err
	}
	// 課金レコード（aka-mvpset の charging-records.md。Z1）。
	bill := charging.New(charging.Options{Log: log, DB: d, PV: pv, Audit: &audit.Recorder{DB: d, Files: auditFiles, Log: log}, Base: bgCtx})
	// 中央の整合のループ（設計概要 §13。段階 4-4）。
	loop := radsec.New(radsec.Options{Log: log, DB: d, PV: pv, Audit: &audit.Recorder{DB: d, Files: auditFiles, Log: log}})
	// DNS のレコードの登録を確かめる（v1.5.1）。間隔が 0 なら定期には動かさない（画面の「今すぐ確かめる」は使える）。
	dnsCheck := dnscheck.New(dnscheck.Options{Log: log, DB: d, Status: pv, Resolver: &dnscheck.Authoritative{Servers: cfg.RadsecDNSServers}})
	sched, err := newScheduler(cfg, log, d, jobs, rec, bill, loop, dnsCheck, auditFiles)
	if err != nil {
		return err
	}
	if err := sched.Recover(ctx); err != nil {
		return err
	}
	var background sync.WaitGroup
	background.Go(func() { jobs.Run(bgCtx) })
	background.Go(func() { sched.Run(bgCtx) })
	background.Go(func() { loop.Run(bgCtx) })
	defer func() {
		// 処理中の行と実行を終えてから戻る。
		stopBG()
		background.Wait()
		rec.Wait()
		bill.Wait()
	}()

	// 顧客の入口（設計概要 §5.2）。OSSBSS_LOGIN_ORIGIN を設定したときだけ開く。
	var loginOpts *web.LoginOptions
	if cfg.LoginEnabled() {
		hasher, err := newHasher(cfg, log)
		if err != nil {
			return err
		}
		// KEK を入れ替えた・失ったときに気づけるよう、今の KEK で読めない確認コードの秘密の値を数える（設計概要 §5.9）。
		if n, err := d.CountTOTPOtherKEK(ctx, key.ID()); err != nil {
			return err
		} else if n > 0 {
			log.Warn("some TOTP secrets were encrypted with another KEK; those users cannot log in with a password until the KEK is restored "+
				"(or their invites are reissued)", "event_id", "LOGIN_DECRYPT_ERR", "count", n, "kek_id", key.ID())
		}
		loginOpts = &web.LoginOptions{Origin: cfg.LoginOrigin, SessionIdle: cfg.LoginSessionIdle, SessionMax: cfg.LoginSessionMax,
			Hasher: hasher, DisplayName: cfg.LoginDisplayName}
		log.Info("customer entrance", "origin", cfg.LoginOrigin, "addr", cfg.LoginAddr,
			"session_idle", cfg.LoginSessionIdle.String(), "session_max", cfg.LoginSessionMax.String())
	}
	h, err := web.New(web.Options{Log: log, Version: version, SiteName: cfg.SiteName, DB: d, Identifier: ident, Login: loginOpts, Provisioner: pv,
		AuditFiles: auditFiles, InitialAdminEmail: cfg.InitialAdminEmail, KEK: key, Jobs: jobs, Reconciler: rec, Charging: bill, Radsec: d, RadsecLoop: loop, RadsecDNS: dnsCheck, EdgeCapacity: cfg.EdgeCapacityDefault})
	if err != nil {
		return err
	}
	// 画面の 1 回の要求で aka-provisioner を何度か呼ぶ（両側の操作、結果の読み直し、RadSec の発行と失効）ので、呼び出しの上限より十分に長くする。
	writeTimeout := max(90*time.Second, 4*cfg.Provisioner.Timeout+30*time.Second, 4*cmp.Or(cfg.Provisioner.RadsecTimeout, 35*time.Second)+30*time.Second)
	servers := []server.Options{{Addr: cfg.Addr, Handler: h.Routes(), Log: log, WriteTimeout: writeTimeout}}
	if cfg.LoginEnabled() {
		servers = append(servers, server.Options{Addr: cfg.LoginAddr, Handler: h.LoginRoutes(), Log: log, WriteTimeout: writeTimeout})
	}
	return server.RunAll(ctx, servers...)
}

// newHasher は、顧客の入口のパスワードのハッシュ（argon2id）を用意し、1 回の計算の時間を計ってログに出す
// （値を VPS で 0.3〜0.5 秒に合わせるための目安。設計概要 §5.3。LI2-6）。
func newHasher(cfg config.Config, log *slog.Logger) (*login.Hasher, error) {
	start := time.Now()
	h, err := login.NewHasher(cfg.LoginArgon2)
	if err != nil {
		log.Error("cannot prepare the password hasher", "event_id", "LOGIN_CONFIG_ERR", "error", err)
		return nil, err
	}
	took := time.Since(start)
	attrs := []any{"argon2", cfg.LoginArgon2.String(), "duration_ms", took.Milliseconds()}
	if took < 100*time.Millisecond || took > time.Second {
		log.Warn("password hash: one computation is outside 0.1s to 1s; adjust OSSBSS_LOGIN_ARGON2 (aim for 0.3s to 0.5s)", attrs...)
	} else {
		log.Info("password hash", attrs...)
	}
	return h, nil
}

// auditRetentionDays は監査ログの日ごとのファイルを持つ日数（ほかのノードと同じ。PostgreSQL の監査ログは 13 か月）。
const auditRetentionDays = 14

// retentionAt は 13 か月より古い記録を消す時刻（日本時間。Y11）。
const retentionAt = "04:30"

// chargingCloseAt は課金レコードの締めの時刻（日本時間。締めていない過去の月があれば締める。課金レコードの決定事項 5・Z8）。
const chargingCloseAt = "06:00"

// newScheduler は定期の処理を組み立てる（設計概要 §16）。
func newScheduler(cfg config.Config, log *slog.Logger, d *db.DB, jobs *bulk.Runner, rec *reconcile.Runner, bill *charging.Runner, loop *radsec.Runner, dns *dnscheck.Checker, files *audit.Files) (*scheduler.Scheduler, error) {
	list := []scheduler.Job{
		{Name: "reconcile", Daily: cfg.ReconcileAt, Run: rec.RunScheduled},
		{Name: "check-needed", Every: 5 * time.Minute, Run: rec.CheckMarked},
		{Name: charging.JobUsageImport, Daily: cfg.UsageImportAt, Run: bill.RunImport},
		{Name: charging.JobClose, Daily: chargingCloseAt, Run: bill.RunClose},
		{Name: "radsec-reconcile", Every: cfg.RadsecReconcileInterval, Run: loop.RunScheduled},
		{Name: "radsec-renew", Daily: cfg.RadsecRenewAt, Run: loop.RunRenew},
		{Name: "retention", Daily: retentionAt, Run: func(ctx context.Context) (string, error) {
			c, err := d.PurgeOld(ctx, db.RetentionCutoff(time.Now()))
			return fmt.Sprintf("消した行: 監査ログ %d、ジョブ %d、突き合わせ %d、定期処理の記録 %d、状態の事実 %d、RadSec %d。課金レコードの月 %d、利用集計の月 %d。",
				c.Audit, c.Jobs, c.Reconcile, c.Scheduled, c.Events, c.Radsec, c.Charging, c.UsagePartitions), err
		}},
		{Name: "job-sweep", Every: time.Hour, Run: func(ctx context.Context) (string, error) {
			n, err := jobs.Sweep(ctx)
			if n == 0 {
				return "", err
			}
			return fmt.Sprintf("確定しないジョブを %d 件取り消しました。", n), err
		}},
		{Name: "audit-files", Every: time.Hour, Run: func(context.Context) (string, error) { return "", files.Maintain(time.Now()) }},
		// 期限の切れた顧客の入口のセッションと途中の状態、古い試行の記録を消す（設計概要 §5.9）。顧客の入口を開いていなければ、消すものはない。
		{Name: "login-sweep", Every: time.Hour, Run: func(ctx context.Context) (string, error) {
			now := time.Now()
			s, err := d.SweepLogin(ctx, now, now.Add(-cmp.Or(cfg.LoginSessionIdle, time.Hour)))
			if s.Total() == 0 {
				return "", err
			}
			return fmt.Sprintf("消した行: 期限の切れたセッション %d、途中の状態 %d、30 日より古い試行の記録 %d・締め出し %d・招待 %d。",
				s.Sessions, s.Flows, s.Attempts, s.Locks, s.Invites), err
		}},
	}
	if cfg.RadsecDNSInterval > 0 {
		list = append(list, scheduler.Job{Name: "radsec-dns", Every: cfg.RadsecDNSInterval, Run: dns.RunScheduled})
	}
	return scheduler.New(scheduler.Options{Log: log, DB: d, Jobs: list})
}

// newIdentifier は、要求から利用者を決める方法を作る（Cloudflare Access の JWT、または開発用の設定）。
func newIdentifier(ctx context.Context, cfg config.Config, log *slog.Logger) (auth.Identifier, error) {
	if cfg.DevMode() {
		log.Warn("development mode: requests are not authenticated; every request acts as the development user "+
			"(OSSBSS_DEV_USER_EMAIL). Do not use this setting in production", "email", cfg.DevUserEmail, "addr", cfg.Addr)
		return auth.Dev(cfg.DevUserEmail), nil
	}
	v, err := access.New(access.Options{TeamDomain: cfg.AccessTeamDomain, AUDs: cfg.AccessAUDs,
		HTTPClient: &http.Client{Timeout: 10 * time.Second}})
	if err != nil {
		return nil, err
	}
	// 公開鍵を先に取得しておく。取得できなくても起動は続ける（最初の要求のときにもう一度試みる）。
	if n, err := v.Refresh(ctx); err != nil {
		log.Warn("cannot fetch Cloudflare Access public keys; will retry on the first request", "url", v.CertsURL(), "error", err)
	} else {
		log.Info("cloudflare access", "team_domain", cfg.AccessTeamDomain, "auds", len(cfg.AccessAUDs), "keys", n)
	}
	return auth.Access(v), nil
}

func migrate(ctx context.Context) error {
	_, _, d, err := openDB(ctx)
	if err != nil {
		return err
	}
	d.Close()
	return nil
}

// healthcheck は、同じコンテナで動いている aka-ossbss の /healthz（DB に接続できるか）を確かめる。
// distroless のイメージには curl がないので、compose の healthcheck はこれを使う。
func healthcheck(ctx context.Context) error {
	_, port, err := net.SplitHostPort(cmp.Or(os.Getenv("OSSBSS_ADDR"), ":8446"))
	if err != nil {
		return fmt.Errorf("OSSBSS_ADDR: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort("127.0.0.1", port)+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: %s", resp.Status)
	}
	return nil
}
