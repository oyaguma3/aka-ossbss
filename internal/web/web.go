// Package web は aka-ossbss の画面（Go + htmx + daisyUI）。
//
// 同梱しているサードパーティのファイル（static/）:
//   - htmx.min.js: htmx 2.0.11（https://htmx.org、0BSD）
//   - app.css: Tailwind CSS（MIT）と daisyUI（MIT）で生成する。リポジトリには入れず、scripts/build-css.sh で作る
//     （Docker のビルドの段でも同じスクリプトを使う。設計概要 §15 の 9）。
package web

import (
	"cmp"
	"context"
	"embed"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/oyaguma3/aka-ossbss/internal/audit"
	"github.com/oyaguma3/aka-ossbss/internal/auth"
	"github.com/oyaguma3/aka-ossbss/internal/authz"
	"github.com/oyaguma3/aka-ossbss/internal/db"
	"github.com/oyaguma3/aka-ossbss/internal/dnscheck"
	"github.com/oyaguma3/aka-ossbss/internal/kek"
	"github.com/oyaguma3/aka-ossbss/internal/ledger"
	"github.com/oyaguma3/aka-ossbss/internal/provisioner"
)

//go:embed templates static
var assets embed.FS

// DB は画面が使う DB の操作。*db.DB が満たす。
type DB interface {
	Ping(ctx context.Context) error
	SchemaVersion(ctx context.Context) (int, error)
	AccountByEmail(ctx context.Context, email string) (db.Account, error)
	// 顧客の入口のセッション（設計概要 §5.6）。
	LoginSessionByToken(ctx context.Context, tokenHash []byte) (db.LoginSession, db.Account, error)
	TouchLoginSession(ctx context.Context, id int64, now time.Time) error
	DeleteLoginSession(ctx context.Context, id int64) error
	// 招待、パスワード＋確認コード、試行の記録と締め出し、途中の状態（設計概要 §5.3〜§5.5・§5.9）。
	IssueInvite(ctx context.Context, i db.InviteIssue) (db.LoginReset, error)
	InviteByToken(ctx context.Context, tokenHash []byte) (db.Invite, db.Account, error)
	UseInvite(ctx context.Context, tokenHash []byte, s db.LoginSessionCreate) (db.Account, error)
	PasswordByEmail(ctx context.Context, email string) (db.Account, *db.PasswordCred, error)
	PasswordByAccount(ctx context.Context, id int64) (db.Account, *db.PasswordCred, error)
	SetPassword(ctx context.Context, p db.PasswordSet) error
	UpdatePasswordHash(ctx context.Context, accountID int64, old, new string) error
	FinishLogin(ctx context.Context, f db.LoginFinish) (db.LoginFinished, error)
	// パスキー（設計概要 §5.3。手順 ③）。
	PasskeyOwner(ctx context.Context, accountID int64) (db.PasskeyOwner, error)
	PasskeyOwnerByHandle(ctx context.Context, userHandle []byte) (db.PasskeyOwner, error)
	AddPasskey(ctx context.Context, a db.PasskeyAdd) (string, error)
	// 再確認、自分の画面、管理者の画面のログインの状態（設計概要 §5.6・§5.7。手順 ④）。
	PasswordReauth(ctx context.Context, accountID, sessionID, step int64, tokenHash []byte, now time.Time) error
	PasskeyReauth(ctx context.Context, accountID, sessionID int64, tokenHash []byte, u db.PasskeyUse, now time.Time) (*db.PasskeyClone, error)
	ChangePassword(ctx context.Context, accountID int64, hash string, keep int64, now time.Time) (int64, error)
	ReplaceTOTP(ctx context.Context, t db.TOTPReplace) (int64, error)
	AddPassword(ctx context.Context, p db.PasswordSet) error
	RemovePassword(ctx context.Context, accountID, keep int64) (int64, error)
	RenamePasskey(ctx context.Context, accountID, passkeyID int64, name string) error
	RemovePasskey(ctx context.Context, accountID, passkeyID, keep int64) (db.Passkey, int64, error)
	LoginSessions(ctx context.Context, accountID int64) ([]db.LoginSession, error)
	RevokeLoginSession(ctx context.Context, accountID, sessionID int64) error
	RevokeOtherSessions(ctx context.Context, accountID, keep int64) (int64, error)
	LoginStatuses(ctx context.Context, ids []int64, now time.Time) (map[int64]db.LoginStatus, error)
	ActiveLocks(ctx context.Context, unit string, now time.Time) ([]db.LoginLock, error)
	ReleaseLock(ctx context.Context, unit, subject, by string, now time.Time) (int64, error)
	LoginLocks(ctx context.Context, email, remote string, now time.Time) (db.LoginLocked, error)
	RecordLoginAttempt(ctx context.Context, a db.LoginAttempt, rules db.LockRules) (db.LoginLocked, error)
	PutLoginFlow(ctx context.Context, tokenHash []byte, f db.LoginFlow) error
	TakeLoginFlow(ctx context.Context, tokenHash []byte, kind string, now time.Time) (db.LoginFlow, error)
	Tenants(ctx context.Context) ([]db.Tenant, error)
	Subscriber(ctx context.Context, imsi string) (db.Entry, error)
	ListSubscribers(ctx context.Context, f db.SubscriberFilter, s db.Seek[string]) ([]db.Entry, error)
	CountSubscribers(ctx context.Context, f db.SubscriberFilter) (int64, error)
	SubscriberSources(ctx context.Context, tenantID int64) ([]string, error)
	CountLedger(ctx context.Context, tenantID int64) (db.LedgerCounts, error)
	WithSubscriber(ctx context.Context, imsi string, meta db.Meta, fn func(db.Ledger) error) error
	InsertAudit(ctx context.Context, e db.AuditEntry) (int64, time.Time, error)
	ListAudit(ctx context.Context, q db.AuditQuery, s db.Seek[int64]) ([]db.AuditRecord, error)
	ListTenantSummaries(ctx context.Context, s db.Seek[int64]) ([]db.TenantSummary, error)
	TenantSummary(ctx context.Context, id int64) (db.TenantSummary, error)
	CreateTenant(ctx context.Context, name string, meta db.Meta) (db.Tenant, error)
	RenameTenant(ctx context.Context, id int64, name string, meta db.Meta) (string, error)
	DeleteTenant(ctx context.Context, id int64, meta db.Meta) error
	ListAccounts(ctx context.Context, f db.AccountFilter, s db.Seek[int64]) ([]db.Account, error)
	AccountByID(ctx context.Context, id int64) (db.Account, error)
	CreateAccount(ctx context.Context, email string, role authz.Role, tenantID int64, by string) (int64, error)
	UpdateAccount(ctx context.Context, id int64, from, to db.AccountState) error
	SetAccountDisabled(ctx context.Context, id int64, from db.AccountState, disabled bool) error
	DeleteAccount(ctx context.Context, id int64, from db.AccountState) error
	CreateJob(ctx context.Context, c db.JobCreate, seal func(id int64) ([]byte, error)) (db.Job, error)
	Job(ctx context.Context, id int64) (db.Job, error)
	ListJobs(ctx context.Context, tenant int64, limit int) ([]db.Job, error)
	TenantIMSIs(ctx context.Context, tenant int64) ([]string, error)
	TenantBreakdown(ctx context.Context, tenant int64) (db.TenantBreakdown, error)
	JobChangeIMSIs(ctx context.Context, id int64) ([]string, error)
	CountJobChanges(ctx context.Context, id int64) (int, error)
	JobUndo(ctx context.Context, id int64) (db.Job, bool, error)
	ActiveJobs(ctx context.Context) ([]db.Job, error)
	JobDeletedIMSIs(ctx context.Context, id int64) ([]string, error)
	ConfirmJob(ctx context.Context, id int64, deletedChoice, deletedReason string) (db.Job, error)
	CancelJob(ctx context.Context, id int64, reason string) (db.Job, error)
	JobRows(ctx context.Context, id int64, afterLine, limit int) ([]db.JobRow, error)
	SubscribersByIMSI(ctx context.Context, imsis []string) (map[string]db.Entry, error)
	ReconcileRuns(ctx context.Context, limit int) ([]db.ReconcileRun, error)
	ReconcileRun(ctx context.Context, id int64) (db.ReconcileRun, error)
	LatestFinishedReconcileRun(ctx context.Context) (db.ReconcileRun, bool, error)
	ReconcileFindings(ctx context.Context, q db.FindingQuery, s db.Seek[int64]) ([]db.Finding, error)
	ReconcileFinding(ctx context.Context, id int64) (db.Finding, error)
	CountFindings(ctx context.Context, runID int64) ([]db.FindingCount, error)
	LatestScheduledRuns(ctx context.Context) ([]db.ScheduledRun, error)
	SetTenantExternalID(ctx context.Context, id int64, value string, meta db.Meta) (string, error)
	SetLineExternalID(ctx context.Context, imsi, value string) (string, error)
	ChargingPeriods(ctx context.Context, limit int) ([]db.ChargingPeriod, error)
	PendingChargingPeriods(ctx context.Context) ([]db.ChargingPeriod, error)
	ChargingFiles(ctx context.Context) ([]db.ChargingFile, error)
	ChargingFileData(ctx context.Context, id int64) (db.ChargingFile, error)
	CurrentPGPKey(ctx context.Context) (db.PGPKey, bool, error)
	PGPKeys(ctx context.Context, limit int) ([]db.PGPKey, error)
	UsageImportFailures(ctx context.Context, limit int) ([]db.UsageImportFailure, error)
}

// JobRunner は一括投入のジョブの実行（internal/bulk の Runner が満たす）。
type JobRunner interface {
	// Wake はジョブを確定したことを待ち行列に知らせる。
	Wake(target db.Side)
	// Interrupt はジョブを中断する（待ちならその場で、実行中なら処理中の行を終えてから）。
	Interrupt(ctx context.Context, id int64, by string) (db.Job, error)
}

// Reconciler は突き合わせ（internal/reconcile の Runner が満たす）。
type Reconciler interface {
	// Start は手動の実行か承認の実行を始めてすぐに戻る（動いていれば reconcile.ErrRunning）。
	Start(ctx context.Context, trigger, by, reason string) (db.ReconcileRun, error)
	// Import は IMSI を台帳に取り込み、対応の結果を返す。Delete は下流のその側から削除し、対応の結果を返す。
	Import(ctx context.Context, f db.Finding, tenant int64, by string) (string, error)
	Delete(ctx context.Context, f db.Finding, by string) (string, error)
}

// ChargingRunner は課金レコードの実行（internal/charging の Runner が満たす）。
type ChargingRunner interface {
	// Busy は取り込み・締め・作り直しのどれかが動いているか。
	Busy() bool
	// StartImport・StartClose・StartRebuild は裏で始めてすぐに戻る（動いていれば charging.ErrRunning）。
	StartImport(ctx context.Context, by string) error
	StartClose(ctx context.Context, by string) error
	StartRebuild(ctx context.Context, month time.Time, by string) error
	// RegisterKey は公開鍵を今の鍵にする（登録できない鍵は *charging.KeyError）。
	RegisterKey(ctx context.Context, armored, by string) (db.PGPKey, error)
}

// RadsecDNS は DNS のレコードの登録を確かめる処理（internal/dnscheck の Checker が満たす）。
type RadsecDNS interface {
	Run(ctx context.Context) (dnscheck.Result, error)
}

// RadsecLoop は中央の整合のループ（internal/radsec の Runner が満たす）。画面は DB に書いてループを起こすだけ（OB3）。
type RadsecLoop interface {
	Wake()
}

// Provisioner は画面が使う aka-provisioner の口。*provisioner.Client が満たす。
type Provisioner interface {
	Status(ctx context.Context) (provisioner.Status, error)
	VecgenSubscriber(ctx context.Context, imsi string) (provisioner.VecgenSubscriber, error)
	VecgenBatchGet(ctx context.Context, imsis []string) (provisioner.VecgenBatch, error)
	CreateVecgenSubscriber(ctx context.Context, s provisioner.VecgenSubscriberCreate, idempotencyKey string) (provisioner.VecgenSubscriber, error)
	UpdateVecgenSubscriber(ctx context.Context, imsi string, u provisioner.VecgenSubscriberUpdate, idempotencyKey string) (provisioner.VecgenSubscriber, error)
	VecgenClients(ctx context.Context) ([]provisioner.VecgenClient, error)
	RadiusSubscriber(ctx context.Context, imsi string) (provisioner.RadiusSubscriber, error)
	RadiusBatchGet(ctx context.Context, imsis []string) (provisioner.RadiusBatch, error)
	CreateRadiusSubscriber(ctx context.Context, s provisioner.RadiusSubscriberCreate, idempotencyKey string) (provisioner.RadiusSubscriber, error)
	UpdateRadiusSubscriber(ctx context.Context, imsi string, u provisioner.RadiusSubscriberUpdate, idempotencyKey string) (provisioner.RadiusSubscriber, error)
	RadiusSources(ctx context.Context) ([]provisioner.Source, error)
	Sessions(ctx context.Context, p provisioner.SessionParams) (provisioner.SessionList, error)
	LookupCUI(ctx context.Context, cui, operatorName string) (provisioner.CUILookup, error)
	SetState(ctx context.Context, d provisioner.Downstream, imsi string, ch provisioner.StateChange, idempotencyKey string) (string, error)
	Reinstate(ctx context.Context, d provisioner.Downstream, imsi, reason, idempotencyKey string) (string, error)
	DeleteSubscriber(ctx context.Context, d provisioner.Downstream, imsi, idempotencyKey string) error
	AuditLogs(ctx context.Context, src provisioner.AuditSource, p provisioner.AuditLogParams) (provisioner.AuditLogList, error)
	// radsec-ca とエッジ（段階 4-3）。エッジの変更はループの役目なので、画面が呼ぶのは読み出しと再起動だけ（OB3）。
	CreateTenantCA(ctx context.Context, slug, idempotencyKey string) (provisioner.CA, error)
	CreateBroughtCA(ctx context.Context, b provisioner.BroughtCACreate, idempotencyKey string) (provisioner.CA, error)
	GetCA(ctx context.Context, id string) (provisioner.CA, error)
	TenantCAs(ctx context.Context, slug string) ([]provisioner.CA, error)
	DisableCA(ctx context.Context, id, idempotencyKey string) (provisioner.CA, error)
	UploadCRL(ctx context.Context, id, pem, idempotencyKey string) (provisioner.CA, error)
	RefreshCACRL(ctx context.Context, id, idempotencyKey string) (provisioner.CA, error)
	ChangeCRLSource(ctx context.Context, id string, ch provisioner.CRLSourceChange, idempotencyKey string) (provisioner.CA, error)
	IssueCert(ctx context.Context, i provisioner.CertIssue, idempotencyKey string) (provisioner.Cert, error)
	GetCert(ctx context.Context, serial string) (provisioner.Cert, error)
	RevokeCert(ctx context.Context, serial, reason, idempotencyKey string) (provisioner.Cert, error)
	RestartEdgeTenant(ctx context.Context, edge string, tenant int64, idempotencyKey string) error
	EdgeTenantLogs(ctx context.Context, edge string, tenant int64, lines int) (string, error)
	EdgeTenantLastSeen(ctx context.Context, edge string, tenant int64) (provisioner.EdgeLastSeen, error)
	EdgeTenants(ctx context.Context, edge string) ([]provisioner.EdgeTenantSummary, error)
	DeleteEdgeTenant(ctx context.Context, edge string, tenant int64, idempotencyKey string) error
}

// defaultEdgeCapacity はエッジの容量の既定（4 GB のエッジで 150。概要の決定事項 25）。
const defaultEdgeCapacity = 150

// defaultSiteName は画面の題の既定（config.DefaultSiteName と同じ値。試験などで Options.SiteName を省いたとき）。
const defaultSiteName = "aka-ossbss"

// Handler は画面のハンドラー。
type Handler struct {
	log     *slog.Logger
	version string
	// siteName は画面の題（タブとヘッダー。フッターの製品名と版は変えない）。
	siteName string
	db       DB
	// ident は運用の入口の利用者の決め方（Access の JWT か開発用の設定）。login は顧客の入口の設定（開かなければ nil）。
	ident auth.Identifier
	login *loginSetup
	pv    Provisioner
	// ops は加入者の操作の手順、rec は監査ログ。
	ops *ledger.Ops
	rec *audit.Recorder
	// kek は一括投入の待ちのファイルの暗号化の鍵、jobs はジョブの実行。
	kek  *kek.KEK
	jobs JobRunner
	// reconciler は突き合わせ。
	reconciler Reconciler
	// charging は課金レコードの実行。
	charging ChargingRunner
	// radsec は RadSec の受け口の DB の操作、edgeCapacity はエッジの容量の既定。
	radsec       RadsecStore
	radsecLoop   RadsecLoop
	dnsCheck     RadsecDNS
	edgeCapacity int
	// initialAdmin は最初のシステム管理者のメールアドレス（画面からの削除・降格・無効化を断る）。
	initialAdmin string
	pages        pages
	static       *staticFiles
}

// Options は Handler の設定。
type Options struct {
	Log *slog.Logger
	// Version は画面のフッターに出すバージョン。
	Version string
	// SiteName は画面の題（ブラウザーのタブとヘッダーに出す名前。OSSBSS_SITE_NAME。空なら aka-ossbss）。
	SiteName string
	DB       DB
	// Identifier は運用の入口で要求から利用者を決める（Cloudflare Access の JWT、または開発用の設定）。
	Identifier auth.Identifier
	// Login は顧客の入口（テナントの利用者が aka-ossbss のログインで入る入口。設計概要 §5.2）の設定。
	// nil なら顧客の入口を開かず、テナントの利用者も運用の入口から入る（v1.0.0 と同じ動き）。
	Login *LoginOptions
	// Provisioner は aka-provisioner のクライアント。
	Provisioner Provisioner
	// AuditFiles は監査ログの日ごとのファイル（OSSBSS_AUDIT_DIR。nil なら書かない）。
	AuditFiles *audit.Files
	// InitialAdminEmail は最初のシステム管理者のメールアドレス（OSSBSS_INITIAL_ADMIN_EMAIL）。
	InitialAdminEmail string
	// KEK は一括投入の待ちのファイルの暗号化の鍵（OSSBSS_KEK_FILE）。
	KEK *kek.KEK
	// Jobs は一括投入のジョブの実行。
	Jobs JobRunner
	// Reconciler は突き合わせ。
	Reconciler Reconciler
	// Charging は課金レコードの実行。
	Charging ChargingRunner
	// Radsec は RadSec の受け口の DB の操作（*db.DB）。EdgeCapacity はエッジの容量の既定（OSSBSS_EDGE_CAPACITY_DEFAULT）。
	Radsec RadsecStore
	// RadsecLoop は中央の整合のループ（nil なら起こさない）。
	RadsecLoop RadsecLoop
	// RadsecDNS は DNS のレコードの登録を確かめる処理（nil なら「今すぐ確かめる」を出さない。v1.5.1）。
	RadsecDNS    RadsecDNS
	EdgeCapacity int
}

// New は Handler を作る。テンプレートと静的ファイルはここで読み込む。
func New(opts Options) (*Handler, error) {
	if opts.Identifier == nil || opts.Provisioner == nil {
		return nil, fmt.Errorf("web: identifier and provisioner are required")
	}
	h := &Handler{log: opts.Log, version: opts.Version, siteName: cmp.Or(opts.SiteName, defaultSiteName), db: opts.DB, ident: opts.Identifier, pv: opts.Provisioner,
		ops: &ledger.Ops{DB: opts.DB, PV: opts.Provisioner, Log: opts.Log}, rec: &audit.Recorder{DB: opts.DB, Files: opts.AuditFiles, Log: opts.Log},
		kek: opts.KEK, jobs: opts.Jobs, reconciler: opts.Reconciler, charging: opts.Charging, radsec: opts.Radsec, radsecLoop: opts.RadsecLoop, dnsCheck: opts.RadsecDNS, edgeCapacity: cmp.Or(opts.EdgeCapacity, defaultEdgeCapacity), initialAdmin: authz.NormalizeEmail(opts.InitialAdminEmail)}
	var err error
	if opts.Login != nil {
		if h.login, err = newLogin(*opts.Login); err != nil {
			return nil, err
		}
		// 確認コードの秘密の値を暗号化するので、顧客の入口には KEK が要る（設計概要 §5.9）。
		if h.kek == nil {
			return nil, fmt.Errorf("web: the KEK is required for the customer entrance")
		}
	}
	if h.pages, err = parsePages(); err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}
	if h.static, err = newStaticFiles(http.HandlerFunc(h.notFound)); err != nil {
		return nil, fmt.Errorf("load static files: %w", err)
	}
	return h, nil
}

// Routes は運用の入口（Cloudflare Access の JWT で利用者を決める）の http.Handler を返す。
func (h *Handler) Routes() http.Handler { return h.routes(entranceOps) }

// LoginRoutes は顧客の入口（セッションのクッキーで利用者を決める）の http.Handler を返す。
// 顧客の入口を開かない（Options.Login が nil）ときは nil。
func (h *Handler) LoginRoutes() http.Handler {
	if h.login == nil {
		return nil
	}
	return h.routes(entranceCustomer)
}

// routes は入口のルーティングとミドルウェアを組み立てる。画面のルートは 2 つの入口で同じで、違うのは利用者の決め方と、
// 顧客の入口にだけあるログインの口（設計概要 §5.2）。
func (h *Handler) routes(e entrance) http.Handler {
	mux := http.NewServeMux()
	h.register(mux)
	authenticate := h.authenticate
	if e == entranceCustomer {
		mux.HandleFunc("GET /login", h.loginPage)
		mux.HandleFunc("POST /login", h.loginSubmit)
		mux.HandleFunc("GET /login/totp", h.loginTOTPPage)
		mux.HandleFunc("POST /login/totp", h.loginTOTPSubmit)
		mux.HandleFunc("POST /login/passkey/begin", h.passkeyLoginBegin)
		mux.HandleFunc("POST /login/passkey/finish", h.passkeyLoginFinish)
		mux.HandleFunc("POST /logout", h.logout)
		mux.HandleFunc("GET /invite", h.invitePage)
		mux.HandleFunc("POST /invite", h.inviteUse)
		mux.HandleFunc("GET /enroll", h.enrollPage)
		mux.HandleFunc("POST /enroll/password", h.enrollPassword)
		mux.HandleFunc("POST /enroll/totp", h.enrollTOTP)
		mux.HandleFunc("POST /enroll/passkey/begin", h.passkeyEnrollBegin)
		mux.HandleFunc("POST /enroll/passkey/finish", h.passkeyEnrollFinish)
		// 自分の画面と再確認（設計概要 §5.6・§5.7。手順 ④）。
		mux.HandleFunc("GET /me", h.mePage)
		mux.HandleFunc("GET /me/reauth", h.reauthPage)
		mux.HandleFunc("POST /me/reauth", h.reauthPassword)
		mux.HandleFunc("POST /me/reauth/passkey/begin", h.reauthPasskeyBegin)
		mux.HandleFunc("POST /me/reauth/passkey/finish", h.reauthPasskeyFinish)
		mux.HandleFunc("GET /me/password", h.mePasswordForm(false))
		mux.HandleFunc("POST /me/password", h.mePasswordChange)
		mux.HandleFunc("GET /me/password/add", h.mePasswordForm(true))
		mux.HandleFunc("POST /me/password/add", h.mePasswordAdd)
		mux.HandleFunc("POST /me/password/remove", h.mePasswordRemove)
		mux.HandleFunc("GET /me/totp", h.meTOTPForm)
		mux.HandleFunc("POST /me/totp", h.meTOTP)
		mux.HandleFunc("POST /me/passkey/begin", h.mePasskeyBegin)
		mux.HandleFunc("POST /me/passkey/finish", h.mePasskeyFinish)
		mux.HandleFunc("POST /me/passkeys/{id}/rename", h.mePasskeyRename)
		mux.HandleFunc("POST /me/passkeys/{id}/remove", h.mePasskeyRemove)
		mux.HandleFunc("POST /me/sessions/{id}/revoke", h.meSessionRevoke)
		mux.HandleFunc("POST /me/sessions/revoke-others", h.meSessionsRevokeOthers)
		authenticate = h.authenticateSession
	}
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.log.Warn("cross-origin request rejected", "method", r.Method, "path", r.URL.Path, "origin", r.Header.Get("Origin"))
		h.renderError(w, r, http.StatusForbidden, "この操作は受け付けられません。画面を開き直してから操作してください。")
	}))
	return withEntrance(e, h.accessLog(securityHeaders(cop.Handler(authenticate(mux)))))
}

// register は 2 つの入口に共通の画面のルートを足す。
func (h *Handler) register(mux *http.ServeMux) {
	mux.Handle("GET /static/", h.static)
	mux.HandleFunc("GET /healthz", h.healthz)
	mux.HandleFunc("GET /{$}", h.home)

	// 加入者（設計概要 §7・§8。段階 3-1 の W4〜W8）。
	mux.HandleFunc("GET /subscribers", h.subscribers)
	mux.HandleFunc("GET /subscribers/new", h.subscriberNew)
	// CUI から探す（v1.6.0 の CG9。値を URL に載せないよう POST で受ける）。
	mux.HandleFunc("GET /subscribers/cui", h.cuiLookupPage)
	mux.HandleFunc("POST /subscribers/cui", h.cuiLookup)
	mux.HandleFunc("POST /subscribers/new/vecgen", h.vecgenCreate)
	mux.HandleFunc("POST /subscribers/new/radius", h.radiusCreate)
	mux.HandleFunc("GET /subscribers/{imsi}", h.subscriber)
	mux.HandleFunc("POST /subscribers/{imsi}/state", h.subscriberState)
	mux.HandleFunc("POST /subscribers/{imsi}/reinstate", h.subscriberReinstate)
	mux.HandleFunc("POST /subscribers/{imsi}/delete", h.subscriberDelete)
	mux.HandleFunc("POST /subscribers/{imsi}/vecgen", h.vecgenUpdate)
	mux.HandleFunc("POST /subscribers/{imsi}/source", h.sourceUpdate)
	mux.HandleFunc("POST /subscribers/{imsi}/cui", h.cuiUpdate)
	mux.HandleFunc("POST /subscribers/{imsi}/tenant", h.tenantMove)
	mux.HandleFunc("POST /subscribers/{imsi}/external", h.subscriberExternal)
	mux.HandleFunc("GET /subscribers/{imsi}/policy", h.policy)
	mux.HandleFunc("POST /subscribers/{imsi}/policy/edit", h.policyEdit)
	mux.HandleFunc("POST /subscribers/{imsi}/policy", h.policySave)

	// セッション（設計概要 §11。W9）。
	mux.HandleFunc("GET /sessions", h.sessions)

	// 一括投入と一括の物理削除（設計概要 §10。X10）。
	mux.HandleFunc("GET /jobs", h.jobList)
	mux.HandleFunc("POST /jobs", h.jobCreate)
	mux.HandleFunc("GET /jobs/new", h.jobNew)
	mux.HandleFunc("POST /jobs/rules", h.jobRules)
	mux.HandleFunc("GET /jobs/summary", h.jobSummary)
	mux.HandleFunc("GET /jobs/{id}", h.job)
	mux.HandleFunc("GET /jobs/{id}/rows.csv", h.jobRowsCSV)
	mux.HandleFunc("POST /jobs/{id}/confirm", h.jobConfirm)
	mux.HandleFunc("POST /jobs/{id}/cancel", h.jobCancel)
	mux.HandleFunc("POST /jobs/{id}/interrupt", h.jobInterrupt)
	mux.HandleFunc("POST /jobs/{id}/undo", h.jobUndo)

	// テナント単位の一括変更（v1.2.0 の TB1〜TB17）。
	mux.HandleFunc("GET /tenants/{id}/bulk", h.tenantBulk)
	mux.HandleFunc("POST /tenants/{id}/bulk/rules", h.tenantBulkRules)
	mux.HandleFunc("POST /tenants/{id}/bulk/preview", h.tenantBulkPreview)
	mux.HandleFunc("POST /tenants/{id}/bulk", h.tenantBulkCreate)

	// 突き合わせ（設計概要 §9。Y12）。
	mux.HandleFunc("GET /reconcile", h.reconcileList)
	mux.HandleFunc("POST /reconcile/run", h.reconcileRun)
	mux.HandleFunc("GET /reconcile/{id}", h.reconcileDetail)
	mux.HandleFunc("POST /reconcile/{id}/approve", h.reconcileApprove)
	mux.HandleFunc("POST /reconcile/{id}/findings", h.reconcileFindings)

	// 課金レコード（課金レコード §8.3・§8.4。Z15）。
	mux.HandleFunc("GET /charging", h.chargingList)
	mux.HandleFunc("POST /charging/import", h.chargingImport)
	mux.HandleFunc("POST /charging/close", h.chargingClose)
	mux.HandleFunc("POST /charging/key", h.chargingKey)
	mux.HandleFunc("POST /charging/{period}/rebuild", h.chargingRebuild)
	mux.HandleFunc("GET /charging/files/{id}", h.chargingDownload)

	// テナント。
	mux.HandleFunc("GET /tenants", h.tenantList)
	mux.HandleFunc("POST /tenants", h.tenantCreate)
	mux.HandleFunc("GET /tenants/{id}", h.tenant)
	mux.HandleFunc("POST /tenants/{id}/rename", h.tenantRename)
	mux.HandleFunc("POST /tenants/{id}/external", h.tenantExternal)
	mux.HandleFunc("POST /tenants/{id}/delete", h.tenantDelete)

	// アカウント。
	mux.HandleFunc("GET /accounts", h.accounts)
	mux.HandleFunc("POST /accounts", h.accountCreate)
	mux.HandleFunc("GET /accounts/{id}", h.account)
	mux.HandleFunc("POST /accounts/{id}/update", h.accountUpdate)
	mux.HandleFunc("POST /accounts/{id}/disable", h.accountDisable)
	mux.HandleFunc("POST /accounts/{id}/enable", h.accountEnable)
	mux.HandleFunc("POST /accounts/{id}/delete", h.accountDelete)
	mux.HandleFunc("POST /accounts/{id}/invite", h.accountInvite)
	mux.HandleFunc("POST /accounts/{id}/unlock", h.accountUnlock)
	mux.HandleFunc("POST /accounts/{id}/sessions/revoke", h.accountRevokeSessions)
	mux.HandleFunc("POST /accounts/locks/unlock", h.remoteUnlock)

	// 監査ログ（設計概要 §14。W10・W11）。
	// RadSec の受け口（段階 4-3）。書き込みの後は、次の周回を待たずにループを起こす（OB18）。
	mux.HandleFunc("GET /edges", h.edgeList)
	mux.HandleFunc("POST /edges", h.wakeAfter(h.edgeCreate))
	mux.HandleFunc("GET /edges/{id}", h.edge)
	mux.HandleFunc("GET /edges/{id}/tenants", h.edgeTab(edgeTabTenants))
	mux.HandleFunc("GET /edges/{id}/rollouts", h.edgeTab(edgeTabRollouts))
	mux.HandleFunc("POST /edges/{id}/update", h.wakeAfter(h.edgeUpdate))
	mux.HandleFunc("POST /edges/{id}/delete", h.wakeAfter(h.edgeDelete))
	mux.HandleFunc("GET /edges/{id}/orphans", h.edgeOrphans)
	mux.HandleFunc("POST /edges/{id}/orphans/{tenant}/delete", h.wakeAfter(h.edgeOrphanDelete))
	mux.HandleFunc("POST /edges/{id}/rollouts", h.wakeAfter(h.edgeRolloutCreate))
	mux.HandleFunc("POST /edges/{id}/rollouts/{rollout}/resume", h.wakeAfter(h.edgeRolloutAct("resume")))
	mux.HandleFunc("POST /edges/{id}/rollouts/{rollout}/cancel", h.wakeAfter(h.edgeRolloutAct("cancel")))
	mux.HandleFunc("GET /radsec", h.radsecList)
	mux.HandleFunc("GET /radsec/dns", h.radsecDNS)
	mux.HandleFunc("POST /radsec/dns/check", h.radsecDNSCheck)
	mux.HandleFunc("GET /tenants/{id}/radsec", h.tenantRadsec)
	mux.HandleFunc("POST /tenants/{id}/radsec/enable", h.wakeAfter(h.radsecEnable))
	mux.HandleFunc("POST /tenants/{id}/radsec/sources", h.wakeAfter(h.radsecSources))
	mux.HandleFunc("POST /tenants/{id}/radsec/apply", h.wakeAfter(h.radsecApply))
	mux.HandleFunc("POST /tenants/{id}/radsec/placements/{pid}/retry", h.wakeAfter(h.radsecRetry))
	mux.HandleFunc("POST /tenants/{id}/radsec/placements", h.wakeAfter(h.radsecPlacementAdd))
	mux.HandleFunc("POST /tenants/{id}/radsec/placements/{pid}/remove", h.wakeAfter(h.radsecPlacementRemove))
	mux.HandleFunc("POST /tenants/{id}/radsec/placements/{pid}/move", h.wakeAfter(h.radsecMoveStart))
	mux.HandleFunc("POST /tenants/{id}/radsec/placements/{pid}/move-finish", h.wakeAfter(h.radsecMoveFinish))
	mux.HandleFunc("POST /tenants/{id}/radsec/placements/{pid}/move-cancel", h.wakeAfter(h.radsecMoveCancel))
	mux.HandleFunc("POST /tenants/{id}/radsec/placements/{pid}/restart", h.wakeAfter(h.radsecRestart))
	mux.HandleFunc("GET /tenants/{id}/radsec/placements/{pid}/logs", h.radsecLogs)
	mux.HandleFunc("GET /tenants/{id}/radsec/server-ca.pem", h.radsecServerCA)
	mux.HandleFunc("GET /tenants/{id}/aps", h.apList)
	mux.HandleFunc("POST /tenants/{id}/aps", h.wakeAfter(h.apCreate))
	mux.HandleFunc("GET /tenants/{id}/aps/seen", h.apSeen)
	mux.HandleFunc("GET /tenants/{id}/aps/{ap}", h.ap)
	mux.HandleFunc("POST /tenants/{id}/aps/{ap}/renew", h.wakeAfter(h.apRenew))
	mux.HandleFunc("POST /tenants/{id}/aps/{ap}/delete", h.wakeAfter(h.apDelete))
	mux.HandleFunc("POST /tenants/{id}/aps/{ap}/certs/{serial}/revoke", h.wakeAfter(h.apRevoke))
	mux.HandleFunc("GET /tenants/{id}/aps/{ap}/certs/{serial}/pem", h.apCertPEM)
	mux.HandleFunc("GET /tenants/{id}/brought-cas", h.broughtList)
	mux.HandleFunc("POST /tenants/{id}/brought-cas", h.wakeAfter(h.broughtCreate))
	mux.HandleFunc("POST /tenants/{id}/brought-cas/match", h.wakeAfter(h.broughtMatch))
	mux.HandleFunc("POST /tenants/{id}/brought-cas/{ca}/source", h.wakeAfter(h.broughtSource))
	mux.HandleFunc("POST /tenants/{id}/brought-cas/{ca}/crl", h.wakeAfter(h.broughtUpload))
	mux.HandleFunc("POST /tenants/{id}/brought-cas/{ca}/refresh", h.wakeAfter(h.broughtRefresh))
	mux.HandleFunc("POST /tenants/{id}/brought-cas/{ca}/remove", h.wakeAfter(h.broughtRemove))

	mux.HandleFunc("GET /audit", h.auditList)
	mux.HandleFunc("GET /audit/{source}", h.downstreamAudit)
	mux.HandleFunc("/", h.notFound)
}

// healthz は DB に接続できれば 200 を返す（compose の healthcheck などに使う。認証の対象外）。
func (h *Handler) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := h.db.Ping(ctx); err != nil {
		h.log.Warn("healthz: db is not reachable", "error", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintln(w, "db is not reachable")
		return
	}
	fmt.Fprintln(w, "ok")
}

// homeData はトップの画面（ダッシュボード。設計概要 §15）に出す値。
type homeData struct {
	DBReachable   bool
	SchemaVersion int
	Permissions   []permission
	// Staff は C・D（全テナントの件数と、aka-provisioner と下流の状態を出す）。
	Staff bool
	// Tenants はテナントの数（C・D。数えられなければ -1）。
	Tenants int
	// Counts は台帳の件数（A・B は自分のテナント）。数えられなければ nil。
	Counts *db.LedgerCounts
	// Provisioner は aka-provisioner と下流の状態（C・D）。
	Provisioner *provisionerData
	// Jobs は一括投入の待ちと実行中のジョブ（C・D）。JobsVisible は欄を出すか。
	Jobs        []db.Job
	JobsVisible bool
	// Reconcile は突き合わせと定期の処理の欄（C・D）。
	Reconcile *reconcileSummary
	// Charging は課金レコードの欄（C・D）。
	Charging *chargingSummary
	// Radsec は RadSec の受け口の欄（C・D）。
	Radsec *radsecSummary
}

// provisionerData は aka-provisioner の状態のカードに出す値。
type provisionerData struct {
	Status provisioner.Status
	// Error は aka-provisioner に接続できない・誤りを返したときの文（Hint は原因の見当）。
	Error, Hint string
}

// provisionerStatus は aka-provisioner の状態を取得する（下流の状態は aka-provisioner が 30 秒ごとに集めたもの）。
func (h *Handler) provisionerStatus(r *http.Request) *provisionerData {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	st, err := h.pv.Status(ctx)
	switch {
	case err != nil && provisioner.IsUnavailable(err):
		h.log.Warn("provisioner is not available", "error", err)
		return &provisionerData{Error: "aka-provisioner に接続できません。", Hint: provisioner.Diagnose(err)}
	case err != nil:
		h.log.Warn("provisioner status", "error", err)
		return &provisionerData{Error: "aka-provisioner が誤りを返しました（OSSBSS_PROVISIONER_URL が /admin/v2 を指しているか確かめてください）。"}
	case !st.IsProvisioner():
		return &provisionerData{Error: "接続先は aka-provisioner ではないようです。OSSBSS_PROVISIONER_URL を確かめてください。"}
	}
	return &provisionerData{Status: st}
}

// permission は、利用者ができる操作の 1 行。
type permission struct {
	Label string
	// Scope は範囲（できなければ空）。
	Scope string
}

// permissions は利用者ができること・できないことの一覧を作る（設計概要 §5）。
func permissions(a authz.Actor) []permission {
	// 範囲を確かめる対象のテナント: A・B は自分のテナント、C・D はテナントに属さないものとして判定する（C・D はどれでも同じ）。
	target := authz.NoTenant
	if a.Role.TenantScoped() {
		target = a.TenantID
	}
	var out []permission
	for _, op := range authz.Ops() {
		p := permission{Label: op.Label()}
		switch {
		case !authz.Allowed(a, op, target):
		case op == authz.AccountManage && a.Role == authz.TenantAdmin:
			p.Scope = "自分のテナントのテナントユーザー"
		case a.Role.TenantScoped() && op.Scoped():
			p.Scope = "自分のテナントのもの"
		default:
			p.Scope = "すべて"
		}
		out = append(out, p)
	}
	return out
}

func (h *Handler) home(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	a := u.Actor()
	d := homeData{Permissions: permissions(a), Staff: !a.Role.TenantScoped(), Tenants: -1}
	// 上限時間は呼び出しごとに取る（aka-provisioner の応答を待つ間に、DB の確認の時間を使い切らないように）。
	ctx, cancel := dbContext(r)
	if v, err := h.db.SchemaVersion(ctx); err != nil {
		h.log.Warn("home: db is not reachable", "error", err)
	} else {
		d.DBReachable, d.SchemaVersion = true, v
		if c, err := h.db.CountLedger(ctx, a.TenantID); err != nil {
			h.log.Warn("home: count ledger", "error", err)
		} else {
			d.Counts = &c
		}
		if d.Staff {
			if t, err := h.db.Tenants(ctx); err == nil {
				d.Tenants = len(t)
			}
		}
		if authz.Allowed(a, authz.JobView, authz.NoTenant) {
			if jobs, err := h.db.ActiveJobs(ctx); err != nil {
				h.log.Warn("home: active jobs", "error", err)
			} else {
				d.Jobs, d.JobsVisible = jobs, true
			}
		}
		if authz.Allowed(a, authz.ReconcileView, authz.NoTenant) {
			d.Reconcile = h.loadReconcileSummary(ctx)
		}
		if authz.Allowed(a, authz.ChargingView, authz.NoTenant) {
			d.Charging = h.loadChargingSummary(ctx)
		}
	}
	cancel()
	if authz.Allowed(a, authz.ProvisionerView, authz.NoTenant) {
		d.Provisioner = h.provisionerStatus(r)
	}
	if d.DBReachable && h.radsec != nil && authz.Allowed(a, authz.RadsecConfig, authz.NoTenant) {
		ctx, cancel := dbContext(r)
		d.Radsec = h.loadRadsecSummary(ctx, d.Provisioner)
		cancel()
	}
	h.render(w, r, http.StatusOK, "home", "ダッシュボード", d)
}

func (h *Handler) notFound(w http.ResponseWriter, r *http.Request) {
	h.renderError(w, r, http.StatusNotFound, "ページが見つかりません。")
}
