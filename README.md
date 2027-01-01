# aka-ossbss

[![CI](https://github.com/oyaguma3/aka-ossbss/actions/workflows/ci.yml/badge.svg)](https://github.com/oyaguma3/aka-ossbss/actions/workflows/ci.yml)
[![govulncheck](https://github.com/oyaguma3/aka-ossbss/actions/workflows/govulncheck.yml/badge.svg)](https://github.com/oyaguma3/aka-ossbss/actions/workflows/govulncheck.yml)

> このリポジトリは、VPS に分けて置いて顧客を収容する **MVP セット**（[aka-mvpset](https://github.com/oyaguma3/aka-mvpset)）の、運用者とテナントの利用者が使う画面と管理面の業務の処理を受け持つノードです。PoC セット（[eapaka-pocset](https://github.com/oyaguma3/eapaka-pocset) の `pocset-v1.0.1`）の [eapaka-ossbss-sample](https://github.com/oyaguma3/eapaka-ossbss-sample) の履歴を引き継いで作りました（もとのコミット `d970d48`）。
>
> MVP のための改修は、[設計概要](docs/design-overview.md)のとおりに MVP セットの段階 3・4 で行っています。

運用者とテナントの利用者が使う画面と、管理面の業務の処理（加入者の台帳など）を受け持つノード（コマンド名 `aka-ossbss`）です。aka-provisioner を通して、[aka-vecgen](https://github.com/oyaguma3/aka-vecgen)（vecgen 側: 鍵・SQN・状態）と [aka-radius](https://github.com/oyaguma3/aka-radius)（radius 側: 状態・取得先・認可ポリシーのルール）の加入者を、テナントと役割に基づく権限で別々に操作します。

```
[ブラウザ] ─> Cloudflare Access（メール認証）─ Tunnel ─> aka-ossbss ─mTLS─> aka-provisioner ─> aka-vecgen / aka-radius / radsec-ca / エッジ
                                                            │
                                                       PostgreSQL（テナント・アカウント・台帳・一括投入のジョブ・突き合わせの結果・課金レコード・RadSec の望む状態・監査ログ）
```

- すべての加入者（IMSI）はどれか 1 つのテナントに属し、テナントの利用者は自分のテナントのものだけを扱います。
- 加入者の台帳（所属、両側の有無と状態、取得先）は、aka-provisioner を通した操作が成功したときだけ書き、課金レコードの状態の事実と同じトランザクションで書きます。結果が分からない操作は印を付け、その場で下流を読み直して台帳を直します。毎日の突き合わせで、台帳を下流に合わせます。
- RadSec の受け口（エッジ、配置、AP・グループ、持ち込みの CA）の望む状態を持ち、中央の整合のループが配置したエッジに 1 台ずつ反映します。
- 認証は Cloudflare Access / Tunnel（メールのワンタイム PIN）で行い、aka-ossbss は Access の JWT を検証して利用者を識別します。
- 画面は Go + htmx + daisyUI です。

## 機能

| 画面 | 内容 | 使える役割 |
|---|---|---|
| ダッシュボード | 台帳の件数（全体・食い違い・結果未確定・側と状態ごと）、一括投入のジョブ、突き合わせの結果、定期処理の失敗、課金レコードの締めと鍵の警告、aka-provisioner と下流の状態（運用担当・システム管理者） | 全員 |
| 加入者 | 台帳の一覧と絞り込み、vecgen 側と radius 側を並べた詳細、状態の変更（側ごと・両方）、解約からの戻し、物理削除、vecgen 側の変更、取得先の変更、所属の付け替え、回線の外部の番号 | 全員（操作は役割による） |
| CUI（Chargeable-User-Identity） | AP と Accounting に渡す、利用者を見分けるための ID。加入者ごとの方式（回転・固定）と固定の値の設定、加入者の一覧とセッションの一覧の列、記録にある CUI の値から加入者を探す（探すたびに監査ログに残す） | 全員（閲覧と探す。自分のテナントの範囲）。設定はテナント管理者・運用担当・システム管理者 |
| 加入者の登録 | vecgen 側（鍵の入力）、radius 側（取得先と最初のルール）、削除済みの IMSI の登録し直しの承認 | 運用担当（radius 側）・システム管理者 |
| 認可ポリシー | ルールの編集（テナントは所属のテナント） | テナント管理者・運用担当・システム管理者 |
| セッション | テナント（刻印のテナント）か IMSI で絞った aka-radius のセッション（返した CUI と Operator-Name を含む） | 全員 |
| 一括投入 | CSV での登録と物理削除のジョブ（全行を確かめてから確定、対象ごとの待ち行列、進み具合、中断、成功以外の行の CSV） | 運用担当（閲覧）・システム管理者 |
| テナント全員の一括変更 | テナントを選んで全員の状態（使用中・停止中）・認可ポリシーを一括で変える、解約する。確認の画面で人数の見込み、投入の時点で対象を固める、元に戻すジョブ（1 回） | テナント管理者（自分のテナント）・運用担当・システム管理者（解約はシステム管理者だけ） |
| 突き合わせ | 台帳と下流の突き合わせの履歴とずれの一覧、手動の実行、台帳にない IMSI の取り込みと下流からの削除、大量のずれの保留の承認、定期処理の状態 | 運用担当（閲覧）・システム管理者 |
| 課金レコード | 月次のまとめの一覧とダウンロード、利用集計の取り込みと締めの状態、外部の番号の設定、PGP 公開鍵の登録・作り直し・今すぐ取り込む・今すぐ締める（システム管理者） | 運用担当・システム管理者 |
| RadSec | テナントの RadSec の有効化と配置、AP・グループの登録と証明書、反映とやり直し、DNS のレコードの表、接続の状態 | 全員（閲覧。AP・グループと反映はテナント管理者以上、配置は運用担当以上） |
| 持ち込みの CA | 業者の CA と CRL の取得先の登録、外す | 運用担当（閲覧）・システム管理者 |
| エッジ | エッジの台帳、接続の状態、再起動とログ、エッジにしかないテナント | 運用担当（閲覧・運用）・システム管理者 |
| テナント | 作成・名前の変更・削除（システム管理者）、一覧と詳細の閲覧・外部の顧客番号の設定（運用担当・システム管理者） | 運用担当・システム管理者 |
| アカウント | 作成・役割とテナントの変更・無効化・削除 | テナント管理者（自分のテナントのテナントユーザー）・システム管理者 |
| 監査ログ | aka-ossbss の監査ログ（テナントの範囲）、aka-provisioner・aka-vecgen・aka-radius の監査ログ | テナント管理者（aka-ossbss の分）・運用担当・システム管理者 |

役割はテナントユーザー・テナント管理者・運用担当・システム管理者の 4 つです。権限の詳細は [設計概要](docs/design-overview.md) §5、画面ごとの項目と操作は[画面仕様](docs/screen-spec.md)を参照してください。

## 導入と運用

Docker Compose（aka-ossbss、PostgreSQL、cloudflared）で動かします。ログを管理面の Fluent Bit（aka-provisioner の compose が動かす）に送るときは `compose.fluent-bit.yaml` を重ねます。監査ログの日ごとのファイルは `audit/`（UID 65532 で書けるようにする）に書きます。一括投入の待ちのファイルを暗号化する KEK は `secrets/kek` に置きます（`openssl rand -hex 32` か `aka-ossbss gen-kek` で作り、UID 65532 で読めるようにする。なければ起動しません）。ホストの受信のポートは開けません（cloudflared が外向きに Cloudflare へ接続します）。aka-provisioner が導入済みで、Cloudflare に公開ホスト名に使うドメインのゾーンと Zero Trust があることが前提です。

導入（Cloudflare Access / Tunnel の準備、aka-provisioner との証明書のやり取り、起動）、アカウントとテナント、一括投入、突き合わせ、課金レコード、定期処理、ログと監査ログ、バックアップと戻し、更新、障害時の確かめは [運用ガイド](docs/operation-guide.md) を参照してください。

### コマンド

| コマンド | 内容 |
|---|---|
| `serve` | サーバーを起動する（既定）。起動のときに DB のスキーマを移行する |
| `migrate` | DB のスキーマを移行して終わる |
| `check-provisioner` | aka-provisioner に接続できるか確かめる（つながらなければ原因の見当を出す） |
| `gen-client-cert -name <識別名>` | aka-provisioner に提示するクライアント証明書と秘密鍵を作り、aka-provisioner のピンのファイルに書く 1 行を出す |
| `gen-kek [-out <ファイル>]` | KEK を作る |
| `healthcheck` | 動いている aka-ossbss の `/healthz` を確かめる（compose の healthcheck） |
| `rotate-kek -old <ファイル> -new <ファイル>` | 利用者の確認コードの秘密の値を、新しい KEK で暗号化し直す（aka-ossbss を止めてから動かし、終わったら KEK のファイルを置き換える。待ちの一括投入のジョブがあれば断る） |

DB のバックアップと戻しは `scripts/backup-db.sh`・`scripts/restore-db.sh` です（運用ガイド 11 章）。

### 設定

`.env` に書く項目（`.env.example`）:

| 名前 | 内容 | 既定 |
|---|---|---|
| `COMPOSE_FILE` | 重ねる compose ファイル。別のホストの aka-provisioner につなぐときは `compose.aka-provisioner.yaml` を外す | `compose.yaml:compose.aka-provisioner.yaml:compose.fluent-bit.yaml` |
| `PROVISIONER_SHARED_NETWORK` | aka-provisioner の共有ネットワークの名前（aka-provisioner の `.env` と同じ） | `aka-provisioner` |
| `PROVISIONER_FLUENT_BIT_PORT` | 管理面の Fluent Bit の口（aka-provisioner の `.env` と同じ） | `24224` |
| `OSSBSS_DB_PASSWORD` | PostgreSQL のパスワード | （必須） |
| `OSSBSS_ACCESS_TEAM_DOMAIN`・`OSSBSS_ACCESS_AUD` | Cloudflare Access のチームのドメインと、アプリの AUD タグ（カンマ区切りで複数） | （必須） |
| `OSSBSS_INITIAL_ADMIN_EMAIL` | 最初のシステム管理者のメールアドレス | （必須） |
| `OSSBSS_SITE_NAME` | 画面の題（ブラウザーのタブとヘッダーに出す名前。40 文字まで。運用の入口と顧客の入口で同じ）。フッターの「aka-ossbss <版>」は変わらない | `aka-ossbss` |
| `OSSBSS_LOGIN_ORIGIN` | 顧客の入口（テナントの利用者が aka-ossbss のログインで入る入口）の、外から見える origin（`https://<顧客用のホスト名>`）。空なら顧客の入口を開かない。パスキーの結び付き先になるので、利用者がパスキーを登録した後は変えない（作っている途中。下の注） | （空） |
| `OSSBSS_LOGIN_SESSION_IDLE`・`OSSBSS_LOGIN_SESSION_MAX` | 顧客の入口のセッションの、無操作の期限（1 分〜24 時間）と絶対の期限（5 分〜168 時間） | `1h`・`12h` |
| `OSSBSS_LOGIN_DISPLAY_NAME` | 認証アプリ（確認コード）の一覧とパスキーの画面に出る名前（40 文字まで。`:` は使えない）。題に `:` を使うときは必須 | （空。`OSSBSS_SITE_NAME` と同じ） |
| `OSSBSS_LOGIN_ARGON2` | パスワードのハッシュ（argon2id）の値（`m=<KiB>,t=<回>,p=<並列>`）。起動のログの `password hash` の `duration_ms` が 300〜500 になるよう合わせる | `m=65536,t=3,p=4` |
| `OSSBSS_PROVISIONER_URL` | aka-provisioner のベース URL | `https://aka-provisioner:9446/admin/v2` |
| `OSSBSS_PROVISIONER_CLIENT_KEY` | クライアント証明書の秘密鍵を別のファイルにしたときの、コンテナの中のパス（`/certs/…`） | （空） |
| `OSSBSS_PROVISIONER_TIMEOUT` | aka-provisioner の 1 回の呼び出しの上限時間 | `15s` |
| `OSSBSS_PROVISIONER_RADSEC_TIMEOUT` | radsec-ca とエッジの呼び出しの上限時間（aka-provisioner の `PROVISIONER_RADSEC_TIMEOUT` より長くする） | `35s` |
| `OSSBSS_EDGE_CAPACITY_DEFAULT` | エッジの容量の既定（新しいエッジのフォームの初期値） | `150` |
| `OSSBSS_RADSEC_RECONCILE_INTERVAL` | 中央の整合のループの間隔（1 分〜1 時間） | `1m` |
| `OSSBSS_RADSEC_RENEW_AT` | エッジの証明書の更新を確かめる毎日の時刻（日本時間） | `05:00` |
| `OSSBSS_RADSEC_DNS_INTERVAL` | DNS のレコード（エッジの名前とスロットの名前）が登録されているかを確かめる間隔（1 分〜24 時間。`0` で止める） | `10m` |
| `OSSBSS_RADSEC_DNS_SERVERS` | 聞く先の DNS のサーバー（`アドレス:ポート` のカンマ区切り）。空なら、ドメインの権威サーバーを自分で探して直接聞く | （空） |
| `OSSBSS_BULK_CONCURRENCY` | 一括投入の同時の呼び出しの数（1〜8） | `5` |
| `OSSBSS_RECONCILE_AT`・`OSSBSS_RECONCILE_MAX_FIXES` | 毎日の突き合わせの時刻（日本時間）と、自動で直す数の上限 | `04:00`・`1000` |
| `OSSBSS_USAGE_IMPORT_AT` | 毎日の利用集計の取り込みの時刻（日本時間） | `03:00` |
| `OSSBSS_LOG_LEVEL` | ログのレベル | `info` |
| `OSSBSS_VERSION` | 画面とログに出す版（ビルドのときに渡す） | `dev` |
| `TZ` | コンテナのタイムゾーン（画面の日時の表示） | `Asia/Tokyo` |

compose が固定で渡す項目: `OSSBSS_ADDR`（`:8446`）、`OSSBSS_LOGIN_ADDR`（`:8447`。顧客の入口を開くときだけ待ち受ける）、`OSSBSS_DB_ADDR`（`postgres:5432`）、`OSSBSS_DB_NAME`・`OSSBSS_DB_USER`（`ossbss`）、`OSSBSS_PROVISIONER_CLIENT_CERT`（`/certs/provisioner-client.pem`）、`OSSBSS_PROVISIONER_SERVER_CERT`（`/certs/provisioner-server.pem`）、`OSSBSS_AUDIT_DIR`（`/data/audit`）、`OSSBSS_KEK_FILE`（`/run/secrets/kek`）。Tunnel のトークンは環境変数でなく `secrets/tunnel-token` です。

**顧客の入口（作っている途中）**: v1.1.0 に向けて、テナントの利用者（テナントユーザー・テナント管理者）のログインを aka-ossbss に内蔵し、Cloudflare Access は運用担当とシステム管理者だけが使う形に改めています（設計概要 §5.2〜§5.10）。今あるのは、2 つの入口、招待（リンクを作った人の画面に 1 度だけ出す。メールは送りません）、パスキーまたはパスワード＋確認コード（認証アプリ）の登録とログイン、試行の制限、招待のやり直し、ログアウト、自分の画面（`/me`。パスワードの変更、確認コードの付け直し、パスキーの追加・名前の変更・削除、セッションの一覧と打ち切り。資格情報を変える前の再確認）、管理者の画面（ログインの状態、セッションの打ち切り、締め出しの解除）までです。運用の手順は運用ガイド 15 章、画面は画面仕様 13 章、OWASP ASVS との照らし合わせは `docs/asvs-login.md` です。本番では、そろうまで `OSSBSS_LOGIN_ORIGIN` を設定しないでください（設定すると、テナントの利用者は運用の入口からは入れなくなります）。

## ドキュメント

| ファイル | 内容 |
|---|---|
| [docs/design-overview.md](docs/design-overview.md) | 設計概要（MVP。決定事項と段階の記録） |
| [docs/screen-spec.md](docs/screen-spec.md) | 画面仕様（画面ごとの URL・役割・項目・操作・誤り、監査ログの操作の名前） |
| [docs/operation-guide.md](docs/operation-guide.md) | 運用ガイド |
| [docs/ap-connection-guide.md](docs/ap-connection-guide.md) | AP の接続の手順書（テナント向け。一般的な RadSec の手順） |
| [docs/asvs-login.md](docs/asvs-login.md) | 顧客の入口のログインと OWASP ASVS 5.0.0（認証とセッション管理）の照らし合わせ |

## 開発

Go 1.27.5 と Docker（compose プラグイン）を使います。

画面の CSS（`internal/web/static/app.css`）はリポジトリに入れていないので、最初に作ります。Tailwind CSS のスタンドアロン CLI と daisyUI のプラグインを、版を固定して取得し、SHA-256 を確かめてから使います（Node.js は使いません。Linux の x86_64 / arm64 だけ）。取得したファイルは `.cache/css/` に置いて使い回します。テンプレートのクラスを変えたら作り直します。

```bash
sh scripts/build-css.sh
```

テスト。PostgreSQL の結合テストは、接続先を環境変数で与えたときだけ動きます。テストのたびに public スキーマを作り直すので、名前に `test` を含む DB を使います（既定 `ossbss_test`）。

```bash
docker run -d --name ossbss-it-pg -p 127.0.0.1:25432:5432 -e POSTGRES_USER=ossbss -e POSTGRES_PASSWORD=it-pass -e POSTGRES_DB=ossbss_test postgres:18.6
```

```bash
OSSBSS_TEST_DB_ADDR=127.0.0.1:25432 OSSBSS_TEST_DB_PASSWORD=it-pass go test -race ./...
```

手元で画面を確かめるときは、開発用の設定 `OSSBSS_DEV_USER_EMAIL` で、バイナリを直接動かします。JWT を検証せず、そのメールアドレスの利用者として動きます（役割とテナントは DB のアカウントのもの）。他のホストから届かないよう、ループバックで待ち受けるとき（`OSSBSS_ADDR` が `127.0.0.1:…` など）だけ使え、Cloudflare Access の設定とは同時に使えません。compose では使えません。DB は上のテスト用のコンテナに、別の DB を作って使います。

```bash
docker exec ossbss-it-pg createdb -U ossbss ossbss
```

```bash
go build -o aka-ossbss ./cmd/aka-ossbss
```

aka-provisioner に提示するクライアント証明書を作り、標準エラーに出る「識別名=フィンガープリント」の行を aka-provisioner の管理クライアントのピンのファイルに書いて、aka-provisioner に `SIGHUP` を送ります。aka-provisioner のサーバー証明書は、aka-provisioner の `server-cert` で取り出します。

```bash
./aka-ossbss gen-client-cert -name ossbss-dev > provisioner-client.pem
./aka-ossbss gen-kek -out kek
```

```bash
OSSBSS_ADDR=127.0.0.1:8446 OSSBSS_DB_ADDR=127.0.0.1:25432 OSSBSS_DB_PASSWORD=it-pass OSSBSS_INITIAL_ADMIN_EMAIL=admin@example.com OSSBSS_DEV_USER_EMAIL=admin@example.com OSSBSS_PROVISIONER_URL=https://127.0.0.1:9446/admin/v2 OSSBSS_PROVISIONER_CLIENT_CERT=provisioner-client.pem OSSBSS_PROVISIONER_SERVER_CERT=provisioner-server.pem OSSBSS_AUDIT_DIR=./audit OSSBSS_KEK_FILE=./kek ./aka-ossbss
```

aka-provisioner に接続できるかは、同じ環境変数で `./aka-ossbss check-provisioner` を実行して確かめられます。

aka-provisioner との契約テストは、`OSSBSS_TEST_PROVISIONER_URL`（と `_CLIENT_CERT`、`_SERVER_CERT`、`_AV_CLIENT_ID`、`_SOURCE_ID`）を与えたときだけ動きます（`go test -run Integration ./internal/provisioner/`）。CI のジョブ「aka-provisioner との契約テスト」と同じく、aka-provisioner のリポジトリの `scripts/contract.sh up <バイナリのディレクトリ> <作業ディレクトリ>` で、固定のコミットの aka-vecgen・aka-radius・aka-provisioner を手元で起動し、作業ディレクトリの `contract.env` の `PROVISIONER_TEST_*` を `OSSBSS_TEST_PROVISIONER_*` として渡します。上の開発用の設定も、この aka-provisioner（`contract.env` の URL と証明書）につなげば、本物の下流で画面を確かめられます。

依存と標準ライブラリの既知の脆弱性は、`.github/workflows/govulncheck.yml` が push と pull request のたびと、毎週月曜に govulncheck で調べます。

`http://127.0.0.1:8446/` を開きます（PoC のスキーマの DB では起動しません。新しい DB で始めます）。最初のシステム管理者（`OSSBSS_INITIAL_ADMIN_EMAIL`）は起動時に作られます。役割ごとの表示は、DB でこの利用者のアカウントの役割とテナントを付け替えて確かめます（起動し直すと、最初のシステム管理者はシステム管理者に戻ります）。

ブラウザーの通しの試験（`e2e/`。本体とは別の Go のモジュールで、chromedp で手元の Chrome を動かします）は、上のとおり 2 つの入口を開いて起動した aka-ossbss を相手に、次のように流します（CI のジョブ「ブラウザーの通し」と同じ。試験はテナントとアカウントを作るので、試し用の DB で動かします）。

```bash
cd e2e && E2E_OPS_URL=http://127.0.0.1:8446 E2E_LOGIN_URL=http://localhost:8447 go test -count=1 -v ./...
```

顧客の入口を手元で確かめるときは、上の環境変数に `OSSBSS_LOGIN_ORIGIN=http://localhost:8447 OSSBSS_LOGIN_ADDR=127.0.0.1:8447` を足し、`http://localhost:8447/` を開きます（`http://localhost` の origin は、ループバックで待ち受けるときだけ使えます。`127.0.0.1` では開けません）。運用の入口（`http://127.0.0.1:8446/`）は開発用の設定のまま動きます。

compose（`compose.yaml`）は本番の構成です（運用ガイド）。開発用の設定は compose では使えません。

## ライセンス

[LICENSE](LICENSE) を参照してください。
