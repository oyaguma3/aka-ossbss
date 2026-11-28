-- ログインの内蔵（設計概要 §5.2〜§5.10。確認事項 LG1〜LG20）の手順 ①: 2 つの入口とセッション（LI1-1）。
-- テナントの利用者（A・B）は顧客の入口から、aka-ossbss のログインで作ったセッションで入る。運用担当とシステム管理者（C・D）は
-- 今までどおり Cloudflare Access（サーバー側のセッションは持たない）。
-- 資格情報（パスワード＋確認コード、パスキー）・招待・試行の記録の表は、手順 ②・③ で足す。

-- パスキーの userHandle（利用者を引く値。設計概要 §5.3）。アカウントごとの乱数 32 バイトで、変えない。メールアドレスも ID も入れない。
-- 役割は後から変わりうるので、全部のアカウントに振っておく。値は DB の乱数（gen_random_uuid は暗号用の乱数を使う）2 つをハッシュにして作る
-- （既定値は行ごとに計算されるので、既にある行にも別々の値が入る）。
ALTER TABLE accounts
    ADD COLUMN user_handle bytea NOT NULL
        DEFAULT sha256(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()))
        CHECK (octet_length(user_handle) = 32);
ALTER TABLE accounts ADD CONSTRAINT accounts_user_handle UNIQUE (user_handle);

-- 顧客の入口のセッション（設計概要 §5.6）。クッキーの値（乱数 32 バイト）は SHA-256 だけを持つ。
-- kind: full（ログインの完了で作る完全なセッション）、enroll（招待から入った、資格情報の登録だけができるセッション。手順 ②）。
-- method は何で確かめたか。verified_at は直近の本人確認の時刻（資格情報を変える前の再確認に使う）。
-- expires_at は絶対の期限。無操作の期限は last_seen_at から数える（アプリが要求のたびに両方を調べる）。
-- 行を消せばセッションは終わる（無効化・招待のやり直し・入口をまたぐ役割の変更で消す。アカウントの削除では一緒に消える）。
CREATE TABLE login_sessions (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    token_hash   bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    account_id   bigint      NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    kind         text        NOT NULL CHECK (kind IN ('full', 'enroll')),
    method       text        NOT NULL CHECK (method IN ('password_totp', 'passkey', 'invite')),
    created_at   timestamptz NOT NULL,
    verified_at  timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    remote       text        NOT NULL DEFAULT '',
    user_agent   text        NOT NULL DEFAULT '' CHECK (char_length(user_agent) <= 255)
);
CREATE INDEX login_sessions_account ON login_sessions (account_id, last_seen_at);
CREATE INDEX login_sessions_expires ON login_sessions (expires_at);

-- ログイン・登録・再確認の途中の状態（設計概要 §5.9）。クッキーの値（乱数）の SHA-256 で引き、取り出すときに消す（1 回限り）。
-- kind: totp（確認コードの画面）、passkey_login・passkey_register（パスキーの儀式）、totp_enroll（確認コードの登録）、reauth（再確認）。
-- data は種類ごとの中身（儀式のデータ、確かめる前の値、戻る先）。期限の切れた行は定期の処理 login-sweep が消す。
CREATE TABLE login_flows (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    token_hash bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    kind       text        NOT NULL CHECK (kind IN ('totp', 'passkey_login', 'passkey_register', 'totp_enroll', 'reauth')),
    account_id bigint      REFERENCES accounts (id) ON DELETE CASCADE,
    data       jsonb       NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX login_flows_expires ON login_flows (expires_at);
