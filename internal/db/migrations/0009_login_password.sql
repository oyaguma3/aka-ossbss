-- ログインの内蔵（設計概要 §5.3〜§5.5・§5.8・§5.9）の手順 ②: 招待とパスワード＋確認コード（LI2-1）。
-- パスキーの表は手順 ③ で足す。

-- 最後のログインの時刻と方式（管理者の画面に出す。手順 ④）。
ALTER TABLE accounts
    ADD COLUMN last_login_at     timestamptz,
    ADD COLUMN last_login_method text CHECK (last_login_method IN ('password_totp', 'passkey'));

-- パスワードと確認コード（TOTP）。必ず組で使うので 1 行に持ち、片方だけの状態を作れなくする（LG2）。
-- password_hash は argon2id の PHC の形式（値と一緒に持つので、設定を変えた後は次のログインで計算し直せる）。
-- totp_sealed は確認コードの秘密の値を KEK で暗号化したもの（AAD は aka-ossbss/totp/<アカウントの ID>）、totp_kek_id はその KEK の識別子。
-- totp_last_step は最後に通した時間の枠。それ以下の枠の符号を断る（同じ符号を二度通さない。LG8）。
CREATE TABLE account_passwords (
    account_id          bigint      PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    password_hash       text        NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
    totp_sealed         bytea       NOT NULL,
    totp_kek_id         text        NOT NULL,
    totp_last_step      bigint      NOT NULL,
    password_changed_at timestamptz NOT NULL,
    totp_changed_at     timestamptz NOT NULL
);

-- 招待（設計概要 §5.4）。リンクのトークン（乱数 32 バイト）は SHA-256 だけを持つ（出し直せない）。1 回限り・期限つき。
-- 新しい招待を出すと、前の招待は revoked_at を付けて使えなくする。
CREATE TABLE invites (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id  bigint      NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    token_hash  bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    created_by  text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,
    used_remote text        NOT NULL DEFAULT '',
    revoked_at  timestamptz
);
CREATE INDEX invites_account ON invites (account_id, id DESC);
CREATE INDEX invites_expires ON invites (expires_at);

-- ログインの試行の記録（設計概要 §5.8）。締め出しの判定も、この表から数える。30 日で消す（login-sweep）。
-- email は入力されたメールアドレス（正規化したもの。アカウントに使える形でなければ空）。account_id は当たったアカウント
-- （アカウントを削除しても記録は残すので、外部キーにしない）。remote は数える単位の接続元（IPv6 は /64 にまとめたもの）。
-- path は道、result は ok・fail・locked（締め出し中の試行。数えない）。reason は記録用の理由（利用者には返さない）。
-- パスワードや確認コードの値は入れない。
CREATE TABLE login_attempts (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    time       timestamptz NOT NULL,
    email      text        NOT NULL DEFAULT '',
    account_id bigint,
    remote     text        NOT NULL DEFAULT '',
    path       text        NOT NULL CHECK (path IN ('password', 'totp', 'passkey', 'invite', 'reauth')),
    result     text        NOT NULL CHECK (result IN ('ok', 'fail', 'locked')),
    reason     text        NOT NULL DEFAULT ''
);
CREATE INDEX login_attempts_time ON login_attempts (time);
CREATE INDEX login_attempts_email ON login_attempts (email, time) WHERE result = 'fail';
CREATE INDEX login_attempts_remote ON login_attempts (remote, time) WHERE result = 'fail';

-- 締め出し（設計概要 §5.5。LG5）。unit は単位（email: 入力されたメールアドレス。登録の有無に関わらない、remote: 接続元）。
-- until に明ける。released_at は管理者が解除した時刻（解除の画面は手順 ④）。
CREATE TABLE login_locks (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    unit        text        NOT NULL CHECK (unit IN ('email', 'remote')),
    subject     text        NOT NULL,
    locked_at   timestamptz NOT NULL,
    until       timestamptz NOT NULL,
    released_at timestamptz,
    released_by text        NOT NULL DEFAULT ''
);
CREATE INDEX login_locks_subject ON login_locks (unit, subject, until DESC);
CREATE INDEX login_locks_until ON login_locks (until);
