-- ログインの内蔵（設計概要 §5.3・§5.9）の手順 ③: パスキー（LI3-1）。

-- パスキー（WebAuthn の資格情報）。ライブラリの型をそのまま保存せず、検証に要る値と画面に出す値を列ごとに持つ（設計概要 §5.3）。
-- credential_id は認証器が作る資格情報の ID（全体で一意。同じ認証器の二重の登録や、別の利用者との重なりを断る）。
-- public_key は COSE の形の公開鍵、aaguid は認証器の機種の値（16 バイト。分からない認証器は全部 0）。
-- sign_count は最後に受けた署名カウンター（大きくなるときだけ書き戻す）。flags は認証器のデータの旗（1 バイト。本人確認・バックアップの旗。
-- バックアップの可否が登録の時と変わったログインは断るので、正しく持つ）。transports は認証器のつなぎ方、attachment は platform か cross-platform。
-- attestation_format は登録のときの attestation の形式（attestation は求めないので、ふつうは none）。
-- clone_suspected_at・clone_suspected_count は複製の疑い（カウンターが戻った・進まない）の最後の時刻と回数（LG11。消すまで残す）。
-- 1 人 10 個まで（数は書き込みのトランザクションで確かめる）。アカウントの削除で一緒に消える。
CREATE TABLE account_passkeys (
    id                    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id            bigint      NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    credential_id         bytea       NOT NULL UNIQUE CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    public_key            bytea       NOT NULL CHECK (octet_length(public_key) BETWEEN 1 AND 2048),
    aaguid                bytea       NOT NULL CHECK (octet_length(aaguid) IN (0, 16)),
    sign_count            bigint      NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    flags                 smallint    NOT NULL CHECK (flags BETWEEN 0 AND 255),
    transports            text[]      NOT NULL DEFAULT '{}',
    attachment            text        NOT NULL DEFAULT '' CHECK (attachment IN ('', 'platform', 'cross-platform')),
    attestation_format    text        NOT NULL DEFAULT '',
    name                  text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 40),
    created_at            timestamptz NOT NULL,
    last_used_at          timestamptz,
    clone_suspected_at    timestamptz,
    clone_suspected_count integer     NOT NULL DEFAULT 0
);
CREATE INDEX account_passkeys_account ON account_passkeys (account_id, id);
