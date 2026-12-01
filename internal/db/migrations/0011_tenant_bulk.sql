-- テナント単位の一括変更（状態・解約・認可ポリシー）と、元に戻すジョブ（v1.2.0 の確認事項 TB1〜TB17）。
-- 一括投入のジョブ（0002）と同じ表と待ち行列の作りを使う。対象の IMSI の一覧は投入のときに台帳から作り、
-- 一括投入のファイルと同じく KEK で暗号化して file_enc に置く（完了・中断で消す）。待ち行列は target 'tenant' の 1 本。

ALTER TABLE bulk_jobs DROP CONSTRAINT bulk_jobs_kind_check;
ALTER TABLE bulk_jobs ADD CONSTRAINT bulk_jobs_kind_check CHECK (kind IN (
    'vecgen.create', 'radius.create', 'vecgen.delete', 'radius.delete',
    'tenant.state', 'tenant.policy', 'tenant.terminate', 'tenant.undo'));

-- テナント単位のジョブの対象のテナント（CSV のジョブは NULL）。テナントの管理者は自分のテナントのものだけを見る。
ALTER TABLE bulk_jobs ADD COLUMN tenant_id bigint REFERENCES tenants (id);
-- 出した利用者の役割（監査ログに書く。これまでのジョブはシステム管理者だけが出せた）。
ALTER TABLE bulk_jobs ADD COLUMN created_role text NOT NULL DEFAULT 'system_admin'
    CHECK (created_role IN ('tenant_user', 'tenant_admin', 'operator', 'system_admin'));
-- 元に戻すジョブの、元のジョブ（元のジョブが 13 か月で消えたら NULL）。
ALTER TABLE bulk_jobs ADD COLUMN undo_of bigint REFERENCES bulk_jobs (id) ON DELETE SET NULL;
-- 変更なし（既にその値だった）と、飛ばした（解約・その後に変わったなど）の数。変更なしの行は bulk_job_rows に書かない。
ALTER TABLE bulk_jobs ADD COLUMN unchanged_count integer NOT NULL DEFAULT 0;
ALTER TABLE bulk_jobs ADD COLUMN skipped_count integer NOT NULL DEFAULT 0;
ALTER TABLE bulk_jobs ADD CONSTRAINT bulk_jobs_tenant_kind CHECK ((kind LIKE 'tenant.%') = (tenant_id IS NOT NULL));
ALTER TABLE bulk_jobs ADD CONSTRAINT bulk_jobs_undo_kind CHECK (kind = 'tenant.undo' OR undo_of IS NULL);

-- 同じテナントへのテナント単位のジョブは、待ちか実行中のものが 1 つまで（TB10）。
CREATE UNIQUE INDEX bulk_jobs_tenant_open ON bulk_jobs (tenant_id)
    WHERE target = 'tenant' AND state IN ('validated', 'queued', 'running');
-- 1 つのジョブを元に戻すのは 1 回だけ（中断・取り消しになった戻しは数えない。TB15）。
CREATE UNIQUE INDEX bulk_jobs_undo_once ON bulk_jobs (undo_of)
    WHERE state IN ('validated', 'queued', 'running', 'completed');
CREATE INDEX bulk_jobs_tenant ON bulk_jobs (tenant_id, id) WHERE tenant_id IS NOT NULL;

ALTER TABLE bulk_job_rows DROP CONSTRAINT bulk_job_rows_result_check;
ALTER TABLE bulk_job_rows ADD CONSTRAINT bulk_job_rows_result_check
    CHECK (result IN ('exists', 'absent', 'failed', 'unprocessed', 'excluded', 'skipped'));

-- テナント単位のジョブが実際に変えた加入者の、変える前と後の値（元に戻すジョブが読む。TB15）。
-- 状態は {"vecgen": "active", "radius": "inactive"} の形（変えた側だけ）、認可ポリシーはルールの配列。
-- ジョブと一緒に 13 か月で消える。
CREATE TABLE bulk_job_changes (
    job_id bigint NOT NULL REFERENCES bulk_jobs (id) ON DELETE CASCADE,
    imsi   text   NOT NULL,
    before jsonb  NOT NULL,
    after  jsonb  NOT NULL,
    PRIMARY KEY (job_id, imsi)
);
