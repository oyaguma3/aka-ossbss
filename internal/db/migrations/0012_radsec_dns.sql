-- DNS の登録漏れの検知（v1.5.1）。DNS に登録する名前（エッジの名前とスロットの名前）ごとに、引いた結果を持つ。
-- 1 つのスロットの名前には、移動の途中で配置が 2 つあるので、配置の行ではなく名前ごとに持つ。
-- 登録する名前でなくなった行（配置を外した、エッジを消した、ドメインが変わった）は、確かめるたびに消す。
CREATE TABLE radsec_dns (
    name       text        PRIMARY KEY,
    -- edge はエッジの名前、slot はスロットの名前。
    kind       text        NOT NULL CHECK (kind IN ('edge', 'slot')),
    -- ok は台帳のエッジの公開のアドレスと同じ、missing は名前が引けない、mismatch は別のアドレス、unknown は確かめられなかった。
    state      text        NOT NULL CHECK (state IN ('ok', 'missing', 'mismatch', 'unknown')),
    -- 引けたアドレスか、確かめられなかった理由。
    detail     text        NOT NULL DEFAULT '',
    checked_at timestamptz NOT NULL,
    -- 今の状態になった時刻。
    since      timestamptz NOT NULL,
    -- 初めて確かめた時刻（登録する名前になってからの時間の目安。登録待ちの判定に使う）。
    created_at timestamptz NOT NULL
);
