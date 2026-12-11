-- 体験予約デモポータル（教材用・架空データのみ）
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE lab_members (
    member_id        INTEGER PRIMARY KEY,
    member_code      TEXT NOT NULL UNIQUE,
    login_id         TEXT NOT NULL UNIQUE,
    password_hash    TEXT NOT NULL,
    full_name        TEXT NOT NULL,
    birth_date       DATE NOT NULL,
    phone            TEXT NOT NULL,
    address          TEXT NOT NULL,
    email            TEXT NOT NULL,
    -- 運用担当が影響を受けた可能性のあるアカウントのログインを一時的に止めるときに TRUE にする列
    login_restricted BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE lab_sessions (
    session_id   BIGSERIAL PRIMARY KEY,
    member_id    INTEGER NOT NULL REFERENCES lab_members(member_id),
    token_sha256 TEXT NOT NULL UNIQUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- 追加の対策：最後に使った時刻。無操作で一定時間たったセッションを DB 側で失効扱いにする
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at   TIMESTAMPTZ
);

CREATE TABLE lab_plans (
    plan_id       INTEGER PRIMARY KEY,
    plan_name     TEXT NOT NULL,
    provider_name TEXT NOT NULL,
    area          TEXT NOT NULL,
    price_yen     INTEGER NOT NULL
);

CREATE TABLE lab_reservations (
    reservation_id   INTEGER PRIMARY KEY,
    reservation_code TEXT NOT NULL UNIQUE,
    member_id        INTEGER NOT NULL REFERENCES lab_members(member_id),
    plan_id          INTEGER NOT NULL REFERENCES lab_plans(plan_id),
    event_date       DATE NOT NULL,
    party_size       INTEGER NOT NULL,
    price_yen        INTEGER NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('requested', 'confirmed', 'cancelled', 'cancel_requested'))
);

CREATE TABLE lab_messages (
    message_id       BIGSERIAL PRIMARY KEY,
    reservation_id   INTEGER NOT NULL REFERENCES lab_reservations(reservation_id),
    sender_kind      TEXT NOT NULL CHECK (sender_kind IN ('member', 'provider')),
    sender_member_id INTEGER REFERENCES lab_members(member_id),
    body             TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO lab_members (member_id, member_code, login_id, password_hash, full_name, birth_date, phone, address, email) VALUES
    (1, 'M-1001', 'taro.yamada@example.invalid',   crypt('lab-pass-1001', gen_salt('bf', 8)), '山田 太郎', '1990-04-01', '090-0000-0011', '東京都サンプル区一丁目1-1', 'taro.yamada@example.invalid'),
    (2, 'M-1002', 'hanako.sato@example.invalid',   crypt('lab-pass-1002', gen_salt('bf', 8)), '佐藤 花子', '1992-08-15', '090-0000-0022', '東京都サンプル区二丁目2-2', 'hanako.sato@example.invalid'),
    (3, 'M-1003', 'ichiro.suzuki@example.invalid', crypt('lab-pass-1003', gen_salt('bf', 8)), '鈴木 一郎', '1988-12-03', '090-0000-0033', '東京都サンプル区三丁目3-3', 'ichiro.suzuki@example.invalid');

INSERT INTO lab_plans (plan_id, plan_name, provider_name, area, price_yen) VALUES
    (1, 'サンプル川 ラフティング半日体験', 'デモ体験事業者 青空', '東京都サンプル区', 6800),
    (2, 'サンプル湖 カヌー入門', 'デモ体験事業者 みなも', '東京都サンプル区', 5200),
    (3, 'サンプル山 星空観察ナイトツアー', 'デモ体験事業者 ほしぞら', '東京都サンプル区', 4500);

INSERT INTO lab_reservations (reservation_id, reservation_code, member_id, plan_id, event_date, party_size, price_yen, status) VALUES
    (3001, 'R-3001', 1, 1, '2026-08-08', 2, 13600, 'requested'),
    (3002, 'R-3002', 1, 2, '2026-08-15', 1, 5200, 'confirmed'),
    (3003, 'R-3003', 2, 3, '2026-08-22', 3, 13500, 'confirmed'),
    (3004, 'R-3004', 3, 1, '2026-09-05', 2, 13600, 'requested');

INSERT INTO lab_messages (reservation_id, sender_kind, sender_member_id, body) VALUES
    (3002, 'member', 1, '集合場所までの道順を教えてください。'),
    (3002, 'provider', NULL, 'サンプル湖東口の受付小屋にお越しください。'),
    (3003, 'member', 2, '子ども1名を含みます。防寒具は必要ですか。');

-- アプリ接続ロール（スーパーユーザーではない。料金・日付など予約内容の列は更新できない）
CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO portal_app;
GRANT SELECT ON lab_members, lab_plans, lab_reservations, lab_messages, lab_sessions TO portal_app;
GRANT UPDATE (full_name, phone, address) ON lab_members TO portal_app;
GRANT INSERT (member_id, token_sha256) ON lab_sessions TO portal_app;
GRANT UPDATE (revoked_at, last_seen_at) ON lab_sessions TO portal_app;
GRANT UPDATE (status) ON lab_reservations TO portal_app;
GRANT INSERT (reservation_id, sender_kind, sender_member_id, body) ON lab_messages TO portal_app;
GRANT USAGE ON SEQUENCE lab_sessions_session_id_seq, lab_messages_message_id_seq TO portal_app;

-- 修正（事後対応層）：運用担当が login_restricted を TRUE にした時点で、その会員の既存セッションをすべて失効させる。
-- 制限を解除しても古いセッションは使えず、再ログインが必要になる。
CREATE FUNCTION lab_revoke_sessions_on_restrict() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.login_restricted AND NOT OLD.login_restricted THEN
        UPDATE lab_sessions SET revoked_at = now()
        WHERE member_id = NEW.member_id AND revoked_at IS NULL;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER lab_members_restrict_revokes_sessions
    AFTER UPDATE OF login_restricted ON lab_members
    FOR EACH ROW EXECUTE FUNCTION lab_revoke_sessions_on_restrict();

-- 修正（事後対応層）：ログインの処理と制限の操作が重なっても、制限中の会員のセッションを作らせない。
-- アプリは login_restricted を確かめてからセッションを INSERT するため、その間に制限がかかると、上のトリガーはすでに
-- 動き終わっていて新しいセッションを失効させられない（解除すると、そのセッションが使えるようになってしまう）。
-- そこで INSERT のたびに会員の行を FOR SHARE で読み直す。制限の UPDATE がまだ確定していなければ、その確定を待ってから
-- 最新の値で判定する。先にこちらが行を読んだ場合は、制限の UPDATE がこのログインの確定を待ち、上のトリガーが
-- 新しいセッションも失効させる。portal_app に lab_members の行ロックの権限は無いため、関数の所有者（postgres）の権限で動かす。
CREATE FUNCTION lab_reject_session_for_restricted() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    restricted BOOLEAN;
BEGIN
    -- 行は member_id だけで選んでロックする（login_restricted を WHERE に入れると、確定前の制限を待たずに素通りする）
    SELECT login_restricted INTO restricted FROM lab_members WHERE member_id = NEW.member_id FOR SHARE;
    IF restricted THEN
        RAISE EXCEPTION 'account_restricted' USING ERRCODE = 'P0001';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION lab_reject_session_for_restricted() FROM PUBLIC;

CREATE TRIGGER lab_sessions_reject_restricted
    BEFORE INSERT ON lab_sessions
    FOR EACH ROW EXECUTE FUNCTION lab_reject_session_for_restricted();
