-- 教材用の架空データベース初期化スクリプト（実在の人物・企業・サービス・認証情報は一切含まない）

-- 過大権限（SUPERUSER）のアプリ接続ロール
CREATE ROLE lab_app WITH SUPERUSER LOGIN PASSWORD 'lab_app_demo_pass';

CREATE TABLE portal_accounts (
    member_id SERIAL PRIMARY KEY,
    api_token TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'member',
    display_label TEXT NOT NULL,
    contact_label TEXT NOT NULL DEFAULT '',
    created_via TEXT NOT NULL DEFAULT 'seed'
);

INSERT INTO portal_accounts (member_id, api_token, role, display_label, created_via) VALUES
    (1, 'tok_admin_root', 'admin', '運営担当アカウント', 'seed'),
    (2, 'tok_member_one', 'member', '一般会員アカウント1', 'seed'),
    (3, 'tok_member_two', 'member', '一般会員アカウント2', 'seed');
SELECT setval('portal_accounts_member_id_seq', 1000, true);

-- 会員が登録した情報（架空・無害な値のみ。氏名・住所・電話番号は保持しない）
CREATE TABLE member_registrations (
    reg_code TEXT PRIMARY KEY,
    contact_email TEXT NOT NULL,
    relation_category TEXT NOT NULL,
    program_category TEXT NOT NULL,
    member_status TEXT NOT NULL DEFAULT 'active',
    is_deleted BOOLEAN NOT NULL DEFAULT FALSE
);

INSERT INTO member_registrations (reg_code, contact_email, relation_category, program_category, member_status, is_deleted) VALUES
    ('RG-2001', 'member01@example.invalid', '本人', '区分A', 'active', FALSE),
    ('RG-2002', 'member02@example.invalid', '家族', '区分B', 'active', FALSE),
    ('RG-2003', 'member03@example.invalid', '支援者', '区分A', 'active', FALSE),
    ('RG-2004', 'member04@example.invalid', '本人', '区分C', 'active', FALSE),
    ('RG-2005', 'member05@example.invalid', '家族', '区分B', 'withdrawn', FALSE),
    ('RG-2006', 'member06@example.invalid', '支援者', '区分C', 'active', TRUE);

-- 教材独自の監査テーブル（main では一切記録されない）
CREATE TABLE access_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_member_id INTEGER,
    endpoint_kind TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    decision TEXT NOT NULL,
    returned_count INTEGER NOT NULL DEFAULT 0
);

-- 内部用の秘密値を置く表（アプリ接続ロールからは参照できてはならない）
CREATE TABLE internal_app_secrets (
    secret_key TEXT PRIMARY KEY,
    secret_value TEXT NOT NULL
);

INSERT INTO internal_app_secrets (secret_key, secret_value) VALUES
    ('internal_signing_pepper', 'DUMMY_LAB_INTERNAL_SECRET_DO_NOT_EXPOSE');
