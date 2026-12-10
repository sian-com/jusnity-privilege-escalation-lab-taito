-- 教材用の架空データベース初期化スクリプト（solution：最小権限・トークンハッシュ保管・追記専用監査ログ）
-- 実在の人物・企業・サービス・認証情報は一切含まない。

CREATE ROLE lab_app WITH
    LOGIN
    PASSWORD 'lab_app_demo_pass'
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS;

REVOKE ALL ON DATABASE lab_portal FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

GRANT CONNECT ON DATABASE lab_portal TO lab_app;
GRANT USAGE ON SCHEMA public TO lab_app;

CREATE TABLE portal_accounts (
    member_id SERIAL PRIMARY KEY,
    api_token_sha256 TEXT NOT NULL UNIQUE CHECK (char_length(api_token_sha256) = 64),
    role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('member', 'admin')),
    display_label TEXT NOT NULL,
    contact_label TEXT NOT NULL DEFAULT '',
    created_via TEXT NOT NULL DEFAULT 'seed'
);

INSERT INTO portal_accounts (member_id, api_token_sha256, role, display_label, created_via) VALUES
    (1, encode(sha256('tok_admin_root'::bytea), 'hex'), 'admin', '運営担当アカウント', 'seed'),
    (2, encode(sha256('tok_member_one'::bytea), 'hex'), 'member', '一般会員アカウント1', 'seed'),
    (3, encode(sha256('tok_member_two'::bytea), 'hex'), 'member', '一般会員アカウント2', 'seed');
SELECT setval('portal_accounts_member_id_seq', 1000, true);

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

CREATE TABLE access_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_member_id INTEGER,
    endpoint_kind TEXT NOT NULL CHECK (endpoint_kind IN ('signup', 'grant_admin', 'members_export')),
    target_ref TEXT NOT NULL CHECK (char_length(target_ref) BETWEEN 1 AND 160),
    decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied_unauthenticated', 'denied_forbidden')),
    returned_count INTEGER NOT NULL DEFAULT 0 CHECK (returned_count >= 0)
);

CREATE TABLE internal_app_secrets (
    secret_key TEXT PRIMARY KEY,
    secret_value TEXT NOT NULL
);

INSERT INTO internal_app_secrets (secret_key, secret_value) VALUES
    ('internal_signing_pepper', 'DUMMY_LAB_INTERNAL_SECRET_DO_NOT_EXPOSE');

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

-- アプリ接続ロールへは必要な列・操作だけを付与する（最小権限）
GRANT SELECT (member_id, api_token_sha256, role, display_label, contact_label, created_via) ON portal_accounts TO lab_app;
GRANT INSERT (api_token_sha256, role, display_label, contact_label, created_via) ON portal_accounts TO lab_app;
GRANT UPDATE (role) ON portal_accounts TO lab_app;
GRANT USAGE, SELECT ON SEQUENCE portal_accounts_member_id_seq TO lab_app;

GRANT SELECT (reg_code, contact_email, relation_category, program_category, member_status, is_deleted) ON member_registrations TO lab_app;

-- 監査ログは追記（INSERT）のみ許可し、アプリロールからの参照・改ざん・削除は拒否する
GRANT INSERT (actor_member_id, endpoint_kind, target_ref, decision, returned_count) ON access_audit_logs TO lab_app;
GRANT USAGE, SELECT ON SEQUENCE access_audit_logs_log_id_seq TO lab_app;

-- internal_app_secrets へは一切の権限を付与しない（SELECT は SQLSTATE 42501 で拒否される）
