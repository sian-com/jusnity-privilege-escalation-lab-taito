import hashlib
import logging
import os
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

DATABASE_URL = os.environ["DATABASE_URL"]
logger = logging.getLogger("lab_app")
app = FastAPI(title="Member Access Demo Portal", docs_url=None, redoc_url=None, openapi_url=None)


class SignupIn(BaseModel):
    # 不具合1の対策：登録リクエストで受け付けるのは表示用ラベルと連絡用ラベルだけ。
    # role 等の権限に関わる項目はモデルに存在せず、送られても extra="forbid" で拒否する。
    model_config = ConfigDict(extra="forbid")
    display_label: str
    contact_label: str = ""


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("Database operation error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def record_audit(
    conn: psycopg.Connection,
    actor_member_id: Optional[int],
    endpoint_kind: str,
    target_ref: str,
    decision: str,
    returned_count: int,
) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO access_audit_logs (actor_member_id, endpoint_kind, target_ref, decision, returned_count)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (actor_member_id, endpoint_kind, target_ref[:160], decision, returned_count),
        )
    conn.commit()


def authenticate_member(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with conn.cursor() as cur:
        cur.execute(
            "SELECT member_id, role, display_label FROM portal_accounts WHERE api_token_sha256 = %s",
            (token_hash,),
        )
        return cur.fetchone()


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM member_registrations")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-access-portal-lab", "variant": "hardened-solution", "registrations_seeded": cnt}


@app.post("/api/signup")
def signup(payload: SignupIn):
    # 不具合1（登録での権限昇格）の修正：
    # クライアントが指定できるのは表示用・連絡用ラベルのみ。権限（role）はサーバーが常に 'member' に固定し、
    # クライアントからは一切受け取らない（SignupIn が extra="forbid" で余分なキーを 422 で拒否する）。
    token = "tok_" + os.urandom(12).hex()
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO portal_accounts (api_token_sha256, role, display_label, contact_label, created_via)
                VALUES (%s, 'member', %s, %s, 'signup')
                RETURNING member_id, role
                """,
                (token_hash, payload.display_label, payload.contact_label),
            )
            row = cur.fetchone()
        conn.commit()
        record_audit(conn, row["member_id"], "signup", f"account:{row['member_id']}:role:member", "allowed", 1)
    return {"member_id": row["member_id"], "api_token": token, "role": row["role"]}


@app.post("/api/accounts/{target_id}/grant-admin")
def grant_admin(target_id: int, response: Response, authorization: Optional[str] = Header(default=None)):
    # 不具合2（権限管理操作の認可欠落）の修正：
    # 呼び出した会員が正規の運営担当（role='admin'）であることを確認し、そうでなければ 403 で拒否する。
    response.headers["Cache-Control"] = "no-store"
    with get_conn() as conn:
        member = authenticate_member(conn, authorization)
        if not member:
            record_audit(conn, None, "grant_admin", f"account:{target_id}", "denied_unauthenticated", 0)
            raise HTTPException(status_code=401, detail="authentication_required", headers={"Cache-Control": "no-store"})
        if member["role"] != "admin":
            record_audit(conn, member["member_id"], "grant_admin", f"account:{target_id}", "denied_forbidden", 0)
            raise HTTPException(status_code=403, detail="admin_role_required", headers={"Cache-Control": "no-store"})
        with conn.cursor() as cur:
            cur.execute("SELECT member_id FROM portal_accounts WHERE member_id = %s", (target_id,))
            if not cur.fetchone():
                record_audit(conn, member["member_id"], "grant_admin", f"account:{target_id}", "denied_forbidden", 0)
                raise HTTPException(status_code=404, detail="account_not_found", headers={"Cache-Control": "no-store"})
            cur.execute("UPDATE portal_accounts SET role = 'admin' WHERE member_id = %s", (target_id,))
        conn.commit()
        record_audit(conn, member["member_id"], "grant_admin", f"account:{target_id}", "allowed", 1)
    return {"member_id": target_id, "role": "admin", "granted": True}


@app.get("/api/admin/members/export")
def export_members(response: Response, authorization: Optional[str] = Header(default=None)):
    # 会員登録情報の一括取得（正規の運営担当だけが使える機能）。
    response.headers["Cache-Control"] = "no-store"
    with get_conn() as conn:
        member = authenticate_member(conn, authorization)
        if not member:
            record_audit(conn, None, "members_export", "member_registrations", "denied_unauthenticated", 0)
            raise HTTPException(status_code=401, detail="authentication_required", headers={"Cache-Control": "no-store"})
        if member["role"] != "admin":
            record_audit(conn, member["member_id"], "members_export", "member_registrations", "denied_forbidden", 0)
            raise HTTPException(status_code=403, detail="admin_role_required", headers={"Cache-Control": "no-store"})
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT reg_code, contact_email, relation_category, program_category, member_status, is_deleted
                FROM member_registrations
                ORDER BY reg_code
                """
            )
            rows = cur.fetchall()
        record_audit(conn, member["member_id"], "members_export", "member_registrations", "allowed", len(rows))
    return {"count": len(rows), "items": rows}
