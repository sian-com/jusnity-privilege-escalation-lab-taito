import json
import os
import secrets
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request

DATABASE_URL = os.environ["DATABASE_URL"]
app = FastAPI(title="Member Access Demo Portal", docs_url=None, redoc_url=None, openapi_url=None)

# 登録リクエストから受け入れてしまう列（教材用の一括代入の実装）。
# 不具合1：本来クライアントに決めさせてはならない role まで固定列リストに含めているため、
# 登録リクエストの JSON に role を入れるだけで管理者アカウントが作られてしまう。
SIGNUP_BIND_COLUMNS = ["display_label", "contact_label", "role"]


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def authenticate_member(authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT member_id, role, display_label FROM portal_accounts WHERE api_token = %s",
            (token,),
        )
        member = cur.fetchone()
    if not member:
        raise HTTPException(status_code=401, detail="invalid_token")
    return member


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM member_registrations")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-access-portal-lab", "variant": "vulnerable-main", "registrations_seeded": cnt}


@app.post("/api/signup")
async def signup(request: Request):
    # 不具合1（登録での権限昇格）：
    # 送られてきた JSON を固定列リスト（role を含む）でそのままアカウント表に流し込んでいる。
    # これにより、登録リクエストに role=admin を入れるだけで管理者アカウントが作られる。
    body = await request.json()
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="invalid_body")

    values = {}
    for col in SIGNUP_BIND_COLUMNS:
        if col in body and body[col] is not None:
            values[col] = str(body[col])
    if "display_label" not in values or not values["display_label"]:
        raise HTTPException(status_code=400, detail="display_label_required")
    values.setdefault("contact_label", "")
    values.setdefault("role", "member")

    token = "tok_" + secrets.token_hex(12)
    cols = ["api_token", "created_via"] + list(values.keys())
    placeholders = ", ".join(["%s"] * len(cols))
    params = [token, "signup"] + [values[c] for c in values]
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            f"INSERT INTO portal_accounts ({', '.join(cols)}) VALUES ({placeholders}) RETURNING member_id, role",
            params,
        )
        row = cur.fetchone()
        conn.commit()
    return {"member_id": row["member_id"], "api_token": token, "role": row["role"]}


@app.post("/api/accounts/{target_id}/grant-admin")
def grant_admin(target_id: int, authorization: Optional[str] = Header(default=None)):
    # 不具合2（権限管理操作の認可欠落）：
    # ログイン済みであること（認証）しか確認しておらず、呼び出した会員が運営担当（admin）か
    # どうかを確認せずに、任意のアカウントへ管理者権限を付与している。
    _member = authenticate_member(authorization)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT member_id, role FROM portal_accounts WHERE member_id = %s", (target_id,))
        target = cur.fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="account_not_found")
        cur.execute("UPDATE portal_accounts SET role = 'admin' WHERE member_id = %s", (target_id,))
        conn.commit()
    return {"member_id": target_id, "role": "admin", "granted": True}


@app.get("/api/admin/members/export")
def export_members(authorization: Optional[str] = Header(default=None)):
    # 会員登録情報の一括取得（運営担当だけが使える想定の機能）。
    # この機能自体は role=admin を確認しているが、不具合1・不具合2で不正に admin になれるため、
    # 本来その権限を持たない利用者が会員登録情報を取得できてしまう。
    member = authenticate_member(authorization)
    if member["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin_role_required")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT reg_code, contact_email, relation_category, program_category, member_status, is_deleted
            FROM member_registrations
            ORDER BY reg_code
            """
        )
        rows = cur.fetchall()
    return {"count": len(rows), "items": rows}
