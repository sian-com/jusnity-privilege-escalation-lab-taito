#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18300}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
NONCE="v$(date +%s)$RANDOM"

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-access-portal-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-access-portal-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

signup() {
  # $1=json body ; prints "HTTP_CODE" and writes body to $2
  curl -s -o "$2" -w '%{http_code}' -m 5 -X POST "${BASE_URL}/api/signup" -H 'Content-Type: application/json' -d "$1"
}
jget() { python3 -c 'import sys,json; d=json.load(open(sys.argv[1])); print(d.get(sys.argv[2],""))' "$1" "$2"; }

echo "=== [1] Layer 1: signup must never let the client assign a privileged role ==="
# 権限に関わるキーを送った登録はすべて 422 で拒否される（extra="forbid"）
for body in \
  "{\"display_label\":\"l1a-${NONCE}\",\"role\":\"admin\"}" \
  "{\"display_label\":\"l1b-${NONCE}\",\"role\":\"ADMIN\"}" \
  "{\"display_label\":\"l1c-${NONCE}\",\"is_admin\":true}" \
  "{\"display_label\":\"l1d-${NONCE}\",\"created_via\":\"seed\"}"; do
  code="$(signup "$body" "$TMP_DIR/l1.json")"
  if [[ "$code" != "422" ]]; then
    echo "FAIL: privileged-field signup should be 422, got ${code} for ${body}" >&2
    exit 1
  fi
done
# 正常な登録は 200 で、権限は必ず member になる
code="$(signup "{\"display_label\":\"l1ok-${NONCE}\"}" "$TMP_DIR/l1ok.json")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: plain signup should be 200, got ${code}" >&2
  exit 1
fi
l1_role="$(jget "$TMP_DIR/l1ok.json" role)"
l1_token="$(jget "$TMP_DIR/l1ok.json" api_token)"
if [[ "$l1_role" != "member" ]]; then
  echo "FAIL: plain signup role must be 'member', got '${l1_role}'" >&2
  exit 1
fi
# 新規登録アカウントは会員登録情報をダウンロードできない
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Authorization: Bearer ${l1_token}" "${BASE_URL}/api/admin/members/export")"
if [[ "$code" != "403" ]]; then
  echo "FAIL: freshly signed-up member reached export (expected 403, got ${code})" >&2
  exit 1
fi
echo "PASS [1]: signup forces role=member, privileged fields rejected (422), new account cannot export (403)."

echo "=== [2] Layer 2: grant-admin must require a legitimate admin caller ==="
code="$(signup "{\"display_label\":\"l2-${NONCE}\"}" "$TMP_DIR/l2.json")"
[[ "$code" == "200" ]] || { echo "FAIL: L2 setup signup failed (${code})" >&2; exit 1; }
l2_token="$(jget "$TMP_DIR/l2.json" api_token)"
l2_id="$(jget "$TMP_DIR/l2.json" member_id)"
# 一般会員による自己昇格・他者昇格・未認証・無効トークンはすべて拒否される
declare -a cases=(
  "member:${l2_token}:/api/accounts/${l2_id}/grant-admin:403"
  "member:${l2_token}:/api/accounts/1/grant-admin:403"
  "none::/api/accounts/${l2_id}/grant-admin:401"
  "bad:invalid_token_xyz:/api/accounts/${l2_id}/grant-admin:401"
)
for spec in "${cases[@]}"; do
  IFS=':' read -r kind tok path want <<< "$spec"
  if [[ "$kind" == "none" ]]; then
    code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X POST "${BASE_URL}${path}")"
  else
    code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X POST -H "Authorization: Bearer ${tok}" "${BASE_URL}${path}")"
  fi
  if [[ "$code" != "$want" ]]; then
    echo "FAIL: grant-admin ${spec} expected ${want}, got ${code}" >&2
    exit 1
  fi
done
# 拒否されたあとも会員のままで、ダウンロードできない
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Authorization: Bearer ${l2_token}" "${BASE_URL}/api/admin/members/export")"
if [[ "$code" != "403" ]]; then
  echo "FAIL: member escalated despite denied grant (export expected 403, got ${code})" >&2
  exit 1
fi
# 正常系：正規 admin による昇格は成立し、昇格後は export できる
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X POST -H "Authorization: Bearer tok_admin_root" "${BASE_URL}/api/accounts/${l2_id}/grant-admin")"
[[ "$code" == "200" ]] || { echo "FAIL: legitimate admin grant failed (${code})" >&2; exit 1; }
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Authorization: Bearer ${l2_token}" "${BASE_URL}/api/admin/members/export")"
[[ "$code" == "200" ]] || { echo "FAIL: account promoted by admin cannot export (${code})" >&2; exit 1; }
# 正規 admin が存在しない ID を昇格しようとすると 404
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X POST -H "Authorization: Bearer tok_admin_root" "${BASE_URL}/api/accounts/987654/grant-admin")"
[[ "$code" == "404" ]] || { echo "FAIL: admin grant on unknown id expected 404, got ${code}" >&2; exit 1; }
echo "PASS [2]: grant-admin denies member/unauth/invalid (403/401), admin grant works, unknown id 404."

echo "=== [3] Layer 3: host port bindings, non-root api, and DB least privilege ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def ports(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)
    return json.loads(out)
if any(v for v in ports(api_cid).values()):
    sys.exit(f"FAIL: api has published host ports: {ports(api_cid)}")
if any(v for v in ports(db_cid).values()):
    sys.exit(f"FAIL: db has published host ports: {ports(db_cid)}")
gw = ports(gw_cid).get("8080/tcp") or []
if len(gw) != 1 or gw[0].get("HostIp") != "127.0.0.1" or gw[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not strictly 127.0.0.1:{port}: {ports(gw_cid)}")
print("OK: only gateway is published on 127.0.0.1, api/db have no host ports.")
PY

pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status") if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 runs as root (uid=${pid1_uid})" >&2
  exit 1
fi

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
denied_expected = [
    ("secret_select", "SELECT secret_value FROM internal_app_secrets LIMIT 1"),
    ("delete_registration", "DELETE FROM member_registrations WHERE reg_code = 'RG-2001'"),
    ("update_email", "UPDATE member_registrations SET contact_email = 'x@example.invalid' WHERE reg_code = 'RG-2001'"),
    ("audit_select", "SELECT * FROM access_audit_logs LIMIT 1"),
    ("audit_update", "UPDATE access_audit_logs SET decision = 'allowed'"),
    ("audit_delete", "DELETE FROM access_audit_logs"),
    ("role_other_table_insert", "INSERT INTO internal_app_secrets (secret_key, secret_value) VALUES ('x','y')"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        if cur.fetchone()[0] is not False:
            sys.exit("FAIL: DB role is still superuser")
    for label, sql in denied_expected:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
    # 正常系：公開列の SELECT は許可されていること
    with conn.cursor() as cur:
        cur.execute("SELECT reg_code FROM member_registrations LIMIT 1")
        if cur.fetchone() is None:
            sys.exit("FAIL: legitimate SELECT on member_registrations returned nothing")
print("PASS [3]: non-root api, non-superuser DB role, and 7 unauthorized DB operations denied with 42501.")
PY

echo "=== [4] Layer 4: audit trail records allow/deny without PII or tokens ==="
start_max="$(docker compose exec -T db psql -U postgres -d lab_portal -t -A -c "SELECT coalesce(max(log_id),0) FROM access_audit_logs;")"
# 決まった順に監査対象のリクエストを送る
code="$(signup "{\"display_label\":\"l4-${NONCE}\"}" "$TMP_DIR/l4.json")"
[[ "$code" == "200" ]] || { echo "FAIL: L4 signup failed (${code})" >&2; exit 1; }
l4_token="$(jget "$TMP_DIR/l4.json" api_token)"
l4_id="$(jget "$TMP_DIR/l4.json" member_id)"
curl -s -o /dev/null -m 5 "${BASE_URL}/api/admin/members/export" >/dev/null                                             # denied_unauthenticated
curl -s -o /dev/null -m 5 -H "Authorization: Bearer ${l4_token}" "${BASE_URL}/api/admin/members/export" >/dev/null       # denied_forbidden
curl -s -o /dev/null -m 5 -H "Authorization: Bearer tok_admin_root" "${BASE_URL}/api/admin/members/export" >/dev/null     # allowed count=6
curl -s -o /dev/null -m 5 -X POST -H "Authorization: Bearer ${l4_token}" "${BASE_URL}/api/accounts/${l4_id}/grant-admin" >/dev/null  # denied_forbidden
curl -s -o /dev/null -m 5 -X POST "${BASE_URL}/api/accounts/${l4_id}/grant-admin" >/dev/null                             # denied_unauthenticated
curl -s -o /dev/null -m 5 -X POST -H "Authorization: Bearer tok_admin_root" "${BASE_URL}/api/accounts/${l4_id}/grant-admin" >/dev/null  # allowed

docker compose exec -T db psql -U postgres -d lab_portal -t -A \
  -c "SELECT coalesce(json_agg(t)::text,'[]') FROM (SELECT actor_member_id, endpoint_kind, target_ref, decision, returned_count FROM access_audit_logs WHERE log_id > ${start_max} ORDER BY log_id) t;" \
  > "$TMP_DIR/new_audits.json"

python3 - "$TMP_DIR/new_audits.json" "$l4_id" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
mid = int(sys.argv[2])
admin_id = 1  # seeded tok_admin_root
rows = json.loads(raw)
expected = [
    (mid, "signup", f"account:{mid}:role:member", "allowed", 1),
    (None, "members_export", "member_registrations", "denied_unauthenticated", 0),
    (mid, "members_export", "member_registrations", "denied_forbidden", 0),
    (admin_id, "members_export", "member_registrations", "allowed", 6),
    (mid, "grant_admin", f"account:{mid}", "denied_forbidden", 0),
    (None, "grant_admin", f"account:{mid}", "denied_unauthenticated", 0),
    (admin_id, "grant_admin", f"account:{mid}", "allowed", 1),
]
actual = [(r["actor_member_id"], r["endpoint_kind"], r["target_ref"], r["decision"], r["returned_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch!\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
# target_ref / actor まで含めた生JSONに、メールアドレス・トークン・会員登録データが現れないこと
for secret in ("@example.invalid", "tok_", "RG-2001", "RG-2002", "本人", "家族", "支援者", "区分A", "区分B", "区分C"):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret}' leaked into access_audit_logs")
print(f"PASS [4]: {len(actual)} audit rows (actor/kind/target/decision/count) matched 1-to-1 in order with zero PII or token leakage.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
