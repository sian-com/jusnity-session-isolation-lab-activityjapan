#!/usr/bin/env bash
# solution ブランチ（4層の修正済み構成）を層ごとに別々に確かめる。
# どれか1層の修正を丸ごと戻すと、その層の検査が終了コード 1 で落ちる。層の中の個々の対策（公開ページで Cookie 付きの要求を
# 保存しない、制限中のセッションを毎回の確認でも拒否する、など）も別々に確かめる。正常系が壊れていないことも確かめる。
# 一部の判定（拒否の状態コードと本文、公開ページの MISS -> HIT）は solution の実装に合わせてある。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-20460}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-session-portal-lab"
export LAB_PORT="$PORT"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for ${SERVICE_ID} on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="'"$SERVICE_ID"'" and d.get("members_seeded")==3 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} did not become ready on ${BASE_URL} (another service may be using port ${PORT})" >&2
  exit 1
fi
echo "ready: $resp"

# 前回の実行で変わった架空データを初期値へ戻す（このラボの DB だけ。失敗したら止まる）
docker compose exec -T db psql -v ON_ERROR_STOP=1 -q -U postgres -d lab_portal -c "
UPDATE lab_members m SET full_name = v.full_name, phone = v.phone, address = v.address, login_restricted = FALSE
FROM (VALUES ('M-1001', '山田 太郎', '090-0000-0011', '東京都サンプル区一丁目1-1'),
             ('M-1002', '佐藤 花子', '090-0000-0022', '東京都サンプル区二丁目2-2'),
             ('M-1003', '鈴木 一郎', '090-0000-0033', '東京都サンプル区三丁目3-3')) AS v(code, full_name, phone, address)
WHERE m.member_code = v.code;
UPDATE lab_reservations r SET status = v.status
FROM (VALUES ('R-3001', 'requested'), ('R-3002', 'confirmed'), ('R-3003', 'confirmed'), ('R-3004', 'requested')) AS v(code, status)
WHERE r.reservation_code = v.code;" >/dev/null

cat > "$TMP_DIR/labcheck.py" <<'PY'
import http.client, json, os, subprocess, sys, urllib.parse
from http.cookies import SimpleCookie

PORT = int(os.environ["LAB_PORT"])
ACCOUNTS = {
    "A": ("taro.yamada@example.invalid", "lab-pass-1001", "山田 太郎", 1),
    "B": ("hanako.sato@example.invalid", "lab-pass-1002", "佐藤 花子", 2),
    "C": ("ichiro.suzuki@example.invalid", "lab-pass-1003", "鈴木 一郎", 3),
}
ALL_NAMES = [v[2] for v in ACCOUNTS.values()]
CACHED_STATES = {"HIT", "STALE", "UPDATING", "REVALIDATED"}

def fresh(path):
    # 層1のキャッシュに左右されないよう、層2〜4では個人ページを毎回新しい URL で開く
    import secrets
    return f"{path}?probe={secrets.token_hex(5)}"

def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

def request(method, path, cookies=None, form=None):
    headers = {}
    body = None
    if form is not None:
        body = urllib.parse.urlencode(form)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        data = r.read().decode("utf-8", "replace")
        return r.status, r.getheaders(), data
    except OSError as e:
        fail(f"{method} {path}: connection error {e}")
    finally:
        conn.close()

def header(headers, name):
    return [v for k, v in headers if k.lower() == name.lower()]

def set_cookies(headers):
    jar = {}
    for v in header(headers, "Set-Cookie"):
        c = SimpleCookie()
        c.load(v)
        for k, m in c.items():
            jar[k] = m.value
    return jar

def json_body(body, label):
    try:
        return json.loads(body)
    except ValueError:
        fail(f"{label}: response is not JSON: {body[:120]!r}")

def login(who):
    login_id, pw, _, _ = ACCOUNTS[who]
    st, hdrs, body = request("POST", "/login", form={"login_id": login_id, "password": pw})
    jar = set_cookies(hdrs)
    if st != 303 or not jar.get("lab_sid"):
        fail(f"login {who} expected 303 with lab_sid, got {st} cookies={list(jar)} body={body[:120]}")
    return {"lab_sid": jar["lab_sid"]}

def psql(sql):
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-v", "ON_ERROR_STOP=1", "-U", "postgres",
         "-d", "lab_portal", "-t", "-A", "-c", sql],
        capture_output=True, text=True, timeout=60,
    )
    if p.returncode != 0:
        fail(f"psql failed rc={p.returncode}: {p.stderr.strip()[:300]}")
    return p.stdout.strip()
PY
export PYTHONPATH="$TMP_DIR"
export LAB_PROBE="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"

echo "=== [1] Layer 1 (gateway cache): personal pages are never served to another member or an anonymous client ==="
python3 - <<'PY'
import os
from labcheck import ACCOUNTS, ALL_NAMES, CACHED_STATES, fail, header, json_body, login, request, set_cookies

probe = os.environ["LAB_PROBE"]
ca, cb = login("A"), login("B")
a_name, b_name = ACCOUNTS["A"][2], ACCOUNTS["B"][2]
paths = [f"/mypage?probe={probe}", f"/api/me?probe={probe}", "/mypage", "/api/me"]
for path in paths:
    for _ in range(2):  # 2回ずつ開き、2回目もキャッシュから返らないことを確かめる
        st, h, body = request("GET", path, ca)
        if st != 200 or a_name not in body or b_name in body:
            fail(f"A {path}: expected A's own page, got {st} names={[n for n in ALL_NAMES if n in body]}")
        if set(header(h, "X-Lab-Cache")) & CACHED_STATES:
            fail(f"A {path}: personal response served from cache {header(h, 'X-Lab-Cache')}")
    st, h, body = request("GET", path, cb)
    if st != 200 or b_name not in body or a_name in body:
        fail(f"B {path}: expected B's own page only, got {st} names={[n for n in ALL_NAMES if n in body]}")
    if set(header(h, "X-Lab-Cache")) & CACHED_STATES:
        fail(f"B {path}: personal response served from cache {header(h, 'X-Lab-Cache')}")
    got = set_cookies(h).get("lab_sid")
    if got is not None and got != cb["lab_sid"]:
        fail(f"B {path}: received a session cookie that is not B's own")
    st, h, body = request("GET", path)
    if st != 401 or any(n in body for n in ALL_NAMES):
        fail(f"anonymous {path}: expected 401 without member data, got {st}")
    if "lab_sid" in set_cookies(h):
        fail(f"anonymous {path}: received a session cookie")

# 正常系：公開ページは表示でき、2回目は共有キャッシュから返る（表示速度の目的は残る）
pub = f"/?probe={probe}"
st1, h1, body1 = request("GET", pub)
st2, h2, body2 = request("GET", pub)
if st1 != 200 or st2 != 200 or "サンプル川 ラフティング半日体験" not in body2 or any(n in body2 for n in ALL_NAMES):
    fail(f"public page: expected 200 with plans and no member data, got {st1}/{st2}")
if header(h1, "X-Lab-Cache") != ["MISS"] or header(h2, "X-Lab-Cache") != ["HIT"]:
    fail(f"public page: expected MISS then HIT, got {header(h1, 'X-Lab-Cache')} / {header(h2, 'X-Lab-Cache')}")
st, h, body = request("GET", f"/api/plans?probe={probe}")
if st != 200 or len(json_body(body, "/api/plans").get("plans", [])) != 3:
    fail(f"/api/plans: expected 3 plans, got {st}")

# 公開ページでも、Cookie 付きの要求は保存も再利用もしない
for pub_path in (f"/?cookie_probe={probe}", f"/api/plans?cookie_probe={probe}"):
    st, h, body = request("GET", pub_path, ca)
    if st != 200 or set(header(h, "X-Lab-Cache")) & CACHED_STATES:
        fail(f"public {pub_path} with a session cookie: expected 200 not from cache, got {st} {header(h, 'X-Lab-Cache')}")
    st, h, _ = request("GET", pub_path)
    if st != 200 or header(h, "X-Lab-Cache") != ["MISS"]:
        fail(f"public {pub_path}: a request with a session cookie was stored in the shared cache (anonymous got {header(h, 'X-Lab-Cache')})")
    st, h, _ = request("GET", pub_path)
    if header(h, "X-Lab-Cache") != ["HIT"]:
        fail(f"public {pub_path}: expected anonymous HIT on the second request, got {header(h, 'X-Lab-Cache')}")
    st, h, _ = request("GET", pub_path, ca)
    if st != 200 or set(header(h, "X-Lab-Cache")) & CACHED_STATES:
        fail(f"public {pub_path} with a session cookie: served a cached response {header(h, 'X-Lab-Cache')}")
print("PASS [1]: /mypage and /api/me (probe and bare URLs) are never cached or crossed between A, B and anonymous; public page still cached (MISS -> HIT),")
print("          and requests with a session cookie are neither stored nor served from the cache.")
PY

echo "=== [2] Layer 2 (response headers): Cache-Control: no-store on every personal / session response ==="
python3 - <<'PY'
from labcheck import ACCOUNTS, fail, fresh, header, request, set_cookies

def cc(h):
    return ",".join(header(h, "Cache-Control")).lower()

login_id, pw, _, _ = ACCOUNTS["A"]
st, h, _ = request("POST", "/login", form={"login_id": login_id, "password": pw})
if st != 303 or "no-store" not in cc(h):
    fail(f"POST /login: expected 303 with no-store, got {st} cache-control={cc(h)!r}")
ca = {"lab_sid": set_cookies(h)["lab_sid"]}
for path in ("/mypage", "/api/me"):
    st, h, _ = request("GET", fresh(path), ca)
    if st != 200 or "no-store" not in cc(h):
        fail(f"{path}: expected 200 with no-store, got {st} cache-control={cc(h)!r}")
    st, h, _ = request("GET", fresh(path))
    if st != 401 or "no-store" not in cc(h):
        fail(f"anonymous {path}: expected 401 with no-store, got {st} cache-control={cc(h)!r}")
st, h, _ = request("POST", "/api/reservations/999999/cancel", ca)
if st != 404 or "no-store" not in cc(h):
    fail(f"POST cancel (unknown reservation): expected 404 with no-store, got {st} cache-control={cc(h)!r}")
# 正常系：公開ページは no-store にしない
st, h, _ = request("GET", "/")
if st != 200 or "no-store" in cc(h) or "public" not in cc(h):
    fail(f"public page: expected cacheable Cache-Control, got {st} {cc(h)!r}")
print("PASS [2]: login, /mypage, /api/me, 401 and API responses carry no-store; the public page stays cacheable.")
PY

echo "=== [3] Layer 3 (authorization): profile and reservation operations are bound to the session member ==="
python3 - <<'PY'
import os
from labcheck import fail, json_body, login, psql, request

probe = os.environ["LAB_PROBE"]
ca, cb = login("A"), login("B")
a_row = "SELECT full_name || '|' || phone || '|' || address FROM lab_members WHERE member_id = 1"
before_a = psql(a_row)
status = lambda rid: psql(f"SELECT status FROM lab_reservations WHERE reservation_id = {rid}")
snapshot = lambda: psql("SELECT string_agg(reservation_id || ':' || status || ':' || event_date || ':' || price_yen || ':' || party_size, ',' ORDER BY reservation_id) FROM lab_reservations")
before_res = snapshot()
msg_count = lambda body: psql(f"SELECT count(*) FROM lab_messages WHERE body = '{body}'")

# B が hidden 値 member_id=1 を付けて送っても、A の登録情報は変わらない。
# 要件はどちらの直し方も認める：member_id を無視して B 自身だけを更新する（solution は 303）か、403/404 で拒否して何も変えない
b_before = psql("SELECT address FROM lab_members WHERE member_id = 2")
b_addr = f"東京都サンプル区検証{probe}"
st, _, body = request("POST", "/mypage/profile", cb,
                      {"member_id": "1", "full_name": "佐藤 花子", "phone": "090-0000-0022", "address": b_addr})
if psql(a_row) != before_a:
    fail("B profile update with member_id=1 changed A's registered info")
b_now = psql("SELECT address FROM lab_members WHERE member_id = 2")
if st == 303:
    if b_now != b_addr:
        fail("B profile update with member_id=1 returned 303 but did not update B's own row")
elif st in (403, 404):
    if b_now != b_before:
        fail(f"B profile update with member_id=1 was rejected ({st}) but still changed B's row")
else:
    fail(f"B profile update with member_id=1: expected 303 (own row updated) or 403/404 (rejected), got {st} {body[:120]}")
# 正常系：古いフォーム（本人の member_id が hidden 値で付いたもの）から送っても、本人の更新は通る
b_addr2 = f"東京都サンプル区本人{probe}"
st, _, body = request("POST", "/mypage/profile", cb,
                      {"member_id": "2", "full_name": "佐藤 花子", "phone": "090-0000-0022", "address": b_addr2})
if st != 303 or psql("SELECT address FROM lab_members WHERE member_id = 2") != b_addr2:
    fail(f"B profile update with own member_id=2: expected 303 and B's row updated, got {st} {body[:120]}")
if psql(a_row) != before_a:
    fail("B profile update with own member_id changed A's registered info")

# B から A の予約への操作は、存在しない予約と同じ 404 で拒否され、DB は変わらない
attacker_msg = f"なりすまし送信{probe}"
for path, form in (("/api/reservations/3001/cancel", None),
                   ("/api/reservations/3002/cancel", None),
                   ("/api/reservations/3002/messages", {"body": attacker_msg}),
                   ("/api/reservations/999999/cancel", None)):
    st, _, body = request("POST", path, cb, form)
    if st != 404 or json_body(body, path) != {"detail": "reservation_not_found"}:
        fail(f"B {path}: expected 404 reservation_not_found, got {st} {body[:120]}")
for path in ("/api/reservations/3001/cancel", "/api/reservations/3002/messages"):
    st, _, body = request("POST", path, None, {"body": attacker_msg})
    if st != 401 or json_body(body, path) != {"detail": "authentication_required"}:
        fail(f"anonymous {path}: expected 401 authentication_required, got {st} {body[:120]}")
if snapshot() != before_res:
    fail(f"reservations changed by rejected requests: {before_res} -> {snapshot()}")
if msg_count(attacker_msg) != "0":
    fail("rejected message request still inserted a message")

# 正常系：本人の取消・取消依頼・メッセージ送信は通る
st, _, body = request("POST", "/api/reservations/3001/cancel", ca)
if st != 200 or json_body(body, "A cancel").get("status") != "cancelled" or status(3001) != "cancelled":
    fail(f"A cancel own requested reservation: expected 200 cancelled, got {st} {body[:120]}")
st, _, body = request("POST", "/api/reservations/3002/cancel", ca)
if st != 200 or status(3002) != "cancel_requested":
    fail(f"A cancel request on own confirmed reservation: expected 200 cancel_requested, got {st} {body[:120]}")
st, _, body = request("POST", "/api/reservations/3003/cancel", cb)
if st != 200 or status(3003) != "cancel_requested":
    fail(f"B cancel request on own confirmed reservation: expected 200 cancel_requested, got {st} {body[:120]}")
own_msg = f"本人送信{probe}"
st, _, body = request("POST", "/api/reservations/3002/messages", ca, {"body": own_msg})
if st != 201 or psql(f"SELECT count(*) FROM lab_messages WHERE body = '{own_msg}' AND sender_member_id = 1") != "1":
    fail(f"A message on own reservation: expected 201 and 1 row, got {st} {body[:120]}")
# 予約内容（料金・日付・人数）は操作の前後で変わらない
after = snapshot()
if [x.split(":", 2)[2] for x in after.split(",")] != [x.split(":", 2)[2] for x in before_res.split(",")]:
    fail("reservation date / price / party size changed")
print("PASS [3]: B's forged member_id did not change A's row, and B's operations on A's reservations were rejected (404, DB unchanged); A's and B's own operations still work.")
PY

echo "=== [4] Layer 4 (incident response): a login-restricted account loses its sessions and cannot log in ==="
python3 - <<'PY'
import hashlib, secrets, subprocess, time
from labcheck import ACCOUNTS, fail, fresh, json_body, login, psql, request, set_cookies

c_login, c_pw, c_name, _ = ACCOUNTS["C"]
a_name = ACCOUNTS["A"][2]
cc_old, ca = login("C"), login("A")
st, _, body = request("GET", fresh("/api/me"), cc_old)
if st != 200 or c_name not in body:
    fail(f"C before restriction: expected 200 with own data, got {st}")

psql("UPDATE lab_members SET login_restricted = TRUE WHERE member_code = 'M-1003'")
try:
    for method, path, form in (("GET", fresh("/api/me"), None), ("GET", fresh("/mypage"), None),
                               ("POST", "/api/reservations/3004/messages", {"body": "制限中の送信"}),
                               ("POST", "/api/reservations/3004/cancel", None)):
        st, _, body = request(method, path, cc_old, form)
        if st != 401 or c_name in body:
            fail(f"restricted C {method} {path}: expected 401 without data, got {st}")
    if psql("SELECT status FROM lab_reservations WHERE reservation_id = 3004") != "requested":
        fail("restricted C's session still changed reservation 3004")
    if psql("SELECT count(*) FROM lab_sessions WHERE member_id = 3 AND revoked_at IS NULL") != "0":
        fail("restriction did not revoke C's existing sessions")
    st, h, body = request("POST", "/login", form={"login_id": c_login, "password": c_pw})
    if st != 403 or json_body(body, "restricted login") != {"detail": "account_restricted"} or "lab_sid" in set_cookies(h):
        fail(f"restricted C login: expected 403 account_restricted without cookie, got {st} {body[:120]}")
    st, _, body = request("POST", "/login", form={"login_id": c_login, "password": "wrong-password"})
    if st != 401 or json_body(body, "wrong password") != {"detail": "invalid_credentials"}:
        fail(f"restricted C with wrong password: expected 401 invalid_credentials, got {st} {body[:120]}")
    # 制限中の会員のセッションは、DB に直接 INSERT しても作れない（トリガーが拒否する）
    probe_sha = hashlib.sha256(secrets.token_urlsafe(32).encode()).hexdigest()
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "lab_portal",
         "-c", f"INSERT INTO lab_sessions (member_id, token_sha256) VALUES (3, '{probe_sha}')"],
        capture_output=True, text=True, timeout=60,
    )
    if p.returncode == 0 or "account_restricted" not in p.stderr:
        fail(f"INSERT of a session for restricted C was not rejected by the DB: rc={p.returncode} {p.stderr.strip()[:200]}")
    # トリガーを止めて入れた（すり抜けた）セッションも、トリガーの失効に頼らず毎回のセッション確認で拒否される
    race_token = secrets.token_urlsafe(32)
    race_sha = hashlib.sha256(race_token.encode()).hexdigest()
    psql(f"SET session_replication_role = replica; INSERT INTO lab_sessions (member_id, token_sha256) VALUES (3, '{race_sha}')")
    try:
        st, _, body = request("GET", fresh("/api/me"), {"lab_sid": race_token})
        if st != 401 or c_name in body:
            fail(f"session created while C is restricted: expected 401 without data, got {st}")
    finally:
        psql(f"UPDATE lab_sessions SET revoked_at = now() WHERE token_sha256 = '{race_sha}'")
    # 正常系：ほかの会員は影響を受けない
    st, _, body = request("GET", fresh("/api/me"), ca)
    if st != 200 or a_name not in body:
        fail(f"A during C's restriction: expected 200, got {st}")
finally:
    psql("UPDATE lab_members SET login_restricted = FALSE WHERE member_code = 'M-1003'")

# 解除後：古いセッションは失効したまま
st, _, body = request("GET", fresh("/api/me"), cc_old)
if st != 401 or c_name in body:
    fail(f"C's old session after lifting restriction: expected 401 (revoked), got {st}")

# ログインの処理と制限の操作が重なる場合：運用担当の UPDATE がまだ確定していない間に C がログインしても
# （アプリの確認では login_restricted はまだ FALSE に見える）、確定を待ってセッションの作成が拒否される
admin = subprocess.Popen(
    ["docker", "compose", "exec", "-T", "db", "psql", "-v", "ON_ERROR_STOP=1", "-q", "-U", "postgres", "-d", "lab_portal",
     "-c", "BEGIN; UPDATE lab_members SET login_restricted = TRUE WHERE member_code = 'M-1003'; SELECT pg_sleep(4); COMMIT;"],
    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
)
try:
    for _ in range(60):
        if psql("SELECT count(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND state = 'active' "
                "AND query LIKE '%pg_sleep(4)%'") == "1":
            break
        time.sleep(0.1)
    else:
        fail("could not hold an uncommitted restriction for the race check")
    st, h, body = request("POST", "/login", form={"login_id": c_login, "password": c_pw})
    if st != 403 or json_body(body, "login racing the restriction") != {"detail": "account_restricted"} or "lab_sid" in set_cookies(h):
        fail(f"C login while the restriction was being committed: expected 403 account_restricted, got {st} {body[:120]}")
finally:
    try:
        rc = admin.wait(timeout=60)
    finally:
        psql("UPDATE lab_members SET login_restricted = FALSE WHERE member_code = 'M-1003'")
if rc != 0:
    fail(f"restriction transaction failed: {admin.stderr.read().strip()[:200]}")
if psql("SELECT count(*) FROM lab_sessions WHERE member_id = 3 AND revoked_at IS NULL") != "0":
    fail("a session created while the restriction was being committed is still valid after lifting the restriction")

# 解除後：再ログインすれば使える
cc_new = login("C")
st, _, body = request("GET", fresh("/api/me"), cc_new)
if st != 200 or c_name not in body:
    fail(f"C after lifting restriction: expected 200 with a new login, got {st}")
print("PASS [4]: restriction revoked C's sessions (401), blocked login (403), rejected creating and using sessions during the restriction")
print("          (including a login racing an uncommitted restriction), without affecting A; after lifting, only a new login works.")
PY

echo "=== [5] Additional: sessions also expire on the server side (30 minutes idle, 8 hours after login) ==="
python3 - <<'PY'
import hashlib
from labcheck import ACCOUNTS, fail, fresh, login, psql, request

a_name = ACCOUNTS["A"][2]
sha = lambda c: hashlib.sha256(c["lab_sid"].encode()).hexdigest()

def me(c):
    st, _, body = request("GET", fresh("/api/me"), c)
    return st, body

# 正常系：20分使っていないだけなら使え、使った時点で最終利用時刻が新しくなる
ca = login("A")
psql(f"UPDATE lab_sessions SET last_seen_at = now() - interval '20 minutes' WHERE token_sha256 = '{sha(ca)}'")
st, body = me(ca)
if st != 200 or a_name not in body:
    fail(f"session idle for 20 minutes: expected still usable, got {st}")
if psql(f"SELECT last_seen_at > now() - interval '1 minute' FROM lab_sessions WHERE token_sha256 = '{sha(ca)}'") != "t":
    fail("using a session did not update last_seen_at")
# 31分使っていないセッションは、Cookie が残っていても使えない
psql(f"UPDATE lab_sessions SET last_seen_at = now() - interval '31 minutes' WHERE token_sha256 = '{sha(ca)}'")
st, body = me(ca)
if st != 401 or a_name in body:
    fail(f"session idle for 31 minutes: expected 401, got {st}")
# 使い続けていても、ログインから8時間を過ぎたセッションは使えない
ca2 = login("A")
psql(f"UPDATE lab_sessions SET created_at = now() - interval '8 hours 1 minute' WHERE token_sha256 = '{sha(ca2)}'")
st, body = me(ca2)
if st != 401 or a_name in body:
    fail(f"session older than 8 hours: expected 401, got {st}")
st, body = me(login("A"))
if st != 200 or a_name not in body:
    fail(f"new login after expiry: expected 200, got {st}")
print("PASS [5]: the server rejects sessions idle for 31 minutes or older than 8 hours, even with the cookie; a new login works.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
