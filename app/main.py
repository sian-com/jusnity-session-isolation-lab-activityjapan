"""体験予約デモポータル（教材用・架空データのみ）。

solution ブランチの修正（アプリ側）:
- 応答ヘッダ層：公開ページ以外のすべての応答に Cache-Control: no-store を付ける
- 認可層：会員情報の更新対象と予約操作の持ち主を、リクエストごとにセッションの会員で決める
- 事後対応層：login_restricted が TRUE の会員は新規ログインも既存セッションも拒否する
  （既存セッションの失効と、制限中の会員のセッション作成の拒否は db/init.sql のトリガーでも行う）
- 追加の対策：セッションの有効期限を DB 側でも確かめる（無操作30分・ログインから最長8時間）
"""
import hashlib
import html
import json
import logging
import os
import secrets
import urllib.parse
from datetime import date, datetime
from typing import Optional

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-session-portal-lab"
VARIANT = "hardened-solution"
SESSION_COOKIE = "lab_sid"
SESSION_MAX_AGE = 1800
# 追加の対策：Cookie の Max-Age だけに頼らず、DB 側でもセッションの有効期限を確かめる
SESSION_IDLE_SECONDS = SESSION_MAX_AGE  # 最後に使ってから失効するまで（Cookie の Max-Age と同じ30分）
SESSION_ABSOLUTE_SECONDS = 8 * 3600  # 使い続けていても、ログインから8時間で失効させる
# 共有キャッシュに保存してよい公開ページ（ログイン状態で中身が変わらないもの）
PUBLIC_CACHEABLE_PATHS = {"/", "/api/plans"}

logger = logging.getLogger("portal_app")
app = FastAPI(title="Demo Experience Booking Portal", docs_url=None, redoc_url=None, openapi_url=None)

STATUS_LABELS = {
    "requested": "仮予約（事業者の確認待ち）",
    "confirmed": "予約確定",
    "cancelled": "取消済み",
    "cancel_requested": "取消依頼中",
}


@app.middleware("http")
async def cache_policy(request: Request, call_next):
    # 修正（応答ヘッダ層）：公開ページ以外は、ブラウザにも途中のキャッシュにも保存させない
    response = await call_next(request)
    if request.method in ("GET", "HEAD") and request.url.path in PUBLIC_CACHEABLE_PATHS:
        response.headers["Cache-Control"] = "public, max-age=60"
    else:
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    return response


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


@app.exception_handler(Exception)
async def handle_unexpected_error(_request: Request, exc: Exception):
    # 想定外の例外は上の http ミドルウェアを通らずに返るため、ここで no-store を付ける
    logger.error("unexpected error: %s", type(exc).__name__)
    return JSONResponse(
        status_code=500,
        content={"detail": "internal_server_error"},
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def json_default(obj):
    if isinstance(obj, (date, datetime)):
        return obj.isoformat()
    raise TypeError(f"not serializable: {type(obj)}")


def json_response(data, status_code: int = 200) -> Response:
    return Response(
        content=json.dumps(data, ensure_ascii=False, default=json_default),
        status_code=status_code,
        media_type="application/json",
    )


def token_sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


async def read_form(request: Request) -> dict:
    raw = await request.body()
    if len(raw) > 8192:
        return {}
    if request.headers.get("content-type", "").startswith("application/json"):
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            return {}
        return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}
    parsed = urllib.parse.parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
    return {k: v[0] for k, v in parsed.items()}


def current_session(conn: psycopg.Connection, request: Request) -> Optional[dict]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token or len(token) > 128:
        return None
    with conn.cursor() as cur:
        # 修正（事後対応層）：一時制限中の会員のセッションは、失効前でも受け付けない
        # 追加の対策：無操作の時間とログインからの時間を DB 側で確かめ、使えたセッションは最終利用時刻を更新する
        cur.execute(
            """
            UPDATE lab_sessions s SET last_seen_at = now()
            FROM lab_members m
            WHERE m.member_id = s.member_id
              AND s.token_sha256 = %s AND s.revoked_at IS NULL AND m.login_restricted = FALSE
              AND s.last_seen_at > now() - %s * interval '1 second'
              AND s.created_at > now() - %s * interval '1 second'
            RETURNING m.member_id, m.member_code, m.full_name
            """,
            (token_sha256(token), SESSION_IDLE_SECONDS, SESSION_ABSOLUTE_SECONDS),
        )
        row = cur.fetchone()
    conn.commit()
    if row:
        row["token"] = token
    return row


def renew_cookie(response: Response, token: str) -> None:
    # ログイン状態を延ばすため、個人ページを返すたびに Cookie を付け直す
    response.set_cookie(SESSION_COOKIE, token, max_age=SESSION_MAX_AGE, httponly=True, samesite="lax", path="/")


def unauthenticated(as_json: bool) -> Response:
    if as_json:
        return json_response({"detail": "authentication_required"}, 401)
    return HTMLResponse("<!doctype html><meta charset='utf-8'><p>ログインが必要です。<a href='/login'>ログイン</a></p>", status_code=401)


def load_member_view(conn: psycopg.Connection, member_id: int) -> dict:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT member_id, member_code, full_name, birth_date, phone, address, email FROM lab_members WHERE member_id = %s",
            (member_id,),
        )
        member = cur.fetchone()
        cur.execute(
            """
            SELECT r.reservation_id, r.reservation_code, p.plan_name, p.provider_name, r.event_date,
                   r.party_size, r.price_yen, r.status
            FROM lab_reservations r JOIN lab_plans p ON p.plan_id = r.plan_id
            WHERE r.member_id = %s ORDER BY r.reservation_id
            """,
            (member_id,),
        )
        reservations = cur.fetchall()
        cur.execute(
            """
            SELECT m.reservation_id, m.sender_kind, m.body
            FROM lab_messages m JOIN lab_reservations r ON r.reservation_id = m.reservation_id
            WHERE r.member_id = %s ORDER BY m.message_id
            """,
            (member_id,),
        )
        messages = cur.fetchall()
    return {"member": member, "reservations": reservations, "messages": messages}


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_members")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "members_seeded": cnt}


@app.get("/", response_class=HTMLResponse)
def index():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT plan_id, plan_name, provider_name, area, price_yen FROM lab_plans ORDER BY plan_id")
        plans = cur.fetchall()
    items = "".join(
        f"<li>{html.escape(p['plan_name'])}（{html.escape(p['provider_name'])}／{html.escape(p['area'])}／{p['price_yen']}円）</li>"
        for p in plans
    )
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>体験予約デモポータル</title></head><body>"
        "<h1>体験予約デモポータル（教材用・架空データ）</h1>"
        f"<h2>体験プラン</h2><ul id='plans'>{items}</ul>"
        "<p><a href='/login'>ログイン</a> ／ <a href='/mypage'>マイページ</a></p>"
        "</body></html>"
    )


@app.get("/api/plans")
def api_plans():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT plan_id, plan_name, provider_name, area, price_yen FROM lab_plans ORDER BY plan_id")
        return json_response({"plans": cur.fetchall()})


@app.get("/login", response_class=HTMLResponse)
def login_form():
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>ログイン</title></head><body>"
        "<h1>ログイン</h1><form method='post' action='/login'>"
        "<label>ログインID <input name='login_id'></label> "
        "<label>パスワード <input type='password' name='password'></label> "
        "<button type='submit'>ログイン</button></form></body></html>"
    )


@app.post("/login")
async def login(request: Request):
    form = await read_form(request)
    login_id = form.get("login_id", "")[:128]
    password = form.get("password", "")[:128]
    if not login_id or not password:
        return json_response({"detail": "invalid_credentials"}, 401)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT member_id, login_restricted FROM lab_members WHERE login_id = %s AND password_hash = crypt(%s, password_hash)",
                (login_id, password),
            )
            member = cur.fetchone()
        if not member:
            return json_response({"detail": "invalid_credentials"}, 401)
        # 修正（事後対応層）：一時制限中の会員はログインさせない（パスワードが正しい場合だけ制限中と伝える）
        if member["login_restricted"]:
            return json_response({"detail": "account_restricted"}, 403)
        token = secrets.token_urlsafe(32)
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO lab_sessions (member_id, token_sha256) VALUES (%s, %s)",
                    (member["member_id"], token_sha256(token)),
                )
            conn.commit()
        except psycopg.errors.RaiseException as exc:
            # 修正（事後対応層）：上の確認のあとに制限がかかった場合は、DB のトリガーがセッションの作成を拒否する
            conn.rollback()
            if exc.diag.message_primary != "account_restricted":
                raise
            return json_response({"detail": "account_restricted"}, 403)
    response = RedirectResponse("/mypage", status_code=303)
    renew_cookie(response, token)
    return response


@app.post("/logout")
def logout(request: Request):
    with get_conn() as conn:
        session = current_session(conn, request)
        if session:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE lab_sessions SET revoked_at = now() WHERE token_sha256 = %s",
                    (token_sha256(session["token"]),),
                )
            conn.commit()
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


@app.get("/mypage", response_class=HTMLResponse)
def mypage(request: Request):
    with get_conn() as conn:
        session = current_session(conn, request)
        if not session:
            return unauthenticated(as_json=False)
        view = load_member_view(conn, session["member_id"])
    m = view["member"]
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(r['reservation_code'])}</td><td>{html.escape(r['plan_name'])}</td>"
        f"<td>{html.escape(r['provider_name'])}</td><td>{r['event_date'].isoformat()}</td>"
        f"<td>{r['party_size']}名</td><td>{r['price_yen']}円</td><td>{html.escape(STATUS_LABELS.get(r['status'], r['status']))}</td>"
        f"<td><form method='post' action='/api/reservations/{r['reservation_id']}/cancel'><button>取消・取消依頼</button></form>"
        f"<form method='post' action='/api/reservations/{r['reservation_id']}/messages'><input name='body'><button>事業者へ送信</button></form></td>"
        "</tr>"
        for r in view["reservations"]
    )
    msgs = "".join(
        f"<li>[{r['reservation_id']}] {'会員' if r['sender_kind'] == 'member' else '事業者'}: {html.escape(r['body'])}</li>"
        for r in view["messages"]
    )
    body = (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>マイページ</title></head><body>"
        f"<h1>マイページ：{html.escape(m['full_name'])} 様</h1>"
        "<dl id='profile'>"
        f"<dt>会員番号</dt><dd>{html.escape(m['member_code'])}</dd>"
        f"<dt>氏名</dt><dd>{html.escape(m['full_name'])}</dd>"
        f"<dt>生年月日</dt><dd>{m['birth_date'].isoformat()}</dd>"
        f"<dt>電話番号</dt><dd>{html.escape(m['phone'])}</dd>"
        f"<dt>住所</dt><dd>{html.escape(m['address'])}</dd>"
        f"<dt>メール</dt><dd>{html.escape(m['email'])}</dd>"
        "</dl>"
        "<h2>会員情報の変更</h2>"
        "<form method='post' action='/mypage/profile'>"
        f"<label>氏名 <input name='full_name' value='{html.escape(m['full_name'], quote=True)}'></label> "
        f"<label>電話番号 <input name='phone' value='{html.escape(m['phone'], quote=True)}'></label> "
        f"<label>住所 <input name='address' value='{html.escape(m['address'], quote=True)}'></label> "
        "<button>変更する</button></form>"
        "<h2>ご予約</h2><table id='reservations'><tr><th>予約番号</th><th>プラン</th><th>事業者</th><th>日付</th>"
        f"<th>人数</th><th>料金</th><th>状態</th><th>操作</th></tr>{rows}</table>"
        f"<h2>事業者とのメッセージ</h2><ul id='messages'>{msgs}</ul>"
        "<form method='post' action='/logout'><button>ログアウト</button></form>"
        "</body></html>"
    )
    response = HTMLResponse(body)
    renew_cookie(response, session["token"])
    return response


@app.get("/api/me")
def api_me(request: Request):
    with get_conn() as conn:
        session = current_session(conn, request)
        if not session:
            return unauthenticated(as_json=True)
        view = load_member_view(conn, session["member_id"])
    view["member"].pop("member_id", None)
    response = json_response(view)
    renew_cookie(response, session["token"])
    return response


def validate_profile(form: dict) -> Optional[dict]:
    full_name = form.get("full_name", "").strip()
    phone = form.get("phone", "").strip()
    address = form.get("address", "").strip()
    if not (1 <= len(full_name) <= 40 and 1 <= len(phone) <= 20 and 1 <= len(address) <= 80):
        return None
    return {"full_name": full_name, "phone": phone, "address": address}


@app.post("/mypage/profile")
async def update_profile(request: Request):
    form = await read_form(request)
    with get_conn() as conn:
        session = current_session(conn, request)
        if not session:
            return unauthenticated(as_json=True)
        values = validate_profile(form)
        if values is None:
            return json_response({"detail": "invalid_profile"}, 400)
        # 修正（認可層）：更新対象はセッションの会員だけ。フォームに member_id があっても使わない
        target_id = session["member_id"]
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE lab_members SET full_name = %s, phone = %s, address = %s WHERE member_id = %s",
                (values["full_name"], values["phone"], values["address"], target_id),
            )
        conn.commit()
    return RedirectResponse("/mypage", status_code=303)


def find_reservation(conn: psycopg.Connection, reservation_id: int, session: dict) -> Optional[dict]:
    with conn.cursor() as cur:
        # 修正（認可層）：ログイン中の会員が持ち主の予約だけを探す。他人の予約は存在しない予約と同じ扱い（404）
        cur.execute(
            "SELECT reservation_id, reservation_code, member_id, status FROM lab_reservations WHERE reservation_id = %s AND member_id = %s",
            (reservation_id, session["member_id"]),
        )
        return cur.fetchone()


@app.post("/api/reservations/{reservation_id}/cancel")
def cancel_reservation(reservation_id: int, request: Request):
    with get_conn() as conn:
        session = current_session(conn, request)
        if not session:
            return unauthenticated(as_json=True)
        reservation = find_reservation(conn, reservation_id, session)
        if not reservation:
            return json_response({"detail": "reservation_not_found"}, 404)
        if reservation["status"] == "requested":
            new_status = "cancelled"
        elif reservation["status"] == "confirmed":
            new_status = "cancel_requested"
        else:
            return json_response({"detail": "not_cancellable"}, 409)
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE lab_reservations SET status = %s WHERE reservation_id = %s",
                (new_status, reservation["reservation_id"]),
            )
        conn.commit()
    return json_response({"reservation_code": reservation["reservation_code"], "status": new_status})


@app.post("/api/reservations/{reservation_id}/messages")
async def send_message(reservation_id: int, request: Request):
    form = await read_form(request)
    with get_conn() as conn:
        session = current_session(conn, request)
        if not session:
            return unauthenticated(as_json=True)
        reservation = find_reservation(conn, reservation_id, session)
        if not reservation:
            return json_response({"detail": "reservation_not_found"}, 404)
        text = form.get("body", "").strip()
        if not 1 <= len(text) <= 400:
            return json_response({"detail": "invalid_message"}, 400)
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO lab_messages (reservation_id, sender_kind, sender_member_id, body) VALUES (%s, 'member', %s, %s)",
                (reservation["reservation_id"], session["member_id"], text),
            )
        conn.commit()
    return json_response({"detail": "message_sent", "reservation_code": reservation["reservation_code"]}, 201)
