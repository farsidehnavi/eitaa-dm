"""Eitaa DM dashboard: scan all private chats of one account, pick recipients, bulk-send one message.

Run:  DASH_PASSWORD=yourpass uvicorn app:app --host 127.0.0.1 --port 8099
"""
import asyncio
import csv
import io
import json
import os
import random
import re
import secrets
import sqlite3
import stat
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel

import fnceitaa.session_crypto as session_crypto
from fnceitaa import AccountClient, AccountPeer, PeerKind
from fnceitaa.account_peers import DialogCursor, peer_key
from fnceitaa.errors import (AccountRPCError, AuthenticationError, PasswordRequiredError,
                             SendMessageUncertainError, SessionRevokedError)

BASE = Path(__file__).parent
DATA = Path(os.environ.get("DATA_DIR", BASE / "data"))
DATA.mkdir(parents=True, exist_ok=True)
SESSION_FILE = DATA / "account.eitaa"
DB_FILE = DATA / "dashboard.db"
PASSWORD = os.environ.get("DASH_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("Set DASH_PASSWORD before starting, e.g. DASH_PASSWORD=mypass uvicorn app:app")


# ---------------------------------------------------------------- session key storage
# fnceitaa wants a desktop keyring to protect the login file. A server has none,
# so keep the key in a private file (chmod 600) next to the session instead.
class FileKeyring:
    def __init__(self, path: Path):
        self.path = path

    def _load(self):
        try:
            return json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}

    def get_password(self, service, name):
        return self._load().get(f"{service}:{name}")

    def set_password(self, service, name, value):
        data = self._load()
        data[f"{service}:{name}"] = value
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data))
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(tmp, self.path)


_keyring = FileKeyring(DATA / "keystore.json")
session_crypto._keyring_backend = lambda: _keyring


class Client(AccountClient):
    """AccountClient that also keeps the raw getDialogs reply (phones, dates)."""
    raw_dialogs = None

    async def _read_rpc(self, method, params):
        reply = await super()._read_rpc(method, params)
        if method == "messages.getDialogs":
            self.raw_dialogs = reply.result
        return reply


# ---------------------------------------------------------------- database
db = sqlite3.connect(DB_FILE, check_same_thread=False)
db.row_factory = sqlite3.Row
db.execute("PRAGMA journal_mode=WAL")
db.executescript("""
CREATE TABLE IF NOT EXISTS contacts(
  id INTEGER PRIMARY KEY, access_hash INTEGER, name TEXT DEFAULT '', username TEXT,
  phone TEXT, last_date INTEGER DEFAULT 0, unread INTEGER DEFAULT 0, is_contact INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS campaigns(
  id INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT, created INTEGER, status TEXT,
  delay_min REAL, delay_max REAL, note TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS sends(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id INTEGER, contact_id INTEGER,
  status TEXT DEFAULT 'pending', error TEXT DEFAULT '', ts INTEGER DEFAULT 0,
  UNIQUE(campaign_id, contact_id));
CREATE INDEX IF NOT EXISTS sends_c ON sends(campaign_id, status);
CREATE INDEX IF NOT EXISTS sends_contact ON sends(contact_id, status);
""")
db.commit()


def kv_get(key, default=None):
    row = db.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
    return json.loads(row[0]) if row else default


def kv_set(key, value):
    db.execute("INSERT INTO kv(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
               (key, json.dumps(value)))
    db.commit()


# ---------------------------------------------------------------- global state
client: Client | None = None
login = {"step": "idle", "phone": "", "error": ""}  # idle | code | password
scan = {"state": "idle", "seen": 0, "total": 0, "saved": 0, "skipped": 0, "note": "", "stop": False}
sender = {"task": None, "campaign": None, "note": ""}
run_event = asyncio.Event()
stop_event = asyncio.Event()
me_cache = {}


def new_client():
    return Client(str(SESSION_FILE), auto_login=False)


@asynccontextmanager
async def lifespan(app):
    global client
    client = new_client()
    try:
        await client.connect()
        if client.is_authorized:
            me_cache.update(await client.get_me())
    except Exception as exc:  # offline at boot etc.; the dashboard shows the error
        login["error"] = f"Could not connect: {exc}"
    # a campaign left running when the server stopped comes back paused
    db.execute("UPDATE campaigns SET status='paused', note='Server restarted; press Resume' WHERE status='running'")
    db.commit()
    yield
    for t in (sender["task"],):
        if t:
            t.cancel()


app = FastAPI(lifespan=lifespan)
security = HTTPBasic()


def auth(creds: HTTPBasicCredentials = Depends(security)):
    if not secrets.compare_digest(creds.password.encode(), PASSWORD.encode()):
        raise HTTPException(401, "Wrong password", headers={"WWW-Authenticate": "Basic"})


def need_login():
    if client is None or not client.is_authorized:
        raise HTTPException(409, "Log in to Eitaa first")


def rpc_msg(exc):
    return getattr(exc, "rpc_type", None) or str(exc)


# ---------------------------------------------------------------- status + login
@app.get("/", dependencies=[Depends(auth)])
async def index():
    return FileResponse(BASE / "static" / "index.html")


def contact_counts():
    r = db.execute("SELECT COUNT(*) n, SUM(phone IS NOT NULL AND phone!='') p FROM contacts").fetchone()
    return {"contacts": r["n"] or 0, "with_phone": r["p"] or 0}


@app.get("/api/status", dependencies=[Depends(auth)])
async def status():
    return {
        "logged_in": bool(client and client.is_authorized),
        "me": {"name": " ".join(filter(None, [me_cache.get("first_name"), me_cache.get("last_name")])),
               "phone": me_cache.get("phone"), "username": me_cache.get("username")} if me_cache else None,
        "login": login,
        "scan": {k: v for k, v in scan.items() if k != "stop"},
        "can_resume_scan": kv_get("scan_cursor") is not None and scan["state"] != "running",
        **contact_counts(),
    }


class PhoneIn(BaseModel):
    phone: str


class CodeIn(BaseModel):
    code: str


class PasswordIn(BaseModel):
    password: str


@app.post("/api/login/phone", dependencies=[Depends(auth)])
async def login_phone(body: PhoneIn):
    global client
    if client.is_authorized:
        raise HTTPException(409, "Already logged in")
    if login["step"] != "idle":  # drop a half-finished attempt
        client = new_client()
        await client.connect()
    try:
        await client.request_code(body.phone)
    except Exception as exc:
        login["error"] = rpc_msg(exc)
        raise HTTPException(400, login["error"])
    login.update(step="code", phone=body.phone, error="")
    return {"ok": True}


async def finish_login():
    me_cache.clear()
    me_cache.update(await client.get_me())
    login.update(step="idle", error="")


@app.post("/api/login/code", dependencies=[Depends(auth)])
async def login_code(body: CodeIn):
    try:
        await client.sign_in(body.code.strip())
    except PasswordRequiredError:
        login.update(step="password", error="")
        return {"need_password": True}
    except Exception as exc:
        login["error"] = rpc_msg(exc)
        raise HTTPException(400, login["error"])
    await finish_login()
    return {"ok": True}


@app.post("/api/login/password", dependencies=[Depends(auth)])
async def login_password(body: PasswordIn):
    try:
        await client.sign_in_password(body.password)
    except Exception as exc:
        login["error"] = rpc_msg(exc)
        raise HTTPException(400, login["error"])
    await finish_login()
    return {"ok": True}


@app.post("/api/logout", dependencies=[Depends(auth)])
async def logout():
    """Forget the login on this server. Contacts and campaign history stay."""
    global client
    if sender["task"] and not sender["task"].done():
        raise HTTPException(409, "Stop the running campaign first")
    scan["stop"] = True
    await client.disconnect()
    SESSION_FILE.unlink(missing_ok=True)
    me_cache.clear()
    login.update(step="idle", phone="", error="")
    client = new_client()
    await client.connect()
    return {"ok": True}


# ---------------------------------------------------------------- scan
def save_cursor(cursor):
    if cursor is None:
        kv_set("scan_cursor", None)
        return
    p = cursor.peer
    kv_set("scan_cursor", {
        "date": cursor.offset_date, "id": cursor.offset_id, "folder": cursor.folder_id,
        "peer": None if p is None else {"id": p.id, "kind": p.kind.value, "hash": p.access_hash,
                                         "title": p.title, "username": p.username}})


def load_cursor():
    c = kv_get("scan_cursor")
    if not c:
        return None
    try:
        p = c["peer"]
        peer = None if p is None else AccountPeer(p["id"], PeerKind(p["kind"]), p["hash"], p["title"], p["username"])
        return DialogCursor(c["date"], c["id"], peer, c["folder"])
    except Exception:
        return None


def ingest(page, raw):
    users = {u["id"]: u for u in raw.get("users", []) if isinstance(u, dict) and u.get("_") == "user"}
    dates = {}
    for m in raw.get("messages", []):
        if m.get("_") in ("message", "messageService"):
            try:
                dates[(peer_key(m["peer_id"]), m["id"])] = m.get("date", 0)
            except Exception:
                pass
    rows = []
    for d in page.dialogs:
        scan["seen"] += 1
        p = d.peer
        user = users.get(p.id)
        flags = (user or {}).get("pFlags", {})
        if (p.kind != PeerKind.USER or p.is_self or user is None or flags.get("bot") or flags.get("deleted")
                or p.access_hash is None or p.is_min):
            scan["skipped"] += 1
            continue
        phone = user.get("phone")
        rows.append((p.id, p.access_hash, p.title or "", p.username, str(phone) if phone else None,
                     dates.get((p.key, d.top_message_id), 0), d.unread_count,
                     1 if (flags.get("contact") or flags.get("mutual_contact")) else 0))
    db.executemany("""INSERT INTO contacts(id,access_hash,name,username,phone,last_date,unread,is_contact)
        VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET access_hash=excluded.access_hash,
        name=excluded.name, username=excluded.username, phone=COALESCE(excluded.phone, contacts.phone),
        last_date=excluded.last_date, unread=excluded.unread, is_contact=excluded.is_contact""", rows)
    db.commit()
    scan["saved"] += len(rows)


async def scan_worker(resume):
    cursor = load_cursor() if resume else None
    if not resume:
        save_cursor(None)
        scan.update(seen=0, saved=0, skipped=0)
    scan.update(state="running", note="", stop=False, total=scan["total"] if resume else 0)
    try:
        while not scan["stop"]:
            try:
                page = await client.get_dialogs_page(limit=100, cursor=cursor)
            except AccountRPCError as exc:
                if exc.retry_after:
                    scan["note"] = f"Eitaa asked to wait {exc.retry_after}s, waiting..."
                    await asyncio.sleep(exc.retry_after + 1)
                    scan["note"] = ""
                    continue
                raise
            scan["total"] = max(scan["total"], page.total_count)
            ingest(page, client.raw_dialogs)
            cursor = page.next_cursor
            save_cursor(cursor)
            if cursor is None:
                scan["state"] = "done"
                return
            await asyncio.sleep(0.4)
        scan["state"] = "stopped"
    except Exception as exc:
        scan.update(state="error", note=rpc_msg(exc))


@app.post("/api/scan/start", dependencies=[Depends(auth)])
async def scan_start(resume: bool = False):
    need_login()
    if scan["state"] == "running":
        raise HTTPException(409, "Scan already running")
    scan["stop"] = False
    asyncio.create_task(scan_worker(resume))
    return {"ok": True}


@app.post("/api/scan/stop", dependencies=[Depends(auth)])
async def scan_stop():
    scan["stop"] = True
    return {"ok": True}


# ---------------------------------------------------------------- contacts list
def contact_query(q="", only_phone=False, skip_messaged=False, sort="last_date", order="desc"):
    where, args = ["1=1"], []
    if q.strip():
        like = f"%{q.strip()}%"
        where.append("(name LIKE ? OR username LIKE ? OR phone LIKE ?)")
        args += [like, like, like]
    if only_phone:
        where.append("phone IS NOT NULL AND phone!=''")
    if skip_messaged:
        where.append("id NOT IN (SELECT contact_id FROM sends WHERE status='sent')")
    col = sort if sort in ("last_date", "name", "unread", "id") else "last_date"
    direction = "ASC" if order == "asc" else "DESC"
    return " AND ".join(where), args, f"{col} {direction}, id {direction}"


@app.get("/api/contacts", dependencies=[Depends(auth)])
async def contacts(q: str = "", only_phone: bool = False, skip_messaged: bool = False,
                   sort: str = "last_date", order: str = "desc", page: int = 1, size: int = 50):
    where, args, order_by = contact_query(q, only_phone, skip_messaged, sort, order)
    total = db.execute(f"SELECT COUNT(*) FROM contacts WHERE {where}", args).fetchone()[0]
    size = max(10, min(size, 200))
    rows = db.execute(
        f"""SELECT id,name,username,phone,last_date,unread,
            (SELECT COUNT(*) FROM sends s WHERE s.contact_id=contacts.id AND s.status='sent') AS sent_count
            FROM contacts WHERE {where} ORDER BY {order_by} LIMIT ? OFFSET ?""",
        args + [size, (max(page, 1) - 1) * size]).fetchall()
    return {"total": total, "rows": [dict(r) for r in rows]}


def csv_response(header, rows, filename):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    w.writerows(rows)
    data = "\ufeff" + buf.getvalue()  # BOM so Excel reads Persian text correctly
    return StreamingResponse(iter([data.encode("utf-8")]), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.get("/api/export.csv", dependencies=[Depends(auth)])
async def export_contacts(q: str = "", only_phone: bool = False, skip_messaged: bool = False,
                          sort: str = "last_date", order: str = "desc", unique_phone: bool = True):
    where, args, order_by = contact_query(q, only_phone, skip_messaged, sort, order)
    rows = db.execute(f"SELECT id,name,username,phone,last_date FROM contacts WHERE {where} ORDER BY {order_by}",
                      args).fetchall()
    out, seen = [], set()
    for r in rows:
        if unique_phone and r["phone"]:
            if r["phone"] in seen:
                continue
            seen.add(r["phone"])
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(r["last_date"])) if r["last_date"] else ""
        out.append([r["name"], r["username"] or "", r["phone"] or "", when, r["id"]])
    return csv_response(["name", "username", "phone", "last_message", "eitaa_id"], out, "contacts.csv")


# ---------------------------------------------------------------- campaigns
class CampaignIn(BaseModel):
    text: str
    mode: str  # ids | first | random | all
    ids: list[int] = []
    n: int = 0
    q: str = ""
    only_phone: bool = False
    skip_messaged: bool = False
    sort: str = "last_date"
    order: str = "desc"
    delay_min: float = 6
    delay_max: float = 14


def campaign_row(cid):
    c = db.execute("SELECT * FROM campaigns WHERE id=?", (cid,)).fetchone()
    if not c:
        return None
    counts = {r["status"]: r["n"] for r in db.execute(
        "SELECT status, COUNT(*) n FROM sends WHERE campaign_id=? GROUP BY status", (cid,))}
    total = sum(counts.values())
    return {**dict(c), "total": total, "pending": counts.get("pending", 0), "sent": counts.get("sent", 0),
            "failed": counts.get("failed", 0), "uncertain": counts.get("uncertain", 0)}


def set_status(cid, status, note=""):
    db.execute("UPDATE campaigns SET status=?, note=? WHERE id=?", (status, note, cid))
    db.commit()


async def nap(seconds):
    """Sleep, but wake early (returns True) if the campaign is stopped."""
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=seconds)
        return True
    except asyncio.TimeoutError:
        return False


async def send_worker(cid):
    camp = db.execute("SELECT * FROM campaigns WHERE id=?", (cid,)).fetchone()
    fails_in_row = 0
    set_status(cid, "running")
    try:
        while True:
            await run_event.wait()
            if stop_event.is_set():
                set_status(cid, "stopped")
                return
            row = db.execute(
                """SELECT s.seq, c.id, c.access_hash, c.name, c.username FROM sends s
                   JOIN contacts c ON c.id=s.contact_id
                   WHERE s.campaign_id=? AND s.status='pending' ORDER BY s.seq LIMIT 1""", (cid,)).fetchone()
            if row is None:
                set_status(cid, "done")
                return
            first = (row["name"] or "").split(" ")[0]
            text = re.sub(r"[ \t]{2,}", " ", camp["text"].replace("{name}", first)).strip() or camp["text"]
            peer = AccountPeer(row["id"], PeerKind.USER, row["access_hash"], row["name"] or "", row["username"])
            outcome, error = "sent", ""
            try:
                await client.send_message(peer, text)
            except AccountRPCError as exc:
                if exc.retry_after:
                    set_status(cid, "running", f"Eitaa asked to wait {exc.retry_after}s")
                    if await nap(exc.retry_after + 1):
                        set_status(cid, "stopped")
                        return
                    set_status(cid, "running")
                    continue  # nothing was sent; retry the same person
                if exc.rpc_type in ("PEER_FLOOD", "USER_RESTRICTED", "USER_DEACTIVATED_BAN"):
                    set_status(cid, "paused", f"Eitaa blocked sending ({exc.rpc_type}). Wait, then Resume.")
                    run_event.clear()
                    continue
                outcome, error = "failed", exc.rpc_type
            except SendMessageUncertainError:
                outcome, error = "uncertain", "Unknown if delivered; not retried to avoid a duplicate"
            except SessionRevokedError:
                set_status(cid, "paused", "Eitaa logged this account out. Log in again, then Resume.")
                run_event.clear()
                continue
            except Exception as exc:
                outcome, error = "failed", f"{type(exc).__name__}: {exc}"[:200]
            db.execute("UPDATE sends SET status=?, error=?, ts=? WHERE seq=?",
                       (outcome, error, int(time.time()), row["seq"]))
            db.commit()
            fails_in_row = fails_in_row + 1 if outcome == "failed" else 0
            if fails_in_row >= 8:
                fails_in_row = 0
                set_status(cid, "paused", "8 failures in a row. Check the failures list, then Resume.")
                run_event.clear()
                continue
            if await nap(random.uniform(camp["delay_min"], camp["delay_max"])):
                set_status(cid, "stopped")
                return
    except asyncio.CancelledError:
        set_status(cid, "paused", "Server stopped; press Resume")
        raise
    except Exception as exc:
        set_status(cid, "paused", f"Internal error: {exc}")


def active_campaign():
    t = sender["task"]
    return sender["campaign"] if t and not t.done() else None


def launch(cid):
    stop_event.clear()
    run_event.set()
    sender["campaign"] = cid
    sender["task"] = asyncio.create_task(send_worker(cid))


@app.post("/api/campaigns", dependencies=[Depends(auth)])
async def create_campaign(body: CampaignIn):
    need_login()
    if active_campaign():
        raise HTTPException(409, "A campaign is already running. Stop it first.")
    text = body.text.strip()
    if not text:
        raise HTTPException(400, "Write a message first")
    if len(text.encode("utf-16-le")) // 2 > 4096:
        raise HTTPException(400, "Message is longer than 4096 characters")
    dmin, dmax = max(1.0, body.delay_min), max(body.delay_min, body.delay_max, 1.0)
    where, args, order_by = contact_query(body.q, body.only_phone, body.skip_messaged, body.sort, body.order)
    if body.mode == "ids":
        ids = list(dict.fromkeys(body.ids))
    elif body.mode in ("first", "random", "all"):
        rows = db.execute(f"SELECT id FROM contacts WHERE {where} ORDER BY {order_by}", args).fetchall()
        ids = [r["id"] for r in rows]
        if body.mode == "random":
            random.shuffle(ids)
        if body.mode in ("first", "random"):
            ids = ids[:max(body.n, 0)]
    else:
        raise HTTPException(400, "Unknown mode")
    if not ids:
        raise HTTPException(400, "No recipients selected")
    cur = db.execute("INSERT INTO campaigns(text,created,status,delay_min,delay_max) VALUES(?,?,?,?,?)",
                     (text, int(time.time()), "running", dmin, dmax))
    cid = cur.lastrowid
    db.executemany("INSERT OR IGNORE INTO sends(campaign_id,contact_id) VALUES(?,?)", [(cid, i) for i in ids])
    db.commit()
    launch(cid)
    return {"id": cid, "recipients": len(ids)}


@app.get("/api/campaigns", dependencies=[Depends(auth)])
async def campaigns():
    ids = [r["id"] for r in db.execute("SELECT id FROM campaigns ORDER BY id DESC LIMIT 20")]
    return {"active": active_campaign(), "campaigns": [campaign_row(i) for i in ids]}


@app.post("/api/campaigns/{cid}/{action}", dependencies=[Depends(auth)])
async def campaign_action(cid: int, action: str):
    c = campaign_row(cid)
    if not c:
        raise HTTPException(404, "No such campaign")
    running = active_campaign() == cid
    if action == "pause" and running:
        run_event.clear()
        set_status(cid, "paused", "Paused by you")
    elif action == "resume":
        need_login()
        if running:
            run_event.set()
            set_status(cid, "running")
        elif active_campaign():
            raise HTTPException(409, "Another campaign is running")
        elif c["pending"] > 0:
            launch(cid)
        else:
            raise HTTPException(409, "Nothing left to send")
    elif action == "stop":
        if running:
            stop_event.set()
            run_event.set()
        else:
            set_status(cid, "stopped")
    else:
        raise HTTPException(400, "Bad action")
    return {"ok": True}


@app.get("/api/campaigns/{cid}/sends", dependencies=[Depends(auth)])
async def campaign_sends(cid: int, status: str = "failed", limit: int = 200):
    rows = db.execute(
        """SELECT c.name, c.username, c.phone, s.status, s.error FROM sends s JOIN contacts c ON c.id=s.contact_id
           WHERE s.campaign_id=? AND s.status=? ORDER BY s.seq LIMIT ?""", (cid, status, min(limit, 1000))).fetchall()
    return [dict(r) for r in rows]


@app.get("/api/campaigns/{cid}/export.csv", dependencies=[Depends(auth)])
async def campaign_export(cid: int):
    rows = db.execute(
        """SELECT c.name, c.username, c.phone, s.status, s.error, s.ts FROM sends s
           JOIN contacts c ON c.id=s.contact_id WHERE s.campaign_id=? ORDER BY s.seq""", (cid,)).fetchall()
    out = [[r["name"], r["username"] or "", r["phone"] or "", r["status"], r["error"],
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])) if r["ts"] else ""] for r in rows]
    return csv_response(["name", "username", "phone", "status", "error", "time"], out, f"campaign-{cid}.csv")
