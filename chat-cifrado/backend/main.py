import asyncio, hashlib, hmac, json, os, secrets, sqlite3, time
from pathlib import Path
from fastapi import FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE = Path(__file__).resolve().parent
DB_URL = os.getenv("DATABASE_URL")  # Neon. Sin esto usa SQLite local
MAX_BODY = 4_000_000  # fotos comprimidas viajan cifradas dentro del mensaje

def load_secret():
    """La clave de firma se guarda en disco: si no, cada reinicio vence todas las sesiones."""
    if s := os.getenv("SECRET_KEY"):
        return s
    f = BASE / ".secret"
    try:
        s = f.read_text().strip()
        if s:
            return s
    except OSError:
        pass
    s = secrets.token_hex(32)
    try:
        f.write_text(s)
    except OSError:
        pass
    return s

SECRET = load_secret()

def db(sql, params=()):
    if DB_URL:
        import psycopg
        from psycopg.rows import dict_row
        con = psycopg.connect(DB_URL, row_factory=dict_row)
        sql = sql.replace("?", "%s")
    else:
        con = sqlite3.connect(str(BASE / "chat.db"))
        con.row_factory = sqlite3.Row
    try:
        cur = con.execute(sql, params)
        rows = [dict(r) for r in cur.fetchall()] if cur.description else []
        con.commit()
        return rows
    finally:
        con.close()

ID = "SERIAL PRIMARY KEY" if DB_URL else "INTEGER PRIMARY KEY AUTOINCREMENT"
db(f"""CREATE TABLE IF NOT EXISTS users(id {ID}, email TEXT UNIQUE NOT NULL,
   pass TEXT NOT NULL, public_key TEXT NOT NULL, private_key TEXT NOT NULL)""")
db(f"""CREATE TABLE IF NOT EXISTS messages(id {ID}, sender INTEGER NOT NULL,
   receiver INTEGER NOT NULL, iv TEXT NOT NULL, body TEXT NOT NULL, ts BIGINT NOT NULL)""")
db("CREATE INDEX IF NOT EXISTS idx_msg_pair ON messages(sender, receiver, id)")
db("CREATE INDEX IF NOT EXISTS idx_msg_inbox ON messages(receiver, ts)")

app = FastAPI()
online: dict[int, set[WebSocket]] = {}

def hash_pass(key, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.scrypt(key.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1)
    return f"{salt}:{h.hex()}"

def sign(data):
    return hmac.new(SECRET.encode(), data.encode(), hashlib.sha256).hexdigest()

def make_token(uid):
    data = f"{uid}.{int(time.time()) + 7 * 86400}"
    return f"{data}.{sign(data)}"

def read_token(token):
    try:
        uid, exp, sig = token.split(".")
        if hmac.compare_digest(sig, sign(f"{uid}.{exp}")) and int(exp) > time.time():
            return int(uid)
    except (ValueError, AttributeError, TypeError):
        pass
    return None

def auth(header):
    uid = read_token((header or "").removeprefix("Bearer "))
    if not uid:
        raise HTTPException(401, "Sesión vencida")
    return uid

class Login(BaseModel):
    email: str = Field(max_length=120, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    auth_key: str = Field(min_length=20, max_length=100)

class Register(Login):
    public_key: str = Field(max_length=1000)
    private_key: str = Field(max_length=2000)  # llega ya cifrada

def session(u):
    return {"token": make_token(u["id"]), "id": u["id"], "email": u["email"],
            "private_key": u["private_key"]}

async def push(uid, data):
    for ws in list(online.get(uid, ())):
        try:
            await ws.send_json(data)
        except Exception:
            online[uid].discard(ws)

async def push_all(data):
    for sockets in list(online.values()):
        for ws in list(sockets):
            try:
                await ws.send_json(data)
            except Exception:
                pass

async def presence(uid, is_on):
    await push_all({"type": "presence", "id": uid, "online": is_on})

@app.post("/api/register")
async def register(r: Register):
    email = r.email.lower()
    if db("SELECT id FROM users WHERE email=?", (email,)):
        raise HTTPException(409, "Ese correo ya está registrado")
    u = db("""INSERT INTO users(email,pass,public_key,private_key) VALUES(?,?,?,?)
              RETURNING id,email,private_key""",
           (email, hash_pass(r.auth_key), r.public_key, r.private_key))[0]
    for uid in list(online):
        await push(uid, {"type": "users"})
    return session(u)

@app.post("/api/login")
def login(r: Login):
    rows = db("SELECT * FROM users WHERE email=?", (r.email.lower(),))
    if not rows or not hmac.compare_digest(
            rows[0]["pass"], hash_pass(r.auth_key, rows[0]["pass"].split(":")[0])):
        raise HTTPException(401, "Correo o contraseña incorrectos")
    return session(rows[0])

@app.get("/api/users")
def users(authorization: str = Header(None)):
    uid = auth(authorization)
    return db("SELECT id,email,public_key FROM users WHERE id<>? ORDER BY email", (uid,))

@app.get("/api/messages/{other}")
def history(other: int, authorization: str = Header(None)):
    uid = auth(authorization)
    rows = db("""SELECT * FROM messages WHERE (sender=? AND receiver=?)
                 OR (sender=? AND receiver=?) ORDER BY id DESC LIMIT 200""",
              (uid, other, other, uid))
    return rows[::-1]

@app.get("/api/last")
def last_message(authorization: str = Header(None)):
    """Último mensaje de cada conversación, para la vista previa de la lista."""
    uid = auth(authorization)
    return db("""SELECT m.*, CASE WHEN m.sender=? THEN m.receiver ELSE m.sender END AS peer
                 FROM messages m JOIN (
                   SELECT MAX(id) AS id FROM messages WHERE sender=? OR receiver=?
                   GROUP BY CASE WHEN sender=? THEN receiver ELSE sender END
                 ) x ON x.id = m.id""", (uid, uid, uid, uid))

@app.get("/api/unread")
def unread(authorization: str = Header(None)):
    """Conteo de mensajes no leídos por remitente."""
    uid = auth(authorization)
    return db("""SELECT sender, COUNT(*) AS count FROM messages
                 WHERE receiver=? AND sender<>? GROUP BY sender""", (uid, uid))

@app.websocket("/ws")
async def socket(ws: WebSocket):
    await ws.accept()
    uid = None
    try:
        hello = await ws.receive_json()
        uid = read_token(hello.get("token") if isinstance(hello, dict) else None)
        if not uid:
            return await ws.close(code=4001)
        online.setdefault(uid, set()).add(ws)
        await ws.send_json({"type": "presence", "all": list(online)})
        await presence(uid, True)
        while True:
            m = await ws.receive_json()
            to, iv, body = (m.get("to"), m.get("iv"), m.get("body")) if isinstance(m, dict) else (0, "", "")
            if not (isinstance(to, int) and isinstance(iv, str) and isinstance(body, str)
                    and len(iv) < 40 and 0 < len(body) <= MAX_BODY):
                await push(uid, {"type": "error", "detail": "No se pudo enviar ese mensaje"})
                continue
            msg = (await asyncio.to_thread(db,
                "INSERT INTO messages(sender,receiver,iv,body,ts) VALUES(?,?,?,?,?) RETURNING *",
                (uid, to, iv, body, int(time.time() * 1000))))[0]
            for target in {uid, to}:
                await push(target, {"type": "message", **msg})
    except (WebSocketDisconnect, json.JSONDecodeError, RuntimeError, TypeError):
        pass
    finally:
        if uid and (socks := online.get(uid)) is not None:
            socks.discard(ws)
            if not socks:
                online.pop(uid, None)
                try:
                    await presence(uid, False)
                except Exception:
                    pass

app.mount("/", StaticFiles(directory=Path(__file__).parent.parent / "frontend", html=True))
