import os, re, json, time, sqlite3, secrets, hashlib, hmac, mimetypes
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
ROOT = os.path.dirname(os.path.abspath(__file__))
if os.path.exists(f"{ROOT}/.env"):
    for l in open(f"{ROOT}/.env"):
        if "=" in l and l[0] != "#": os.environ.setdefault(*l.strip().split("=", 1))
CODES = {r: os.environ.get(f"{r.upper()}_CODE") for r in ("mod", "audio", "owner")}
DATA = os.environ.get("DATA_DIR", f"{ROOT}/data")
MAX = int(os.environ.get("MAX_MB", 200)) * 1048576
TYPES = {"mod": ("apk", (".apk",)), "audio": ("audio", (".mp3", ".wav", ".ogg", ".m4a"))}
os.makedirs(f"{DATA}/files", exist_ok=True)

def q(sql, *a):
    c = sqlite3.connect(f"{DATA}/vmp.db", timeout=10); c.row_factory = sqlite3.Row
    try:
        with c:
            cur = c.execute(sql, a)
            return [dict(r) for r in cur.fetchall()] if cur.description else cur.lastrowid
    finally: c.close()
for s in """users(id INTEGER PRIMARY KEY,name TEXT,role TEXT,hash TEXT,salt TEXT,active INT DEFAULT 1,created REAL,UNIQUE(name,role))
sessions(token TEXT PRIMARY KEY,user INT,expires REAL)
items(id INTEGER PRIMARY KEY,kind TEXT,title TEXT,description TEXT,version TEXT,category TEXT,path TEXT,ext TEXT,size INT,uploader INT,status TEXT DEFAULT 'live',featured INT DEFAULT 0,downloads INT DEFAULT 0,created REAL)
downloads(id INTEGER PRIMARY KEY,item INT,created REAL)
news(id INTEGER PRIMARY KEY,title TEXT,content TEXT,pinned INT DEFAULT 0,created REAL)
logs(id INTEGER PRIMARY KEY,owner INT,item INT,action TEXT,reason TEXT,created REAL)""".split("\n"):
    q("CREATE TABLE IF NOT EXISTS " + s)
hits = {}
class Err(Exception): pass

class H(BaseHTTPRequestHandler):
    timeout = 120
    def send(self, body, code=200, type="application/json", extra={}):
        if type == "application/json": body = json.dumps(body).encode()
        self.send_response(code)
        for k, v in {"Content-Type": type, "Content-Length": len(body), "X-Content-Type-Options": "nosniff", **extra}.items():
            self.send_header(k, str(v))
        self.end_headers(); self.wfile.write(body)
    def user(self):
        t = SimpleCookie(self.headers.get("Cookie", "")).get("s")
        r = t and q("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user WHERE token=? AND expires>? AND active=1", t.value, time.time())
        return r[0] if r else None
    def need(self, *roles):
        u = self.user()
        if not u: raise Err(401, "Please sign in")
        if u["role"] not in roles: raise Err(403, "Not allowed")
        return u
    def body(self):
        n = int(self.headers.get("Content-Length", 0))
        if not 0 <= n <= 20000: raise Err(413, "Request too large")
        return json.loads(self.rfile.read(n) or b"{}")
    def handle_any(self):
        try:
            if self.command != "GET" and self.headers.get("X-VMP") != "1": raise Err(403, "Bad request origin")
            u = urlparse(self.path)
            self.route(u.path, {k: v[0] for k, v in parse_qs(u.query).items()})
        except Err as e: self.send({"error": e.args[1]}, e.args[0])
        except (ValueError, KeyError, TypeError): self.send({"error": "Invalid input"}, 400)
        except Exception as e:
            self.log_error("%r", e); self.send({"error": "Server error"}, 500)
    do_GET = do_POST = do_DELETE = handle_any

    def route(self, p, a):
        m = self.command
        if m == "GET" and p == "/":
            return self.send(open(f"{ROOT}/index.html", "rb").read(), type="text/html; charset=utf-8")
        if m == "GET" and p == "/api/home":
            return self.send({"me": (lambda u: u and {k: u[k] for k in ("id", "name", "role")})(self.user()),
                "stats": q("SELECT SUM(kind='apk') apks,SUM(kind='audio') audios,SUM(downloads) downloads FROM items WHERE status='live'")[0],
                "news": q("SELECT * FROM news ORDER BY pinned DESC,created DESC LIMIT 20")})
        if m == "GET" and p == "/api/items":
            where, args = ["status='live'"], []
            if a.get("mine"):
                u = self.need("mod", "audio"); where, args = ["uploader=?"], [u["id"]]
            if a.get("all"): self.need("owner"); where = ["1"]
            for k in ("id", "kind", "category"):
                if a.get(k): where.append(f"i.{k}=?"); args.append(a[k])
            if a.get("q"):
                where.append("(title||' '||description||' '||category) LIKE ?"); args.append(f"%{a['q']}%")
            w = " AND ".join(where)
            order = "featured DESC," if a.get("featured") else ""
            order += "downloads DESC, i.created DESC" if a.get("sort") == "top" else "i.created " + ("ASC" if a.get("sort") == "old" else "DESC")
            page = max(int(a.get("page", 1)), 1)
            return self.send({"total": q(f"SELECT COUNT(*) n FROM items i WHERE {w}", *args)[0]["n"],
                "categories": [r["category"] for r in q("SELECT DISTINCT category FROM items WHERE status='live'")],
                "items": q(f"SELECT i.id,kind,title,description,version,category,size,status,featured,downloads,i.created,name uploader FROM items i JOIN users u ON u.id=uploader WHERE {w} ORDER BY {order} LIMIT 12 OFFSET {(page-1)*12}", *args)})
        x = re.fullmatch(r"/(download|media)/(\d+)", p)
        if m == "GET" and x: return self.file(*x.groups())
        if m == "POST" and p == "/api/login": return self.login(self.body())
        if m == "POST" and p == "/api/logout":
            u = self.need("mod", "audio", "owner"); q("DELETE FROM sessions WHERE user=?", u["id"]); return self.send({})
        if m == "POST" and p == "/api/upload": return self.upload(a)
        x = re.fullmatch(r"/api/items/(\d+)", p)
        if x: return self.change(int(x[1]))
        if p.startswith("/api/owner/"): return self.owner(p[11:])
        raise Err(404, "Not found")

    def login(self, b):
        ip, now = self.client_address[0], time.time()
        hits[ip] = [t for t in hits.get(ip, []) if now - t < 300] + [now]
        if len(hits[ip]) > 10: raise Err(429, "Too many attempts. Wait 5 minutes.")
        role = b["role"]
        if not hmac.compare_digest(str(b["code"]).encode(), CODES[role].encode()): raise Err(401, "Wrong access code")
        name = "owner" if role == "owner" else str(b["name"]).strip()[:30]
        pw = "" if role == "owner" else str(b["password"])
        if role != "owner" and (not name or len(pw) < 8): raise Err(400, "Enter a name and a password of 8+ characters")
        r = q("SELECT * FROM users WHERE name=? AND role=?", name, role)
        salt = r[0]["salt"] if r else secrets.token_hex(16)
        h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 200000).hex()
        if r:
            if not r[0]["active"]: raise Err(403, "Account suspended")
            if not hmac.compare_digest(h, r[0]["hash"]): raise Err(401, "Wrong password")
            uid = r[0]["id"]
        else: uid = q("INSERT INTO users(name,role,hash,salt,created) VALUES(?,?,?,?,?)", name, role, h, salt, now)
        t = secrets.token_urlsafe(32)
        q("INSERT INTO sessions VALUES(?,?,?)", t, uid, now + 43200)
        secure = "; Secure" if os.environ.get("COOKIE_SECURE") == "1" else ""
        self.send({}, extra={"Set-Cookie": f"s={t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200{secure}"})

    def upload(self, a):
        u = self.need("mod", "audio")
        kind, exts = TYPES[u["role"]]
        ext = os.path.splitext(a["filename"])[1].lower()
        n = int(self.headers.get("Content-Length", 0))
        if ext not in exts: raise Err(415, "Allowed: " + ", ".join(exts))
        if not 0 < n <= MAX: raise Err(413, f"File must be under {MAX // 1048576} MB")
        title = a["title"].strip()[:80]
        if not title: raise Err(400, "Title required")
        head = self.rfile.read(min(n, 12))
        ok = {".apk": head[:4] == b"PK\x03\x04", ".mp3": head[:3] == b"ID3" or head[:1] == b"\xff",
              ".wav": head[8:12] == b"WAVE", ".ogg": head[:4] == b"OggS", ".m4a": head[4:8] == b"ftyp"}[ext]
        if not ok: raise Err(415, "File content does not match its type")
        path = secrets.token_hex(16); full = f"{DATA}/files/{path}"
        left = n - len(head)
        with open(full, "wb") as f:
            f.write(head)
            while left:
                c = self.rfile.read(min(left, 65536))
                if not c: break
                f.write(c); left -= len(c)
        if left: os.remove(full); raise Err(400, "Upload interrupted")
        q("INSERT INTO items(kind,title,description,version,category,path,ext,size,uploader,created) VALUES(?,?,?,?,?,?,?,?,?,?)",
          kind, title, a.get("description", "")[:1000], a.get("version", "")[:20], a.get("category", "").strip()[:30] or "Other", path, ext, n, u["id"], time.time())
        self.send({})

    def file(self, mode, i):
        r = q("SELECT * FROM items WHERE id=?", i)
        u = self.user()
        if not r or (r[0]["status"] != "live" and not (u and (u["role"] == "owner" or u["id"] == r[0]["uploader"]))):
            raise Err(404, "File unavailable")
        r = r[0]
        if mode == "media" and r["kind"] != "audio": raise Err(404, "No preview")
        full = f"{DATA}/files/{r['path']}"
        if not os.path.exists(full): raise Err(404, "File missing")
        size = os.path.getsize(full); start, end, code = 0, size - 1, 200
        x = re.fullmatch(r"bytes=(\d+)-(\d*)", self.headers.get("Range", ""))
        if x and int(x[1]) < size:
            start, end, code = int(x[1]), min(int(x[2] or end), end), 206
        self.send_response(code)
        self.send_header("Content-Type", mimetypes.guess_type("a" + r["ext"])[0] or "application/octet-stream")
        self.send_header("Content-Length", str(max(end - start + 1, 0)))
        self.send_header("Accept-Ranges", "bytes")
        if code == 206: self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        if mode == "download":
            name = re.sub(r"[^\w.-]+", "_", r["title"], flags=re.A) + r["ext"]
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
            if r["status"] == "live" and code == 200:
                q("UPDATE items SET downloads=downloads+1 WHERE id=?", i)
                q("INSERT INTO downloads(item,created) VALUES(?,?)", i, time.time())
        self.end_headers()
        with open(full, "rb") as f:
            f.seek(start); left = end - start + 1
            while left > 0:
                c = f.read(min(left, 65536)); self.wfile.write(c); left -= len(c)

    def change(self, i):
        u = self.need("mod", "audio", "owner")
        r = q("SELECT * FROM items WHERE id=?", i)
        if not r or (u["role"] != "owner" and r[0]["uploader"] != u["id"]): raise Err(403, "Not your upload")
        if self.command == "DELETE":
            q("DELETE FROM items WHERE id=?", i)
            if os.path.exists(f"{DATA}/files/{r[0]['path']}"): os.remove(f"{DATA}/files/{r[0]['path']}")
            if u["role"] == "owner": self.log(u, i, "delete", "")
        else:
            b = self.body()
            q("UPDATE items SET title=?,description=? WHERE id=?", str(b["title"])[:80], str(b["description"])[:1000], i)
        self.send({})
    def log(self, u, i, action, reason):
        q("INSERT INTO logs(owner,item,action,reason,created) VALUES(?,?,?,?,?)", u["id"], i, action, reason, time.time())

    def owner(self, what):
        u = self.need("owner")
        if self.command == "GET":
            return self.send({"creators": q("SELECT u.id,name,role,active,COUNT(i.id) uploads FROM users u LEFT JOIN items i ON i.uploader=u.id WHERE role!='owner' GROUP BY u.id"),
                              "logs": q("SELECT * FROM logs ORDER BY id DESC LIMIT 50")})
        b = self.body()
        if what in ("remove", "restore"):
            reason = str(b.get("reason", "")).strip()[:200]
            if what == "remove" and not reason: raise Err(400, "Give a removal reason")
            q("UPDATE items SET status=? WHERE id=?", "removed" if what == "remove" else "live", b["id"])
            self.log(u, b["id"], what, reason)
        elif what == "feature": q("UPDATE items SET featured=1-featured WHERE id=?", b["id"])
        elif what == "suspend":
            q("UPDATE users SET active=1-active WHERE id=? AND role!='owner'", b["id"])
            q("DELETE FROM sessions WHERE user=?", b["id"])
        elif what == "news": q("INSERT INTO news(title,content,created) VALUES(?,?,?)", str(b["title"])[:100], str(b["content"])[:2000], time.time())
        elif what == "pin": q("UPDATE news SET pinned=1-pinned WHERE id=?", b["id"])
        elif what == "unnews": q("DELETE FROM news WHERE id=?", b["id"])
        else: raise Err(404, "Not found")
        self.send({})

if __name__ == "__main__":
    if not all(CODES.values()): raise SystemExit("Set MOD_CODE, AUDIO_CODE and OWNER_CODE in .env")
    port = int(os.environ.get("PORT", 8000))
    print(f"VMP HUB on http://localhost:{port}")
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
