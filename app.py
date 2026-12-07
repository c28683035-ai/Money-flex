import os, re, secrets, sqlite3, time, hashlib, hmac
from flask import Flask, request, jsonify

app = Flask(__name__)

OWNER_PASSWORD = "GatewayX@2026"
OWNER_API_KEY = os.environ.get("OWNER_API_KEY") or ("own_" + secrets.token_urlsafe(24))
DB = "paymentgateway.db"
ORDER_TTL = 1800
PORT = int(os.environ.get("PORT", 10000))

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        user_id TEXT PRIMARY KEY, password_hash TEXT, password_salt TEXT,
        bank_name TEXT, api_key TEXT UNIQUE, blocked INTEGER DEFAULT 0,
        revoked INTEGER DEFAULT 0, created INT
    );
    CREATE TABLE IF NOT EXISTS orders(
        api_key TEXT, order_id TEXT, amount REAL, status TEXT, utr TEXT,
        platform TEXT, created INT,
        PRIMARY KEY (api_key, order_id)
    );
    CREATE TABLE IF NOT EXISTS sms_log(
        id INTEGER PRIMARY KEY, api_key TEXT, sender TEXT, body TEXT,
        amount REAL, utr TEXT, status TEXT, ts INT
    );
    CREATE TABLE IF NOT EXISTS usage_log(
        id INTEGER PRIMARY KEY, api_key TEXT, endpoint TEXT, platform TEXT,
        ip TEXT, user_agent TEXT, ts INT
    );
    """)

# ---------- Password hashing (PBKDF2, no external deps) ----------
def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000)
    return h.hex(), salt

def verify_password(password, stored_hash, salt):
    h, _ = hash_password(password, salt)
    return hmac.compare_digest(h, stored_hash)

def owner_ok():
    return secrets.compare_digest(request.headers.get("X-Owner-Password", ""), OWNER_PASSWORD)

def owner_api_ok():
    return secrets.compare_digest(request.headers.get("X-Owner-Api-Key", ""), OWNER_API_KEY)

def get_user_by_key(api_key):
    with db() as c:
        return c.execute("SELECT * FROM users WHERE api_key=?", (api_key,)).fetchone()

def auth_key_lenient():
    api_key = request.headers.get("X-API-Key", "")
    row = get_user_by_key(api_key)
    if not row:
        return None, (jsonify(error="invalid api key"), 401)
    if row["blocked"]:
        return None, (jsonify(error="Your account has been blocked by the administrator."), 403)
    return row, None

def auth_key():
    row, err = auth_key_lenient()
    if err: return None, err
    if row["revoked"]:
        return None, (jsonify(error="This API key has been revoked. Generate a new one in the app."), 403)
    return row, None

def detect_platform():
    """Figures out where this API call is coming from, based on header/user-agent hints."""
    plat = request.headers.get("X-Platform", "").strip()
    if plat:
        return plat
    ua = request.headers.get("User-Agent", "").lower()
    if "okhttp" in ua or "payment-gateway-android" in ua:
        return "android_app"
    if "python-telegram-bot" in ua or "telegrambot" in ua:
        return "telegram_bot"
    if "mozilla" in ua or "chrome" in ua or "safari" in ua:
        return "web_browser"
    return "unknown"

def log_usage(api_key, endpoint):
    with db() as c:
        c.execute("INSERT INTO usage_log(api_key,endpoint,platform,ip,user_agent,ts) VALUES(?,?,?,?,?,?)",
                  (api_key, endpoint, detect_platform(),
                   request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0],
                   request.headers.get("User-Agent", "")[:200], int(time.time())))

def make_order(api_key, oid, base, platform="unknown"):
    now = int(time.time())
    with db() as c:
        c.execute("UPDATE orders SET status='expired' WHERE api_key=? AND status='pending' AND created<?",
                  (api_key, now - ORDER_TTL))
        for n in range(100):
            amt = round(base + n * 0.01, 2)
            if not c.execute("SELECT 1 FROM orders WHERE api_key=? AND status='pending' AND amount=?",
                              (api_key, amt)).fetchone():
                break
        else:
            return None, "too many pending orders"
        try:
            c.execute("INSERT INTO orders VALUES(?,?,?,?,?,?,?)",
                      (api_key, oid, amt, "pending", None, platform, now))
        except sqlite3.IntegrityError:
            return None, "order_id already exists"
    return amt, None

@app.get("/health")
def health():
    return jsonify(status="ok")

# ---------- Auth: Create Account / Login ----------
@app.post("/auth/signup")
def signup():
    d = request.get_json(force=True)
    user_id = str(d.get("user_id", "")).strip().lower()
    password = str(d.get("password", ""))
    bank_name = str(d.get("bank_name", "")).strip().upper()
    if not user_id or not password or not bank_name:
        return jsonify(error="user_id, password and bank_name are required"), 400
    if len(password) < 6:
        return jsonify(error="Password must be at least 6 characters"), 400
    with db() as c:
        existing = c.execute("SELECT 1 FROM users WHERE user_id=?", (user_id,)).fetchone()
        if existing:
            return jsonify(error="An account with this ID already exists. Please login."), 409
        pw_hash, salt = hash_password(password)
        api_key = "pgw_" + secrets.token_urlsafe(24)
        c.execute("""INSERT INTO users(user_id,password_hash,password_salt,bank_name,api_key,
                     blocked,revoked,created) VALUES(?,?,?,?,?,0,0,?)""",
                  (user_id, pw_hash, salt, bank_name, api_key, int(time.time())))
    return jsonify(user_id=user_id, api_key=api_key, bank_name=bank_name)

@app.post("/auth/login")
def login():
    d = request.get_json(force=True)
    user_id = str(d.get("user_id", "")).strip().lower()
    password = str(d.get("password", ""))
    with db() as c:
        row = c.execute("SELECT * FROM users WHERE user_id=?", (user_id,)).fetchone()
    if not row or not verify_password(password, row["password_hash"], row["password_salt"]):
        return jsonify(error="Invalid ID or password"), 401
    if row["blocked"]:
        return jsonify(error="Your account has been blocked by the administrator."), 403
    return jsonify(user_id=row["user_id"], api_key=row["api_key"], bank_name=row["bank_name"],
                   revoked=bool(row["revoked"]))

# ---------- Self-service API key management ----------
@app.post("/api/key/regenerate")
def api_key_regenerate():
    row, err = auth_key_lenient()
    if err: return err
    old_key = row["api_key"]
    new_key = "pgw_" + secrets.token_urlsafe(24)
    with db() as c:
        c.execute("UPDATE users SET api_key=?, revoked=0 WHERE user_id=?", (new_key, row["user_id"]))
        c.execute("UPDATE orders SET api_key=? WHERE api_key=?", (new_key, old_key))
        c.execute("UPDATE sms_log SET api_key=? WHERE api_key=?", (new_key, old_key))
        c.execute("UPDATE usage_log SET api_key=? WHERE api_key=?", (new_key, old_key))
    return jsonify(api_key=new_key)

@app.post("/api/key/revoke")
def api_key_revoke():
    row, err = auth_key_lenient()
    if err: return err
    with db() as c:
        c.execute("UPDATE users SET revoked=1 WHERE api_key=?", (row["api_key"],))
    return jsonify(status="revoked")

# ---------- Phone app pushes bank SMS ----------
@app.post("/device/sms")
def device_sms():
    row, err = auth_key()
    if err: return err
    d = request.get_json(force=True)
    body, sender = d.get("body", ""), d.get("sender", "")
    bank = row["bank_name"]
    api_key = row["api_key"]
    now = int(time.time())

    if bank and bank not in sender.upper():
        with db() as c:
            c.execute("INSERT INTO sms_log(api_key,sender,body,amount,utr,status,ts) VALUES(?,?,?,?,?,?,?)",
                      (api_key, sender, body[:300], None, None, "sender not allowed", now))
        return jsonify(status="sender not allowed")

    if not re.search(r"credited|received|deposited", body, re.I) or re.search(r"debited", body, re.I):
        with db() as c:
            c.execute("INSERT INTO sms_log(api_key,sender,body,amount,utr,status,ts) VALUES(?,?,?,?,?,?,?)",
                      (api_key, sender, body[:300], None, None, "ignored (not a credit sms)", now))
        return jsonify(status="ignored")

    m = re.search(r"(?:Rs\.?|INR|₹)\s*([\d,]+(?:\.\d{1,2})?)", body, re.I)
    if not m:
        with db() as c:
            c.execute("INSERT INTO sms_log(api_key,sender,body,amount,utr,status,ts) VALUES(?,?,?,?,?,?,?)",
                      (api_key, sender, body[:300], None, None, "amount not found", now))
        return jsonify(status="no amount")

    amount = round(float(m.group(1).replace(",", "")), 2)
    u = re.search(r"(?:UTR|RRN|Txn\s*ID|Ref(?:erence)?(?:\s*No\.?)?)\s*[:\-]?\s*(\d{9,18})", body, re.I)
    utr = u.group(1) if u else None

    with db() as c:
        if utr and c.execute("SELECT 1 FROM sms_log WHERE api_key=? AND utr=? AND status LIKE 'PAID%'",
                              (api_key, utr)).fetchone():
            c.execute("INSERT INTO sms_log(api_key,sender,body,amount,utr,status,ts) VALUES(?,?,?,?,?,?,?)",
                      (api_key, sender, body[:300], amount, utr, "duplicate", now))
            return jsonify(status="duplicate")
        row2 = c.execute("""SELECT order_id FROM orders WHERE api_key=? AND status='pending'
                             AND amount=? AND created>? ORDER BY created LIMIT 1""",
                          (api_key, amount, now - ORDER_TTL)).fetchone()
        if row2:
            c.execute("UPDATE orders SET status='paid', utr=? WHERE api_key=? AND order_id=?",
                      (utr, api_key, row2["order_id"]))
            st = "PAID order " + row2["order_id"]
        else:
            st = "no matching pending order"
        c.execute("INSERT INTO sms_log(api_key,sender,body,amount,utr,status,ts) VALUES(?,?,?,?,?,?,?)",
                  (api_key, sender, body[:300], amount, utr, st, now))
    return jsonify(status="ok")

# ---------- User's own website/bot/app API ----------
@app.post("/api/order")
def api_order():
    row, err = auth_key()
    if err: return err
    log_usage(row["api_key"], "/api/order")
    d = request.get_json(force=True)
    oid = str(d["order_id"])
    platform = detect_platform()
    amt, e = make_order(row["api_key"], oid, round(float(d["amount"]), 2), platform)
    if e: return jsonify(error=e), 409
    return jsonify(order_id=oid, pay_amount=amt)

@app.get("/api/verify/<oid>")
def api_verify(oid):
    row, err = auth_key()
    if err: return err
    log_usage(row["api_key"], "/api/verify")
    with db() as c:
        r = c.execute("SELECT * FROM orders WHERE api_key=? AND order_id=?", (row["api_key"], oid)).fetchone()
    if not r: return jsonify(error="not found"), 404
    return jsonify(order_id=oid, status=r["status"], pay_amount=r["amount"], utr=r["utr"])

@app.get("/api/stats")
def api_stats():
    row, err = auth_key()
    if err: return err
    log_usage(row["api_key"], "/api/stats")
    with db() as c:
        total = c.execute("SELECT COUNT(*) FROM orders WHERE api_key=?", (row["api_key"],)).fetchone()[0]
        pending = c.execute("SELECT COUNT(*) FROM orders WHERE api_key=? AND status='pending'",
                             (row["api_key"],)).fetchone()[0]
        completed = c.execute("SELECT COUNT(*) FROM orders WHERE api_key=? AND status='paid'",
                               (row["api_key"],)).fetchone()[0]
        amount = c.execute("SELECT COALESCE(SUM(amount),0) FROM orders WHERE api_key=? AND status='paid'",
                            (row["api_key"],)).fetchone()[0]
    return jsonify(total_orders=total, pending_orders=pending, completed_orders=completed,
                   total_amount_received=amount, bank_name=row["bank_name"])

@app.get("/api/history")
def api_history():
    row, err = auth_key()
    if err: return err
    with db() as c:
        rows = c.execute("""SELECT order_id, amount, status, utr, platform, created
                             FROM orders WHERE api_key=? ORDER BY created DESC LIMIT 200""",
                          (row["api_key"],)).fetchall()
    return jsonify(orders=[dict(r) for r in rows])

@app.get("/api/usage")
def api_usage():
    """User can see where their own API key has been used (web, app, telegram, etc)."""
    row, err = auth_key()
    if err: return err
    with db() as c:
        rows = c.execute("""SELECT endpoint, platform, ip, ts FROM usage_log
                             WHERE api_key=? ORDER BY ts DESC LIMIT 100""", (row["api_key"],)).fetchall()
        summary = c.execute("""SELECT platform, COUNT(*) as hits FROM usage_log
                                WHERE api_key=? GROUP BY platform""", (row["api_key"],)).fetchall()
    return jsonify(recent=[dict(r) for r in rows], summary={r["platform"]: r["hits"] for r in summary})

# ---------- Owner Panel (web only) — password login ----------
@app.get("/owner/users")
def owner_users():
    if not owner_ok(): return jsonify(error="wrong password"), 401
    with db() as c:
        rows = c.execute("""
            SELECT u.user_id, u.api_key, u.bank_name, u.blocked, u.revoked, u.created,
                   COUNT(o.order_id) AS total,
                   SUM(CASE WHEN o.status='paid' THEN 1 ELSE 0 END) AS paid,
                   SUM(CASE WHEN o.status='pending' THEN 1 ELSE 0 END) AS pending
            FROM users u LEFT JOIN orders o ON o.api_key = u.api_key
            GROUP BY u.api_key ORDER BY u.created DESC
        """).fetchall()
    return jsonify(users=[dict(r) for r in rows])

@app.get("/owner/user_detail/<api_key>")
def owner_user_detail(api_key):
    if not owner_ok(): return jsonify(error="wrong password"), 401
    with db() as c:
        urow = c.execute("SELECT * FROM users WHERE api_key=?", (api_key,)).fetchone()
        if not urow: return jsonify(error="not found"), 404
        orders = c.execute("""SELECT order_id, amount, status, utr, platform, created FROM orders
                               WHERE api_key=? ORDER BY created DESC LIMIT 100""", (api_key,)).fetchall()
        sms = c.execute("""SELECT sender, body, amount, utr, status, ts FROM sms_log
                            WHERE api_key=? ORDER BY ts DESC LIMIT 50""", (api_key,)).fetchall()
        usage = c.execute("""SELECT endpoint, platform, ip, ts FROM usage_log
                              WHERE api_key=? ORDER BY ts DESC LIMIT 100""", (api_key,)).fetchall()
    return jsonify(user_id=urow["user_id"], bank_name=urow["bank_name"],
                   blocked=bool(urow["blocked"]), revoked=bool(urow["revoked"]),
                   orders=[dict(r) for r in orders], sms=[dict(r) for r in sms],
                   usage=[dict(r) for r in usage])

@app.post("/owner/block")
def owner_block():
    if not owner_ok(): return jsonify(error="wrong password"), 401
    d = request.get_json(force=True)
    with db() as c:
        c.execute("UPDATE users SET blocked=1 WHERE api_key=?", (d["api_key"],))
    return jsonify(status="blocked")

@app.post("/owner/unblock")
def owner_unblock():
    if not owner_ok(): return jsonify(error="wrong password"), 401
    d = request.get_json(force=True)
    with db() as c:
        c.execute("UPDATE users SET blocked=0 WHERE api_key=?", (d["api_key"],))
    return jsonify(status="unblocked")

@app.post("/owner/manual_verify")
def owner_manual_verify():
    if not owner_ok(): return jsonify(error="wrong password"), 401
    d = request.get_json(force=True)
    api_key, order_id, utr = d["api_key"], d["order_id"], d.get("utr", "MANUAL")
    with db() as c:
        updated = c.execute("""UPDATE orders SET status='paid', utr=?
                                WHERE api_key=? AND order_id=? AND status IN ('pending','expired')""",
                             (utr, api_key, order_id))
        if updated.rowcount == 0:
            return jsonify(error="order not found or already resolved"), 404
    return jsonify(status="manually verified")

@app.get("/owner/api_key")
def owner_get_api_key():
    if not owner_ok(): return jsonify(error="wrong password"), 401
    return jsonify(owner_api_key=OWNER_API_KEY)

# ---------- Owner API (for using owner data in bots/websites elsewhere) ----------
@app.get("/owner-api/users")
def owner_api_users():
    if not owner_api_ok(): return jsonify(error="invalid owner api key"), 401
    with db() as c:
        rows = c.execute("""
            SELECT u.user_id, u.bank_name, u.blocked,
                   COUNT(o.order_id) AS total,
                   SUM(CASE WHEN o.status='paid' THEN 1 ELSE 0 END) AS paid,
                   SUM(CASE WHEN o.status='pending' THEN 1 ELSE 0 END) AS pending
            FROM users u LEFT JOIN orders o ON o.api_key = u.api_key
            GROUP BY u.api_key ORDER BY u.created DESC
        """).fetchall()
    return jsonify(users=[dict(r) for r in rows])

@app.get("/owner")
def owner_page():
    return r"""<!doctype html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PAYMENT GATEWAY - Owner Panel</title>
<style>
:root{color-scheme:dark;--bg:#000000;--card:#0d0d10;--line:#1f1f26;--txt:#f5f5f7;--dim:#8a8a99;--gold:#d4af37;--ok:#34d399;--bad:#f87171;--blue:#7ec8ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif}
#login{display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;gap:16px;padding:20px}
h2{letter-spacing:3px;color:var(--gold)}
input{padding:14px;width:280px;max-width:80vw;border-radius:12px;border:1px solid var(--line);background:#0a0a0c;color:#fff}
button{padding:11px 18px;border-radius:10px;border:0;background:var(--gold);color:#000;font-weight:700;cursor:pointer;font-size:13px}
#app{display:none;padding:18px}
.topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:18px;margin-bottom:14px}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
.btn2{background:#111;border:1px solid var(--line);color:var(--txt)}
.btn-red{background:var(--bad);color:#fff}
.btn-green{background:var(--ok);color:#07140f}
.uname{font-weight:700;font-size:17px;color:var(--gold)}
.sub{color:var(--dim);font-size:12px;margin:4px 0}
.pill{display:inline-block;padding:3px 10px;border-radius:12px;font-size:11px;font-weight:700}
#modal{position:fixed;inset:0;background:rgba(0,0,0,.92);display:none;align-items:flex-start;justify-content:center;z-index:99;padding:16px;overflow-y:auto}
.modalbox{background:var(--card);border:1px solid var(--line);padding:18px;border-radius:16px;max-width:480px;width:100%;margin-top:20px}
.logitem{border-bottom:1px solid var(--line);padding:8px 0;font-size:12px}
.apikeybox{background:#0a0a0c;border:1px dashed var(--gold);border-radius:10px;padding:12px;font-size:12px;word-break:break-all;color:var(--blue)}
</style></head><body>
<div id="login">
<h2>PAYMENT GATEWAY</h2>
<div class="sub">Owner Control Center</div>
<input id="pw" type="password" placeholder="Owner password">
<button onclick="login()">Enter</button>
</div>
<div id="app">
 <div class="topbar">
  <h2 style="margin:0">OWNER PANEL</h2>
  <button class="btn2" onclick="showOwnerKey()">Owner API Key</button>
 </div>
 <div id="devices"></div>
</div>
<div id="modal"><div class="modalbox" id="modalInner"></div></div>
<script>
let pw="";
function login(){
 pw = document.getElementById('pw').value;
 document.getElementById('login').style.display='none';
 document.getElementById('app').style.display='block';
 loadUsers(); setInterval(loadUsers, 12000);
}
async function showOwnerKey(){
 const r = await fetch('/owner/api_key', {headers:{'X-Owner-Password':pw}});
 const j = await r.json();
 document.getElementById('modalInner').innerHTML = `<h3>Owner API Key</h3>
  <p class="sub">Use this key with header X-Owner-Api-Key to pull all user data into any bot or website.</p>
  <div class="apikeybox">${j.owner_api_key}</div>
  <br><button onclick="closeModal()">Close</button>`;
 document.getElementById('modal').style.display='flex';
}
async function loadUsers(){
 const r = await fetch('/owner/users', {headers:{'X-Owner-Password':pw}});
 const j = await r.json();
 if(j.error){ alert(j.error); return; }
 const box = document.getElementById('devices');
 box.innerHTML = j.users.map(u => `
  <div class="card">
   <div class="uname">${u.user_id}</div>
   <span class="pill" style="background:${u.blocked?'#f871712a':'#34d3992a'};color:${u.blocked?'#f87171':'#34d399'}">${u.blocked?'BLOCKED':'ACTIVE'}</span>
   ${u.revoked?'<span class="pill" style="background:#fbbf242a;color:#fbbf24">SELF-REVOKED</span>':''}
   <div class="sub">Bank: ${u.bank_name}</div>
   <div class="sub">Orders: ${u.total||0} | Paid: ${u.paid||0} | Pending: ${u.pending||0}</div>
   <div class="row">
    <button class="btn2" onclick="viewDetail('${u.api_key}')">View Full Details</button>
    ${u.blocked
      ? `<button class="btn-green" onclick="act('/owner/unblock','${u.api_key}')">Unblock</button>`
      : `<button class="btn-red" onclick="act('/owner/block','${u.api_key}')">Block</button>`}
   </div>
  </div>`).join('') || '<p style="color:#8a8a99">No users yet.</p>';
}
async function act(path, key){
 await fetch(path, {method:'POST', headers:{'X-Owner-Password':pw,'Content-Type':'application/json'}, body: JSON.stringify({api_key:key})});
 loadUsers();
}
async function viewDetail(key){
 const r = await fetch('/owner/user_detail/'+key, {headers:{'X-Owner-Password':pw}});
 const j = await r.json();
 let orders = j.orders.map(o => `
  <div class="logitem">Rs ${o.amount} | <b>${o.status}</b> | ${o.platform} | ${o.order_id}
   ${(o.status==='pending'||o.status==='expired') ? `<br><button class="btn-green" onclick="manualVerify('${key}','${o.order_id}')">Mark Paid</button>` : ''}
  </div>`).join('') || '<p class="sub">No orders.</p>';
 let sms = j.sms.map(s => `
  <div class="logitem">${new Date(s.ts*1000).toLocaleString()} | ${s.sender} | Rs ${s.amount||'-'} | <b>${s.status}</b></div>`).join('') || '<p class="sub">No SMS yet.</p>';
 let usage = j.usage.map(u => `
  <div class="logitem">${new Date(u.ts*1000).toLocaleString()} | ${u.endpoint} | <b>${u.platform}</b> | ${u.ip}</div>`).join('') || '<p class="sub">No API usage yet.</p>';
 document.getElementById('modalInner').innerHTML = `
  <h3>${j.user_id}</h3>
  <p class="sub">Bank: ${j.bank_name}</p>
  <h4>Orders</h4>${orders}
  <h4>Live SMS Log</h4>${sms}
  <h4>API Usage (where used)</h4>${usage}
  <br><button onclick="closeModal()">Close</button>`;
 document.getElementById('modal').style.display='flex';
}
async function manualVerify(key, orderId){
 if(!confirm('Mark this order as paid manually?')) return;
 const r = await fetch('/owner/manual_verify', {method:'POST', headers:{'X-Owner-Password':pw,'Content-Type':'application/json'}, body: JSON.stringify({api_key:key, order_id:orderId})});
 const j = await r.json();
 if(j.error) alert(j.error); else { alert('Verified!'); viewDetail(key); }
}
function closeModal(){ document.getElementById('modal').style.display='none'; }
</script></body></html>"""

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT)
