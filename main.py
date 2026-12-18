import base64, hashlib, hmac, json, os, secrets, sqlite3, threading, time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

DB = os.getenv("DB", "smartcanteen.db")
DOMAIN = os.getenv("COLLEGE_DOMAIN", "@college.edu")
ADMIN_PHONE = "".join(ch for ch in os.getenv("ADMIN_PHONE", "") if ch.isdigit())
app = FastAPI(title="UniBite")

def db():
    c = sqlite3.connect(DB, timeout=10, isolation_level=None)
    c.row_factory = sqlite3.Row
    return c

def q(sql, *a):
    c = db()
    try:
        cur = c.execute(sql, a)
        return [dict(r) for r in cur.fetchall()] if cur.description else cur
    finally:
        c.close()

sha = lambda s: hashlib.sha256(s.encode()).hexdigest()
def pw_hash(p, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + ":" + hashlib.scrypt(p.encode(), salt=salt.encode(), n=2**14, r=8, p=1).hex()

SLOTS = ["09:00", "10:45", "12:30", "13:00", "13:30", "16:00"]
def add_slots(c, canteen):
    for t in SLOTS:
        c.execute("INSERT INTO pickup_slots(canteen,time) VALUES(?,?)", (canteen, t))

def next_time(hhmm):
    h, m = map(int, hhmm.split(":"))
    n = time.localtime()
    t = time.mktime((n.tm_year, n.tm_mon, n.tm_mday, h, m, 0, 0, 0, -1))
    return t if t > time.time() + 600 else t + 86400  # 10 min notice, else tomorrow

lock = threading.Lock()

def init():
    c = db()
    c.executescript(open("schema.sql").read())
    if not c.execute("SELECT 1 FROM canteens").fetchone():
        menu = {"Main Block Canteen": [("Idli", 30), ("Masala Dosa", 45), ("Tea", 10)],
                "Library Cafe": [("Veg Sandwich", 40), ("Cold Coffee", 50)],
                "Hostel Mess Counter": [("Veg Meals", 70), ("Egg Fried Rice", 80)]}
        for i, (name, items) in enumerate(menu.items(), 1):
            c.execute("INSERT INTO canteens(id,name) VALUES(?,?)", (i, name))
            for n, p in items:
                c.execute("INSERT INTO food_items(canteen,name,price) VALUES(?,?,?)", (i, n, p))
            add_slots(c, i)
    # Add missing demo accounts without replacing passwords in an existing database.
    for email, role, canteen in [("admin", "admin", None)] + [(f"vendor{i}", "vendor", i) for i in (1, 2, 3)]:
        address = email + DOMAIN
        if not c.execute("SELECT 1 FROM users WHERE email=?", (address,)).fetchone():
            c.execute("INSERT INTO users(email,pw,role,canteen,verified) VALUES(?,?,?,?,1)",
                      (address, pw_hash("Demo@1234"), role, canteen))
    c.close()
init()

def log(user, kind):
    q("INSERT INTO security_events(user,kind,at) VALUES(?,?,?)", user, kind, time.time())

def fail(user, kind, code, msg):
    log(user, kind)
    raise HTTPException(code, msg)

hits = {}
def limit(key, n=8, sec=60):
    now = time.time()
    hits[key] = [t for t in hits.get(key, []) if now - t < sec] + [now]
    if len(hits[key]) > n:
        raise HTTPException(429, "Too many attempts. Wait a minute.")

def role(*roles):
    def dep(authorization: str = Header("")):
        r = q("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user WHERE s.token=? AND s.exp>?",
              sha(authorization), time.time())
        if not r:
            raise HTTPException(401, "Please log in")
        if r[0]["role"] not in roles:
            fail(r[0]["id"], "forbidden_access", 403, "Not allowed")
        return r[0]
    return dep

class Cred(BaseModel):
    email: str
    password: str = Field(min_length=8, max_length=64)
class LoginCred(BaseModel):
    identifier: str
    password: str = Field(min_length=8, max_length=64)
class Otp(BaseModel):
    email: str
    otp: str
class Item(BaseModel):
    id: int
    qty: int = Field(ge=1, le=5)
class Order(BaseModel):
    slot: int
    items: list[Item] = Field(min_length=1, max_length=10)
class Redeem(BaseModel):
    code: str

@app.get("/")
def home():
    return FileResponse("static/index.html")

@app.post("/api/register")
def register(c: Cred):
    email = c.email.strip().lower()
    limit("reg" + email, 3)
    if not email.endswith(DOMAIN):
        raise HTTPException(400, f"Use your {DOMAIN} email")
    if q("SELECT 1 FROM users WHERE email=? AND verified=1", email):
        raise HTTPException(400, "Account exists. Log in.")
    otp = f"{secrets.randbelow(10**6):06}"
    q("DELETE FROM users WHERE email=? AND verified=0", email)
    q("INSERT INTO users(email,pw,role,verified,otp,otp_exp) VALUES(?,?,'student',0,?,?)",
      email, pw_hash(c.password), sha(otp), time.time() + 300)
    print(f"[DEMO] OTP for {email}: {otp}", flush=True)  # replace with real email sending
    return {"msg": "Demo OTP ready. It is valid for 5 minutes.", "otp": otp}

@app.post("/api/verify")
def verify(v: Otp):
    email = v.email.strip().lower()
    r = q("SELECT * FROM users WHERE email=? AND verified=0", email)
    if not r:
        if q("SELECT 1 FROM users WHERE email=? AND verified=1", email):
            raise HTTPException(400, "Account already verified. Log in.")
        raise HTTPException(400, "No pending registration. Register again to get a new OTP.")
    if r[0]["otp_exp"] < time.time() or r[0]["tries"] >= 5:
        raise HTTPException(400, "OTP expired. Register again.")
    if not hmac.compare_digest(r[0]["otp"], sha(v.otp)):
        q("UPDATE users SET tries=tries+1 WHERE id=?", r[0]["id"])
        raise HTTPException(400, "Wrong OTP")
    q("UPDATE users SET verified=1, otp=NULL WHERE id=?", r[0]["id"])
    return {"msg": "Verified. Log in now."}

@app.post("/api/login")
def login(c: LoginCred):
    identifier = c.identifier.strip()
    limit("login" + identifier.lower(), 5)
    if "@" in identifier:
        r = q("SELECT * FROM users WHERE email=? AND verified=1", identifier.lower())
    else:
        if not ADMIN_PHONE:
            raise HTTPException(503, "Administrator mobile login is not configured. Use the admin email or set ADMIN_PHONE before starting the server.")
        phone = "".join(ch for ch in identifier if ch.isdigit())
        r = []
        if ADMIN_PHONE and 8 <= len(ADMIN_PHONE) <= 15 and hmac.compare_digest(phone, ADMIN_PHONE):
            r = q("SELECT * FROM users WHERE role='admin' AND verified=1 ORDER BY id LIMIT 1")
    if not r or not hmac.compare_digest(pw_hash(c.password, r[0]["pw"].split(":")[0]), r[0]["pw"]):
        fail(r[0]["id"] if r else None, "failed_login", 401, "Wrong email/mobile number or password")
    token = secrets.token_urlsafe(32)
    q("INSERT INTO sessions VALUES(?,?,?)", sha(token), r[0]["id"], time.time() + 8 * 3600)
    return {"token": token, "role": r[0]["role"], "canteen": r[0]["canteen"]}

@app.get("/api/menu")
def menu():
    return q("SELECT food_items.*, canteens.name canteen_name FROM food_items JOIN canteens ON canteens.id=food_items.canteen ORDER BY canteen")

@app.get("/api/canteens")
def canteen_list():
    return q("SELECT id,name FROM canteens ORDER BY name")

@app.post("/api/orders")
def place(o: Order, u=Depends(role("student"))):
    with lock:  # one server process: stops two orders taking the last place
        return create(o, u)

def create(o, u):
    raise HTTPException(410, "Online payment is required. Start checkout through /api/payments/create.")

def quote(o, u, ignore_intent=None, pickup=None):
    want = {}
    for i in o.items:
        want[i.id] = want.get(i.id, 0) + i.qty
    food = {f["id"]: f for f in q("SELECT * FROM food_items")}
    if any(i not in food or n > 5 for i, n in want.items()):
        raise HTTPException(400, "Invalid item or quantity (max 5)")
    canteens = {food[i]["canteen"] for i in want}
    if len(canteens) != 1:
        raise HTTPException(400, "One canteen per order")
    if any(not food[i]["available"] for i in want):
        raise HTTPException(409, "An item is sold out")
    cid = next(iter(canteens))
    slot = q("SELECT * FROM pickup_slots WHERE id=? AND canteen=?", o.slot, cid)
    if not slot:
        raise HTTPException(400, "Choose a pickup time for this canteen")
    pickup = pickup if pickup is not None else next_time(slot[0]["time"])
    pending_sql = "SELECT COUNT(*) n FROM payment_intents WHERE slot=? AND pickup=? AND status='pending' AND expires>?"
    pending_args = [o.slot, pickup, time.time()]
    if ignore_intent:
        pending_sql += " AND id!=?"
        pending_args.append(ignore_intent)
    pending = q(pending_sql, *pending_args)[0]["n"]
    if q("SELECT COUNT(*) n FROM orders WHERE slot=? AND pickup=? AND status!='cancelled'", o.slot, pickup)[0]["n"] + pending >= slot[0]["max_orders"]:
        raise HTTPException(409, "That time slot is full")
    text = ", ".join(f"{food[i]['name']} x{n}" for i, n in sorted(want.items()))
    total = sum(food[i]["price"] * n for i, n in want.items())  # server-side price
    if q("SELECT COUNT(*) n FROM orders WHERE user=? AND status='cancelled' AND created>?", u["id"], time.time() - 86400)[0]["n"] >= 3:
        fail(u["id"], "blocked_after_cancellations", 403, "Ordering paused: 3 cancellations today. Ask admin.")
    if q("SELECT 1 FROM orders WHERE user=? AND items=? AND status!='cancelled' AND created>?", u["id"], text, time.time() - 120):
        fail(u["id"], "duplicate_order", 409, "Same order placed under 2 minutes ago")
    pending_orders = q("SELECT COUNT(*) n FROM payment_intents WHERE user=? AND status='pending' AND expires>?",
                       u["id"], time.time())[0]["n"]
    if q("SELECT COUNT(*) n FROM orders WHERE user=? AND status IN('placed','preparing','ready')", u["id"])[0]["n"] + pending_orders >= 3:
        raise HTTPException(409, "You already have 3 open orders")
    return {"want": want, "food": food, "canteen": cid, "slot": slot, "pickup": pickup, "text": text, "total": total}

RAZORPAY_KEY_ID = os.getenv("RAZORPAY_KEY_ID", "")
RAZORPAY_KEY_SECRET = os.getenv("RAZORPAY_KEY_SECRET", "")
RAZORPAY_API = "https://api.razorpay.com/v1"

def razorpay_request(path, method="GET", payload=None):
    if not RAZORPAY_KEY_ID or not RAZORPAY_KEY_SECRET:
        raise HTTPException(503, "Online payments are not configured. Set RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET on the server.")
    auth = base64.b64encode(f"{RAZORPAY_KEY_ID}:{RAZORPAY_KEY_SECRET}".encode()).decode()
    body = json.dumps(payload).encode() if payload is not None else None
    request = Request(RAZORPAY_API + path, data=body, method=method,
                      headers={"Authorization": "Basic " + auth, "Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=15) as response:
            return json.loads(response.read().decode())
    except HTTPError as exc:
        raise HTTPException(502, "Payment provider rejected the request. Check the Razorpay account configuration.") from exc
    except (URLError, TimeoutError) as exc:
        raise HTTPException(502, "Could not reach the payment provider. Please try again.") from exc

def refund_captured(intent, payment_id, reason):
    q("UPDATE payment_intents SET status='refund_pending' WHERE id=? AND status='pending'", intent["id"])
    try:
        razorpay_request("/payments/" + payment_id + "/refund", "POST",
                         {"amount": intent["total"] * 100, "notes": {"reason": reason[:200]}})
    except HTTPException as exc:
        raise HTTPException(502, f"Payment captured but the order could not be placed and an automatic refund failed. Contact the canteen administrator with payment ID {payment_id}.") from exc
    q("UPDATE payment_intents SET status='refunded' WHERE id=?", intent["id"])
    raise HTTPException(409, "Payment was captured, but the order is unavailable. A refund was requested; try again later.")

class PaymentVerification(BaseModel):
    razorpay_order_id: str
    razorpay_payment_id: str
    razorpay_signature: str

@app.post("/api/payments/create")
def create_payment(o: Order, u=Depends(role("student"))):
    limit(f"order{u['id']}", 5)
    with lock:
        q("DELETE FROM payment_intents WHERE status='pending' AND expires<=?", time.time())
        details = quote(o, u)
        gateway_order = razorpay_request("/orders", "POST", {
            "amount": details["total"] * 100,
            "currency": "INR",
            "receipt": "canteen-" + secrets.token_hex(8),
            "notes": {"user_id": str(u["id"]), "canteen_id": str(details["canteen"])}
        })
        if not gateway_order.get("id") or gateway_order.get("amount") != details["total"] * 100 or gateway_order.get("currency") != "INR":
            raise HTTPException(502, "Payment provider returned an invalid checkout order")
        expires = time.time() + 900
        q("INSERT INTO payment_intents(user,gateway_order_id,canteen,slot,pickup,items,total,expires,status) VALUES(?,?,?,?,?,?,?,?,'pending')",
          u["id"], gateway_order["id"], details["canteen"], o.slot, details["pickup"],
          json.dumps([{"id": item.id, "qty": item.qty} for item in o.items]),
          details["total"], expires)
    return {"key_id": RAZORPAY_KEY_ID, "razorpay_order_id": gateway_order["id"],
            "amount": gateway_order["amount"], "currency": gateway_order["currency"]}

@app.post("/api/payments/verify")
def verify_payment(v: PaymentVerification, u=Depends(role("student"))):
    with lock:
        intents = q("SELECT * FROM payment_intents WHERE gateway_order_id=? AND user=?",
                    v.razorpay_order_id, u["id"])
        if not intents:
            raise HTTPException(404, "Payment checkout not found")
        intent = intents[0]
        if intent["status"] == "complete":
            return json.loads(intent["result"])
        if intent["status"] != "pending":
            raise HTTPException(409, "Payment checkout has already been processed")
        if intent["expires"] < time.time():
            q("UPDATE payment_intents SET status='expired' WHERE id=?", intent["id"])
            raise HTTPException(400, "Payment checkout expired. Start a new order.")
        expected = hmac.new(RAZORPAY_KEY_SECRET.encode(),
                            f"{v.razorpay_order_id}|{v.razorpay_payment_id}".encode(),
                            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, v.razorpay_signature):
            raise HTTPException(400, "Payment signature is invalid")
        payment = razorpay_request("/payments/" + v.razorpay_payment_id)
        if payment.get("order_id") != v.razorpay_order_id or payment.get("amount") != intent["total"] * 100 or payment.get("currency") != "INR":
            raise HTTPException(400, "Payment details do not match this order")
        if payment.get("status") == "authorized":
            razorpay_request("/payments/" + v.razorpay_payment_id + "/capture", "POST",
                             {"amount": intent["total"] * 100, "currency": "INR"})
            payment = razorpay_request("/payments/" + v.razorpay_payment_id)
        if payment.get("status") != "captured":
            raise HTTPException(400, "Payment has not been captured")

        payload = json.loads(intent["items"])
        order_request = Order(slot=intent["slot"], items=payload)
        user = q("SELECT * FROM users WHERE id=?", u["id"])[0]
        try:
            details = quote(order_request, user, ignore_intent=intent["id"], pickup=intent["pickup"])
        except HTTPException as exc:
            refund_captured(intent, v.razorpay_payment_id, exc.detail)
        if details["total"] != intent["total"] or details["canteen"] != intent["canteen"]:
            refund_captured(intent, v.razorpay_payment_id, "Menu or order availability changed")
        code = secrets.token_urlsafe(8)
        expires = intent["pickup"] + 3600
        connection = db()
        db_error = None
        try:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                "INSERT INTO orders(user,canteen,slot,pickup,items,total,status,paid,code,exp,created) VALUES(?,?,?,?,?,?,'placed',1,?,?,?)",
                (u["id"], details["canteen"], intent["slot"], intent["pickup"], details["text"],
                 details["total"], sha(code), expires, time.time()))
            order_id = cursor.lastrowid
            for item_id, quantity in details["want"].items():
                connection.execute("INSERT INTO order_items VALUES(?,?,?,?)",
                                   (order_id, item_id, quantity, details["food"][item_id]["price"]))
            result = {"id": order_id, "total": details["total"], "code": code}
            connection.execute("UPDATE payment_intents SET status='complete',result=? WHERE id=?",
                               (json.dumps(result), intent["id"]))
            connection.commit()
        except Exception as exc:
            connection.rollback()
            db_error = exc
        finally:
            connection.close()
        if db_error:
            refund_captured(intent, v.razorpay_payment_id, "Order could not be saved")
    return result

@app.get("/api/orders")
def orders(u=Depends(role("student", "vendor", "admin"))):
    col = {"student": ("user", u["id"]), "vendor": ("canteen", u["canteen"])}.get(u["role"])
    cols = "id,items,total,status,paid,strftime('%d %b %H:%M',pickup,'unixepoch','localtime') pickup_at"
    if col:
        return q(f"SELECT {cols} FROM orders WHERE {col[0]}=? ORDER BY pickup, id", col[1])
    return q(f"SELECT {cols} FROM orders ORDER BY pickup, id")

@app.post("/api/orders/{oid}/cancel")
def cancel(oid: int, u=Depends(role("student"))):
    if q("UPDATE orders SET status='cancelled' WHERE id=? AND user=? AND status='placed' AND paid=0", oid, u["id"]).rowcount != 1:
        raise HTTPException(409, "Paid orders cannot be cancelled here; contact the canteen administrator about a refund.")
    log(u["id"], "order_cancelled")
    return {"msg": "Cancelled"}

@app.post("/api/orders/{oid}/{step}")
def advance(oid: int, step: str, u=Depends(role("vendor"))):
    prev = {"preparing": "placed", "ready": "preparing"}.get(step)
    if not prev or q("UPDATE orders SET status=? WHERE id=? AND canteen=? AND status=?", step, oid, u["canteen"], prev).rowcount != 1:
        raise HTTPException(409, "Invalid status change")
    return {"msg": step}

@app.post("/api/redeem")
def redeem(r: Redeem, u=Depends(role("vendor"))):
    limit(f"redeem{u['id']}", 20)
    # single atomic update, so a code cannot be used twice; vendor confirms cash taken
    done = q("UPDATE orders SET status='collected', paid=1 WHERE code=? AND canteen=? AND status='ready' AND exp>?",
             sha(r.code.strip()), u["canteen"], time.time())
    if done.rowcount != 1:
        fail(u["id"], "bad_pickup_code", 400, "Invalid, used, expired or not-ready code")
    return {"msg": "Order collected"}

@app.get("/api/events")
def events(u=Depends(role("admin"))):
    return q("SELECT e.kind, u.email, datetime(e.at,'unixepoch','localtime') at FROM security_events e LEFT JOIN users u ON u.id=e.user ORDER BY e.id DESC LIMIT 50")

class Food(BaseModel):
    name: str = Field(min_length=2, max_length=40)
    price: int = Field(ge=1, le=1000)
    available: bool = True
class Canteen(BaseModel):
    name: str = Field(min_length=2, max_length=40)
    email: str
    password: str = Field(min_length=8, max_length=64)
class CanteenName(BaseModel):
    name: str = Field(min_length=2, max_length=40)

@app.get("/api/slots")
def slots():
    return q("SELECT * FROM pickup_slots ORDER BY canteen, time")

@app.post("/api/admin/food")
def add_admin_food(canteen: int, f: Food, u=Depends(role("admin"))):
    if not q("SELECT 1 FROM canteens WHERE id=?", canteen):
        raise HTTPException(404, "Canteen not found")
    q("INSERT INTO food_items(canteen,name,price,available) VALUES(?,?,?,?)", canteen, f.name, f.price, f.available)
    return {"msg": "Item added"}

@app.put("/api/admin/food/{fid}")
def edit_admin_food(fid: int, f: Food, u=Depends(role("admin"))):
    if q("UPDATE food_items SET name=?,price=?,available=? WHERE id=?",
         f.name, f.price, f.available, fid).rowcount != 1:
        raise HTTPException(404, "Food item not found")
    return {"msg": "Saved"}

@app.delete("/api/admin/food/{fid}")
def remove_admin_food(fid: int, u=Depends(role("admin"))):
    if q("DELETE FROM food_items WHERE id=?", fid).rowcount != 1:
        raise HTTPException(404, "Food item not found")
    return {"msg": "Item removed"}

@app.post("/api/admin/canteens")
def add_canteen(n: Canteen, u=Depends(role("admin"))):
    email = n.email.strip().lower()
    if not email.endswith(DOMAIN) or q("SELECT 1 FROM users WHERE email=?", email):
        raise HTTPException(400, "Use a new college email for the staff account")
    cid = q("INSERT INTO canteens(name) VALUES(?)", n.name).lastrowid
    c = db(); add_slots(c, cid); c.close()
    q("INSERT INTO users(email,pw,role,canteen,verified) VALUES(?,?,'vendor',?,1)", email, pw_hash(n.password), cid)
    return {"msg": "Canteen and staff account created"}

@app.put("/api/admin/canteens/{cid}")
def rename_canteen(cid: int, n: CanteenName, u=Depends(role("admin"))):
    if q("UPDATE canteens SET name=? WHERE id=?", n.name, cid).rowcount != 1:
        raise HTTPException(404, "Canteen not found")
    return {"msg": "Canteen name updated"}

@app.get("/api/admin/report")
def report(u=Depends(role("admin"))):
    return q("SELECT c.name, COUNT(o.id) orders, COALESCE(SUM(o.total*o.paid),0) cash FROM canteens c LEFT JOIN orders o ON o.canteen=c.id GROUP BY c.id")
