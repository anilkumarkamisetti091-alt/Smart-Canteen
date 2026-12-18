import base64, hashlib, hmac, json, os, secrets, sqlite3, threading, time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.responses import FileResponse, Response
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

DEFAULT_PAYMENT_MODES = [
    ("cash", "Cash at Counter", 1),
    ("upi", "UPI", 1),
    ("card", "Card", 1),
    ("netbanking", "NetBanking", 1),
    ("razorpay", "Online (Razorpay)", 1),
]


def ensure_college_payment_modes(c, college_key: str):
    """Seed default payment modes for a college if missing."""
    for code, label, enabled in DEFAULT_PAYMENT_MODES:
        c.execute("INSERT OR IGNORE INTO payment_modes(college_key,code,label,enabled) VALUES(?,?,?,?)",
                  (college_key, code, label, enabled))


def init():
    c = db()
    # Migrate legacy payment_modes / payment_account tables lacking college_key before schema.sql.
    pm_cols = [r[1] for r in c.execute("PRAGMA table_info(payment_modes)").fetchall()]
    if pm_cols and "college_key" not in pm_cols:
        old_modes = c.execute("SELECT code, label, enabled FROM payment_modes").fetchall()
        c.execute("DROP TABLE payment_modes")
        c.execute("CREATE TABLE payment_modes(college_key TEXT NOT NULL, code TEXT NOT NULL, label TEXT NOT NULL, enabled INT NOT NULL DEFAULT 1, PRIMARY KEY(college_key, code))")
        for row in old_modes:
            c.execute("INSERT OR IGNORE INTO payment_modes(college_key,code,label,enabled) VALUES('',?,?,?)",
                      (row["code"], row["label"], row["enabled"]))
    pa_cols = [r[1] for r in c.execute("PRAGMA table_info(payment_account)").fetchall()]
    if pa_cols and "college_key" not in pa_cols:
        old_acc = c.execute("SELECT holder_name, upi_id, bank_name, account_number, ifsc, scanner_mime, scanner_data, updated_at FROM payment_account WHERE id=1").fetchone()
        c.execute("DROP TABLE payment_account")
        c.execute("CREATE TABLE payment_account(college_key TEXT PRIMARY KEY, holder_name TEXT DEFAULT '', upi_id TEXT DEFAULT '', bank_name TEXT DEFAULT '', account_number TEXT DEFAULT '', ifsc TEXT DEFAULT '', scanner_mime TEXT DEFAULT '', scanner_data TEXT DEFAULT '', updated_at REAL DEFAULT 0)")
        if old_acc:
            c.execute("INSERT INTO payment_account(college_key,holder_name,upi_id,bank_name,account_number,ifsc,scanner_mime,scanner_data,updated_at) VALUES('',?,?,?,?,?,?,?,?)",
                      tuple(old_acc))
    c.executescript(open("schema.sql").read())
    for tbl, col_defs in [
        ("users", [("phone", "TEXT"), ("college_name", "TEXT DEFAULT ''"), ("college_key", "TEXT DEFAULT ''")]),
        ("canteens", [("college_name", "TEXT DEFAULT ''"), ("college_key", "TEXT DEFAULT ''")]),
        ("orders", [("payment_mode", "TEXT DEFAULT 'cash'"), ("payment_ref", "TEXT DEFAULT ''"), ("college_key", "TEXT DEFAULT ''")]),
    ]:
        existing = {r[1] for r in c.execute(f"PRAGMA table_info({tbl})").fetchall()}
        for col_name, col_type in col_defs:
            if col_name not in existing:
                c.execute(f"ALTER TABLE {tbl} ADD COLUMN {col_name} {col_type}")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_phone ON users(phone) WHERE phone IS NOT NULL")
    # Add missing demo admin account without replacing passwords in an existing database.
    address = "admin" + DOMAIN
    if not c.execute("SELECT 1 FROM users WHERE email=?", (address,)).fetchone():
        c.execute("INSERT INTO users(email,pw,role,canteen,verified) VALUES(?,?,'admin',NULL,1)",
                  (address, pw_hash("Demo@1234")))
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
    college_name: str = Field(min_length=2, max_length=80)
class LoginCred(BaseModel):
    identifier: str
    password: str = Field(min_length=8, max_length=64)
    college_name: str = Field(min_length=2, max_length=80)
class AdminPhoneCred(BaseModel):
    phone: str
    password: str = Field(min_length=8, max_length=64)
    college_name: str = Field(min_length=2, max_length=80)
class Otp(BaseModel):
    email: str
    otp: str
class Item(BaseModel):
    id: int
    qty: int = Field(ge=1, le=5)
class Order(BaseModel):
    slot: int
    items: list[Item] = Field(min_length=1, max_length=10)
    payment_mode: str = "cash"
    payment_ref: str = Field(default="", max_length=64)
class PaymentModeUpdate(BaseModel):
    enabled: bool
class PaymentAccountUpdate(BaseModel):
    holder_name: str = Field(default="", max_length=80)
    upi_id: str = Field(default="", max_length=80)
    bank_name: str = Field(default="", max_length=80)
    account_number: str = Field(default="", max_length=32)
    ifsc: str = Field(default="", max_length=20)
    scanner_data_url: str | None = None
    clear_scanner: bool = False
class Redeem(BaseModel):
    code: str

@app.get("/")
def home():
    return FileResponse("static/index.html")


@app.get("/admin")
def admin_home():
    return FileResponse("static/admin.html")

def normalize_college(raw: str) -> tuple[str, str]:
    """Normalize college name into (display_name, lowercase_key)."""
    name = " ".join(raw.strip().split())
    if len(name) < 2 or len(name) > 80:
        raise HTTPException(400, "Enter your college name (2 to 80 characters).")
    return name, name.lower()


def adopt_legacy_college_data(user_row, college_name: str, college_key: str):
    """Assign a college to a legacy account (and unowned admin data) on first college login."""
    c = db()
    try:
        c.execute("UPDATE users SET college_name=?, college_key=? WHERE id=? AND college_key=''",
                  (college_name, college_key, user_row["id"]))
        if user_row["role"] == "admin":
            c.execute("UPDATE canteens SET college_name=?, college_key=? WHERE college_key=''", (college_name, college_key))
            c.execute("UPDATE orders SET college_key=? WHERE college_key=''", (college_key,))
            if not c.execute("SELECT 1 FROM payment_modes WHERE college_key=?", (college_key,)).fetchone():
                c.execute("UPDATE payment_modes SET college_key=? WHERE college_key=''", (college_key,))
            if not c.execute("SELECT 1 FROM payment_account WHERE college_key=?", (college_key,)).fetchone():
                c.execute("UPDATE payment_account SET college_key=? WHERE college_key=''", (college_key,))
    finally:
        c.close()


INDIA_COLLEGES = [
    # Central / National Institutes across India
    "IIT Bombay (Mumbai)",
    "IIT Delhi (New Delhi)",
    "IIT Madras (Chennai)",
    "IIT Kanpur",
    "IIT Kharagpur",
    "IIT Roorkee",
    "IIT Guwahati",
    "IIT Hyderabad",
    "IIT BHU Varanasi",
    "IIT Indore",
    "IIT Tirupati",
    "IIT Bhubaneswar",
    "IIT Patna",
    "IIT Gandhinagar",
    "IIT Jodhpur",
    "IIT Ropar",
    "IIT Mandi",
    "IIT Dhanbad (ISM)",
    "IIT Palakkad",
    "IIT Bhilai",
    "IIT Goa",
    "IIT Jammu",
    "IIT Dharwad",
    "NIT Trichy (Tiruchirappalli)",
    "NIT Surathkal (Karnataka)",
    "NIT Warangal",
    "NIT Rourkela",
    "NIT Calicut",
    "NIT Durgapur",
    "NIT Kurukshetra",
    "NIT Jaipur (MNIT)",
    "NIT Allahabad (MNNIT)",
    "NIT Nagpur (VNIT)",
    "NIT Bhopal (MANIT)",
    "NIT Surat (SVNIT)",
    "NIT Jalandhar",
    "NIT Jamshedpur",
    "NIT Silchar",
    "NIT Hamirpur",
    "NIT Raipur",
    "NIT Patna",
    "NIT Andhra Pradesh (Tadepalligudem)",
    "NIT Delhi",
    "NIT Goa",
    "NIT Puducherry",
    "NIT Srinagar",
    "NIT Agartala",
    "NIT Meghalaya",
    "NIT Nagaland",
    "NIT Mizoram",
    "NIT Manipur",
    "NIT Arunachal Pradesh",
    "NIT Sikkim",
    "NIT Uttarakhand",
    "IIIT Hyderabad",
    "IIIT Allahabad",
    "IIIT Bangalore",
    "IIIT Delhi",
    "IIITDM Jabalpur",
    "IIITDM Kancheepuram",
    "IIIT Sri City",
    "IISc Bangalore",
    "AIIMS New Delhi",
    "AIIMS Mangalagiri",
    "AIIMS Bhubaneswar",
    "AIIMS Jodhpur",
    "AIIMS Bhopal",
    # Delhi & North India
    "University of Delhi (DU)",
    "Delhi Technological University (DTU)",
    "NSUT Delhi",
    "Jamia Millia Islamia (New Delhi)",
    "Jawaharlal Nehru University (JNU, New Delhi)",
    "Guru Gobind Singh Indraprastha University (GGSIPU, Delhi)",
    "Banaras Hindu University (BHU, Varanasi)",
    "Aligarh Muslim University (AMU)",
    "University of Lucknow",
    "University of Allahabad",
    "AKTU Lucknow",
    "Amity University Noida",
    "Galgotias University (Greater Noida)",
    "Sharda University (Greater Noida)",
    "Panjab University (Chandigarh)",
    "PEC Chandigarh",
    "Thapar Institute of Engineering & Technology (Patiala)",
    "Lovely Professional University (Phagwara)",
    "Chandigarh University",
    "Kurukshetra University",
    "BITS Pilani",
    "University of Rajasthan (Jaipur)",
    "Manipal University Jaipur",
    "University of Kashmir (Srinagar)",
    "University of Jammu",
    "Himachal Pradesh University (Shimla)",
    "Graphic Era University (Dehradun)",
    # Andhra Pradesh & Telangana
    "Andhra University (Visakhapatnam)",
    "JNTU Kakinada",
    "JNTU Anantapur",
    "Sri Venkateswara University (Tirupati)",
    "Acharya Nagarjuna University (Guntur)",
    "KL University (Vaddeswaram)",
    "SRM University AP (Amaravati)",
    "VIT-AP University (Amaravati)",
    "GITAM University (Visakhapatnam)",
    "Gayatri Vidya Parishad College of Engineering (Visakhapatnam)",
    "RVR & JC College of Engineering (Guntur)",
    "Kallam haranadhareddy Institute of Technology(KHIT)",
    "VR Siddhartha Engineering College (Vijayawada)",
    "Vignan's Foundation for Science, Technology & Research (Guntur)",
    "GMR Institute of Technology (Rajam)",
    "SRKR Engineering College (Bhimavaram)",
    "Vasavi College of Engineering (Hyderabad)",
    "Osmania University (Hyderabad)",
    "JNTU Hyderabad",
    "University of Hyderabad",
    "CBIT Hyderabad",
    "VNR VJIET (Hyderabad)",
    "GRIET Hyderabad",
    "Kakatiya University (Warangal)",
    "BITS Pilani Hyderabad Campus",
    # Tamil Nadu, Karnataka & Kerala
    "Anna University (Chennai)",
    "College of Engineering, Guindy (Chennai)",
    "PSG College of Technology (Coimbatore)",
    "VIT Vellore",
    "SRM Institute of Science & Technology (Kattankulathur)",
    "SSN College of Engineering (Chennai)",
    "SASTRA Deemed University (Thanjavur)",
    "Amrita Vishwa Vidyapeetham (Coimbatore)",
    "Madras Christian College (Chennai)",
    "Loyola College (Chennai)",
    "RV College of Engineering (Bengaluru)",
    "BMS College of Engineering (Bengaluru)",
    "MS Ramaiah Institute of Technology (Bengaluru)",
    "PES University (Bengaluru)",
    "Christ University (Bengaluru)",
    "Manipal Institute of Technology (Manipal)",
    "University of Mysore",
    "College of Engineering Trivandrum (CET)",
    "CUSAT (Kochi)",
    "University of Kerala (Thiruvananthapuram)",
    "University of Calicut",
    # West & Central India
    "University of Mumbai",
    "ICT Mumbai",
    "VJTI Mumbai",
    "SPPU (Savitribai Phule Pune University)",
    "COEP Technological University (Pune)",
    "MIT-WPU Pune",
    "Symbiosis International University (Pune)",
    "BITS Pilani Goa Campus",
    "Goa University",
    "Gujarat University (Ahmedabad)",
    "Nirma University (Ahmedabad)",
    "DA-IICT (Gandhinagar)",
    "Maharaja Sayajirao University of Baroda (Vadodara)",
    "SGSITS Indore",
    "DAVV Indore",
    "RGPV Bhopal",
    # East & North-East India
    "Jadavpur University (Kolkata)",
    "University of Calcutta (Kolkata)",
    "Presidency University (Kolkata)",
    "St. Xavier's College (Kolkata)",
    "KIIT University (Bhubaneswar)",
    "SOA University (Bhubaneswar)",
    "Utkal University (Bhubaneswar)",
    "Ravenshaw University (Cuttack)",
    "Patna University",
    "BIT Mesra (Ranchi)",
    "Ranchi University",
    "Gauhati University (Guwahati)",
    "Tezpur University",
    "NEHU Shillong",
]


@app.get("/api/colleges")
def list_colleges():
    """Return all Indian colleges merged with any custom colleges registered in the database."""
    by_key = {name.lower(): name for name in INDIA_COLLEGES}
    rows = q("""
        SELECT MIN(college_name) AS name, college_key AS key
        FROM (
            SELECT college_name, college_key FROM users WHERE college_key != ''
            UNION ALL
            SELECT college_name, college_key FROM canteens WHERE college_key != ''
        )
        GROUP BY college_key
    """)
    for r in rows:
        by_key.setdefault(r["key"], r["name"])
    return [{"name": name, "key": key} for key, name in sorted(by_key.items(), key=lambda x: x[1].lower())]


def issue_session(user_id: int, user_role: str, canteen, college_name: str):
    """Create and persist a new 8-hour session token for an authenticated user."""
    token = secrets.token_urlsafe(32)
    q("INSERT INTO sessions VALUES(?,?,?)", sha(token), user_id, time.time() + 8 * 3600)
    return {"token": token, "role": user_role, "canteen": canteen, "college_name": college_name}


@app.post("/api/register")
def register(c: Cred):
    email = c.email.strip().lower()
    college_name, college_key = normalize_college(c.college_name)
    limit("reg" + email, 3)
    if "@" not in email or "." not in email.split("@", 1)[1]:
        raise HTTPException(400, "Enter a valid college email address")
    if q("SELECT 1 FROM users WHERE email=? AND verified=1", email):
        raise HTTPException(400, "Account exists. Log in.")
    q("DELETE FROM users WHERE email=? AND verified=0", email)
    cur = q("INSERT INTO users(email,pw,role,verified,otp,college_name,college_key) VALUES(?,?,'student',1,NULL,?,?)",
            email, pw_hash(c.password), college_name, college_key)
    conn = db()
    try:
        ensure_college_payment_modes(conn, college_key)
    finally:
        conn.close()
    session = issue_session(cur.lastrowid, "student", None, college_name)
    session["msg"] = f"Student registered for {college_name}."
    return session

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

def authenticate_and_issue_session(user_row, password: str, college_name: str, college_key: str, fail_msg: str):
    """Verify credentials and college affiliation, record failed logins, and issue a session token."""
    if not user_row or not hmac.compare_digest(pw_hash(password, user_row["pw"].split(":")[0]), user_row["pw"]):
        fail(user_row["id"] if user_row else None, "failed_login", 401, fail_msg)
    if user_row["college_key"] and user_row["college_key"] != college_key:
        fail(user_row["id"], "wrong_college_login", 403, "This account belongs to a different college.")
    if not user_row["college_key"]:
        if user_row["role"] == "admin" and q("SELECT 1 FROM users WHERE role='admin' AND college_key=? AND id!=?", college_key, user_row["id"]):
            fail(user_row["id"], "wrong_college_login", 403, "This college already has an administrator.")
        adopt_legacy_college_data(user_row, college_name, college_key)
        effective_college_name = college_name
    else:
        effective_college_name = user_row["college_name"] or college_name
    conn = db()
    try:
        ensure_college_payment_modes(conn, college_key)
    finally:
        conn.close()
    return issue_session(user_row["id"], user_row["role"], user_row["canteen"], effective_college_name)


def normalize_phone(raw: str) -> str:
    """Extract digits from a phone input, strip Indian 0/91 prefix if 11-12 digits, and validate length."""
    phone = "".join(ch for ch in raw if ch.isdigit())
    if len(phone) == 12 and phone.startswith("91"):
        phone = phone[2:]
    elif len(phone) == 11 and phone.startswith("0"):
        phone = phone[1:]
    if not (8 <= len(phone) <= 15):
        raise HTTPException(400, "Enter a valid mobile number (8 to 15 digits).")
    return phone


@app.post("/api/login")
def login(c: LoginCred):
    identifier = c.identifier.strip().lower()
    college_name, college_key = normalize_college(c.college_name)
    limit("login" + identifier, 5)
    if "@" not in identifier:
        raise HTTPException(400, "Use your college email to log in. For Admin mobile login, select Admin.")
    r = q("SELECT * FROM users WHERE email=? AND verified=1", identifier)
    session = authenticate_and_issue_session(r[0] if r else None, c.password, college_name, college_key, "Wrong email or password")
    if session["role"] == "admin":
        q("DELETE FROM sessions WHERE token=?", sha(session["token"]))
        raise HTTPException(403, "Select Admin to sign in as an administrator.")
    return session


@app.post("/api/admin/register")
def admin_register(c: AdminPhoneCred, authorization: str = Header("")):
    phone = normalize_phone(c.phone)
    college_name, college_key = normalize_college(c.college_name)
    limit("admin_reg" + phone, 5)
    with lock:
        if q("SELECT 1 FROM users WHERE phone=? OR phone=?", phone, "91" + phone):
            raise HTTPException(400, "This mobile number is already registered. Log in.")
        if q("SELECT 1 FROM users WHERE role='admin' AND college_key=? AND phone IS NOT NULL", college_key):
            actor = q("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user WHERE s.token=? AND s.exp>?",
                      sha(authorization), time.time())
            if not actor or actor[0]["role"] != "admin" or actor[0]["college_key"] != college_key:
                raise HTTPException(403, "An admin mobile number is already registered for this college. Log in as this college's admin to add another.")
        cur = q("INSERT INTO users(email,pw,role,verified,phone,college_name,college_key) VALUES(NULL,?,'admin',1,?,?,?)",
                pw_hash(c.password), phone, college_name, college_key)
        conn = db()
        try:
            ensure_college_payment_modes(conn, college_key)
        finally:
            conn.close()
        log(cur.lastrowid, "admin_phone_registered")
    session = issue_session(cur.lastrowid, "admin", None, college_name)
    session["msg"] = f"Admin registered for {college_name}."
    return session


@app.post("/api/admin/login")
def admin_login(c: LoginCred):
    identifier = c.identifier.strip()
    college_name, college_key = normalize_college(c.college_name)
    limit("admin_login" + identifier.lower(), 5)
    if "@" in identifier:
        r = q("SELECT * FROM users WHERE email=? AND role='admin' AND verified=1", identifier.lower())
    else:
        phone = normalize_phone(identifier)
        r = q("SELECT * FROM users WHERE (phone=? OR phone=?) AND role='admin' AND verified=1", phone, "91" + phone)
        if not r and ADMIN_PHONE and 8 <= len(ADMIN_PHONE) <= 15 and hmac.compare_digest(phone, ADMIN_PHONE):
            r = q("SELECT * FROM users WHERE role='admin' AND verified=1 ORDER BY id LIMIT 1")
        if not r and not ADMIN_PHONE and not q("SELECT 1 FROM users WHERE role='admin' AND college_key=? AND phone IS NOT NULL", college_key):
            raise HTTPException(400, "No admin mobile number is registered for this college yet. Register first with your college name and personal number.")
    return authenticate_and_issue_session(r[0] if r else None, c.password, college_name, college_key, "Wrong admin mobile number/email or password")

@app.get("/api/menu")
def menu(u=Depends(role("student", "vendor", "admin"))):
    return q("SELECT f.id, f.canteen, f.name, f.price, f.available FROM food_items f JOIN canteens c ON c.id=f.canteen WHERE c.college_key=? ORDER BY f.id",
             u["college_key"])

@app.get("/api/canteens")
def canteen_list(u=Depends(role("admin"))):
    return q("SELECT id,name FROM canteens WHERE college_key=? ORDER BY name", u["college_key"])

def get_payment_account_summary(college_key: str):
    """Return the college admin's personal bank/UPI scanner details for authenticated college members."""
    rows = q("SELECT holder_name, upi_id, bank_name, account_number, ifsc, scanner_mime, scanner_data, updated_at FROM payment_account WHERE college_key=?",
             college_key)
    if not rows:
        return {"configured": False, "holder_name": "", "upi_id": "", "bank_name": "", "account_number": "", "ifsc": "", "has_scanner": False, "scanner_data_url": ""}
    row = rows[0]
    has_scanner = bool(row["scanner_data"] and row["scanner_mime"])
    configured = bool(has_scanner or row["upi_id"].strip() or (row["account_number"].strip() and row["ifsc"].strip()))
    return {
        "configured": configured,
        "holder_name": row["holder_name"] or "",
        "upi_id": row["upi_id"] or "",
        "bank_name": row["bank_name"] or "",
        "account_number": row["account_number"] or "",
        "ifsc": row["ifsc"] or "",
        "has_scanner": has_scanner,
        "scanner_data_url": f"data:{row['scanner_mime']};base64,{row['scanner_data']}" if has_scanner else "",
    }


@app.get("/api/payment-modes")
def payment_modes(u=Depends(role("student", "admin"))):
    conn = db()
    try:
        ensure_college_payment_modes(conn, u["college_key"])
    finally:
        conn.close()
    return q("SELECT code, label FROM payment_modes WHERE college_key=? AND enabled=1 ORDER BY rowid", u["college_key"])


@app.get("/api/payment-details")
def payment_details(u=Depends(role("student", "admin"))):
    return get_payment_account_summary(u["college_key"])

@app.post("/api/orders")
def place(o: Order, u=Depends(role("student"))):
    limit(f"order{u['id']}", 5)
    with lock:  # one server process: stops two orders taking the last place
        return create(o, u)

def create(o, u):
    mode = o.payment_mode.strip().lower()
    conn = db()
    try:
        ensure_college_payment_modes(conn, u["college_key"])
    finally:
        conn.close()
    allowed = q("SELECT * FROM payment_modes WHERE college_key=? AND code=? AND enabled=1", u["college_key"], mode)
    if not allowed:
        raise HTTPException(400, "Selected payment mode is not currently accepted.")
    if mode == "razorpay":
        raise HTTPException(410, "Razorpay checkout goes through /api/payments/create.")
    if mode in ("upi", "card", "netbanking") and not get_payment_account_summary(u["college_key"])["configured"]:
        raise HTTPException(400, "Admin has not provided their personal bank account or QR scanner yet.")
    details = quote(o, u)
    code = secrets.token_urlsafe(8)
    expires = details["pickup"] + 3600
    ref = o.payment_ref.strip()
    connection = db()
    try:
        connection.execute("BEGIN IMMEDIATE")
        cursor = connection.execute(
            "INSERT INTO orders(user,canteen,slot,pickup,items,total,status,paid,payment_mode,payment_ref,college_key,code,exp,created) VALUES(?,?,?,?,?,?,'placed',0,?,?,?,?,?,?)",
            (u["id"], details["canteen"], o.slot, details["pickup"], details["text"],
             details["total"], mode, ref, u["college_key"], sha(code), expires, time.time()))
        order_id = cursor.lastrowid
        for item_id, quantity in details["want"].items():
            connection.execute("INSERT INTO order_items VALUES(?,?,?,?)",
                               (order_id, item_id, quantity, details["food"][item_id]["price"]))
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
    return {"id": order_id, "total": details["total"], "code": code, "payment_mode": mode, "paid": 0}

def quote(o, u, ignore_intent=None, pickup=None):
    want = {}
    for i in o.items:
        want[i.id] = want.get(i.id, 0) + i.qty
    food = {f["id"]: f for f in q("SELECT f.* FROM food_items f JOIN canteens c ON c.id=f.canteen WHERE c.college_key=?", u["college_key"])}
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
        if not q("SELECT 1 FROM payment_modes WHERE college_key=? AND code='razorpay' AND enabled=1", u["college_key"]):
            raise HTTPException(400, "Online (Razorpay) payment mode is disabled by admin.")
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
                "INSERT INTO orders(user,canteen,slot,pickup,items,total,status,paid,payment_mode,college_key,code,exp,created) VALUES(?,?,?,?,?,?,'placed',1,'razorpay',?,?,?,?)",
                (u["id"], details["canteen"], intent["slot"], intent["pickup"], details["text"],
                 details["total"], user["college_key"], sha(code), expires, time.time()))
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
    cols = "id,items,total,status,paid,payment_mode,payment_ref,strftime('%d %b %H:%M',pickup,'unixepoch','localtime') pickup_at"
    if col:
        return q(f"SELECT {cols} FROM orders WHERE {col[0]}=? AND college_key=? ORDER BY pickup, id", col[1], u["college_key"])
    return q(f"SELECT {cols} FROM orders WHERE college_key=? ORDER BY pickup, id", u["college_key"])

@app.post("/api/orders/{oid}/cancel")
def cancel(oid: int, u=Depends(role("student"))):
    if q("UPDATE orders SET status='cancelled' WHERE id=? AND user=? AND college_key=? AND status='placed' AND paid=0",
         oid, u["id"], u["college_key"]).rowcount != 1:
        raise HTTPException(409, "Paid orders cannot be cancelled here; contact the canteen administrator about a refund.")
    log(u["id"], "order_cancelled")
    return {"msg": "Cancelled"}

@app.post("/api/orders/{oid}/{step}")
def advance(oid: int, step: str, u=Depends(role("admin"))):
    prev = {"preparing": "placed", "ready": "preparing", "collected": "ready"}.get(step)
    if not prev or q("UPDATE orders SET status=? WHERE id=? AND college_key=? AND status=?", step, oid, u["college_key"], prev).rowcount != 1:
        raise HTTPException(409, "Invalid status change")
    return {"msg": step}

@app.post("/api/redeem")
def redeem(r: Redeem, u=Depends(role("admin"))):
    limit(f"redeem{u['id']}", 20)
    # single atomic update, so a code cannot be used twice
    done = q("UPDATE orders SET status='collected' WHERE code=? AND college_key=? AND status='ready' AND exp>?",
             sha(r.code.strip()), u["college_key"], time.time())
    if done.rowcount != 1:
        fail(u["id"], "bad_pickup_code", 400, "Invalid, used, expired or not-ready code")
    return {"msg": "Order collected"}

@app.get("/api/events")
def events(u=Depends(role("admin"))):
    return q("SELECT e.kind, COALESCE(u.email, u.phone) email, datetime(e.at,'unixepoch','localtime') at FROM security_events e LEFT JOIN users u ON u.id=e.user WHERE u.college_key=? ORDER BY e.id DESC LIMIT 50", u["college_key"])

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
def slots(u=Depends(role("student", "admin"))):
    return q("SELECT s.* FROM pickup_slots s JOIN canteens c ON c.id=s.canteen WHERE c.college_key=? ORDER BY s.canteen, s.time", u["college_key"])

@app.post("/api/admin/food")
def add_admin_food(f: Food, canteen: int | None = None, u=Depends(role("admin"))):
    if canteen is None:
        existing = q("SELECT id FROM canteens WHERE college_key=? ORDER BY id LIMIT 1", u["college_key"])
        if existing:
            canteen = existing[0]["id"]
        else:
            canteen = q("INSERT INTO canteens(name,college_name,college_key) VALUES(?,?,?)",
                        "Canteen", u["college_name"], u["college_key"]).lastrowid
            c = db(); add_slots(c, canteen); c.close()
    elif not q("SELECT 1 FROM canteens WHERE id=? AND college_key=?", canteen, u["college_key"]):
        raise HTTPException(404, "Canteen not found")
    q("INSERT INTO food_items(canteen,name,price,available) VALUES(?,?,?,?)", canteen, f.name, f.price, f.available)
    return {"msg": "Item added"}


@app.get("/api/admin/payment-modes")
def admin_payment_modes(u=Depends(role("admin"))):
    conn = db()
    try:
        ensure_college_payment_modes(conn, u["college_key"])
    finally:
        conn.close()
    return q("SELECT code, label, enabled FROM payment_modes WHERE college_key=? ORDER BY rowid", u["college_key"])


@app.put("/api/admin/payment-modes/{code}")
def set_payment_mode(code: str, body: PaymentModeUpdate, u=Depends(role("admin"))):
    conn = db()
    try:
        ensure_college_payment_modes(conn, u["college_key"])
    finally:
        conn.close()
    if q("UPDATE payment_modes SET enabled=? WHERE college_key=? AND code=?", int(body.enabled), u["college_key"], code).rowcount != 1:
        raise HTTPException(404, "Payment mode not found")
    log(u["id"], f"payment_mode_{code}_{'on' if body.enabled else 'off'}")
    return {"msg": "Payment mode updated"}


ALLOWED_SCANNER_MIMES = {"image/png", "image/jpeg", "image/webp"}


@app.put("/api/admin/payment-account")
def update_payment_account(body: PaymentAccountUpdate, u=Depends(role("admin"))):
    q("INSERT OR IGNORE INTO payment_account(college_key) VALUES(?)", u["college_key"])
    existing = q("SELECT scanner_mime, scanner_data FROM payment_account WHERE college_key=?", u["college_key"])
    mime = existing[0]["scanner_mime"] if existing else ""
    data = existing[0]["scanner_data"] if existing else ""
    if body.clear_scanner:
        mime, data = "", ""
    if body.scanner_data_url:
        if ";base64," not in body.scanner_data_url or not body.scanner_data_url.startswith("data:"):
            raise HTTPException(400, "Invalid scanner image format")
        header, b64_payload = body.scanner_data_url.split(";base64,", 1)
        mime_candidate = header[5:].lower()
        if mime_candidate not in ALLOWED_SCANNER_MIMES:
            raise HTTPException(400, "Scanner image must be PNG, JPEG, or WebP")
        try:
            raw = base64.b64decode(b64_payload, validate=True)
        except Exception as exc:
            raise HTTPException(400, "Invalid scanner image encoding") from exc
        if not raw or len(raw) > 2 * 1024 * 1024:
            raise HTTPException(400, "Scanner image must be under 2 MB")
        mime = mime_candidate
        data = base64.b64encode(raw).decode("ascii")
    q("UPDATE payment_account SET holder_name=?, upi_id=?, bank_name=?, account_number=?, ifsc=?, scanner_mime=?, scanner_data=?, updated_at=? WHERE college_key=?",
      body.holder_name.strip(), body.upi_id.strip(), body.bank_name.strip(),
      body.account_number.strip(), body.ifsc.strip().upper(), mime, data, time.time(), u["college_key"])
    log(u["id"], "payment_account_updated")
    return get_payment_account_summary(u["college_key"])


@app.post("/api/admin/orders/{oid}/paid")
def mark_order_paid(oid: int, u=Depends(role("admin"))):
    if q("UPDATE orders SET paid=1 WHERE id=? AND college_key=? AND status!='cancelled'", oid, u["college_key"]).rowcount != 1:
        raise HTTPException(404, "Order not found or cancelled")
    log(u["id"], "order_marked_paid")
    return {"msg": "Order marked paid"}

@app.put("/api/admin/food/{fid}")
def edit_admin_food(fid: int, f: Food, u=Depends(role("admin"))):
    if q("UPDATE food_items SET name=?,price=?,available=? WHERE id=? AND canteen IN (SELECT id FROM canteens WHERE college_key=?)",
         f.name, f.price, f.available, fid, u["college_key"]).rowcount != 1:
        raise HTTPException(404, "Food item not found")
    return {"msg": "Saved"}

@app.delete("/api/admin/food/{fid}")
def remove_admin_food(fid: int, u=Depends(role("admin"))):
    if q("DELETE FROM food_items WHERE id=? AND canteen IN (SELECT id FROM canteens WHERE college_key=?)",
         fid, u["college_key"]).rowcount != 1:
        raise HTTPException(404, "Food item not found")
    return {"msg": "Item removed"}

@app.post("/api/admin/canteens")
def add_canteen(n: CanteenName, u=Depends(role("admin"))):
    cid = q("INSERT INTO canteens(name,college_name,college_key) VALUES(?,?,?)",
            n.name, u["college_name"], u["college_key"]).lastrowid
    c = db(); add_slots(c, cid); c.close()
    return {"msg": "Canteen created"}

@app.put("/api/admin/canteens/{cid}")
def rename_canteen(cid: int, n: CanteenName, u=Depends(role("admin"))):
    if q("UPDATE canteens SET name=? WHERE id=? AND college_key=?", n.name, cid, u["college_key"]).rowcount != 1:
        raise HTTPException(404, "Canteen not found")
    return {"msg": "Canteen name updated"}

@app.get("/api/admin/report")
def report(u=Depends(role("admin"))):
    return q("SELECT c.name, COUNT(o.id) orders, COALESCE(SUM(o.total*o.paid),0) cash FROM canteens c LEFT JOIN orders o ON o.canteen=c.id AND o.college_key=c.college_key WHERE c.college_key=? GROUP BY c.id",
             u["college_key"])
