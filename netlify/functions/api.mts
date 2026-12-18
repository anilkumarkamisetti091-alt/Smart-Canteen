import type { Config, Context } from "@netlify/functions";
import { getDatabase } from "@netlify/database";
import crypto from "node:crypto";
import { INDIA_COLLEGES } from "../lib/colleges.mts";

const db = getDatabase();

class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const SLOTS = ["09:00", "10:45", "12:30", "13:00", "13:30", "16:00"];
const DEFAULT_PAYMENT_MODES: Array<[string, string, number]> = [
  ["cash", "Cash at Counter", 1],
  ["upi", "UPI", 1],
  ["card", "Card", 1],
  ["netbanking", "NetBanking", 1],
  ["razorpay", "Online (Razorpay)", 1],
];
const ALLOWED_SCANNER_MIMES = new Set(["image/png", "image/jpeg", "image/webp"]);
const hits = new Map<string, number[]>();

const env = (name: string, fallback = "") => Netlify.env.get(name) ?? fallback;
const nowSec = () => Date.now() / 1000;
const sha = (s: string) => crypto.createHash("sha256").update(s).digest("hex");

function safeEq(a: string, b: string): boolean {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function pwHash(password: string, salt?: string): string {
  const useSalt = salt || crypto.randomBytes(16).toString("hex");
  const dk = crypto.scryptSync(password, useSalt, 64, { N: 16384, r: 8, p: 1 }).toString("hex");
  return `${useSalt}:${dk}`;
}

function limit(key: string, max = 8, sec = 60): void {
  const now = nowSec();
  const list = (hits.get(key) ?? []).filter((t) => now - t < sec);
  list.push(now);
  hits.set(key, list);
  if (list.length > max) throw new ApiError(429, "Too many attempts. Wait a minute.");
}

async function logEvent(userId: number | null, kind: string): Promise<void> {
  await db.sql`INSERT INTO security_events ("user", kind, at) VALUES (${userId}, ${kind}, ${nowSec()})`;
}

async function fail(userId: number | null, kind: string, status: number, msg: string): Promise<never> {
  await logEvent(userId, kind);
  throw new ApiError(status, msg);
}

function normalizeCollege(raw: unknown): [string, string] {
  const name = String(raw ?? "").trim().replace(/\s+/g, " ");
  if (name.length < 2 || name.length > 80) {
    throw new ApiError(400, "Enter your college name (2 to 80 characters).");
  }
  return [name, name.toLowerCase()];
}

function normalizePhone(raw: unknown): string {
  let phone = String(raw ?? "").replace(/\D+/g, "");
  if (phone.length === 12 && phone.startsWith("91")) {
    phone = phone.slice(2);
  } else if (phone.length === 11 && phone.startsWith("0")) {
    phone = phone.slice(1);
  }
  if (phone.length < 8 || phone.length > 15) {
    throw new ApiError(400, "Enter a valid mobile number (8 to 15 digits).");
  }
  return phone;
}

function checkPassword(raw: unknown): string {
  const pw = String(raw ?? "");
  if (pw.length < 8 || pw.length > 64) {
    throw new ApiError(400, "Password must be 8 to 64 characters.");
  }
  return pw;
}

function nextTime(hhmm: string): number {
  const [h, m] = hhmm.split(":").map(Number);
  const offsetMs = 330 * 60 * 1000; // Asia/Kolkata (+05:30)
  const istNow = new Date(Date.now() + offsetMs);
  const targetMs = Date.UTC(istNow.getUTCFullYear(), istNow.getUTCMonth(), istNow.getUTCDate(), h, m, 0) - offsetMs;
  const targetSec = targetMs / 1000;
  return targetSec > nowSec() + 600 ? targetSec : targetSec + 86400;
}

async function ensureCollegePaymentModes(collegeKey: string): Promise<void> {
  for (const [code, label, enabled] of DEFAULT_PAYMENT_MODES) {
    await db.sql`
      INSERT INTO payment_modes (college_key, code, label, enabled)
      VALUES (${collegeKey}, ${code}, ${label}, ${enabled})
      ON CONFLICT (college_key, code) DO NOTHING
    `;
  }
}

async function addSlots(canteenId: number): Promise<void> {
  for (const t of SLOTS) {
    await db.sql`INSERT INTO pickup_slots (canteen, time) VALUES (${canteenId}, ${t})`;
  }
}

async function adoptLegacyCollegeData(user: any, collegeName: string, collegeKey: string): Promise<void> {
  await db.sql`
    UPDATE users SET college_name = ${collegeName}, college_key = ${collegeKey}
    WHERE id = ${user.id} AND college_key = ''
  `;
  if (user.role === "admin") {
    await db.sql`
      UPDATE canteens SET college_name = ${collegeName}, college_key = ${collegeKey}
      WHERE college_key = ''
    `;
    await db.sql`UPDATE orders SET college_key = ${collegeKey} WHERE college_key = ''`;
    const existingModes = await db.sql`SELECT 1 FROM payment_modes WHERE college_key = ${collegeKey} LIMIT 1`;
    if (!existingModes.length) {
      await db.sql`UPDATE payment_modes SET college_key = ${collegeKey} WHERE college_key = ''`;
    }
    const existingAcc = await db.sql`SELECT 1 FROM payment_account WHERE college_key = ${collegeKey} LIMIT 1`;
    if (!existingAcc.length) {
      await db.sql`UPDATE payment_account SET college_key = ${collegeKey} WHERE college_key = ''`;
    }
  }
}

async function issueSession(userId: number, userRole: string, canteen: number | null, collegeName: string) {
  const token = crypto.randomBytes(24).toString("base64url");
  await db.sql`INSERT INTO sessions (token, "user", exp) VALUES (${sha(token)}, ${userId}, ${nowSec() + 8 * 3600})`;
  return { token, role: userRole, canteen, college_name: collegeName };
}

async function authenticateAndIssueSession(
  user: any,
  password: string,
  collegeName: string,
  collegeKey: string,
  failMsg: string,
) {
  if (!user || !safeEq(pwHash(password, String(user.pw).split(":")[0]), String(user.pw))) {
    await fail(user ? user.id : null, "failed_login", 401, failMsg);
  }
  if (user.college_key && user.college_key !== collegeKey) {
    await fail(user.id, "wrong_college_login", 403, "This account belongs to a different college.");
  }
  let effectiveCollegeName = collegeName;
  if (!user.college_key) {
    if (user.role === "admin") {
      const taken = await db.sql`
        SELECT 1 FROM users WHERE role = 'admin' AND college_key = ${collegeKey} AND id != ${user.id} LIMIT 1
      `;
      if (taken.length) {
        await fail(user.id, "wrong_college_login", 403, "This college already has an administrator.");
      }
    }
    await adoptLegacyCollegeData(user, collegeName, collegeKey);
  } else {
    effectiveCollegeName = user.college_name || collegeName;
  }
  await ensureCollegePaymentModes(collegeKey);
  return issueSession(user.id, user.role, user.canteen, effectiveCollegeName);
}

async function requireRole(req: Request, ...roles: string[]) {
  const auth = req.headers.get("authorization") || "";
  if (!auth) throw new ApiError(401, "Please log in");
  const rows = await db.sql`
    SELECT u.* FROM sessions s
    JOIN users u ON u.id = s."user"
    WHERE s.token = ${sha(auth)} AND s.exp > ${nowSec()}
  `;
  if (!rows.length) throw new ApiError(401, "Please log in");
  const user = rows[0];
  if (!roles.includes(user.role)) {
    await fail(user.id, "forbidden_access", 403, "Not allowed");
  }
  return user;
}

async function getPaymentAccountSummary(collegeKey: string) {
  const rows = await db.sql`
    SELECT holder_name, upi_id, bank_name, account_number, ifsc, scanner_mime, scanner_data
    FROM payment_account WHERE college_key = ${collegeKey}
  `;
  if (!rows.length) {
    return {
      configured: false,
      holder_name: "",
      upi_id: "",
      bank_name: "",
      account_number: "",
      ifsc: "",
      has_scanner: false,
      scanner_data_url: "",
    };
  }
  const r = rows[0];
  const hasScanner = Boolean(r.scanner_data && r.scanner_mime);
  const configured = Boolean(
    hasScanner ||
      String(r.upi_id || "").trim() ||
      (String(r.account_number || "").trim() && String(r.ifsc || "").trim()),
  );
  return {
    configured,
    holder_name: r.holder_name || "",
    upi_id: r.upi_id || "",
    bank_name: r.bank_name || "",
    account_number: r.account_number || "",
    ifsc: r.ifsc || "",
    has_scanner: hasScanner,
    scanner_data_url: hasScanner ? `data:${r.scanner_mime};base64,${r.scanner_data}` : "",
  };
}

interface OrderItemInput {
  id: number;
  qty: number;
}

async function quote(
  slotId: number,
  itemsInput: OrderItemInput[],
  user: any,
  ignoreIntentId: number | null = null,
  pickupOverride: number | null = null,
) {
  if (!Array.isArray(itemsInput) || itemsInput.length < 1 || itemsInput.length > 10) {
    throw new ApiError(400, "Select 1 to 10 items.");
  }
  const want = new Map<number, number>();
  for (const i of itemsInput) {
    const id = Number(i.id);
    const qty = Number(i.qty);
    if (!Number.isInteger(id) || !Number.isInteger(qty) || qty < 1 || qty > 5) {
      throw new ApiError(400, "Invalid item or quantity (max 5)");
    }
    want.set(id, (want.get(id) ?? 0) + qty);
  }
  const foodRows = await db.sql`
    SELECT f.* FROM food_items f
    JOIN canteens c ON c.id = f.canteen
    WHERE c.college_key = ${user.college_key}
  `;
  const food = new Map<number, any>(foodRows.map((f: any) => [f.id, f]));
  for (const [id, qty] of want.entries()) {
    if (!food.has(id) || qty > 5) throw new ApiError(400, "Invalid item or quantity (max 5)");
  }
  const canteens = new Set([...want.keys()].map((id) => food.get(id).canteen));
  if (canteens.size !== 1) throw new ApiError(400, "One canteen per order");
  for (const id of want.keys()) {
    if (!food.get(id).available) throw new ApiError(409, "An item is sold out");
  }
  const cid = [...canteens][0];
  const slotRows = await db.sql`SELECT * FROM pickup_slots WHERE id = ${slotId} AND canteen = ${cid}`;
  if (!slotRows.length) throw new ApiError(400, "Choose a pickup time for this canteen");
  const pickup = pickupOverride ?? nextTime(slotRows[0].time);
  const now = nowSec();
  const pendingRows = ignoreIntentId
    ? await db.sql`
        SELECT COUNT(*)::int AS n FROM payment_intents
        WHERE slot = ${slotId} AND pickup = ${pickup} AND status = 'pending' AND expires > ${now} AND id != ${ignoreIntentId}
      `
    : await db.sql`
        SELECT COUNT(*)::int AS n FROM payment_intents
        WHERE slot = ${slotId} AND pickup = ${pickup} AND status = 'pending' AND expires > ${now}
      `;
  const orderCountRows = await db.sql`
    SELECT COUNT(*)::int AS n FROM orders
    WHERE slot = ${slotId} AND pickup = ${pickup} AND status != 'cancelled'
  `;
  if (orderCountRows[0].n + pendingRows[0].n >= slotRows[0].max_orders) {
    throw new ApiError(409, "That time slot is full");
  }
  const sorted = [...want.entries()].sort((a, b) => a[0] - b[0]);
  const text = sorted.map(([id, n]) => `${food.get(id).name} x${n}`).join(", ");
  const total = sorted.reduce((sum, [id, n]) => sum + food.get(id).price * n, 0);

  const cancels = await db.sql`
    SELECT COUNT(*)::int AS n FROM orders
    WHERE "user" = ${user.id} AND status = 'cancelled' AND created > ${now - 86400}
  `;
  if (cancels[0].n >= 3) {
    await fail(user.id, "blocked_after_cancellations", 403, "Ordering paused: 3 cancellations today. Ask admin.");
  }
  const dup = await db.sql`
    SELECT 1 FROM orders
    WHERE "user" = ${user.id} AND items = ${text} AND status != 'cancelled' AND created > ${now - 120}
    LIMIT 1
  `;
  if (dup.length) {
    await fail(user.id, "duplicate_order", 409, "Same order placed under 2 minutes ago");
  }
  const pendingUser = await db.sql`
    SELECT COUNT(*)::int AS n FROM payment_intents
    WHERE "user" = ${user.id} AND status = 'pending' AND expires > ${now}
  `;
  const openOrders = await db.sql`
    SELECT COUNT(*)::int AS n FROM orders
    WHERE "user" = ${user.id} AND status IN ('placed', 'preparing', 'ready')
  `;
  if (openOrders[0].n + pendingUser[0].n >= 3) {
    throw new ApiError(409, "You already have 3 open orders");
  }
  return { want, food, canteen: cid, pickup, text, total };
}

async function razorpayRequest(path: string, method = "GET", payload?: unknown) {
  const keyId = env("RAZORPAY_KEY_ID");
  const keySecret = env("RAZORPAY_KEY_SECRET");
  if (!keyId || !keySecret) {
    throw new ApiError(503, "Online payments are not configured. Set RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET on the server.");
  }
  const auth = Buffer.from(`${keyId}:${keySecret}`).toString("base64");
  const res = await fetch(`https://api.razorpay.com/v1${path}`, {
    method,
    headers: { Authorization: `Basic ${auth}`, "Content-Type": "application/json" },
    body: payload !== undefined ? JSON.stringify(payload) : undefined,
  });
  if (!res.ok) {
    throw new ApiError(502, "Payment provider rejected the request. Check the Razorpay account configuration.");
  }
  return res.json();
}

async function refundCaptured(intent: any, paymentId: string, reason: string): Promise<never> {
  await db.sql`UPDATE payment_intents SET status = 'refund_pending' WHERE id = ${intent.id} AND status = 'pending'`;
  try {
    await razorpayRequest(`/payments/${paymentId}/refund`, "POST", {
      amount: intent.total * 100,
      notes: { reason: reason.slice(0, 200) },
    });
  } catch {
    throw new ApiError(
      502,
      `Payment captured but the order could not be placed and an automatic refund failed. Contact the canteen administrator with payment ID ${paymentId}.`,
    );
  }
  await db.sql`UPDATE payment_intents SET status = 'refunded' WHERE id = ${intent.id}`;
  throw new ApiError(409, "Payment was captured, but the order is unavailable. A refund was requested; try again later.");
}

async function readJson(req: Request): Promise<any> {
  try {
    return await req.json();
  } catch {
    throw new ApiError(400, "Invalid JSON request body");
  }
}

async function route(req: Request, url: URL): Promise<Response> {
  const path = url.pathname;
  const m = req.method;

  if (m === "GET" && path === "/api/colleges") {
    const byKey = new Map<string, string>(INDIA_COLLEGES.map((n) => [n.toLowerCase(), n]));
    const rows = await db.sql`
      SELECT MIN(college_name) AS name, college_key AS key
      FROM (
        SELECT college_name, college_key FROM users WHERE college_key != ''
        UNION ALL
        SELECT college_name, college_key FROM canteens WHERE college_key != ''
      ) t
      GROUP BY college_key
    `;
    for (const r of rows) {
      if (!byKey.has(r.key)) byKey.set(r.key, r.name);
    }
    const list = [...byKey.entries()]
      .map(([key, name]) => ({ name, key }))
      .sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
    return Response.json(list);
  }

  if (m === "POST" && path === "/api/register") {
    const body = await readJson(req);
    const email = String(body.email ?? "").trim().toLowerCase();
    const password = checkPassword(body.password);
    const [collegeName, collegeKey] = normalizeCollege(body.college_name);
    limit(`reg${email}`, 3);
    const at = email.indexOf("@");
    if (at < 1 || !email.slice(at + 1).includes(".")) {
      throw new ApiError(400, "Enter a valid college email address");
    }
    const existing = await db.sql`SELECT 1 FROM users WHERE email = ${email} AND verified = 1 LIMIT 1`;
    if (existing.length) throw new ApiError(400, "Account exists. Log in.");
    await db.sql`DELETE FROM users WHERE email = ${email} AND verified = 0`;
    const [inserted] = await db.sql`
      INSERT INTO users (email, pw, role, verified, otp, college_name, college_key)
      VALUES (${email}, ${pwHash(password)}, 'student', 1, NULL, ${collegeName}, ${collegeKey})
      RETURNING id
    `;
    await ensureCollegePaymentModes(collegeKey);
    const session = await issueSession(inserted.id, "student", null, collegeName);
    return Response.json({ ...session, msg: `Student registered for ${collegeName}.` });
  }

  if (m === "POST" && path === "/api/login") {
    const body = await readJson(req);
    const identifier = String(body.identifier ?? "").trim().toLowerCase();
    const password = checkPassword(body.password);
    const [collegeName, collegeKey] = normalizeCollege(body.college_name);
    limit(`login${identifier}`, 5);
    if (!identifier.includes("@")) {
      throw new ApiError(400, "Use your college email to log in. For Admin mobile login, select Admin.");
    }
    const rows = await db.sql`SELECT * FROM users WHERE email = ${identifier} AND verified = 1 LIMIT 1`;
    const session = await authenticateAndIssueSession(rows[0], password, collegeName, collegeKey, "Wrong email or password");
    if (session.role === "admin") {
      await db.sql`DELETE FROM sessions WHERE token = ${sha(session.token)}`;
      throw new ApiError(403, "Select Admin to sign in as an administrator.");
    }
    return Response.json(session);
  }

  if (m === "POST" && path === "/api/admin/register") {
    const body = await readJson(req);
    const phone = normalizePhone(body.phone);
    const password = checkPassword(body.password);
    const [collegeName, collegeKey] = normalizeCollege(body.college_name);
    limit(`admin_reg${phone}`, 5);
    const taken = await db.sql`SELECT 1 FROM users WHERE phone = ${phone} OR phone = ${"91" + phone} LIMIT 1`;
    if (taken.length) throw new ApiError(400, "This mobile number is already registered. Log in.");
    const existingAdmin = await db.sql`
      SELECT 1 FROM users WHERE role = 'admin' AND college_key = ${collegeKey} AND phone IS NOT NULL LIMIT 1
    `;
    if (existingAdmin.length) {
      const auth = req.headers.get("authorization") || "";
      const actors = auth
        ? await db.sql`
            SELECT u.* FROM sessions s JOIN users u ON u.id = s."user"
            WHERE s.token = ${sha(auth)} AND s.exp > ${nowSec()}
          `
        : [];
      if (!actors.length || actors[0].role !== "admin" || actors[0].college_key !== collegeKey) {
        throw new ApiError(403, "An admin mobile number is already registered for this college. Log in as this college's admin to add another.");
      }
    }
    const [inserted] = await db.sql`
      INSERT INTO users (email, pw, role, verified, phone, college_name, college_key)
      VALUES (NULL, ${pwHash(password)}, 'admin', 1, ${phone}, ${collegeName}, ${collegeKey})
      RETURNING id
    `;
    await ensureCollegePaymentModes(collegeKey);
    await logEvent(inserted.id, "admin_phone_registered");
    const session = await issueSession(inserted.id, "admin", null, collegeName);
    return Response.json({ ...session, msg: `Admin registered for ${collegeName}.` });
  }

  if (m === "POST" && path === "/api/admin/login") {
    const body = await readJson(req);
    const identifier = String(body.identifier ?? "").trim();
    const password = checkPassword(body.password);
    const [collegeName, collegeKey] = normalizeCollege(body.college_name);
    limit(`admin_login${identifier.toLowerCase()}`, 5);
    const adminPhoneEnv = env("ADMIN_PHONE").replace(/\D+/g, "");
    let rows: any[] = [];
    if (identifier.includes("@")) {
      rows = await db.sql`SELECT * FROM users WHERE email = ${identifier.toLowerCase()} AND role = 'admin' AND verified = 1 LIMIT 1`;
    } else {
      const phone = normalizePhone(identifier);
      rows = await db.sql`
        SELECT * FROM users WHERE (phone = ${phone} OR phone = ${"91" + phone}) AND role = 'admin' AND verified = 1 LIMIT 1
      `;
      if (!rows.length && adminPhoneEnv.length >= 8 && adminPhoneEnv.length <= 15 && safeEq(phone, adminPhoneEnv)) {
        rows = await db.sql`SELECT * FROM users WHERE role = 'admin' AND verified = 1 ORDER BY id LIMIT 1`;
      }
      if (!rows.length && !adminPhoneEnv) {
        const hasAny = await db.sql`
          SELECT 1 FROM users WHERE role = 'admin' AND college_key = ${collegeKey} AND phone IS NOT NULL LIMIT 1
        `;
        if (!hasAny.length) {
          throw new ApiError(400, "No admin mobile number is registered for this college yet. Register first with your college name and personal number.");
        }
      }
    }
    const session = await authenticateAndIssueSession(
      rows[0],
      password,
      collegeName,
      collegeKey,
      "Wrong admin mobile number/email or password",
    );
    return Response.json(session);
  }

  if (m === "GET" && path === "/api/menu") {
    const u = await requireRole(req, "student", "admin");
    return Response.json(
      await db.sql`
        SELECT f.id, f.canteen, f.name, f.price, f.available
        FROM food_items f
        JOIN canteens c ON c.id = f.canteen
        WHERE c.college_key = ${u.college_key}
        ORDER BY f.id
      `,
    );
  }

  if (m === "GET" && path === "/api/canteens") {
    const u = await requireRole(req, "admin");
    return Response.json(await db.sql`SELECT id, name FROM canteens WHERE college_key = ${u.college_key} ORDER BY name`);
  }

  if (m === "GET" && path === "/api/slots") {
    const u = await requireRole(req, "student", "admin");
    return Response.json(
      await db.sql`
        SELECT s.* FROM pickup_slots s
        JOIN canteens c ON c.id = s.canteen
        WHERE c.college_key = ${u.college_key}
        ORDER BY s.canteen, s.time
      `,
    );
  }

  if (m === "GET" && path === "/api/payment-modes") {
    const u = await requireRole(req, "student", "admin");
    await ensureCollegePaymentModes(u.college_key);
    return Response.json(
      await db.sql`SELECT code, label FROM payment_modes WHERE college_key = ${u.college_key} AND enabled = 1`,
    );
  }

  if (m === "GET" && path === "/api/payment-details") {
    const u = await requireRole(req, "student", "admin");
    return Response.json(await getPaymentAccountSummary(u.college_key));
  }

  if (m === "GET" && path === "/api/orders") {
    const u = await requireRole(req, "student", "admin");
    if (u.role === "student") {
      return Response.json(
        await db.sql`
          SELECT id, items, total, status, paid, payment_mode, payment_ref,
                 to_char(to_timestamp(pickup) AT TIME ZONE 'Asia/Kolkata', 'DD Mon HH24:MI') AS pickup_at
          FROM orders
          WHERE "user" = ${u.id} AND college_key = ${u.college_key}
          ORDER BY pickup, id
        `,
      );
    }
    return Response.json(
      await db.sql`
        SELECT id, items, total, status, paid, payment_mode, payment_ref,
               to_char(to_timestamp(pickup) AT TIME ZONE 'Asia/Kolkata', 'DD Mon HH24:MI') AS pickup_at
        FROM orders
        WHERE college_key = ${u.college_key}
        ORDER BY pickup, id
      `,
    );
  }

  if (m === "POST" && path === "/api/orders") {
    const u = await requireRole(req, "student");
    limit(`order${u.id}`, 5);
    const body = await readJson(req);
    const mode = String(body.payment_mode ?? "cash").trim().toLowerCase();
    await ensureCollegePaymentModes(u.college_key);
    const allowed = await db.sql`
      SELECT 1 FROM payment_modes WHERE college_key = ${u.college_key} AND code = ${mode} AND enabled = 1 LIMIT 1
    `;
    if (!allowed.length) throw new ApiError(400, "Selected payment mode is not currently accepted.");
    if (mode === "razorpay") throw new ApiError(410, "Razorpay checkout goes through /api/payments/create.");
    if (["upi", "card", "netbanking"].includes(mode) && !(await getPaymentAccountSummary(u.college_key)).configured) {
      throw new ApiError(400, "Admin has not provided their personal bank account or QR scanner yet.");
    }
    const slotId = Number(body.slot);
    const details = await quote(slotId, body.items, u);
    const code = crypto.randomBytes(6).toString("base64url");
    const expires = details.pickup + 3600;
    const ref = String(body.payment_ref ?? "").trim().slice(0, 64);

    const client = await db.pool.connect();
    let orderId = 0;
    try {
      await client.query("BEGIN");
      const ins = await client.query(
        `INSERT INTO orders ("user", canteen, slot, pickup, items, total, status, paid, payment_mode, payment_ref, college_key, code, exp, created)
         VALUES ($1,$2,$3,$4,$5,$6,'placed',0,$7,$8,$9,$10,$11,$12) RETURNING id`,
        [u.id, details.canteen, slotId, details.pickup, details.text, details.total, mode, ref, u.college_key, sha(code), expires, nowSec()],
      );
      orderId = ins.rows[0].id;
      for (const [itemId, qty] of details.want.entries()) {
        await client.query("INSERT INTO order_items (order_id, food, qty, price) VALUES ($1,$2,$3,$4)", [
          orderId,
          itemId,
          qty,
          details.food.get(itemId).price,
        ]);
      }
      await client.query("COMMIT");
    } catch (e) {
      await client.query("ROLLBACK");
      throw e;
    } finally {
      client.release();
    }
    return Response.json({ id: orderId, total: details.total, code, payment_mode: mode, paid: 0 });
  }

  if (m === "POST" && path === "/api/payments/create") {
    const u = await requireRole(req, "student");
    limit(`order${u.id}`, 5);
    const enabled = await db.sql`
      SELECT 1 FROM payment_modes WHERE college_key = ${u.college_key} AND code = 'razorpay' AND enabled = 1 LIMIT 1
    `;
    if (!enabled.length) throw new ApiError(400, "Online (Razorpay) payment mode is disabled by admin.");
    await db.sql`DELETE FROM payment_intents WHERE status = 'pending' AND expires <= ${nowSec()}`;
    const body = await readJson(req);
    const slotId = Number(body.slot);
    const details = await quote(slotId, body.items, u);
    const gwOrder = await razorpayRequest("/orders", "POST", {
      amount: details.total * 100,
      currency: "INR",
      receipt: `canteen-${crypto.randomBytes(8).toString("hex")}`,
      notes: { user_id: String(u.id), canteen_id: String(details.canteen) },
    });
    if (!gwOrder?.id || gwOrder.amount !== details.total * 100 || gwOrder.currency !== "INR") {
      throw new ApiError(502, "Payment provider returned an invalid checkout order");
    }
    const itemsJson = JSON.stringify(body.items.map((i: any) => ({ id: Number(i.id), qty: Number(i.qty) })));
    await db.sql`
      INSERT INTO payment_intents ("user", gateway_order_id, canteen, slot, pickup, items, total, expires, status)
      VALUES (${u.id}, ${gwOrder.id}, ${details.canteen}, ${slotId}, ${details.pickup}, ${itemsJson}, ${details.total}, ${nowSec() + 900}, 'pending')
    `;
    return Response.json({
      key_id: env("RAZORPAY_KEY_ID"),
      razorpay_order_id: gwOrder.id,
      amount: gwOrder.amount,
      currency: gwOrder.currency,
    });
  }

  if (m === "POST" && path === "/api/payments/verify") {
    const u = await requireRole(req, "student");
    const body = await readJson(req);
    const rzOrderId = String(body.razorpay_order_id ?? "");
    const rzPaymentId = String(body.razorpay_payment_id ?? "");
    const rzSig = String(body.razorpay_signature ?? "");
    const intents = await db.sql`
      SELECT * FROM payment_intents WHERE gateway_order_id = ${rzOrderId} AND "user" = ${u.id} LIMIT 1
    `;
    if (!intents.length) throw new ApiError(404, "Payment checkout not found");
    const intent = intents[0];
    if (intent.status === "complete") return Response.json(JSON.parse(intent.result));
    if (intent.status !== "pending") throw new ApiError(409, "Payment checkout has already been processed");
    if (intent.expires < nowSec()) {
      await db.sql`UPDATE payment_intents SET status = 'expired' WHERE id = ${intent.id}`;
      throw new ApiError(400, "Payment checkout expired. Start a new order.");
    }
    const expected = crypto
      .createHmac("sha256", env("RAZORPAY_KEY_SECRET"))
      .update(`${rzOrderId}|${rzPaymentId}`)
      .digest("hex");
    if (!safeEq(expected, rzSig)) throw new ApiError(400, "Payment signature is invalid");
    let payment = await razorpayRequest(`/payments/${rzPaymentId}`);
    if (payment.order_id !== rzOrderId || payment.amount !== intent.total * 100 || payment.currency !== "INR") {
      throw new ApiError(400, "Payment details do not match this order");
    }
    if (payment.status === "authorized") {
      await razorpayRequest(`/payments/${rzPaymentId}/capture`, "POST", { amount: intent.total * 100, currency: "INR" });
      payment = await razorpayRequest(`/payments/${rzPaymentId}`);
    }
    if (payment.status !== "captured") throw new ApiError(400, "Payment has not been captured");

    let details: Awaited<ReturnType<typeof quote>>;
    try {
      details = await quote(intent.slot, JSON.parse(intent.items), u, intent.id, intent.pickup);
    } catch (e: any) {
      return await refundCaptured(intent, rzPaymentId, e?.message || "Order unavailable");
    }
    if (details.total !== intent.total || details.canteen !== intent.canteen) {
      return await refundCaptured(intent, rzPaymentId, "Menu or order availability changed");
    }
    const code = crypto.randomBytes(6).toString("base64url");
    const expires = intent.pickup + 3600;
    const client = await db.pool.connect();
    let result: any;
    try {
      await client.query("BEGIN");
      const ins = await client.query(
        `INSERT INTO orders ("user", canteen, slot, pickup, items, total, status, paid, payment_mode, college_key, code, exp, created)
         VALUES ($1,$2,$3,$4,$5,$6,'placed',1,'razorpay',$7,$8,$9,$10) RETURNING id`,
        [u.id, details.canteen, intent.slot, intent.pickup, details.text, details.total, u.college_key, sha(code), expires, nowSec()],
      );
      const orderId = ins.rows[0].id;
      for (const [itemId, qty] of details.want.entries()) {
        await client.query("INSERT INTO order_items (order_id, food, qty, price) VALUES ($1,$2,$3,$4)", [
          orderId,
          itemId,
          qty,
          details.food.get(itemId).price,
        ]);
      }
      result = { id: orderId, total: details.total, code };
      await client.query("UPDATE payment_intents SET status = 'complete', result = $1 WHERE id = $2", [
        JSON.stringify(result),
        intent.id,
      ]);
      await client.query("COMMIT");
    } catch (e) {
      await client.query("ROLLBACK");
      await refundCaptured(intent, rzPaymentId, "Order could not be saved");
    } finally {
      client.release();
    }
    return Response.json(result);
  }

  const cancelMatch = path.match(/^\/api\/orders\/(\d+)\/cancel$/);
  if (m === "POST" && cancelMatch) {
    const u = await requireRole(req, "student");
    const oid = Number(cancelMatch[1]);
    const updated = await db.sql`
      UPDATE orders SET status = 'cancelled'
      WHERE id = ${oid} AND "user" = ${u.id} AND college_key = ${u.college_key} AND status = 'placed' AND paid = 0
      RETURNING id
    `;
    if (!updated.length) {
      throw new ApiError(409, "Paid orders cannot be cancelled here; contact the canteen administrator about a refund.");
    }
    await logEvent(u.id, "order_cancelled");
    return Response.json({ msg: "Cancelled" });
  }

  const stepMatch = path.match(/^\/api\/orders\/(\d+)\/(preparing|ready|collected)$/);
  if (m === "POST" && stepMatch) {
    const u = await requireRole(req, "admin");
    const oid = Number(stepMatch[1]);
    const step = stepMatch[2];
    const prev = ({ preparing: "placed", ready: "preparing", collected: "ready" } as Record<string, string>)[step];
    const updated = await db.sql`
      UPDATE orders SET status = ${step}
      WHERE id = ${oid} AND college_key = ${u.college_key} AND status = ${prev}
      RETURNING id
    `;
    if (!updated.length) throw new ApiError(409, "Invalid status change");
    return Response.json({ msg: step });
  }

  if (m === "POST" && path === "/api/redeem") {
    const u = await requireRole(req, "admin");
    limit(`redeem${u.id}`, 20);
    const body = await readJson(req);
    const updated = await db.sql`
      UPDATE orders SET status = 'collected'
      WHERE code = ${sha(String(body.code ?? "").trim())} AND college_key = ${u.college_key} AND status = 'ready' AND exp > ${nowSec()}
      RETURNING id
    `;
    if (!updated.length) await fail(u.id, "bad_pickup_code", 400, "Invalid, used, expired or not-ready code");
    return Response.json({ msg: "Order collected" });
  }

  if (m === "GET" && path === "/api/events") {
    const u = await requireRole(req, "admin");
    return Response.json(
      await db.sql`
        SELECT e.kind, COALESCE(u.email, u.phone) AS email,
               to_char(to_timestamp(e.at) AT TIME ZONE 'Asia/Kolkata', 'YYYY-MM-DD HH24:MI:SS') AS at
        FROM security_events e
        LEFT JOIN users u ON u.id = e."user"
        WHERE u.college_key = ${u.college_key}
        ORDER BY e.id DESC LIMIT 50
      `,
    );
  }

  if (m === "GET" && path === "/api/admin/payment-modes") {
    const u = await requireRole(req, "admin");
    await ensureCollegePaymentModes(u.college_key);
    return Response.json(await db.sql`SELECT code, label, enabled FROM payment_modes WHERE college_key = ${u.college_key}`);
  }

  const pmMatch = path.match(/^\/api\/admin\/payment-modes\/([a-z0-9_-]+)$/);
  if (m === "PUT" && pmMatch) {
    const u = await requireRole(req, "admin");
    const code = pmMatch[1];
    const body = await readJson(req);
    await ensureCollegePaymentModes(u.college_key);
    const updated = await db.sql`
      UPDATE payment_modes SET enabled = ${body.enabled ? 1 : 0}
      WHERE college_key = ${u.college_key} AND code = ${code}
      RETURNING code
    `;
    if (!updated.length) throw new ApiError(404, "Payment mode not found");
    await logEvent(u.id, `payment_mode_${code}_${body.enabled ? "on" : "off"}`);
    return Response.json({ msg: "Payment mode updated" });
  }

  if (m === "PUT" && path === "/api/admin/payment-account") {
    const u = await requireRole(req, "admin");
    const body = await readJson(req);
    await db.sql`INSERT INTO payment_account (college_key) VALUES (${u.college_key}) ON CONFLICT (college_key) DO NOTHING`;
    const existing = await db.sql`SELECT scanner_mime, scanner_data FROM payment_account WHERE college_key = ${u.college_key}`;
    let mime = existing[0]?.scanner_mime || "";
    let data = existing[0]?.scanner_data || "";
    if (body.clear_scanner) {
      mime = "";
      data = "";
    }
    if (body.scanner_data_url) {
      const dataUrl = String(body.scanner_data_url);
      if (!dataUrl.startsWith("data:") || !dataUrl.includes(";base64,")) {
        throw new ApiError(400, "Invalid scanner image format");
      }
      const idx = dataUrl.indexOf(";base64,");
      const mimeCandidate = dataUrl.slice(5, idx).toLowerCase();
      if (!ALLOWED_SCANNER_MIMES.has(mimeCandidate)) {
        throw new ApiError(400, "Scanner image must be PNG, JPEG, or WebP");
      }
      const b64 = dataUrl.slice(idx + 8);
      const raw = Buffer.from(b64, "base64");
      if (!raw.length || raw.length > 2 * 1024 * 1024) {
        throw new ApiError(400, "Scanner image must be under 2 MB");
      }
      mime = mimeCandidate;
      data = raw.toString("base64");
    }
    await db.sql`
      UPDATE payment_account
      SET holder_name = ${String(body.holder_name ?? "").trim().slice(0, 80)},
          upi_id = ${String(body.upi_id ?? "").trim().slice(0, 80)},
          bank_name = ${String(body.bank_name ?? "").trim().slice(0, 80)},
          account_number = ${String(body.account_number ?? "").trim().slice(0, 32)},
          ifsc = ${String(body.ifsc ?? "").trim().toUpperCase().slice(0, 20)},
          scanner_mime = ${mime},
          scanner_data = ${data},
          updated_at = ${nowSec()}
      WHERE college_key = ${u.college_key}
    `;
    await logEvent(u.id, "payment_account_updated");
    return Response.json(await getPaymentAccountSummary(u.college_key));
  }

  const paidMatch = path.match(/^\/api\/admin\/orders\/(\d+)\/paid$/);
  if (m === "POST" && paidMatch) {
    const u = await requireRole(req, "admin");
    const oid = Number(paidMatch[1]);
    const updated = await db.sql`
      UPDATE orders SET paid = 1
      WHERE id = ${oid} AND college_key = ${u.college_key} AND status != 'cancelled'
      RETURNING id
    `;
    if (!updated.length) throw new ApiError(404, "Order not found or cancelled");
    await logEvent(u.id, "order_marked_paid");
    return Response.json({ msg: "Order marked paid" });
  }

  if (m === "POST" && path === "/api/admin/food") {
    const u = await requireRole(req, "admin");
    const body = await readJson(req);
    const name = String(body.name ?? "").trim();
    const price = Number(body.price);
    const available = body.available === undefined ? 1 : body.available ? 1 : 0;
    if (name.length < 2 || name.length > 40 || !Number.isInteger(price) || price < 1 || price > 1000) {
      throw new ApiError(400, "Enter item name (2-40 chars) and price (1-1000).");
    }
    const canteenParam = url.searchParams.get("canteen");
    let canteenId = canteenParam ? Number(canteenParam) : null;
    if (canteenId === null) {
      const existing = await db.sql`SELECT id FROM canteens WHERE college_key = ${u.college_key} ORDER BY id LIMIT 1`;
      if (existing.length) {
        canteenId = existing[0].id;
      } else {
        const [created] = await db.sql`
          INSERT INTO canteens (name, college_name, college_key)
          VALUES ('Canteen', ${u.college_name}, ${u.college_key}) RETURNING id
        `;
        const newCanteenId = Number(created.id);
        canteenId = newCanteenId;
        await addSlots(newCanteenId);
      }
    } else {
      const exists = await db.sql`SELECT 1 FROM canteens WHERE id = ${canteenId} AND college_key = ${u.college_key} LIMIT 1`;
      if (!exists.length) throw new ApiError(404, "Canteen not found");
    }
    await db.sql`
      INSERT INTO food_items (canteen, name, price, available)
      VALUES (${canteenId}, ${name}, ${price}, ${available})
    `;
    return Response.json({ msg: "Item added" });
  }

  const foodMatch = path.match(/^\/api\/admin\/food\/(\d+)$/);
  if (foodMatch && (m === "PUT" || m === "DELETE")) {
    const u = await requireRole(req, "admin");
    const fid = Number(foodMatch[1]);
    if (m === "PUT") {
      const body = await readJson(req);
      const name = String(body.name ?? "").trim();
      const price = Number(body.price);
      const available = body.available === undefined ? 1 : body.available ? 1 : 0;
      if (name.length < 2 || name.length > 40 || !Number.isInteger(price) || price < 1 || price > 1000) {
        throw new ApiError(400, "Enter item name (2-40 chars) and price (1-1000).");
      }
      const updated = await db.sql`
        UPDATE food_items SET name = ${name}, price = ${price}, available = ${available}
        WHERE id = ${fid} AND canteen IN (SELECT id FROM canteens WHERE college_key = ${u.college_key})
        RETURNING id
      `;
      if (!updated.length) throw new ApiError(404, "Food item not found");
      return Response.json({ msg: "Saved" });
    }
    const deleted = await db.sql`
      DELETE FROM food_items
      WHERE id = ${fid} AND canteen IN (SELECT id FROM canteens WHERE college_key = ${u.college_key})
      RETURNING id
    `;
    if (!deleted.length) throw new ApiError(404, "Food item not found");
    return Response.json({ msg: "Item removed" });
  }

  if (m === "POST" && path === "/api/admin/canteens") {
    const u = await requireRole(req, "admin");
    const body = await readJson(req);
    const name = String(body.name ?? "").trim();
    if (name.length < 2 || name.length > 40) throw new ApiError(400, "Enter canteen name (2-40 chars).");
    const [created] = await db.sql`
      INSERT INTO canteens (name, college_name, college_key)
      VALUES (${name}, ${u.college_name}, ${u.college_key}) RETURNING id
    `;
    await addSlots(created.id);
    return Response.json({ msg: "Canteen created" });
  }

  const canteenMatch = path.match(/^\/api\/admin\/canteens\/(\d+)$/);
  if (m === "PUT" && canteenMatch) {
    const u = await requireRole(req, "admin");
    const cid = Number(canteenMatch[1]);
    const body = await readJson(req);
    const name = String(body.name ?? "").trim();
    if (name.length < 2 || name.length > 40) throw new ApiError(400, "Enter canteen name (2-40 chars).");
    const updated = await db.sql`
      UPDATE canteens SET name = ${name} WHERE id = ${cid} AND college_key = ${u.college_key} RETURNING id
    `;
    if (!updated.length) throw new ApiError(404, "Canteen not found");
    return Response.json({ msg: "Canteen name updated" });
  }

  if (m === "GET" && path === "/api/admin/report") {
    const u = await requireRole(req, "admin");
    return Response.json(
      await db.sql`
        SELECT c.name, COUNT(o.id)::int AS orders, COALESCE(SUM(o.total * o.paid), 0)::int AS cash
        FROM canteens c
        LEFT JOIN orders o ON o.canteen = c.id AND o.college_key = c.college_key
        WHERE c.college_key = ${u.college_key}
        GROUP BY c.id, c.name
      `,
    );
  }

  throw new ApiError(404, "Not found");
}

export default async (req: Request, _context: Context) => {
  try {
    return await route(req, new URL(req.url));
  } catch (e: any) {
    if (e instanceof ApiError) {
      return Response.json({ detail: e.message }, { status: e.status });
    }
    console.error(e);
    return Response.json({ detail: "Internal server error" }, { status: 500 });
  }
};

export const config: Config = {
  path: "/api/*",
};
