const encoder = new TextEncoder();
const SESSION_COOKIE = "__Host-siam_seni_session";
const SESSION_SECONDS = 8 * 60 * 60;
// Cloudflare Workers WebCrypto rejects PBKDF2 iteration counts above 100,000.
const PBKDF2_ITERATIONS = 100000;
let schemaInitPromise = null;
const COLLECTIONS = [
  "temps", "cooling", "deviations", "controls", "controlLog",
  "cleaning", "cleaningLog", "weeklyCleaning", "weeklyCleaningLog", "receipts"
];

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(request);
      await ensureSchema(env);
      return await api(request, env, url);
    } catch (error) {
      console.error("Siam Seni request failed", error);
      return json({ error: "เกิดข้อผิดพลาดชั่วคราว กรุณาลองอีกครั้ง" }, 500);
    }
  }
};

async function ensureSchema(env) {
  if (!schemaInitPromise) {
    schemaInitPromise = env.DB.batch([
      env.DB.prepare("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE, display_name TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('admin', 'staff')), password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"),
      env.DB.prepare("CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL)"),
      env.DB.prepare("CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at)"),
      env.DB.prepare("CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id)"),
      env.DB.prepare("CREATE TABLE IF NOT EXISTS login_attempts (attempt_key TEXT PRIMARY KEY, window_started INTEGER NOT NULL, failures INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0)"),
      env.DB.prepare("CREATE TABLE IF NOT EXISTS app_state_meta (id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL DEFAULT 0, write_id TEXT NOT NULL DEFAULT '')"),
      env.DB.prepare("INSERT OR IGNORE INTO app_state_meta (id, revision, write_id) VALUES (1, 0, '')"),
      env.DB.prepare("CREATE TABLE IF NOT EXISTS app_state_parts (part_key TEXT PRIMARY KEY, collection TEXT NOT NULL, payload TEXT NOT NULL, updated_at TEXT NOT NULL)"),
      env.DB.prepare("CREATE INDEX IF NOT EXISTS app_state_collection ON app_state_parts(collection)")
    ]).catch((error) => { schemaInitPromise = null; throw error; });
  }
  await schemaInitPromise;
}

async function api(request, env, url) {
  const path = url.pathname;
  const method = request.method.toUpperCase();
  if (method !== "GET" && !sameOrigin(request)) return json({ error: "คำขอไม่ถูกต้อง" }, 403);

  if (path === "/api/status" && method === "GET") {
    const row = await env.DB.prepare("SELECT COUNT(*) AS count FROM users").first();
    return json({ needsSetup: Number(row?.count || 0) === 0 });
  }
  if (path === "/api/setup" && method === "POST") return setup(request, env);
  if (path === "/api/login" && method === "POST") return login(request, env);
  if (path === "/api/login-form" && method === "POST") return loginForm(request, env);
  if (path === "/api/logout" && method === "POST") return logout(request, env);

  const session = await currentSession(request, env);
  if (!session) return json({ error: "กรุณาเข้าสู่ระบบใหม่" }, 401);

  if (path === "/api/me" && method === "GET") return json({ user: publicUser(session.user) });
  if (path === "/api/password" && method === "POST") {
    if (session.user.role !== "admin") return json({ error: "Bare administrator kan endre passord." }, 403);
    return changeOwnPassword(request, env, session);
  }
  if (path === "/api/data" && method === "GET") return getData(env);
  if (path === "/api/data" && method === "PUT") return putData(request, env, session);
  if (path === "/api/users" && method === "GET") {
    if (session.user.role !== "admin") return json({ error: "ไม่มีสิทธิ์จัดการบัญชี" }, 403);
    const result = await env.DB.prepare("SELECT id, username, display_name, role, active, created_at FROM users ORDER BY role, display_name").all();
    return json({ users: (result.results || []).map(publicUser) });
  }
  if (path === "/api/users" && method === "POST") {
    if (session.user.role !== "admin") return json({ error: "ไม่มีสิทธิ์จัดการบัญชี" }, 403);
    return createStaff(request, env);
  }
  const userMatch = path.match(/^\/api\/users\/(\d+)$/);
  if (userMatch && method === "PATCH") {
    if (session.user.role !== "admin") return json({ error: "ไม่มีสิทธิ์จัดการบัญชี" }, 403);
    return updateStaff(request, env, Number(userMatch[1]), session);
  }
  return json({ error: "ไม่พบรายการนี้" }, 404);
}

async function setup(request, env) {
  const body = await readBody(request);
  if (!body) return json({ error: "ข้อมูลไม่ครบ" }, 400);
  const name = cleanName(body.name);
  const username = cleanUsername(body.username);
  const password = String(body.password || "");
  if (!name || !username) return json({ error: "กรอกชื่อและชื่อผู้ใช้ให้ถูกต้อง" }, 400);
  const passwordError = validatePassword(password, username);
  if (passwordError) return json({ error: passwordError }, 400);
  const count = await env.DB.prepare("SELECT COUNT(*) AS count FROM users").first();
  if (Number(count?.count || 0) !== 0) return json({ error: "ตั้งค่าบัญชีเจ้าของไว้แล้ว" }, 409);
  const now = new Date().toISOString();
  const hash = await makePasswordHash(password);
  const insert = await env.DB.prepare("INSERT OR IGNORE INTO users (username, display_name, role, password_hash, active, created_at, updated_at) VALUES (?, ?, 'admin', ?, 1, ?, ?)")
    .bind(username, name, hash, now, now).run();
  if (!insert.meta?.changes) return json({ error: "มีบัญชีอยู่แล้ว กรุณาเข้าสู่ระบบ" }, 409);
  const user = await env.DB.prepare("SELECT * FROM users WHERE username = ?").bind(username).first();
  return createSession(env, user);
}

async function login(request, env) {
  const body = await readBody(request);
  return authenticate(request, env, body);
}

async function loginForm(request, env) {
  let body = null;
  try {
    const form = await request.formData();
    body = { username: form.get("username"), password: form.get("password") };
  } catch {}
  const response = await authenticate(request, env, body);
  if (response.status === 200) {
    return new Response(null, {
      status: 303,
      headers: {
        "Location": "/",
        "Set-Cookie": response.headers.get("Set-Cookie") || "",
        "Cache-Control": "no-store"
      }
    });
  }
  const error = response.status === 429 ? "locked" : "invalid";
  return new Response(null, { status: 303, headers: { "Location": `/?login_error=${error}`, "Cache-Control": "no-store" } });
}

async function authenticate(request, env, body) {
  if (!body) return json({ error: "กรอกชื่อผู้ใช้และรหัสผ่าน" }, 400);
  const username = cleanUsername(body.username);
  const password = String(body.password || "");
  const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
  const attemptKey = await sha256(`${clientIp}|${username || "unknown"}`);
  const now = Math.floor(Date.now() / 1000);
  const attempts = await env.DB.prepare("SELECT window_started, failures, locked_until FROM login_attempts WHERE attempt_key = ?").bind(attemptKey).first();
  if (attempts && Number(attempts.locked_until) > now) {
    return json({ error: "ลองเข้าสู่ระบบหลายครั้งเกินไป กรุณารอสักครู่" }, 429);
  }
  const user = username ? await env.DB.prepare("SELECT * FROM users WHERE username = ? COLLATE NOCASE").bind(username).first() : null;
  const valid = user && Number(user.active) === 1 && await checkPassword(password, user.password_hash);
  if (!valid) {
    const freshWindow = !attempts || now - Number(attempts.window_started) > 900;
    const failures = freshWindow ? 1 : Number(attempts.failures) + 1;
    const lockedUntil = failures >= 8 ? now + 900 : 0;
    await env.DB.prepare("INSERT INTO login_attempts (attempt_key, window_started, failures, locked_until) VALUES (?, ?, ?, ?) ON CONFLICT(attempt_key) DO UPDATE SET window_started = excluded.window_started, failures = excluded.failures, locked_until = excluded.locked_until")
      .bind(attemptKey, freshWindow ? now : Number(attempts.window_started), failures, lockedUntil).run();
    return json({ error: "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง" }, 401);
  }
  await env.DB.prepare("DELETE FROM login_attempts WHERE attempt_key = ?").bind(attemptKey).run();
  return createSession(env, user);
}

async function logout(request, env) {
  const token = cookieValue(request, SESSION_COOKIE);
  if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(token)).run();
  return json({ ok: true }, 200, { "Set-Cookie": `${SESSION_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0` });
}

async function currentSession(request, env) {
  const token = cookieValue(request, SESSION_COOKIE);
  if (!token) return null;
  const tokenHash = await sha256(token);
  const row = await env.DB.prepare("SELECT users.*, sessions.token_hash FROM sessions JOIN users ON users.id = sessions.user_id WHERE sessions.token_hash = ? AND sessions.expires_at > ? AND users.active = 1")
    .bind(tokenHash, Math.floor(Date.now() / 1000)).first();
  if (!row) return null;
  return { user: row, tokenHash };
}

async function createSession(env, user) {
  const raw = randomToken();
  const now = Math.floor(Date.now() / 1000);
  await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)")
    .bind(await sha256(raw), user.id, now + SESSION_SECONDS, now).run();
  return json({ user: publicUser(user) }, 200, {
    "Set-Cookie": `${SESSION_COOKIE}=${raw}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${SESSION_SECONDS}`
  });
}

async function changeOwnPassword(request, env, session) {
  const body = await readBody(request);
  const current = String(body?.currentPassword || "");
  const next = String(body?.newPassword || "");
  if (!await checkPassword(current, session.user.password_hash)) return json({ error: "รหัสผ่านเดิมไม่ถูกต้อง" }, 400);
  const passwordError = validatePassword(next, session.user.username);
  if (passwordError) return json({ error: passwordError }, 400);
  const hash = await makePasswordHash(next);
  await env.DB.prepare("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?").bind(hash, new Date().toISOString(), session.user.id).run();
  await env.DB.prepare("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?").bind(session.user.id, session.tokenHash).run();
  return json({ ok: true });
}

async function createStaff(request, env) {
  const body = await readBody(request);
  const name = cleanName(body?.name);
  const username = cleanUsername(body?.username);
  const password = String(body?.password || "");
  if (!name || !username) return json({ error: "กรอกชื่อและชื่อผู้ใช้ให้ถูกต้อง" }, 400);
  const passwordError = validatePassword(password, username);
  if (passwordError) return json({ error: passwordError }, 400);
  const now = new Date().toISOString();
  try {
    const result = await env.DB.prepare("INSERT INTO users (username, display_name, role, password_hash, active, created_at, updated_at) VALUES (?, ?, 'staff', ?, 1, ?, ?)")
      .bind(username, name, await makePasswordHash(password), now, now).run();
    const user = await env.DB.prepare("SELECT id, username, display_name, role, active, created_at FROM users WHERE id = ?").bind(result.meta.last_row_id).first();
    return json({ user: publicUser(user) }, 201);
  } catch (error) {
    if (String(error).toLowerCase().includes("unique")) return json({ error: "ชื่อผู้ใช้นี้ถูกใช้แล้ว" }, 409);
    throw error;
  }
}

async function updateStaff(request, env, userId, session) {
  const body = await readBody(request);
  const user = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(userId).first();
  if (!user) return json({ error: "ไม่พบบัญชีนี้" }, 404);
  if (body && Object.hasOwn(body, "password")) {
    const passwordError = validatePassword(String(body.password || ""), user.username);
    if (passwordError) return json({ error: passwordError }, 400);
    await env.DB.prepare("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?").bind(await makePasswordHash(String(body.password)), new Date().toISOString(), userId).run();
    if (userId === session.user.id) {
      await env.DB.prepare("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?").bind(userId, session.tokenHash).run();
    } else {
      await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(userId).run();
    }
    return json({ ok: true });
  }
  if (typeof body?.active !== "boolean") return json({ error: "ข้อมูลบัญชีไม่ถูกต้อง" }, 400);
  if (userId === session.user.id && !body.active) return json({ error: "ไม่สามารถปิดบัญชีที่กำลังใช้งานอยู่" }, 400);
  if (user.role === "admin" && !body.active) {
    const admins = await env.DB.prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'admin' AND active = 1").first();
    if (Number(admins?.count || 0) <= 1) return json({ error: "ต้องมีบัญชีผู้ดูแลอย่างน้อยหนึ่งบัญชี" }, 400);
  }
  await env.DB.prepare("UPDATE users SET active = ?, updated_at = ? WHERE id = ?").bind(body.active ? 1 : 0, new Date().toISOString(), userId).run();
  if (!body.active) await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(userId).run();
  return json({ ok: true });
}

async function readStoredState(env) {
  // Read the revision and the records in the same snapshot, including when two people save at once.
  const [parts, metaResult] = await env.DB.batch([
    env.DB.prepare("SELECT collection, payload FROM app_state_parts ORDER BY part_key"),
    env.DB.prepare("SELECT revision FROM app_state_meta WHERE id = 1")
  ]);
  const meta = metaResult.results[0];
  if (!(parts.results || []).length) return { state: null, revision: Number(meta?.revision || 0) };
  const state = Object.fromEntries(COLLECTIONS.map((key) => [key, []]));
  for (const part of parts.results || []) {
    if (!COLLECTIONS.includes(part.collection)) continue;
    const values = JSON.parse(part.payload);
    if (Array.isArray(values)) state[part.collection].push(...values);
  }
  return { state, revision: Number(meta?.revision || 0) };
}

async function getData(env) {
  return json(await readStoredState(env));
}

async function putData(request, env, session) {
  const body = await readBody(request);
  if (!body || !body.state || !Number.isInteger(body.expectedRevision) || body.expectedRevision < 0) return json({ error: "ข้อมูลบันทึกไม่ถูกต้อง" }, 400);
  for (const key of COLLECTIONS) if (!Array.isArray(body.state[key])) return json({ error: "รูปแบบข้อมูลไม่ถูกต้อง" }, 400);
  if (session.user.role !== "admin") {
    const denied = () => json({ error: "Bare administrator kan endre eller slette historikk." }, 403);
    if (body.intent === "edit-history") return denied();
    const stored = await readStoredState(env);
    if (stored.revision !== body.expectedRevision) return json({ error: "Data er endret på en annen enhet. Last siden på nytt.", revision: stored.revision }, 409);
    if (!staffCanAppend(stored.state, body.state)) return denied();
  }
  const partitions = partitionState(body.state);
  if (!partitions) return json({ error: "ข้อมูลมีขนาดใหญ่เกินไป ให้ส่งออกสำรองข้อมูลและติดต่อผู้ดูแล" }, 413);
  const writeId = randomToken(12);
  const updatedAt = new Date().toISOString();
  const batch = [
    env.DB.prepare("UPDATE app_state_meta SET revision = revision + 1, write_id = ? WHERE id = 1 AND revision = ?").bind(writeId, body.expectedRevision),
    env.DB.prepare("DELETE FROM app_state_parts WHERE EXISTS (SELECT 1 FROM app_state_meta WHERE id = 1 AND revision = ? AND write_id = ?)").bind(body.expectedRevision + 1, writeId)
  ];
  for (const part of partitions) {
    batch.push(env.DB.prepare("INSERT INTO app_state_parts (part_key, collection, payload, updated_at) SELECT ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM app_state_meta WHERE id = 1 AND revision = ? AND write_id = ?) ON CONFLICT(part_key) DO UPDATE SET collection = excluded.collection, payload = excluded.payload, updated_at = excluded.updated_at")
      .bind(part.key, part.collection, part.payload, updatedAt, body.expectedRevision + 1, writeId));
  }
  await env.DB.batch(batch);
  const saved = await env.DB.prepare("SELECT revision, write_id FROM app_state_meta WHERE id = 1").first();
  if (saved?.write_id !== writeId || Number(saved.revision) !== body.expectedRevision + 1) {
    return json({ error: "มีการบันทึกจากอีกอุปกรณ์ กรุณาโหลดหน้าใหม่ก่อนบันทึกต่อ", revision: Number(saved?.revision || 0) }, 409);
  }
  return json({ ok: true, revision: Number(saved.revision) });
}

// A normal sync sends the entire state. Check existing rows even without an explicit edit intent.
// Match by value with multiplicity so older rows without IDs are also protected.
function appendOnly(before, after, keys, allowNew = () => true) {
  const pending = new Map(), used = new Set();
  for (const row of before) {
    const value = JSON.stringify(row);
    pending.set(value, (pending.get(value) || 0) + 1);
    for (const key of keys(row)) used.add(key);
  }
  for (const row of after) {
    if (!row || typeof row !== "object" || Array.isArray(row)) return false;
    const value = JSON.stringify(row);
    if (pending.get(value)) {
      if (pending.get(value) === 1) pending.delete(value);
      else pending.set(value, pending.get(value) - 1);
      continue;
    }
    if (!allowNew(row)) return false;
    for (const key of keys(row)) {
      if (used.has(key)) return false;
      used.add(key);
    }
  }
  return pending.size === 0;
}

function staffCanAppend(before, after) {
  const links = { controlLog: "controlId", cleaningLog: "cleaningId", weeklyCleaningLog: "weeklyCleaningId" };
  const today = new Intl.DateTimeFormat("sv-SE", { timeZone: "Europe/Oslo" }).format(new Date());
  const monday = new Date(today + "T12:00:00Z");
  monday.setUTCDate(monday.getUTCDate() - (monday.getUTCDay() + 6) % 7);
  const week = monday.toISOString().slice(0, 10);
  // A checked task has both a mark on the checklist and a row in the grouped history.
  // Protect both representations, including when the client rebuilds a missing log from a mark.
  const pastDays = new Set((before?.cleaningLog || []).map(row => row.date));
  const pastWeeks = new Set((before?.weeklyCleaningLog || []).map(row => row.week));
  pastDays.delete(today);
  pastWeeks.delete(week);
  const mayAddDaily = row => !pastDays.has(row.date);
  const mayAddWeekly = row => !pastWeeks.has(row.week);
  for (const name of COLLECTIONS) {
    const previous = before?.[name] || [];
    if (["controls", "cleaning", "weeklyCleaning"].includes(name)) {
      const current = new Map(after[name].map(row => [String(row?.id), row]));
      if (current.size !== after[name].length) return false;
      const period = name === "weeklyCleaning" ? "week" : "date";
      const allowMark = name === "weeklyCleaning" ? mayAddWeekly : name === "cleaning" ? mayAddDaily : undefined;
      for (const old of previous) {
        const next = current.get(String(old.id));
        if (!next || !Array.isArray(next.marks)) return false;
        if (["id", "title", "area", "frequency", "lastDone"].some(key => old[key] !== next[key])) return false;
        if (name === "controls" && old.note !== next.note && old.marks?.some(mark => mark.date === today)) return false;
        if (!appendOnly(old.marks || [], next.marks, mark => [mark[period]], allowMark)) return false;
        current.delete(String(old.id));
      }
      for (const item of current.values()) {
        if (!Array.isArray(item?.marks) || !appendOnly([], item.marks, mark => [mark[period]], allowMark)) return false;
      }
      continue;
    }
    const allowRow = name === "weeklyCleaningLog" ? mayAddWeekly : name === "cleaningLog" ? mayAddDaily : undefined;
    if (!appendOnly(previous, after[name], row => {
      const keys = row.id == null ? [] : ["id:" + String(row.id)];
      const link = links[name];
      if (link && row[link] != null) {
        keys.push(JSON.stringify([String(row[link]), name === "weeklyCleaningLog" ? row.week : row.date]));
      }
      return keys;
    }, allowRow)) return false;
  }
  return true;
}

function partitionState(state) {
  const result = [];
  for (const collection of COLLECTIONS) {
    const groups = new Map();
    state[collection].forEach((item, index) => {
      const date = String(item?.date || item?.week || "");
      const month = /^\d{4}-\d{2}/.test(date) ? date.slice(0, 7) : `item-${String(item?.id || index).slice(0, 80)}`;
      const key = `${collection}|${month}`;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(item);
    });
    for (const [key, values] of groups) {
      const payload = JSON.stringify(values);
      if (encoder.encode(payload).byteLength > 1900000) return null;
      result.push({ key, collection, payload });
    }
  }
  if (result.length > 900) return null;
  return result;
}

async function readBody(request) {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > 50000000) return null;
  try {
    const body = await request.json();
    return body && typeof body === "object" ? body : null;
  } catch { return null; }
}

function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  try { return new URL(origin).origin === new URL(request.url).origin; } catch { return false; }
}

function json(value, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...extraHeaders }
  });
}

function cleanName(value) {
  const name = String(value || "").trim().replace(/\s+/g, " ");
  return name.length >= 2 && name.length <= 80 ? name : "";
}

function cleanUsername(value) {
  const username = String(value || "").trim().toLowerCase();
  return /^[a-z0-9][a-z0-9._-]{2,31}$/.test(username) ? username : "";
}

function validatePassword(password, username) {
  if (password.length < 12) return "รหัสผ่านต้องมีอย่างน้อย 12 ตัวอักษร";
  if (password.length > 256) return "รหัสผ่านยาวเกินไป";
  if (password.toLowerCase() === String(username || "").toLowerCase()) return "รหัสผ่านต้องไม่เหมือนชื่อผู้ใช้";
  return "";
}

async function makePasswordHash(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const digest = await derive(password, salt, PBKDF2_ITERATIONS);
  return `pbkdf2-sha256$${PBKDF2_ITERATIONS}$${toBase64(salt)}$${toBase64(digest)}`;
}

async function checkPassword(password, stored) {
  try {
    const [scheme, iterationsText, saltText, digestText] = String(stored).split("$");
    if (scheme !== "pbkdf2-sha256") return false;
    const actual = await derive(password, fromBase64(saltText), Number(iterationsText));
    return constantTimeEqual(actual, fromBase64(digestText));
  } catch { return false; }
}

async function derive(password, salt, iterations) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, key, 256);
  return new Uint8Array(bits);
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function randomToken(size = 32) { return toBase64(crypto.getRandomValues(new Uint8Array(size))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", ""); }
function toBase64(bytes) { let text = ""; for (const byte of bytes) text += String.fromCharCode(byte); return btoa(text); }
function fromBase64(text) { return Uint8Array.from(atob(text), (char) => char.charCodeAt(0)); }
async function sha256(value) { return toBase64(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value)))); }

function cookieValue(request, name) {
  const cookies = request.headers.get("Cookie") || "";
  const part = cookies.split(";").map((value) => value.trim()).find((value) => value.startsWith(`${name}=`));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : "";
}

function publicUser(user) {
  return { id: Number(user.id), username: user.username, name: user.display_name, role: user.role, active: Number(user.active) === 1, createdAt: user.created_at };
}
