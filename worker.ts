interface D1Result<T = Record<string, unknown>> {
  results?: T[];
  success: boolean;
  meta: {
    changes?: number;
    last_row_id?: number;
  };
}

interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<D1Result<T>>;
  run(): Promise<D1Result>;
}

interface D1Database {
  prepare(query: string): D1PreparedStatement;
  batch(statements: D1PreparedStatement[]): Promise<D1Result[]>;
}

interface AssetsFetcher {
  fetch(input: Request | string): Promise<Response>;
}

export interface Env {
  DB: D1Database;
  ASSETS: AssetsFetcher;
  ADMIN_EMAIL?: string;
  ADMIN_PASSWORD?: string;
}

type UserRole = 'admin' | 'client' | 'staff';
type UserStatus = 'active' | 'inactive';

interface UserRow {
  id: number;
  name: string;
  email: string;
  phone: string | null;
  password_hash: string;
  role: UserRole;
  avatar: string | null;
  status: UserStatus;
  created_at: string;
}

interface SessionData {
  userId?: number;
  csrf: string;
  flash?: {
    success?: string;
    error?: string;
  };
}

const COOKIE_NAME = 'grl_sid';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const PBKDF2_ITERATIONS = 100000;
const MAX_D1_MEDIA_BYTES = 900 * 1024; // Keeps base64 safely under D1's row limit

let schemaInitialized = false;

function randomHex(byteCount: number): string {
  const bytes = new Uint8Array(byteCount);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function uint8ToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToUint8(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function timingSafeEqualStr(aStr: string, bStr: string): boolean {
  const enc = new TextEncoder();
  const a = enc.encode(aStr);
  const b = enc.encode(bStr);
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function hashPassword(password: string): Promise<string> {
  const saltBytes = new Uint8Array(16);
  crypto.getRandomValues(saltBytes);
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    keyMaterial,
    256
  );
  return `pbkdf2$${PBKDF2_ITERATIONS}$${bytesToHex(saltBytes)}$${bytesToHex(new Uint8Array(bits))}`;
}

async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  if (!storedHash) return false;
  if (storedHash.startsWith('pbkdf2$')) {
    const parts = storedHash.split('$');
    if (parts.length !== 4) return false;
    const iterations = Math.min(PBKDF2_ITERATIONS, Number.parseInt(parts[1], 10) || 0);
    const saltHex = parts[2];
    const hashHex = parts[3];
    if (!iterations || !saltHex || !hashHex) return false;
    try {
      const saltBytes = hexToBytes(saltHex);
      const keyMaterial = await crypto.subtle.importKey(
        'raw',
        new TextEncoder().encode(password),
        'PBKDF2',
        false,
        ['deriveBits']
      );
      const bits = await crypto.subtle.deriveBits(
        {
          name: 'PBKDF2',
          salt: saltBytes.buffer as ArrayBuffer,
          iterations,
          hash: 'SHA-256',
        },
        keyMaterial,
        256
      );
      return timingSafeEqualStr(bytesToHex(new Uint8Array(bits)), hashHex);
    } catch {
      return false;
    }
  }
  return false;
}

function escapeHtml(val: unknown): string {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonForJs(val: unknown): string {
  return JSON.stringify(val)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/'/g, '\\u0027');
}

function money(n: unknown): string {
  const num = Number(n) || 0;
  return (
    '₱' +
    num.toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    })
  );
}

function badgeHtml(status: unknown): string {
  const raw = String(status ?? '');
  const s = raw.toLowerCase();
  let cls = 'badge';
  if (
    s.includes('confirm') ||
    s.includes('complete') ||
    s === 'active' ||
    s === 'paid' ||
    s === 'approved'
  ) {
    cls += ' success';
  } else if (s.includes('cancel') || s.includes('reject') || s === 'inactive') {
    cls += ' danger';
  } else {
    cls += ' warning';
  }
  return `<span class="${cls}">${escapeHtml(raw)}</span>`;
}

function formatDateReadable(raw: unknown, withTime = false): string {
  const s = String(raw ?? '').trim();
  if (!s) return '—';
  const normalized = s.includes('T') ? s : s.replace(' ', 'T') + 'Z';
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return escapeHtml(s);
  const datePart = d.toLocaleDateString('en-US', {
    month: 'short',
    day: '2-digit',
    year: 'numeric',
  });
  if (!withTime) return datePart;
  const timePart = d.toLocaleTimeString('en-US', {
    hour: '2-digit',
    minute: '2-digit',
    hour12: true,
  });
  return `${datePart} ${timePart}`;
}

function formatShortDateTime(raw: unknown): string {
  const s = String(raw ?? '').trim();
  if (!s) return '';
  const normalized = s.includes('T') ? s : s.replace(' ', 'T') + 'Z';
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return escapeHtml(s);
  const md = d.toLocaleDateString('en-US', { month: 'short', day: '2-digit' });
  const tm = d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: true });
  return `${md}, ${tm}`;
}

function detectAllowedMedia(
  buf: Uint8Array,
  allowPdf: boolean
): { ext: string; mime: string } | null {
  if (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return { ext: 'png', mime: 'image/png' };
  }
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { ext: 'jpg', mime: 'image/jpeg' };
  }
  if (
    buf.length >= 12 &&
    String.fromCharCode(...buf.subarray(0, 4)) === 'RIFF' &&
    String.fromCharCode(...buf.subarray(8, 12)) === 'WEBP'
  ) {
    return { ext: 'webp', mime: 'image/webp' };
  }
  if (
    allowPdf &&
    buf.length >= 5 &&
    String.fromCharCode(...buf.subarray(0, 5)) === '%PDF-'
  ) {
    return { ext: 'pdf', mime: 'application/pdf' };
  }
  return null;
}

async function ensureSchemaAndDefaults(env: Env): Promise<void> {
  if (schemaInitialized) return;
  const db = env.DB;

  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      phone TEXT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'client' CHECK (role IN ('admin','client','staff')),
      avatar TEXT NULL,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','inactive')),
      created_at TEXT DEFAULT (datetime('now'))
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS staff (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL UNIQUE,
      position TEXT DEFAULT 'Staff',
      bio TEXT NULL,
      active INTEGER DEFAULT 1,
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS services (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      description TEXT NULL,
      category TEXT DEFAULT 'Beauty',
      price REAL NOT NULL DEFAULT 0,
      duration_minutes INTEGER NOT NULL DEFAULT 30,
      image TEXT NULL,
      active INTEGER DEFAULT 1,
      created_at TEXT DEFAULT (datetime('now'))
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS products (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      category TEXT DEFAULT 'Salon Product',
      price REAL NOT NULL DEFAULT 0,
      stock INTEGER NOT NULL DEFAULT 0,
      unit TEXT DEFAULT 'pcs',
      active INTEGER DEFAULT 1,
      created_at TEXT DEFAULT (datetime('now'))
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS appointments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      client_id INTEGER NOT NULL,
      service_id INTEGER NOT NULL,
      staff_id INTEGER NULL,
      appointment_date TEXT NOT NULL,
      appointment_time TEXT NOT NULL,
      type TEXT DEFAULT 'Online' CHECK (type IN ('Online','Walk-in')),
      notes TEXT NULL,
      status TEXT DEFAULT 'Pending' CHECK (status IN ('Pending','Confirmed','Completed','Cancelled')),
      created_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY(client_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY(service_id) REFERENCES services(id) ON DELETE RESTRICT,
      FOREIGN KEY(staff_id) REFERENCES staff(id) ON DELETE SET NULL
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS payments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      appointment_id INTEGER NOT NULL,
      client_id INTEGER NOT NULL,
      amount REAL NOT NULL,
      method TEXT DEFAULT 'GCash' CHECK (method IN ('GCash','Maya','Bank Transfer','Cash')),
      reference_no TEXT NULL,
      proof_file TEXT NULL,
      status TEXT DEFAULT 'Pending' CHECK (status IN ('Pending','Approved','Rejected')),
      paid_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY(appointment_id) REFERENCES appointments(id) ON DELETE CASCADE,
      FOREIGN KEY(client_id) REFERENCES users(id) ON DELETE CASCADE
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sales (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      appointment_id INTEGER NULL,
      client_id INTEGER NULL,
      total_amount REAL NOT NULL,
      payment_status TEXT DEFAULT 'Paid',
      sold_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY(appointment_id) REFERENCES appointments(id) ON DELETE SET NULL,
      FOREIGN KEY(client_id) REFERENCES users(id) ON DELETE SET NULL
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      client_id INTEGER NOT NULL,
      sender_id INTEGER NULL,
      sender_role TEXT NOT NULL CHECK (sender_role IN ('client','admin')),
      body TEXT NOT NULL,
      is_auto INTEGER DEFAULT 0,
      created_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY(client_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE SET NULL
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS settings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      key TEXT NOT NULL UNIQUE,
      value TEXT NULL
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      data TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS media (
      id TEXT PRIMARY KEY,
      mime TEXT NOT NULL,
      data_base64 TEXT NOT NULL,
      created_at TEXT DEFAULT (datetime('now'))
    )`),
  ]);

  const userCountRow = await db.prepare('SELECT COUNT(*) AS cnt FROM users').first<{ cnt: number }>();
  if ((userCountRow?.cnt ?? 0) === 0 && env.ADMIN_PASSWORD && env.ADMIN_PASSWORD.trim().length >= 6) {
    const hash = await hashPassword(env.ADMIN_PASSWORD.trim());
    await db
      .prepare(
        "INSERT INTO users(name,email,phone,password_hash,role,status) VALUES(?,?,?,?, 'admin', 'active')"
      )
      .bind('G.R.L Administrator', env.ADMIN_EMAIL?.trim() || 'admin@grlsaloon.com', '09170000001', hash)
      .run();
  }

  const svcCountRow = await db.prepare('SELECT COUNT(*) AS cnt FROM services').first<{ cnt: number }>();
  if ((svcCountRow?.cnt ?? 0) === 0) {
    const defaults: Array<[string, string, string, number, number]> = [
      ['Hair Cut', 'Classic and modern haircut styling', 'Hair Care', 150, 30],
      ['Hair Color', 'Professional hair coloring service', 'Hair Care', 500, 60],
      ['Manicure', 'Clean and polished nails', 'Nail Care', 200, 45],
      ['Pedicure', 'Relaxing foot and nail care', 'Nail Care', 250, 45],
      ['Facial', 'Refreshing facial treatment', 'Skin Care', 350, 60],
      ['Rebond', 'Smooth and straight hair treatment', 'Hair Care', 600, 120],
      ['Makeup', 'Professional event and special occasion makeup', 'Beauty', 400, 60],
    ];
    await db.batch(
      defaults.map((s) =>
        db
          .prepare('INSERT INTO services(name,description,category,price,duration_minutes) VALUES(?,?,?,?,?)')
          .bind(...s)
      )
    );
  }

  const settingsCountRow = await db
    .prepare('SELECT COUNT(*) AS cnt FROM settings')
    .first<{ cnt: number }>();
  if ((settingsCountRow?.cnt ?? 0) === 0) {
    const defaultSettings: Array<[string, string]> = [
      ['salon_name', 'G.R.L Saloon'],
      ['salon_address', 'Poblacion, Lakewood, Zamboanga del Sur, Philippines'],
      ['salon_lat', '7.853744'],
      ['salon_lng', '123.156952'],
      ['salon_phone', '0917 123 4567'],
      ['salon_email', 'hello@grlsaloon.com'],
      ['salon_hours', 'Monday–Sunday, 9:00 AM–7:00 PM'],
      ['gcash_name', 'G.R.L Saloon'],
      ['gcash_number', '0917 123 4567'],
    ];
    await db.batch(
      defaultSettings.map(([k, v]) =>
        db
          .prepare(
            'INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value'
          )
          .bind(k, v)
      )
    );
  }

  schemaInitialized = true;
}

async function getSetting(db: D1Database, key: string, defaultVal = ''): Promise<string> {
  const row = await db
    .prepare('SELECT value FROM settings WHERE key=? LIMIT 1')
    .bind(key)
    .first<{ value: string | null }>();
  return row?.value || defaultVal;
}

async function setSetting(db: D1Database, key: string, value: string): Promise<void> {
  await db
    .prepare(
      'INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value'
    )
    .bind(key, value)
    .run();
}

async function hasAnyAdmin(db: D1Database): Promise<boolean> {
  const row = await db
    .prepare("SELECT COUNT(*) AS cnt FROM users WHERE role='admin' AND status='active'")
    .first<{ cnt: number }>();
  return (row?.cnt ?? 0) > 0;
}

async function autoReply(db: D1Database, message: string): Promise<string> {
  const m = message.toLowerCase();
  if (m.includes('price') || m.includes('pila') || m.includes('how much')) {
    return 'Hi! 💗 You can check our current service prices in Services. If you tell us the service you want, we can help you choose a schedule.';
  }
  if (m.includes('location') || m.includes('address') || m.includes('asa')) {
    const addr = await getSetting(
      db,
      'salon_address',
      'Poblacion, Lakewood, Zamboanga del Sur, Philippines'
    );
    return `We are located at ${addr}. Please open the Location page for the map and contact details. 📍`;
  }
  if (m.includes('book') || m.includes('appointment') || m.includes('schedule')) {
    return 'Sure! 💕 Open Book Appointment, choose your service, date and available time, then confirm. Your request will appear in our appointment list.';
  }
  if (m.includes('payment') || m.includes('gcash') || m.includes('pay')) {
    return 'We accept the payment methods shown on the Payment page. After paying, enter your reference number so our admin can verify it.';
  }
  if (m.includes('open') || m.includes('hour') || m.includes('time')) {
    const hours = await getSetting(db, 'salon_hours', 'Monday–Sunday, 9:00 AM–7:00 PM');
    return `Our current salon hours are ${hours}. Please check before booking.`;
  }
  return 'Thank you for messaging G.R.L Saloon! 💗 Your message was received. You can also ask about services, prices, booking, payment, location, or salon hours.';
}

function parseCookies(cookieHeader: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) {
      try {
        out[k] = decodeURIComponent(v);
      } catch {
        out[k] = v;
      }
    }
  }
  return out;
}

function buildCookieHeader(url: URL, sid: string, maxAgeSec: number): string {
  const parts = [
    `${COOKIE_NAME}=${encodeURIComponent(sid)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${maxAgeSec}`,
  ];
  if (url.protocol === 'https:') {
    parts.push('SameSite=None', 'Secure', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  return parts.join('; ');
}

function htmlResponse(html: string, status = 200, setCookie?: string): Response {
  const headers = new Headers({
    'Content-Type': 'text/html; charset=utf-8',
  });
  if (setCookie) headers.set('Set-Cookie', setCookie);
  return new Response(html, { status, headers });
}

function redirectResponse(url: URL, target: string, setCookie?: string): Response {
  const headers = new Headers({
    Location: new URL(target, url.origin).toString(),
  });
  if (setCookie) headers.set('Set-Cookie', setCookie);
  return new Response(null, { status: 302, headers });
}

function safePage(raw: string | null, allowed: readonly string[]): string {
  return raw && allowed.includes(raw) ? raw : allowed[0];
}

function renderSidebar(role: UserRole, current: string): string {
  let navLinks = `<a class="${current === 'dashboard' ? 'active' : ''}" href="dashboard.php">⌂ Dashboard</a>`;
  if (role === 'admin') {
    navLinks += `<a class="${current === 'appointments' ? 'active' : ''}" href="admin.php?page=appointments">▣ Appointments</a>`;
    navLinks += `<a class="${current === 'services' ? 'active' : ''}" href="admin.php?page=services">✂ Services</a>`;
    navLinks += `<a class="${current === 'customers' ? 'active' : ''}" href="admin.php?page=customers">◉ Customers</a>`;
    navLinks += `<a class="${current === 'staff' ? 'active' : ''}" href="admin.php?page=staff">♟ Staff</a>`;
    navLinks += `<a class="${current === 'products' ? 'active' : ''}" href="admin.php?page=products">▤ Products</a>`;
    navLinks += `<a class="${current === 'sales' ? 'active' : ''}" href="admin.php?page=sales">₱ Sales</a>`;
    navLinks += `<a class="${current === 'reports' ? 'active' : ''}" href="admin.php?page=reports">▥ Reports</a>`;
    navLinks += `<a class="${current === 'messages' ? 'active' : ''}" href="admin.php?page=messages">✉ Messages</a>`;
    navLinks += `<a class="${current === 'users' ? 'active' : ''}" href="admin.php?page=users">♙ Users</a>`;
    navLinks += `<a class="${current === 'settings' ? 'active' : ''}" href="admin.php?page=settings">⚙ Settings</a>`;
  } else if (role === 'staff') {
    navLinks += `<a class="${current === 'appointments' ? 'active' : ''}" href="staff.php?page=appointments">▣ My Appointments</a>`;
    navLinks += `<a class="${current === 'profile' ? 'active' : ''}" href="staff.php?page=profile">♙ My Profile</a>`;
  } else {
    navLinks += `<a class="${current === 'book' ? 'active' : ''}" href="client.php?page=book">▣ Book Appointment</a>`;
    navLinks += `<a class="${current === 'appointments' ? 'active' : ''}" href="client.php?page=appointments">◷ My Appointments</a>`;
    navLinks += `<a class="${current === 'services' ? 'active' : ''}" href="client.php?page=services">✂ Services</a>`;
    navLinks += `<a class="${current === 'messages' ? 'active' : ''}" href="client.php?page=messages">✉ Messages</a>`;
    navLinks += `<a class="${current === 'payments' ? 'active' : ''}" href="client.php?page=payments">₱ Payments</a>`;
    navLinks += `<a class="${current === 'location' ? 'active' : ''}" href="client.php?page=location">⌖ Location</a>`;
    navLinks += `<a class="${current === 'profile' ? 'active' : ''}" href="client.php?page=profile">♙ My Profile</a>`;
  }

  return `<aside class="sidebar"><div class="side-brand"><a class="brand" href="dashboard.php"><div class="logo-mark">G</div><div><strong>G.R.L</strong><span>SALOON</span></div></a></div><nav class="nav"><div class="nav-title">MAIN</div>${navLinks}<div class="nav-title">ACCOUNT</div><a href="logout.php">↪ Logout</a></nav></aside>`;
}

function renderShellStart(title: string, includeLeaflet = false): string {
  const leafletTags = includeLeaflet
    ? `<link rel="stylesheet" href="assets/leaflet/leaflet.css"/><script src="assets/leaflet/leaflet.js"></script>`
    : '';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)} • G.R.L Saloon</title><link rel="stylesheet" href="assets/style.css">${leafletTags}</head><body><div class="app-shell">`;
}

function renderShellEnd(): string {
  return `</div><script src="assets/app.js"></script></body></html>`;
}

function renderLoginHtml(csrf: string, errorMsg = '', successMsg = ''): string {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Login • G.R.L Saloon</title><link rel="stylesheet" href="assets/style.css"></head><body class="auth-bg"><div class="auth-card"><div class="brand center"><div class="logo-mark">G</div><div><strong>G.R.L</strong><span>SALOON</span></div></div><h1>Welcome Back ✦</h1><p class="muted">Sign in to your salon account.</p>${successMsg ? `<div class="alert success-box">${escapeHtml(successMsg)}</div>` : ''}${errorMsg ? `<div class="alert danger-box">${escapeHtml(errorMsg)}</div>` : ''}<form method="post" action="login.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><div class="field"><label>Email</label><input type="email" name="email" required placeholder="you@example.com"></div><div class="field"><label>Password</label><div class="password-wrap"><input id="loginPassword" type="password" name="password" required placeholder="••••••••"><button type="button" class="password-toggle" data-password-toggle="loginPassword" aria-label="Show password">👁</button></div></div><button class="btn primary full">Login</button></form><p class="small center">No account? <a class="text-accent" href="register.php">Create one</a></p></div><script src="assets/app.js"></script></body></html>`;
}

function renderRegisterHtml(csrf: string, errorMsg = ''): string {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Register • G.R.L Saloon</title><link rel="stylesheet" href="assets/style.css"></head><body class="auth-bg"><div class="auth-card"><div class="brand center"><div class="logo-mark">G</div><div><strong>G.R.L</strong><span>SALOON</span></div></div><h1>Create Client Account</h1><p class="muted">Register to book appointments and manage your salon visits.</p>${errorMsg ? `<div class="alert danger-box">${escapeHtml(errorMsg)}</div>` : ''}<form method="post" action="register.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><div class="field"><label>Full Name</label><input name="name" required></div><div class="field"><label>Email</label><input type="email" name="email" required></div><div class="field"><label>Phone</label><input name="phone" required></div><div class="field"><label>Password</label><div class="password-wrap"><input id="registerPassword" type="password" name="password" minlength="6" required><button type="button" class="password-toggle" data-password-toggle="registerPassword" aria-label="Show password">👁</button></div></div><div class="field"><label>Confirm Password</label><div class="password-wrap"><input id="confirmPassword" type="password" name="confirm_password" minlength="6" required><button type="button" class="password-toggle" data-password-toggle="confirmPassword" aria-label="Show password">👁</button></div></div><button class="btn primary full">Register</button></form><p class="small center">Already registered? <a class="text-accent" href="login.php">Login</a></p></div><script src="assets/app.js"></script></body></html>`;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const pathname = url.pathname;

    // 1. Block sensitive legacy PHP/DB/config paths
    if (
      pathname === '/config.php' ||
      pathname === '/database.sql' ||
      pathname.startsWith('/includes/') ||
      pathname === '/.htaccess' ||
      pathname === '/uploads/.htaccess'
    ) {
      return new Response('Forbidden', { status: 403 });
    }

    // 2. Serve D1-uploaded user media securely
    const mediaMatch = pathname.match(/^\/uploads\/media\/([a-z0-9_]+)\.(png|jpg|webp|pdf)$/i);
    if (mediaMatch && (request.method === 'GET' || request.method === 'HEAD')) {
      await ensureSchemaAndDefaults(env);
      const id = mediaMatch[1];
      const row = await env.DB.prepare('SELECT mime, data_base64 FROM media WHERE id=? LIMIT 1')
        .bind(id)
        .first<{ mime: string; data_base64: string }>();
      if (!row) {
        return new Response('Not found', { status: 404 });
      }
      const bytes = base64ToUint8(row.data_base64);
      const headers = new Headers({
        'Content-Type': row.mime,
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'public, max-age=31536000, immutable',
      });
      return new Response(request.method === 'HEAD' ? null : (bytes.buffer as ArrayBuffer), {
        status: 200,
        headers,
      });
    }

    // 3. Serve static assets (CSS, JS, Leaflet, built-in sample .png/.webp)
    if (pathname.startsWith('/assets/') || pathname.startsWith('/uploads/')) {
      const assetRes = await env.ASSETS.fetch(request);
      if (assetRes.status !== 404) {
        const res = new Response(assetRes.body, assetRes);
        res.headers.set('X-Content-Type-Options', 'nosniff');
        return res;
      }
      return new Response('Not found', { status: 404 });
    }

    // Initialize D1 schema and default catalog/settings
    await ensureSchemaAndDefaults(env);
    const db = env.DB;

    // 4. Same-origin check on POST requests
    if (request.method === 'POST') {
      const origin = request.headers.get('origin');
      if (origin) {
        try {
          if (new URL(origin).host !== url.host) {
            return new Response('Cross-origin POST blocked.', { status: 403 });
          }
        } catch {
          return new Response('Invalid origin.', { status: 403 });
        }
      }
    }

    // 5. Load or create session in D1
    const cookies = parseCookies(request.headers.get('cookie'));
    let sid = cookies[COOKIE_NAME];
    let session: SessionData | null = null;
    let newCookieToSend: string | undefined;
    const now = Date.now();

    if (sid && /^[a-f0-9]{48,64}$/i.test(sid)) {
      const row = await db
        .prepare('SELECT data, expires_at FROM sessions WHERE id=? LIMIT 1')
        .bind(sid)
        .first<{ data: string; expires_at: number }>();
      if (row && row.expires_at > now) {
        try {
          const parsed = JSON.parse(row.data) as SessionData;
          if (parsed && typeof parsed.csrf === 'string' && parsed.csrf.length > 0) {
            session = parsed;
          }
        } catch {
          session = null;
        }
      }
    }

    if (!session) {
      sid = randomHex(32);
      session = { csrf: randomHex(24), flash: {} };
      await db
        .prepare('INSERT OR REPLACE INTO sessions(id, data, expires_at) VALUES(?, ?, ?)')
        .bind(sid, JSON.stringify(session), now + SESSION_TTL_MS)
        .run();
      newCookieToSend = buildCookieHeader(url, sid, Math.floor(SESSION_TTL_MS / 1000));
    }

    const saveSession = async (targetSid: string, data: SessionData) => {
      await db
        .prepare('INSERT OR REPLACE INTO sessions(id, data, expires_at) VALUES(?, ?, ?)')
        .bind(targetSid, JSON.stringify(data), Date.now() + SESSION_TTL_MS)
        .run();
    };

    const setFlash = async (key: 'success' | 'error', val: string) => {
      session!.flash = session!.flash || {};
      session!.flash[key] = val;
      await saveSession(sid!, session!);
    };

    const consumeFlash = async (key: 'success' | 'error'): Promise<string> => {
      const val = session!.flash?.[key] ?? '';
      if (session!.flash && key in session!.flash) {
        delete session!.flash[key];
        await saveSession(sid!, session!);
      }
      return val;
    };

    let me: UserRow | null = null;
    if (session.userId) {
      const user = await db
        .prepare("SELECT * FROM users WHERE id=? AND status='active' LIMIT 1")
        .bind(session.userId)
        .first<UserRow>();
      if (user) {
        me = user;
      } else {
        delete session.userId;
        await saveSession(sid, session);
      }
    }

    // Helper for checking admin existence
    const adminExists = await hasAnyAdmin(db);

    // Home Page
    if (pathname === '/' || pathname === '/index.php') {
      const year = new Date().getFullYear();
      const navButtons = me
        ? `<a class="btn primary" href="dashboard.php">Dashboard</a><a class="btn light" href="logout.php">Logout</a>`
        : `<a class="btn light" href="login.php">Login</a><a class="btn primary" href="register.php">Register</a>`;

      return htmlResponse(
        `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>G.R.L Saloon</title><link rel="stylesheet" href="assets/style.css"></head><body>
<header class="topbar"><a class="brand" href="index.php"><div class="logo-mark">G</div><div><strong>G.R.L</strong><span>SALOON</span></div></a><div style="display:flex;gap:8px">${navButtons}</div></header>
<main class="content"><section class="hero"><div><div class="small hero-kicker">SALON MANAGEMENT SYSTEM</div><h2>Look Good • Feel Good • Be You</h2><p>Book salon services online, manage appointments, send messages, make payments, and find the salon location in one beautiful system.</p><div style="display:flex;gap:10px;flex-wrap:wrap"><a class="btn primary" href="${me ? 'dashboard.php' : 'register.php'}">Book Your Appointment</a><a class="btn hero-light" href="${me ? 'dashboard.php' : 'login.php'}">Client Login</a></div></div><div class="hero-art">✂️✦</div></section><br><div class="grid grid-4"><div class="card center"><div style="font-size:32px">📅</div><b>Online Booking</b><p class="small muted">Choose service, date and time.</p></div><div class="card center"><div style="font-size:32px">💬</div><b>Messaging</b><p class="small muted">Chat with G.R.L Saloon.</p></div><div class="card center"><div style="font-size:32px">💳</div><b>Payments</b><p class="small muted">Submit payment details and proof.</p></div><div class="card center"><div style="font-size:32px">📍</div><b>Salon Location</b><p class="small muted">Find the salon and contact details.</p></div></div><br><div class="card"><h2>Why use G.R.L Saloon System?</h2><div class="grid grid-3"><div><b>For Clients</b><p class="muted small">Register, log in, book, reschedule by messaging, check appointment status, pay, view history and update profile.</p></div><div><b>For Admin</b><p class="muted small">Manage users, clients, staff, services, products, appointments, payments, sales, reports and settings.</p></div><div><b>Automatic Assistance</b><p class="muted small">Client messages receive an instant salon reply for common questions about booking, prices, location, hours and payments.</p></div></div></div></main><div class="footer">© ${year} G.R.L Saloon • Professional Salon Management System</div></body></html>`,
        200,
        newCookieToSend
      );
    }

    // First-run Admin Setup (only when no active admin exists in D1)
    if (pathname === '/install.php') {
      if (adminExists) {
        return redirectResponse(url, '/login.php', newCookieToSend);
      }
      if (request.method === 'POST') {
        const form = await request.formData();
        const csrfProvided = String(form.get('_csrf') ?? '');
        if (!timingSafeEqualStr(csrfProvided, session.csrf)) {
          return new Response('Invalid security token.', { status: 419 });
        }
        const name = String(form.get('name') ?? '').trim();
        const email = String(form.get('email') ?? '').trim();
        const password = String(form.get('password') ?? '');
        if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 6) {
          await setFlash('error', 'Enter a valid name, email, and password (min 6 chars).');
          return redirectResponse(url, '/install.php', newCookieToSend);
        }
        try {
          const hash = await hashPassword(password);
          await db
            .prepare(
              "INSERT INTO users(name,email,phone,password_hash,role,status) VALUES(?,?, '', ?, 'admin', 'active')"
            )
            .bind(name, email, hash)
            .run();
          await setFlash('success', 'Admin account created. You can now log in.');
          return redirectResponse(url, '/login.php', newCookieToSend);
        } catch {
          await setFlash('error', 'Could not create admin account. Email may already exist.');
          return redirectResponse(url, '/install.php', newCookieToSend);
        }
      }

      const err = await consumeFlash('error');
      return htmlResponse(
        `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>System Setup • G.R.L Saloon</title><link rel="stylesheet" href="assets/style.css"></head><body class="auth-bg"><div class="auth-card"><div class="brand center"><div class="logo-mark">G</div><div><strong>G.R.L</strong><span>SALOON</span></div></div><h1>Admin Setup</h1><p class="muted">Create your initial administrator account.</p>${err ? `<div class="alert danger-box">${escapeHtml(err)}</div>` : ''}<form method="post" action="install.php"><input type="hidden" name="_csrf" value="${escapeHtml(session.csrf)}"><div class="field"><label>Admin Name</label><input name="name" value="G.R.L Administrator" required></div><div class="field"><label>Admin Email</label><input type="email" name="email" required placeholder="admin@grlsaloon.com"></div><div class="field"><label>Password</label><div class="password-wrap"><input id="setupPass" type="password" name="password" minlength="6" required><button type="button" class="password-toggle" data-password-toggle="setupPass" aria-label="Show password">👁</button></div></div><button class="btn primary full">Create Admin Account</button></form></div><script src="assets/app.js"></script></body></html>`,
        200,
        newCookieToSend
      );
    }

    // Login
    if (pathname === '/login.php') {
      if (!adminExists) {
        return redirectResponse(url, '/install.php', newCookieToSend);
      }
      if (me) {
        return redirectResponse(url, '/dashboard.php', newCookieToSend);
      }
      if (request.method === 'POST') {
        const form = await request.formData();
        const csrfProvided = String(form.get('_csrf') ?? '');
        if (!timingSafeEqualStr(csrfProvided, session.csrf)) {
          return new Response('Invalid security token.', { status: 419 });
        }
        const email = String(form.get('email') ?? '').trim();
        const pass = String(form.get('password') ?? '');
        const user = await db
          .prepare("SELECT * FROM users WHERE lower(email)=lower(?) AND status='active' LIMIT 1")
          .bind(email)
          .first<UserRow>();
        if (user && (await verifyPassword(pass, user.password_hash))) {
          await db.prepare('DELETE FROM sessions WHERE id=?').bind(sid).run();
          const newSid = randomHex(32);
          const nextSession: SessionData = {
            userId: user.id,
            csrf: randomHex(24),
            flash: {},
          };
          await saveSession(newSid, nextSession);
          return redirectResponse(
            url,
            '/dashboard.php',
            buildCookieHeader(url, newSid, Math.floor(SESSION_TTL_MS / 1000))
          );
        }
        return htmlResponse(
          renderLoginHtml(session.csrf, 'Incorrect email or password.'),
          200,
          newCookieToSend
        );
      }

      const successMsg = await consumeFlash('success');
      const errorMsg = await consumeFlash('error');
      return htmlResponse(renderLoginHtml(session.csrf, errorMsg, successMsg), 200, newCookieToSend);
    }

    // Register
    if (pathname === '/register.php') {
      if (me) {
        return redirectResponse(url, '/dashboard.php', newCookieToSend);
      }
      if (request.method === 'POST') {
        const form = await request.formData();
        const csrfProvided = String(form.get('_csrf') ?? '');
        if (!timingSafeEqualStr(csrfProvided, session.csrf)) {
          return new Response('Invalid security token.', { status: 419 });
        }
        const name = String(form.get('name') ?? '').trim();
        const email = String(form.get('email') ?? '').trim();
        const phone = String(form.get('phone') ?? '').trim();
        const pass = String(form.get('password') ?? '');
        const confirm = String(form.get('confirm_password') ?? '');

        if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || pass.length < 6) {
          return htmlResponse(
            renderRegisterHtml(
              session.csrf,
              'Please enter a valid name, email and password of at least 6 characters.'
            ),
            200,
            newCookieToSend
          );
        }
        if (pass !== confirm) {
          return htmlResponse(
            renderRegisterHtml(session.csrf, 'Passwords do not match.'),
            200,
            newCookieToSend
          );
        }
        try {
          const hash = await hashPassword(pass);
          await db
            .prepare(
              "INSERT INTO users(name,email,phone,password_hash,role,status) VALUES(?,?,?,?, 'client', 'active')"
            )
            .bind(name, email, phone, hash)
            .run();
          await setFlash('success', 'Registration successful. You can now log in.');
          return redirectResponse(url, '/login.php', newCookieToSend);
        } catch (err) {
          const msg =
            err instanceof Error && err.message.includes('UNIQUE')
              ? 'Email is already registered.'
              : 'Registration failed.';
          return htmlResponse(renderRegisterHtml(session.csrf, msg), 200, newCookieToSend);
        }
      }
      return htmlResponse(renderRegisterHtml(session.csrf), 200, newCookieToSend);
    }

    // Logout
    if (pathname === '/logout.php') {
      await db.prepare('DELETE FROM sessions WHERE id=?').bind(sid).run();
      return redirectResponse(url, '/login.php', buildCookieHeader(url, '', 0));
    }

    // Require login for protected routes below
    if (!me) {
      return redirectResponse(url, '/login.php', newCookieToSend);
    }

    // Dashboard Redirect
    if (pathname === '/dashboard.php') {
      if (me.role === 'admin') return redirectResponse(url, '/admin.php', newCookieToSend);
      if (me.role === 'staff') return redirectResponse(url, '/staff.php', newCookieToSend);
      return redirectResponse(url, '/client.php', newCookieToSend);
    }

    // Admin Portal
    if (pathname === '/admin.php') {
      if (me.role !== 'admin') return new Response('Access denied.', { status: 403 });
      const page = safePage(url.searchParams.get('page'), [
        'dashboard',
        'appointments',
        'services',
        'customers',
        'staff',
        'products',
        'sales',
        'reports',
        'messages',
        'users',
        'settings',
      ]);
      const success = await consumeFlash('success');
      const error = await consumeFlash('error');
      const csrf = session.csrf;
      let bodyHtml = '';

      if (page === 'dashboard') {
        const totalAppts =
          (await db.prepare('SELECT COUNT(*) AS c FROM appointments').first<{ c: number }>())?.c ?? 0;
        const totalClients =
          (
            await db
              .prepare("SELECT COUNT(*) AS c FROM users WHERE role='client'")
              .first<{ c: number }>()
          )?.c ?? 0;
        const totalSales =
          (
            await db
              .prepare('SELECT COALESCE(SUM(total_amount),0) AS s FROM sales')
              .first<{ s: number }>()
          )?.s ?? 0;
        const pendingReqs =
          (
            await db
              .prepare("SELECT COUNT(*) AS c FROM appointments WHERE status='Pending'")
              .first<{ c: number }>()
          )?.c ?? 0;
        const upRes = await db
          .prepare(
            "SELECT a.*,u.name AS client,s.name AS service FROM appointments a JOIN users u ON u.id=a.client_id JOIN services s ON s.id=a.service_id WHERE a.appointment_date>=date('now') ORDER BY a.appointment_date,a.appointment_time LIMIT 6"
          )
          .all<Record<string, unknown>>();
        const upcoming = upRes.results ?? [];
        const upHtml =
          upcoming.length === 0
            ? '<div class="empty">No upcoming appointments.</div>'
            : `<div class="list">${upcoming
                .map(
                  (a) =>
                    `<div class="list-item"><div><b>${escapeHtml(a.service)}</b><div class="small muted">${escapeHtml(a.client)} • ${escapeHtml(a.appointment_date)} ${escapeHtml(String(a.appointment_time ?? '').slice(0, 5))}</div></div>${badgeHtml(a.status)}</div>`
                )
                .join('')}</div>`;

        bodyHtml = `<div class="page-head"><div><h1>Good evening, Admin ✦</h1><p class="muted">Everything your salon needs in one place.</p></div><a class="btn primary" href="admin.php?page=appointments">Manage Appointments</a></div>
<div class="grid grid-4"><div class="card stat"><div class="icon">📅</div><div class="value">${totalAppts}</div><div class="label">Total Appointments</div></div><div class="card stat"><div class="icon">👥</div><div class="value">${totalClients}</div><div class="label">Clients</div></div><div class="card stat"><div class="icon">₱</div><div class="value">${escapeHtml(money(totalSales))}</div><div class="label">Recorded Sales</div></div><div class="card stat"><div class="icon">⏳</div><div class="value">${pendingReqs}</div><div class="label">Pending Requests</div></div></div><br>
<div class="grid grid-2"><div class="card"><h3>Upcoming Appointments</h3>${upHtml}</div><div class="card"><h3>Quick Actions</h3><div class="grid grid-2"><a class="btn light" href="admin.php?page=services">✂ Manage Services</a><a class="btn light" href="admin.php?page=users">♙ Manage Users</a><a class="btn light" href="admin.php?page=products">▤ Products</a><a class="btn light" href="admin.php?page=reports">▥ Reports</a></div><br><div class="notice"><b>Automatic Client Reply</b><p class="small muted">When a client sends a message, the system automatically replies about booking, prices, payment, location and salon hours.</p></div></div></div>`;
      } else if (page === 'appointments') {
        const staffList =
          (
            await db
              .prepare(
                "SELECT st.id,u.name,st.position FROM staff st JOIN users u ON u.id=st.user_id WHERE st.active=1 AND u.status='active' ORDER BY u.name"
              )
              .all<{ id: number; name: string; position: string }>()
          ).results ?? [];
        const rows =
          (
            await db
              .prepare(
                "SELECT a.*,u.name AS client,u.phone,s.name AS service,s.price,COALESCE(stu.name,'Unassigned') AS staff FROM appointments a JOIN users u ON u.id=a.client_id JOIN services s ON s.id=a.service_id LEFT JOIN staff st ON st.id=a.staff_id LEFT JOIN users stu ON stu.id=st.user_id ORDER BY a.appointment_date DESC,a.appointment_time DESC"
              )
              .all<Record<string, unknown>>()
          ).results ?? [];
        const payments =
          (
            await db
              .prepare(
                'SELECT p.*,u.name AS client,s.name AS service FROM payments p JOIN users u ON u.id=p.client_id JOIN appointments a ON a.id=p.appointment_id JOIN services s ON s.id=a.service_id ORDER BY p.id DESC'
              )
              .all<Record<string, unknown>>()
          ).results ?? [];

        const apptRowsHtml = rows
          .map((a) => {
            const staffOptions = staffList
              .map(
                (st) =>
                  `<option value="${st.id}" ${Number(a.staff_id) === st.id ? 'selected' : ''}>${escapeHtml(st.name)}</option>`
              )
              .join('');
            const statuses = ['Pending', 'Confirmed', 'Completed', 'Cancelled']
              .map((st) => `<option ${a.status === st ? 'selected' : ''}>${st}</option>`)
              .join('');
            return `<tr><td><b>${escapeHtml(a.client)}</b><br><span class="small muted">${escapeHtml(a.phone ?? '')}</span></td><td>${escapeHtml(a.service)}</td><td>${escapeHtml(a.appointment_date)}<br>${escapeHtml(String(a.appointment_time ?? '').slice(0, 5))}</td><td><form method="post" action="action.php" style="display:flex;gap:5px;align-items:center"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="assign_staff"><input type="hidden" name="id" value="${Number(a.id)}"><select name="staff_id" onchange="this.form.submit()"><option value="">Unassigned</option>${staffOptions}</select></form></td><td>${escapeHtml(money(a.price))}</td><td>${badgeHtml(a.status)}</td><td><form method="post" action="action.php" style="display:flex;gap:5px;flex-wrap:wrap"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="appointment_status"><input type="hidden" name="id" value="${Number(a.id)}"><select name="status" onchange="this.form.submit()">${statuses}</select></form></td></tr>`;
          })
          .join('');

        const payRowsHtml = payments
          .map((p) => {
            const pStatuses = ['Pending', 'Approved', 'Rejected']
              .map((st) => `<option ${p.status === st ? 'selected' : ''}>${st}</option>`)
              .join('');
            return `<tr><td>${escapeHtml(p.client)}</td><td>${escapeHtml(p.service)}</td><td>${escapeHtml(money(p.amount))}</td><td>${escapeHtml(p.method)}</td><td>${escapeHtml(p.reference_no || '—')}</td><td>${badgeHtml(p.status)}</td><td><form method="post" action="action.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="payment_status"><input type="hidden" name="id" value="${Number(p.id)}"><select name="status" onchange="this.form.submit()">${pStatuses}</select></form></td></tr>`;
          })
          .join('');

        bodyHtml = `<div class="page-head"><div><h1>Appointments</h1><p class="muted">Review bookings, update status and verify payments.</p></div></div>
<div class="card"><div class="table-wrap"><table class="table"><thead><tr><th>Client</th><th>Service</th><th>Date / Time</th><th>Staff</th><th>Price</th><th>Status</th><th>Action</th></tr></thead><tbody>${apptRowsHtml}</tbody></table></div></div><br>
<div class="card"><h3>Payment Verification</h3><div class="table-wrap"><table class="table"><thead><tr><th>Client</th><th>Service</th><th>Amount</th><th>Method</th><th>Reference</th><th>Status</th><th>Action</th></tr></thead><tbody>${payRowsHtml}</tbody></table></div></div>`;
      } else if (page === 'services') {
        const rows =
          (
            await db
              .prepare('SELECT * FROM services WHERE active=1 ORDER BY id DESC')
              .all<Record<string, unknown>>()
          ).results ?? [];
        const cardsHtml = rows
          .map((r) => {
            const imgPath = typeof r.image === 'string' ? r.image : '';
            let photoHtml = '<div class="service-icon">💈</div>';
            if (imgPath) {
              photoHtml = `<img class="service-photo" src="${escapeHtml(imgPath)}" alt="${escapeHtml(r.name)}">`;
            } else if (String(r.name ?? '').toLowerCase() === 'makeup') {
              photoHtml =
                '<img class="service-photo" src="uploads/services/makeup_default.png" alt="Makeup service">';
            }
            return `<div class="card service-card">${photoHtml}<div class="small muted">${escapeHtml(r.category)} • ${Number(r.duration_minutes)} mins</div><h3>${escapeHtml(r.name)}</h3><p class="small muted">${escapeHtml(r.description ?? '')}</p><div class="price">${escapeHtml(money(r.price))}</div><div><button class="btn small light" onclick='editService(${safeJsonForJs(r)})'>Edit</button> <form style="display:inline" method="post" action="action.php" onsubmit="return confirm('Delete this service?')"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="service_delete"><input type="hidden" name="id" value="${Number(r.id)}"><button class="btn small danger">Delete</button></form></div></div>`;
          })
          .join('');

        bodyHtml = `<div class="page-head"><div><h1>Services</h1><p class="muted">Add, edit or delete salon services.</p></div><button class="btn primary" onclick="openNewService()">＋ Add Service</button></div>
<div class="grid grid-3">${cardsHtml}</div>
<div id="serviceModal" class="modal"><div class="modal-box"><div class="modal-head"><h2>Service</h2><button class="close" onclick="closeModal('serviceModal')">×</button></div><form method="post" action="action.php" enctype="multipart/form-data"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="service_save"><input type="hidden" id="sid" name="id"><div class="field"><label>Name</label><input id="sname" name="name" required></div><div class="field"><label>Description</label><textarea id="sdesc" name="description"></textarea></div><div class="grid grid-2"><div class="field"><label>Category</label><input id="scat" name="category" value="Beauty"></div><div class="field"><label>Price</label><input id="sprice" name="price" type="number" step="0.01" required></div></div><div class="field"><label>Duration (minutes)</label><input id="sdur" name="duration" type="number" value="30" required></div><div class="field"><label>Service Photo</label><input id="simage" name="image" type="file" accept="image/jpeg,image/png,image/webp"><div class="small muted">Optional. For Makeup, a default makeup picture is shown automatically if no photo is uploaded.</div></div><button class="btn primary full">Save Service</button></form></div></div>
<script>function openNewService(){document.getElementById('sid').value='';document.getElementById('sname').value='';document.getElementById('sdesc').value='';document.getElementById('scat').value='Beauty';document.getElementById('sprice').value='';document.getElementById('sdur').value='30';openModal('serviceModal');}function editService(x){document.getElementById('sid').value=x.id;document.getElementById('sname').value=x.name;document.getElementById('sdesc').value=x.description||'';document.getElementById('scat').value=x.category;document.getElementById('sprice').value=x.price;document.getElementById('sdur').value=x.duration_minutes;openModal('serviceModal');}</script>`;
      } else if (page === 'customers') {
        const rows =
          (
            await db
              .prepare(
                "SELECT u.*,COUNT(a.id) AS visits FROM users u LEFT JOIN appointments a ON a.client_id=u.id WHERE u.role='client' GROUP BY u.id ORDER BY u.id DESC"
              )
              .all<Record<string, unknown>>()
          ).results ?? [];
        const trs = rows
          .map(
            (r) =>
              `<tr><td><b>${escapeHtml(r.name)}</b></td><td>${escapeHtml(r.email)}<br>${escapeHtml(r.phone ?? '')}</td><td>${Number(r.visits)}</td><td>${badgeHtml(r.status)}</td><td>${escapeHtml(formatDateReadable(r.created_at))}</td></tr>`
          )
          .join('');
        bodyHtml = `<div class="page-head"><div><h1>Customers</h1><p class="muted">Client accounts and visit history.</p></div></div><div class="card"><div class="table-wrap"><table class="table"><thead><tr><th>Name</th><th>Contact</th><th>Visits</th><th>Status</th><th>Joined</th></tr></thead><tbody>${trs}</tbody></table></div></div>`;
      } else if (page === 'staff') {
        const rows =
          (
            await db
              .prepare(
                'SELECT st.*,u.name,u.email,u.phone,u.status FROM staff st JOIN users u ON u.id=st.user_id ORDER BY st.id DESC'
              )
              .all<Record<string, unknown>>()
          ).results ?? [];
        const users =
          (
            await db
              .prepare("SELECT id,name FROM users WHERE role IN ('staff','admin') ORDER BY name")
              .all<{ id: number; name: string }>()
          ).results ?? [];
        const userOpts = users
          .map((u) => `<option value="${u.id}">${escapeHtml(u.name)}</option>`)
          .join('');
        const staffHtml = rows
          .map(
            (r) =>
              `<div class="list-item"><div><b>${escapeHtml(r.name)}</b><div class="small muted">${escapeHtml(r.position)} • ${escapeHtml(r.phone ?? '')}</div></div>${badgeHtml(r.status)}</div>`
          )
          .join('');
        bodyHtml = `<div class="page-head"><div><h1>Staff</h1><p class="muted">Manage stylists and salon staff profiles.</p></div></div><div class="grid grid-2"><div class="card"><h3>Add / Update Staff</h3><form method="post" action="action.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="staff_save"><div class="field"><label>User</label><select name="user_id" required>${userOpts}</select></div><div class="field"><label>Position</label><input name="position" placeholder="Hair Stylist" required></div><div class="field"><label>Bio</label><textarea name="bio"></textarea></div><button class="btn primary">Save Staff Profile</button></form></div><div class="card"><h3>Staff List</h3><div class="list">${staffHtml}</div></div></div>`;
      } else if (page === 'products') {
        const rows =
          (
            await db
              .prepare('SELECT * FROM products WHERE active=1 ORDER BY id DESC')
              .all<Record<string, unknown>>()
          ).results ?? [];
        const trs = rows
          .map(
            (r) =>
              `<tr><td><b>${escapeHtml(r.name)}</b></td><td>${escapeHtml(r.category)}</td><td>${escapeHtml(money(r.price))}</td><td>${Number(r.stock)}</td><td>${escapeHtml(r.unit)}</td><td><button class="btn small light" onclick='editProduct(${safeJsonForJs(r)})'>Edit</button> <form style="display:inline" method="post" action="action.php" onsubmit="return confirm('Delete product?')"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="product_delete"><input type="hidden" name="id" value="${Number(r.id)}"><button class="btn small danger">Delete</button></form></td></tr>`
          )
          .join('');
        bodyHtml = `<div class="page-head"><div><h1>Products</h1><p class="muted">Track salon product stock and prices.</p></div><button class="btn primary" onclick="openNewProduct()">＋ Add Product</button></div><div class="card"><div class="table-wrap"><table class="table"><thead><tr><th>Product</th><th>Category</th><th>Price</th><th>Stock</th><th>Unit</th><th>Action</th></tr></thead><tbody>${trs}</tbody></table></div></div>
<div id="productModal" class="modal"><div class="modal-box"><div class="modal-head"><h2>Product</h2><button class="close" onclick="closeModal('productModal')">×</button></div><form method="post" action="action.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="product_save"><input type="hidden" id="pid" name="id"><div class="field"><label>Name</label><input id="pname" name="name" required></div><div class="field"><label>Category</label><input id="pcat" name="category" value="Salon Product"></div><div class="grid grid-2"><div class="field"><label>Price</label><input id="pprice" name="price" type="number" step="0.01" required></div><div class="field"><label>Stock</label><input id="pstock" name="stock" type="number" required></div></div><div class="field"><label>Unit</label><input id="punit" name="unit" value="pcs"></div><button class="btn primary full">Save Product</button></form></div></div>
<script>function openNewProduct(){pid.value='';pname.value='';pcat.value='Salon Product';pprice.value='';pstock.value='';punit.value='pcs';openModal('productModal');}function editProduct(x){pid.value=x.id;pname.value=x.name;pcat.value=x.category;pprice.value=x.price;pstock.value=x.stock;punit.value=x.unit;openModal('productModal');}</script>`;
      } else if (page === 'sales') {
        const rows =
          (
            await db
              .prepare(
                'SELECT sa.*,u.name AS client,s.name AS service FROM sales sa LEFT JOIN users u ON u.id=sa.client_id LEFT JOIN appointments a ON a.id=sa.appointment_id LEFT JOIN services s ON s.id=a.service_id ORDER BY sa.sold_at DESC'
              )
              .all<Record<string, unknown>>()
          ).results ?? [];
        const total = rows.reduce((sum, r) => sum + (Number(r.total_amount) || 0), 0);
        const trs = rows
          .map(
            (r) =>
              `<tr><td>${escapeHtml(r.client || 'Walk-in')}</td><td>${escapeHtml(r.service || '—')}</td><td>${escapeHtml(money(r.total_amount))}</td><td>${badgeHtml(r.payment_status)}</td><td>${escapeHtml(formatDateReadable(r.sold_at, true))}</td></tr>`
          )
          .join('');
        bodyHtml = `<div class="page-head"><div><h1>Sales</h1><p class="muted">Sales are automatically recorded when an appointment is completed.</p></div></div>
<div class="grid grid-3"><div class="card stat"><div class="value">${escapeHtml(money(total))}</div><div class="label">Total Recorded Sales</div></div><div class="card stat"><div class="value">${rows.length}</div><div class="label">Transactions</div></div><div class="card stat"><div class="value">${escapeHtml(money(rows.length ? total / rows.length : 0))}</div><div class="label">Average Sale</div></div></div><br>
<div class="card"><div class="table-wrap"><table class="table"><thead><tr><th>Client</th><th>Service</th><th>Total</th><th>Payment</th><th>Date</th></tr></thead><tbody>${trs}</tbody></table></div></div>`;
      } else if (page === 'reports') {
        const nowDate = new Date();
        const month = `${nowDate.getFullYear()}-${String(nowDate.getMonth() + 1).padStart(2, '0')}`;
        const monthLabel = nowDate.toLocaleDateString('en-US', { month: 'long', year: 'numeric' });
        const total =
          (
            await db
              .prepare("SELECT COALESCE(SUM(total_amount),0) AS s FROM sales WHERE strftime('%Y-%m', sold_at)=?")
              .bind(month)
              .first<{ s: number }>()
          )?.s ?? 0;
        const ap =
          (
            await db
              .prepare("SELECT COUNT(*) AS c FROM appointments WHERE strftime('%Y-%m', appointment_date)=?")
              .bind(month)
              .first<{ c: number }>()
          )?.c ?? 0;
        const svcRows =
          (
            await db
              .prepare(
                "SELECT s.name,COUNT(a.id) AS cnt FROM services s LEFT JOIN appointments a ON a.service_id=s.id AND strftime('%Y-%m', a.appointment_date)=? GROUP BY s.id ORDER BY cnt DESC"
              )
              .bind(month)
              .all<{ name: string; cnt: number }>()
          ).results ?? [];
        const barsHtml = svcRows
          .map(
            (s) =>
              `<div style="margin:14px 0"><div style="display:flex;justify-content:space-between"><b>${escapeHtml(s.name)}</b><span>${s.cnt} bookings</span></div><div style="height:8px;background:#e5edf5;border-radius:99px;margin-top:6px"><div style="height:8px;width:${Math.min(100, s.cnt * 12)}%;background:linear-gradient(90deg,#56b4ff,#1957a6);border-radius:99px"></div></div></div>`
          )
          .join('');
        bodyHtml = `<div class="page-head"><div><h1>Reports & Analytics</h1><p class="muted">Current month: ${escapeHtml(monthLabel)}</p></div></div>
<div class="grid grid-3"><div class="card stat"><div class="value">${escapeHtml(money(total))}</div><div class="label">Monthly Sales</div></div><div class="card stat"><div class="value">${ap}</div><div class="label">Monthly Appointments</div></div><div class="card stat"><div class="value">${escapeHtml(money(ap ? total / ap : 0))}</div><div class="label">Average Revenue / Appointment</div></div></div><br>
<div class="card"><h3>Most Booked Services</h3>${barsHtml}</div>`;
      } else if (page === 'messages') {
        const clients =
          (
            await db
              .prepare(
                "SELECT u.id,u.name,MAX(m.created_at) AS last_message FROM users u LEFT JOIN messages m ON m.client_id=u.id WHERE u.role='client' GROUP BY u.id ORDER BY last_message DESC"
              )
              .all<{ id: number; name: string; last_message: string | null }>()
          ).results ?? [];
        const cid = Number(url.searchParams.get('client_id') ?? (clients[0]?.id ?? 0)) || 0;
        const msgs = cid
          ? (
              await db
                .prepare(
                  'SELECT m.*,u.name AS sender FROM messages m LEFT JOIN users u ON u.id=m.sender_id WHERE m.client_id=? ORDER BY m.created_at'
                )
                .bind(cid)
                .all<Record<string, unknown>>()
            ).results ?? []
          : [];
        const selected = clients.find((c) => c.id === cid)?.name ?? '';
        const clientsListHtml = clients
          .map(
            (c) =>
              `<a class="list-item" href="admin.php?page=messages&client_id=${c.id}"><b>${escapeHtml(c.name)}</b><span class="small muted">${escapeHtml(c.last_message || 'No messages')}</span></a>`
          )
          .join('');
        const msgsHtml = msgs
          .map(
            (m) =>
              `<div class="bubble ${m.sender_role === 'admin' ? 'me' : 'them'}"><b class="small">${m.sender_role === 'admin' ? 'G.R.L Saloon' : escapeHtml(m.sender || 'Client')}</b><br>${escapeHtml(m.body).replace(/\n/g, '<br>')}<div class="small" style="opacity:.7;margin-top:4px">${escapeHtml(formatShortDateTime(m.created_at))}</div></div>`
          )
          .join('');
        const chatFormHtml = cid
          ? `<form class="chat-form" method="post" action="action.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="admin_reply"><input type="hidden" name="client_id" value="${cid}"><input name="body" placeholder="Reply to client..." required><button class="btn primary">Send</button></form>`
          : '';
        bodyHtml = `<div class="page-head"><div><h1>Messages</h1><p class="muted">Client chat inbox.</p></div></div><div class="grid grid-2"><div class="card"><h3>Clients</h3><div class="list">${clientsListHtml}</div></div><div class="card chat"><h3>${escapeHtml(selected || 'Select a client')}</h3><div class="chat-body">${msgsHtml}</div>${chatFormHtml}</div></div>`;
      } else if (page === 'users') {
        const rows =
          (
            await db
              .prepare('SELECT id,name,email,phone,role,status,created_at FROM users ORDER BY id DESC')
              .all<Record<string, unknown>>()
          ).results ?? [];
        const trs = rows
          .map(
            (r) =>
              `<tr><td>${escapeHtml(r.name)}</td><td>${escapeHtml(r.email)}</td><td>${badgeHtml(r.role)}</td><td>${badgeHtml(r.status)}</td><td><button class="btn small light" onclick='editUser(${safeJsonForJs(r)})'>Edit</button>${Number(r.id) !== me!.id ? ` <form style="display:inline" method="post" action="action.php" onsubmit="return confirm('Delete user?')"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="user_delete"><input type="hidden" name="id" value="${Number(r.id)}"><button class="btn small danger">Delete</button></form>` : ''}</td></tr>`
          )
          .join('');
        bodyHtml = `<div class="page-head"><div><h1>User Management</h1><p class="muted">Admin can add, edit, deactivate and delete accounts.</p></div><button class="btn primary" onclick="openNewUser()">＋ Add User</button></div>
<div class="card"><div class="table-wrap"><table class="table"><thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Status</th><th>Action</th></tr></thead><tbody>${trs}</tbody></table></div></div>
<div id="userModal" class="modal"><div class="modal-box"><div class="modal-head"><h2>User</h2><button class="close" onclick="closeModal('userModal')">×</button></div><form method="post" action="action.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="user_save"><input type="hidden" id="uid" name="id"><div class="field"><label>Name</label><input id="uname" name="name" required></div><div class="field"><label>Email</label><input id="uemail" type="email" name="email" required></div><div class="field"><label>Phone</label><input id="uphone" name="phone"></div><div class="grid grid-2"><div class="field"><label>Role</label><select id="urole" name="role"><option>client</option><option>staff</option><option>admin</option></select></div><div class="field"><label>Status</label><select id="ustatus" name="status"><option>active</option><option>inactive</option></select></div></div><div class="field"><label>Password (leave blank when editing)</label><input id="upass" type="password" name="password"></div><button class="btn primary full">Save User</button></form></div></div>
<script>function openNewUser(){uid.value='';uname.value='';uemail.value='';uphone.value='';urole.value='client';ustatus.value='active';upass.value='';openModal('userModal');}function editUser(x){uid.value=x.id;uname.value=x.name;uemail.value=x.email;uphone.value=x.phone||'';urole.value=x.role;ustatus.value=x.status;upass.value='';openModal('userModal');}</script>`;
      } else {
        const sName = await getSetting(db, 'salon_name', 'G.R.L Saloon');
        const sPhone = await getSetting(db, 'salon_phone', '');
        const sEmail = await getSetting(db, 'salon_email', '');
        const sHours = await getSetting(db, 'salon_hours', 'Monday–Sunday, 9:00 AM–7:00 PM');
        const sAddr = await getSetting(
          db,
          'salon_address',
          'Poblacion, Lakewood, Zamboanga del Sur, Philippines'
        );
        const gName = await getSetting(db, 'gcash_name', '');
        const gNum = await getSetting(db, 'gcash_number', '');

        bodyHtml = `<div class="page-head"><div><h1>Settings</h1><p class="muted">Update salon information used throughout the client portal.</p></div></div>
<div class="card"><form method="post" action="action.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="settings"><div class="grid grid-2"><div class="field"><label>Salon Name</label><input name="salon_name" value="${escapeHtml(sName)}"></div><div class="field"><label>Phone</label><input name="salon_phone" value="${escapeHtml(sPhone)}"></div><div class="field"><label>Email</label><input name="salon_email" value="${escapeHtml(sEmail)}"></div><div class="field"><label>Business Hours</label><input name="salon_hours" value="${escapeHtml(sHours)}"></div></div><div class="field"><label>Salon Address / Location</label><textarea name="salon_address" rows="3">${escapeHtml(sAddr)}</textarea></div><div class="grid grid-2"><div class="field"><label>GCash Account Name</label><input name="gcash_name" value="${escapeHtml(gName)}"></div><div class="field"><label>GCash Number</label><input name="gcash_number" value="${escapeHtml(gNum)}"></div></div><button class="btn primary">Save Settings</button></form></div>`;
      }

      const alerts = `${success ? `<div class="alert success-box">${escapeHtml(success)}</div>` : ''}${error ? `<div class="alert danger-box">${escapeHtml(error)}</div>` : ''}`;
      const pageTitle = page.charAt(0).toUpperCase() + page.slice(1);
      return htmlResponse(
        `${renderShellStart(pageTitle)}${renderSidebar('admin', page)}<main class="main"><header class="topbar"><button class="btn light mobile-toggle" onclick="toggleSidebar()">☰</button><div><b>${escapeHtml(pageTitle)} • G.R.L Saloon</b><div class="small muted">Admin control center</div></div><div class="small">👑 ${escapeHtml(me.name)}</div></header><div class="content">${alerts}${bodyHtml}<div class="footer">G.R.L Saloon Admin • Secure salon management</div></div></main>${renderShellEnd()}`,
        200,
        newCookieToSend
      );
    }

    // Client Portal
    if (pathname === '/client.php') {
      if (me.role !== 'client') return new Response('Access denied.', { status: 403 });
      const page = safePage(url.searchParams.get('page'), [
        'dashboard',
        'book',
        'appointments',
        'services',
        'messages',
        'payments',
        'location',
        'profile',
      ]);
      const success = await consumeFlash('success');
      const error = await consumeFlash('error');
      const csrf = session.csrf;
      const todayIso = new Date().toISOString().slice(0, 10);
      let bodyHtml = '';

      if (page === 'dashboard') {
        const rows =
          (
            await db
              .prepare(
                'SELECT a.*,s.name AS service,s.price FROM appointments a JOIN services s ON s.id=a.service_id WHERE a.client_id=? ORDER BY a.appointment_date DESC,a.appointment_time DESC LIMIT 5'
              )
              .bind(me.id)
              .all<Record<string, unknown>>()
          ).results ?? [];
        const vis =
          (
            await db
              .prepare('SELECT COUNT(*) AS c FROM appointments WHERE client_id=?')
              .bind(me.id)
              .first<{ c: number }>()
          )?.c ?? 0;
        const balance =
          (
            await db
              .prepare("SELECT COALESCE(SUM(amount),0) AS b FROM payments WHERE client_id=? AND status='Pending'")
              .bind(me.id)
              .first<{ b: number }>()
          )?.b ?? 0;
        const listHtml =
          rows.length === 0
            ? '<div class="empty">You have no appointments yet.</div>'
            : rows
                .map(
                  (a) =>
                    `<div class="list-item"><div><b>${escapeHtml(a.service)}</b><div class="small muted">${escapeHtml(a.appointment_date)} • ${escapeHtml(String(a.appointment_time ?? '').slice(0, 5))} • ${escapeHtml(money(a.price))}</div></div>${badgeHtml(a.status)}</div>`
                )
                .join('');
        bodyHtml = `<div class="page-head"><div><h1>Welcome, ${escapeHtml(me.name)} ✦</h1><p class="muted">Ready for your next salon day?</p></div><a class="btn primary" href="client.php?page=book">＋ Book Appointment</a></div>
<div class="hero"><div><div class="small hero-kicker">G.R.L SALOON</div><h2>Beauty is confidence.</h2><p>Book your service, message our salon, submit payment and keep your appointment history organized.</p><a class="btn hero-light" href="client.php?page=services">Explore Services</a></div><div class="hero-art">💈✨</div></div><br>
<div class="grid grid-4"><div class="card stat"><div class="value">${vis}</div><div class="label">Total Appointments</div></div><div class="card stat"><div class="value">${escapeHtml(money(balance))}</div><div class="label">Pending Payments</div></div><a class="card stat" href="client.php?page=messages"><div class="value">💬</div><div class="label">Message Salon</div></a><a class="card stat" href="client.php?page=location"><div class="value">📍</div><div class="label">Salon Location</div></a></div><br>
<div class="card"><h3>Recent Appointments</h3><div class="list">${listHtml}</div></div>`;
      } else if (page === 'book') {
        const services =
          (
            await db
              .prepare('SELECT * FROM services WHERE active=1 ORDER BY name')
              .all<Record<string, unknown>>()
          ).results ?? [];
        const staff =
          (
            await db
              .prepare(
                "SELECT st.id,u.name,st.position FROM staff st JOIN users u ON u.id=st.user_id WHERE st.active=1 AND u.status='active' ORDER BY u.name"
              )
              .all<{ id: number; name: string; position: string }>()
          ).results ?? [];
        const svcOpts = services
          .map(
            (s) =>
              `<option value="${Number(s.id)}">${escapeHtml(s.name)} — ${escapeHtml(money(s.price))} / ${Number(s.duration_minutes)} min</option>`
          )
          .join('');
        const stOpts = staff
          .map(
            (st) =>
              `<option value="${st.id}">${escapeHtml(st.name)} — ${escapeHtml(st.position)}</option>`
          )
          .join('');
        bodyHtml = `<div class="page-head"><div><h1>Book Appointment</h1><p class="muted">Choose your service, schedule and preferred staff.</p></div></div>
<div class="card"><form method="post" action="action.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="book"><div class="grid grid-2"><div><div class="field"><label>Service</label><select name="service_id" required><option value="">Select service</option>${svcOpts}</select></div><div class="field"><label>Preferred Staff</label><select name="staff_id"><option value="">Any available staff</option>${stOpts}</select></div><div class="field"><label>Appointment Type</label><select name="type"><option>Online</option><option>Walk-in</option></select></div></div><div><div class="field"><label>Date</label><input type="date" name="appointment_date" min="${todayIso}" required></div><div class="field"><label>Time</label><input type="time" name="appointment_time" required></div><div class="field"><label>Notes</label><textarea name="notes" rows="5" placeholder="Special request..."></textarea></div></div></div><button class="btn primary">Confirm Booking Request</button></form></div>`;
      } else if (page === 'appointments') {
        const rows =
          (
            await db
              .prepare(
                "SELECT a.*,s.name AS service,s.price,COALESCE(u.name,'Unassigned') AS staff,(SELECT p.status FROM payments p WHERE p.appointment_id=a.id ORDER BY p.id DESC LIMIT 1) AS pay_status FROM appointments a JOIN services s ON s.id=a.service_id LEFT JOIN staff st ON st.id=a.staff_id LEFT JOIN users u ON u.id=st.user_id WHERE a.client_id=? ORDER BY a.appointment_date DESC,a.appointment_time DESC"
              )
              .bind(me.id)
              .all<Record<string, unknown>>()
          ).results ?? [];
        const trs = rows
          .map((a) => {
            let payCell = '';
            if (a.pay_status) {
              payCell = badgeHtml(a.pay_status);
            } else if (a.status !== 'Cancelled') {
              payCell = `<a class="btn small primary" href="client.php?page=payments&appointment_id=${Number(a.id)}">Pay</a>`;
            }
            const cancelBtn =
              a.status === 'Pending' || a.status === 'Confirmed'
                ? ` <form method="post" action="action.php" style="display:inline" onsubmit="return confirm('Cancel this appointment?')"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="cancel_appointment"><input type="hidden" name="id" value="${Number(a.id)}"><button class="btn small danger">Cancel</button></form>`
                : '';
            return `<tr><td><b>${escapeHtml(a.service)}</b></td><td>${escapeHtml(a.appointment_date)}</td><td>${escapeHtml(String(a.appointment_time ?? '').slice(0, 5))}</td><td>${escapeHtml(a.staff)}</td><td>${escapeHtml(money(a.price))}</td><td>${badgeHtml(a.status)}</td><td>${payCell}${cancelBtn}</td></tr>`;
          })
          .join('');
        bodyHtml = `<div class="page-head"><div><h1>My Appointments</h1><p class="muted">Track booking status and payment needs.</p></div><a class="btn primary" href="client.php?page=book">＋ New Booking</a></div>
<div class="card"><div class="table-wrap"><table class="table"><thead><tr><th>Service</th><th>Date</th><th>Time</th><th>Staff</th><th>Price</th><th>Status</th><th>Payment</th></tr></thead><tbody>${trs}</tbody></table></div></div>`;
      } else if (page === 'services') {
        const rows =
          (
            await db
              .prepare('SELECT * FROM services WHERE active=1 ORDER BY category,name')
              .all<Record<string, unknown>>()
          ).results ?? [];
        const cards = rows
          .map((r) => {
            const imgPath = typeof r.image === 'string' ? r.image : '';
            let photoHtml = '<div class="service-icon">✦</div>';
            if (imgPath) {
              photoHtml = `<img class="service-photo" src="${escapeHtml(imgPath)}" alt="${escapeHtml(r.name)}">`;
            } else if (String(r.name ?? '').toLowerCase() === 'makeup') {
              photoHtml =
                '<img class="service-photo" src="uploads/services/makeup_default.png" alt="Makeup service">';
            }
            return `<div class="card service-card">${photoHtml}<div class="small muted">${escapeHtml(r.category)} • ${Number(r.duration_minutes)} minutes</div><h3>${escapeHtml(r.name)}</h3><p class="small muted">${escapeHtml(r.description ?? '')}</p><div class="price">${escapeHtml(money(r.price))}</div><a class="btn primary" href="client.php?page=book">Book this service</a></div>`;
          })
          .join('');
        bodyHtml = `<div class="page-head"><div><h1>Our Services</h1><p class="muted">Choose the beauty service that fits you.</p></div></div><div class="grid grid-3">${cards}</div>`;
      } else if (page === 'messages') {
        const msgs =
          (
            await db
              .prepare('SELECT * FROM messages WHERE client_id=? ORDER BY created_at')
              .bind(me.id)
              .all<Record<string, unknown>>()
          ).results ?? [];
        const chatHtml =
          msgs.length === 0
            ? '<div class="empty">Start a conversation with the salon.</div>'
            : msgs
                .map(
                  (m) =>
                    `<div class="bubble ${m.sender_role === 'client' ? 'me' : 'them'}"><b class="small">${m.sender_role === 'client' ? 'You' : 'G.R.L Saloon'}</b><br>${escapeHtml(m.body).replace(/\n/g, '<br>')}<div class="small" style="opacity:.7;margin-top:4px">${escapeHtml(formatShortDateTime(m.created_at))} ${m.is_auto ? '• Auto Reply' : ''}</div></div>`
                )
                .join('');
        bodyHtml = `<div class="page-head"><div><h1>Messages</h1><p class="muted">Chat with G.R.L Saloon. Common questions receive an automatic reply.</p></div></div>
<div class="card chat"><div class="chat-body">${chatHtml}</div><form class="chat-form" method="post" action="action.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="message"><input name="body" placeholder="Type your message..." required><button class="btn primary">Send</button></form></div>`;
      } else if (page === 'payments') {
        const aid = Number(url.searchParams.get('appointment_id') ?? 0) || 0;
        const aps =
          (
            await db
              .prepare(
                "SELECT a.*,s.name AS service,s.price FROM appointments a JOIN services s ON s.id=a.service_id WHERE a.client_id=? AND a.status!='Cancelled' ORDER BY a.appointment_date DESC"
              )
              .bind(me.id)
              .all<Record<string, unknown>>()
          ).results ?? [];
        const payments =
          (
            await db
              .prepare(
                'SELECT p.*,s.name AS service FROM payments p JOIN appointments a ON a.id=p.appointment_id JOIN services s ON s.id=a.service_id WHERE p.client_id=? ORDER BY p.id DESC'
              )
              .bind(me.id)
              .all<Record<string, unknown>>()
          ).results ?? [];
        const apOpts = aps
          .map(
            (a) =>
              `<option value="${Number(a.id)}" ${aid === Number(a.id) ? 'selected' : ''}>${escapeHtml(a.appointment_date)} — ${escapeHtml(a.service)} — ${escapeHtml(money(a.price))}</option>`
          )
          .join('');
        const payListHtml =
          payments.length === 0
            ? '<div class="empty">No payment records yet.</div>'
            : payments
                .map(
                  (p) =>
                    `<div class="list-item"><div><b>${escapeHtml(p.service)}</b><div class="small muted">${escapeHtml(p.method)} • ${escapeHtml(p.reference_no || 'No reference')} • ${escapeHtml(formatDateReadable(p.paid_at))}</div></div><div>${escapeHtml(money(p.amount))}<br>${badgeHtml(p.status)}</div></div>`
                )
                .join('');
        const gName = await getSetting(db, 'gcash_name', 'G.R.L Saloon');
        const gNum = await getSetting(db, 'gcash_number', '0917 123 4567');
        bodyHtml = `<div class="page-head"><div><h1>Payments</h1><p class="muted">Submit your payment details for admin verification.</p></div></div>
<div class="grid grid-2"><div class="card"><h3>Make a Payment</h3><form method="post" action="action.php" enctype="multipart/form-data"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="pay"><div class="field"><label>Appointment</label><select name="appointment_id" required>${apOpts}</select></div><div class="field"><label>Payment Method</label><select name="method"><option>GCash</option><option>Maya</option><option>Bank Transfer</option><option>Cash</option></select></div><div class="field"><label>Reference Number</label><input name="reference_no" placeholder="e.g. GCash reference"></div><div class="field"><label>Payment Proof (optional)</label><input type="file" name="proof" accept="image/*,.pdf"></div><div class="notice small">GCash: ${escapeHtml(gName)} • ${escapeHtml(gNum)}</div><br><button class="btn primary">Submit Payment</button></form></div><div class="card"><h3>Payment History</h3><div class="list">${payListHtml}</div></div></div>`;
      } else if (page === 'location') {
        const salonName = await getSetting(db, 'salon_name', 'G.R.L Saloon');
        const addr = await getSetting(
          db,
          'salon_address',
          'Poblacion, Lakewood, Zamboanga del Sur, Philippines'
        );
        const phone = await getSetting(db, 'salon_phone', '0917 123 4567');
        const hours = await getSetting(db, 'salon_hours', 'Monday–Sunday, 9:00 AM–7:00 PM');
        const lat = Number(await getSetting(db, 'salon_lat', '7.853744')) || 7.853744;
        const lng = Number(await getSetting(db, 'salon_lng', '123.156952')) || 123.156952;

        bodyHtml = `<div class="page-head"><div><h1>Salon Location</h1><p class="muted">Find G.R.L Saloon in Poblacion, Lakewood, Zamboanga del Sur.</p></div></div>
<div class="grid grid-2"><div class="card" style="padding:10px"><div id="salonMap" class="leaflet-map"></div></div><div class="card"><h2>📍 ${escapeHtml(salonName)}</h2><p>${escapeHtml(addr)}</p><p>📞 ${escapeHtml(phone)}</p><p>🕒 ${escapeHtml(hours)}</p><a class="btn primary" target="_blank" rel="noreferrer" href="https://www.openstreetmap.org/?mlat=${lat}&amp;mlon=${lng}#map=17/${lat}/${lng}">Open Map</a></div></div>
<script>document.addEventListener('DOMContentLoaded',function(){var map=L.map('salonMap').setView([${lat},${lng}],16);L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',{maxZoom:19,attribution:'&copy; OpenStreetMap contributors'}).addTo(map);var icon=L.divIcon({className:'grl-map-marker',html:'<div style="width:28px;height:28px;border-radius:50% 50% 50% 0;transform:rotate(-45deg);background:#2f80ed;border:3px solid #fff;box-shadow:0 6px 14px rgba(0,0,0,0.3);"></div>',iconSize:[28,28],iconAnchor:[14,28],popupAnchor:[0,-24]});var popupEl=document.createElement('div');var b=document.createElement('b');b.textContent=${safeJsonForJs(salonName)};popupEl.appendChild(b);popupEl.appendChild(document.createElement('br'));popupEl.appendChild(document.createTextNode('Poblacion, Lakewood, Zamboanga del Sur'));L.marker([${lat},${lng}],{icon:icon}).addTo(map).bindPopup(popupEl).openPopup();setTimeout(function(){map.invalidateSize();},250);});</script>`;
      } else {
        bodyHtml = `<div class="page-head"><div><h1>My Profile</h1><p class="muted">Update your client information.</p></div></div>
<div class="card"><form method="post" action="action.php" style="max-width:650px"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="profile"><div class="field"><label>Full Name</label><input name="name" value="${escapeHtml(me.name)}" required></div><div class="field"><label>Email</label><input value="${escapeHtml(me.email)}" disabled></div><div class="field"><label>Phone</label><input name="phone" value="${escapeHtml(me.phone ?? '')}"></div><div class="field"><label>New Password</label><input type="password" name="password" minlength="6" placeholder="Leave blank to keep current password"></div><button class="btn primary">Save Profile</button></form></div>`;
      }

      const alerts = `${success ? `<div class="alert success-box">${escapeHtml(success)}</div>` : ''}${error ? `<div class="alert danger-box">${escapeHtml(error)}</div>` : ''}`;
      const pageTitle = page.charAt(0).toUpperCase() + page.slice(1);
      return htmlResponse(
        `${renderShellStart(pageTitle, page === 'location')}${renderSidebar('client', page)}<main class="main"><header class="topbar"><button class="btn light mobile-toggle" onclick="toggleSidebar()">☰</button><div><b>${escapeHtml(pageTitle)} • G.R.L Saloon</b><div class="small muted">Your G.R.L Saloon client portal</div></div><div class="small">✦ ${escapeHtml(me.name)}</div></header><div class="content">${alerts}${bodyHtml}<div class="footer">G.R.L Saloon Client Portal • Professional Salon Management System</div></div></main>${renderShellEnd()}`,
        200,
        newCookieToSend
      );
    }

    // Staff Portal
    if (pathname === '/staff.php') {
      if (me.role !== 'staff') return new Response('Access denied.', { status: 403 });
      const page = safePage(url.searchParams.get('page'), ['dashboard', 'appointments', 'profile']);
      const success = await consumeFlash('success');
      const error = await consumeFlash('error');
      const csrf = session.csrf;

      let staffRow = await db
        .prepare('SELECT id, position, bio FROM staff WHERE user_id=? AND active=1 LIMIT 1')
        .bind(me.id)
        .first<{ id: number; position: string; bio: string | null }>();
      if (!staffRow) {
        await db
          .prepare(
            "INSERT INTO staff(user_id,position,bio,active) VALUES(?,'Staff','G.R.L Saloon staff',1) ON CONFLICT(user_id) DO UPDATE SET active=1"
          )
          .bind(me.id)
          .run();
        staffRow = (await db
          .prepare('SELECT id, position, bio FROM staff WHERE user_id=? LIMIT 1')
          .bind(me.id)
          .first<{ id: number; position: string; bio: string | null }>())!;
      }
      const staffId = staffRow.id;
      let bodyHtml = '';

      if (page === 'dashboard') {
        const todayCount =
          (
            await db
              .prepare(
                "SELECT COUNT(*) AS c FROM appointments WHERE staff_id=? AND appointment_date=date('now') AND status IN ('Pending','Confirmed')"
              )
              .bind(staffId)
              .first<{ c: number }>()
          )?.c ?? 0;
        const doneCount =
          (
            await db
              .prepare("SELECT COUNT(*) AS c FROM appointments WHERE staff_id=? AND status='Completed'")
              .bind(staffId)
              .first<{ c: number }>()
          )?.c ?? 0;
        const rows =
          (
            await db
              .prepare(
                'SELECT a.*,u.name AS client,s.name AS service,s.price FROM appointments a JOIN users u ON u.id=a.client_id JOIN services s ON s.id=a.service_id WHERE a.staff_id=? ORDER BY a.appointment_date DESC,a.appointment_time DESC LIMIT 8'
              )
              .bind(staffId)
              .all<Record<string, unknown>>()
          ).results ?? [];
        const trs = rows
          .map(
            (a) =>
              `<tr><td>${escapeHtml(a.client)}</td><td>${escapeHtml(a.service)}</td><td>${escapeHtml(a.appointment_date)} ${escapeHtml(String(a.appointment_time ?? '').slice(0, 5))}</td><td>${badgeHtml(a.status)}</td></tr>`
          )
          .join('');
        bodyHtml = `<div class="page-head"><div><h1>Welcome, ${escapeHtml(me.name)} ✦</h1><p class="muted">Your assigned salon schedule.</p></div></div>
<div class="grid grid-3"><div class="card stat"><div class="value">${todayCount}</div><div class="label">Today's Appointments</div></div><div class="card stat"><div class="value">${doneCount}</div><div class="label">Completed Appointments</div></div><div class="card stat"><div class="value">✂</div><div class="label">Staff Workspace</div></div></div><br>
<div class="card"><h3>Recent Assigned Appointments</h3><div class="table-wrap"><table class="table"><thead><tr><th>Client</th><th>Service</th><th>Date / Time</th><th>Status</th></tr></thead><tbody>${trs}</tbody></table></div></div>`;
      } else if (page === 'appointments') {
        const rows =
          (
            await db
              .prepare(
                'SELECT a.*,u.name AS client,u.phone,s.name AS service,s.price FROM appointments a JOIN users u ON u.id=a.client_id JOIN services s ON s.id=a.service_id WHERE a.staff_id=? ORDER BY a.appointment_date DESC,a.appointment_time DESC'
              )
              .bind(staffId)
              .all<Record<string, unknown>>()
          ).results ?? [];
        const trs = rows
          .map((a) => {
            const statuses = ['Pending', 'Confirmed', 'Completed', 'Cancelled']
              .map((st) => `<option ${a.status === st ? 'selected' : ''}>${st}</option>`)
              .join('');
            return `<tr><td><b>${escapeHtml(a.client)}</b><br><span class="small muted">${escapeHtml(a.phone ?? '')}</span></td><td>${escapeHtml(a.service)}</td><td>${escapeHtml(a.appointment_date)}</td><td>${escapeHtml(String(a.appointment_time ?? '').slice(0, 5))}</td><td>${escapeHtml(money(a.price))}</td><td>${badgeHtml(a.status)}</td><td><form method="post" action="action.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="appointment_status"><input type="hidden" name="id" value="${Number(a.id)}"><select name="status" onchange="this.form.submit()">${statuses}</select></form></td></tr>`;
          })
          .join('');
        bodyHtml = `<div class="page-head"><div><h1>My Appointments</h1><p class="muted">View and update appointments assigned to you.</p></div></div>
<div class="card"><div class="table-wrap"><table class="table"><thead><tr><th>Client</th><th>Service</th><th>Date</th><th>Time</th><th>Price</th><th>Status</th><th>Update</th></tr></thead><tbody>${trs}</tbody></table></div></div>`;
      } else {
        bodyHtml = `<div class="page-head"><div><h1>My Profile</h1><p class="muted">Staff account information.</p></div></div>
<div class="card"><div class="grid grid-2"><div><h3>${escapeHtml(me.name)}</h3><p class="muted">${escapeHtml(me.email)}</p><p><b>Position:</b> ${escapeHtml(staffRow.position || 'Staff')}</p></div><div><p>${escapeHtml(staffRow.bio || '')}</p><a class="btn primary" href="logout.php">Logout</a></div></div></div>`;
      }

      const alerts = `${success ? `<div class="alert success-box">${escapeHtml(success)}</div>` : ''}${error ? `<div class="alert danger-box">${escapeHtml(error)}</div>` : ''}`;
      const pageTitle = page.charAt(0).toUpperCase() + page.slice(1);
      return htmlResponse(
        `${renderShellStart(pageTitle)}${renderSidebar('staff', page)}<main class="main"><header class="topbar"><button class="btn light mobile-toggle" onclick="toggleSidebar()">☰</button><div><b>${escapeHtml(pageTitle)} • G.R.L Saloon</b><div class="small muted">G.R.L Saloon staff portal</div></div><div class="small">✂ ${escapeHtml(me.name)}</div></header><div class="content">${alerts}${bodyHtml}<div class="footer">G.R.L Saloon Staff Portal</div></div></main>${renderShellEnd()}`,
        200,
        newCookieToSend
      );
    }

    // Action Endpoint
    if (pathname === '/action.php' && request.method === 'POST') {
      const form = await request.formData();
      const csrfProvided = String(form.get('_csrf') ?? '');
      if (!timingSafeEqualStr(csrfProvided, session.csrf)) {
        return new Response('Invalid security token.', { status: 419 });
      }
      const op = String(form.get('op') ?? '');

      try {
        if (op === 'book' && me.role === 'client') {
          const serviceId = Number(form.get('service_id') ?? 0) || 0;
          const date = String(form.get('appointment_date') ?? '').trim();
          const time = String(form.get('appointment_time') ?? '').trim();
          const staffVal = form.get('staff_id');
          const staffId = staffVal ? Number(staffVal) || null : null;
          const notes = String(form.get('notes') ?? '').trim();
          const type = String(form.get('type') ?? 'Online');

          if (type !== 'Online' && type !== 'Walk-in') throw new Error('Invalid appointment type.');
          if (!serviceId || !/^\d{4}-\d{2}-\d{2}$/.test(date) || !/^\d{2}:\d{2}$/.test(time)) {
            throw new Error('Please complete the appointment form.');
          }
          const dt = new Date(`${date}T${time}:00Z`);
          if (Number.isNaN(dt.getTime()) || dt.getTime() < Date.now() - 86400000) {
            throw new Error('Please choose a valid future date and time.');
          }
          const sv = await db
            .prepare('SELECT id FROM services WHERE id=? AND active=1 LIMIT 1')
            .bind(serviceId)
            .first();
          if (!sv) throw new Error('Selected service is no longer available.');
          if (staffId !== null) {
            const st = await db
              .prepare(
                "SELECT st.id FROM staff st JOIN users u ON u.id=st.user_id WHERE st.id=? AND st.active=1 AND u.status='active' LIMIT 1"
              )
              .bind(staffId)
              .first();
            if (!st) throw new Error('Selected staff member is not available.');
          }
          const conflict = await db
            .prepare(
              "SELECT COUNT(*) AS c FROM appointments WHERE appointment_date=? AND appointment_time=? AND status IN ('Pending','Confirmed') AND staff_id IS ?"
            )
            .bind(date, time, staffId)
            .first<{ c: number }>();
          if ((conflict?.c ?? 0) > 0) {
            throw new Error('That time is already reserved. Please choose another time.');
          }
          await db
            .prepare(
              'INSERT INTO appointments(client_id,service_id,staff_id,appointment_date,appointment_time,type,notes) VALUES(?,?,?,?,?,?,?)'
            )
            .bind(me.id, serviceId, staffId, date, time, type, notes)
            .run();
          await setFlash('success', 'Appointment request submitted.');
          return redirectResponse(url, '/client.php?page=appointments', newCookieToSend);
        }

        if (op === 'cancel_appointment' && me.role === 'client') {
          const id = Number(form.get('id') ?? 0) || 0;
          const info = await db
            .prepare(
              "UPDATE appointments SET status='Cancelled' WHERE id=? AND client_id=? AND status IN ('Pending','Confirmed')"
            )
            .bind(id, me.id)
            .run();
          if ((info.meta.changes ?? 0) < 1) {
            throw new Error('Appointment cannot be cancelled.');
          }
          await setFlash('success', 'Appointment cancelled successfully.');
          return redirectResponse(url, '/client.php?page=appointments', newCookieToSend);
        }

        if (op === 'message' && me.role === 'client') {
          const body = String(form.get('body') ?? '').trim();
          if (!body) throw new Error('Message cannot be empty.');
          const reply = await autoReply(db, body);
          await db.batch([
            db
              .prepare(
                "INSERT INTO messages(client_id,sender_id,sender_role,body,is_auto) VALUES(?, ?, 'client', ?, 0)"
              )
              .bind(me.id, me.id, body),
            db
              .prepare(
                "INSERT INTO messages(client_id,sender_id,sender_role,body,is_auto) VALUES(?, NULL, 'admin', ?, 1)"
              )
              .bind(me.id, reply),
          ]);
          return redirectResponse(url, '/client.php?page=messages', newCookieToSend);
        }

        if (op === 'pay' && me.role === 'client') {
          const aid = Number(form.get('appointment_id') ?? 0) || 0;
          const method = String(form.get('method') ?? '');
          const ref = String(form.get('reference_no') ?? '').trim();
          if (!['GCash', 'Maya', 'Bank Transfer', 'Cash'].includes(method)) {
            throw new Error('Invalid payment method.');
          }
          const appt = await db
            .prepare(
              "SELECT a.id,a.status,s.price FROM appointments a JOIN services s ON s.id=a.service_id WHERE a.id=? AND a.client_id=? AND a.status!='Cancelled' LIMIT 1"
            )
            .bind(aid, me.id)
            .first<{ id: number; status: string; price: number }>();
          if (!appt) throw new Error('Appointment not found.');
          const existing = await db
            .prepare(
              "SELECT COUNT(*) AS c FROM payments WHERE appointment_id=? AND status IN ('Pending','Approved')"
            )
            .bind(aid)
            .first<{ c: number }>();
          if ((existing?.c ?? 0) > 0) {
            throw new Error('A payment has already been submitted for this appointment.');
          }

          let proofFile: string | null = null;
          const fileEntry = form.get('proof');
          if (fileEntry && typeof fileEntry !== 'string' && fileEntry.size > 0) {
            if (fileEntry.size > MAX_D1_MEDIA_BYTES) {
              throw new Error('Payment proof must be 900 KB or smaller.');
            }
            const buf = new Uint8Array(await fileEntry.arrayBuffer());
            const detected = detectAllowedMedia(buf, true);
            if (!detected) throw new Error('Proof must be JPG, PNG, WEBP or PDF.');
            const id = `pay_${Date.now()}_${randomHex(4)}`;
            await db
              .prepare('INSERT INTO media(id, mime, data_base64) VALUES(?, ?, ?)')
              .bind(id, detected.mime, uint8ToBase64(buf))
              .run();
            proofFile = `uploads/media/${id}.${detected.ext}`;
          }

          await db
            .prepare(
              'INSERT INTO payments(appointment_id,client_id,amount,method,reference_no,proof_file) VALUES(?,?,?,?,?,?)'
            )
            .bind(aid, me.id, appt.price, method, ref || null, proofFile)
            .run();
          await setFlash('success', 'Payment submitted for admin verification.');
          return redirectResponse(url, '/client.php?page=payments', newCookieToSend);
        }

        if (op === 'profile' && me.role === 'client') {
          const name = String(form.get('name') ?? '').trim();
          const phone = String(form.get('phone') ?? '').trim();
          const newPass = String(form.get('password') ?? '');
          if (!name) throw new Error('Name cannot be empty.');
          if (newPass && newPass.length < 6) {
            throw new Error('New password must be at least 6 characters.');
          }
          if (newPass) {
            const hash = await hashPassword(newPass);
            await db
              .prepare('UPDATE users SET name=?,phone=?,password_hash=? WHERE id=?')
              .bind(name, phone, hash, me.id)
              .run();
          } else {
            await db
              .prepare('UPDATE users SET name=?,phone=? WHERE id=?')
              .bind(name, phone, me.id)
              .run();
          }
          await setFlash('success', 'Profile updated.');
          return redirectResponse(url, '/client.php?page=profile', newCookieToSend);
        }

        if (op === 'appointment_status' && (me.role === 'admin' || me.role === 'staff')) {
          const id = Number(form.get('id') ?? 0) || 0;
          const status = String(form.get('status') ?? '');
          if (!['Pending', 'Confirmed', 'Completed', 'Cancelled'].includes(status)) {
            throw new Error('Invalid appointment status.');
          }
          const appt =
            me.role === 'staff'
              ? await db
                  .prepare(
                    'SELECT a.id,a.client_id,s.price FROM appointments a JOIN staff st ON st.id=a.staff_id JOIN services s ON s.id=a.service_id WHERE a.id=? AND st.user_id=? AND st.active=1 LIMIT 1'
                  )
                  .bind(id, me.id)
                  .first<{ id: number; client_id: number; price: number }>()
              : await db
                  .prepare(
                    'SELECT a.id,a.client_id,s.price FROM appointments a JOIN services s ON s.id=a.service_id WHERE a.id=? LIMIT 1'
                  )
                  .bind(id)
                  .first<{ id: number; client_id: number; price: number }>();

          if (!appt) throw new Error('Appointment not found or you are not allowed to update it.');

          await db.prepare('UPDATE appointments SET status=? WHERE id=?').bind(status, id).run();
          if (status === 'Completed') {
            await db
              .prepare(
                "INSERT INTO sales(appointment_id,client_id,total_amount,payment_status) SELECT ?,?,?,'Paid' WHERE NOT EXISTS (SELECT 1 FROM sales WHERE appointment_id=?)"
              )
              .bind(appt.id, appt.client_id, appt.price, appt.id)
              .run();
          }
          await setFlash('success', 'Appointment updated successfully.');
          return redirectResponse(
            url,
            me.role === 'staff' ? '/staff.php?page=appointments' : '/admin.php?page=appointments',
            newCookieToSend
          );
        }

        if (me.role === 'admin') {
          if (op === 'assign_staff') {
            const id = Number(form.get('id') ?? 0) || 0;
            const staffVal = form.get('staff_id');
            const staffId = staffVal ? Number(staffVal) || null : null;
            if (staffId !== null) {
              const st = await db
                .prepare(
                  "SELECT st.id FROM staff st JOIN users u ON u.id=st.user_id WHERE st.id=? AND st.active=1 AND u.status='active' LIMIT 1"
                )
                .bind(staffId)
                .first();
              if (!st) throw new Error('Selected staff member is not available.');
            }
            const appt = await db
              .prepare('SELECT appointment_date,appointment_time,status FROM appointments WHERE id=? LIMIT 1')
              .bind(id)
              .first<{ appointment_date: string; appointment_time: string; status: string }>();
            if (!appt) throw new Error('Appointment not found.');
            if (staffId !== null && (appt.status === 'Pending' || appt.status === 'Confirmed')) {
              const conflict = await db
                .prepare(
                  "SELECT COUNT(*) AS c FROM appointments WHERE id<>? AND staff_id=? AND appointment_date=? AND appointment_time=? AND status IN ('Pending','Confirmed')"
                )
                .bind(id, staffId, appt.appointment_date, appt.appointment_time)
                .first<{ c: number }>();
              if ((conflict?.c ?? 0) > 0) {
                throw new Error('That staff member is already booked at the selected time.');
              }
            }
            await db.prepare('UPDATE appointments SET staff_id=? WHERE id=?').bind(staffId, id).run();
            await setFlash(
              'success',
              staffId === null ? 'Staff assignment removed.' : 'Staff assigned successfully.'
            );
            return redirectResponse(url, '/admin.php?page=appointments', newCookieToSend);
          }

          if (op === 'service_save') {
            const id = Number(form.get('id') ?? 0) || 0;
            const name = String(form.get('name') ?? '').trim();
            const desc = String(form.get('description') ?? '').trim();
            const cat = String(form.get('category') ?? 'Beauty').trim() || 'Beauty';
            const price = Math.max(0, Number(form.get('price') ?? 0) || 0);
            const dur = Math.max(1, Number.parseInt(String(form.get('duration') ?? '30'), 10) || 30);
            if (!name) throw new Error('Service name is required.');

            let image = '';
            const fileEntry = form.get('image');
            if (fileEntry && typeof fileEntry !== 'string' && fileEntry.size > 0) {
              if (fileEntry.size > MAX_D1_MEDIA_BYTES) {
                throw new Error('Service photo must be 900 KB or smaller.');
              }
              const buf = new Uint8Array(await fileEntry.arrayBuffer());
              const detected = detectAllowedMedia(buf, false);
              if (!detected) throw new Error('Service image must be JPG, PNG or WEBP.');
              const mediaId = `svc_${Date.now()}_${randomHex(4)}`;
              await db
                .prepare('INSERT INTO media(id, mime, data_base64) VALUES(?, ?, ?)')
                .bind(mediaId, detected.mime, uint8ToBase64(buf))
                .run();
              image = `uploads/media/${mediaId}.${detected.ext}`;
            }

            if (id) {
              if (image) {
                await db
                  .prepare(
                    'UPDATE services SET name=?,description=?,category=?,price=?,duration_minutes=?,image=?,active=1 WHERE id=?'
                  )
                  .bind(name, desc, cat, price, dur, image, id)
                  .run();
              } else {
                await db
                  .prepare(
                    'UPDATE services SET name=?,description=?,category=?,price=?,duration_minutes=?,active=1 WHERE id=?'
                  )
                  .bind(name, desc, cat, price, dur, id)
                  .run();
              }
            } else {
              await db
                .prepare(
                  'INSERT INTO services(name,description,category,price,duration_minutes,image) VALUES(?,?,?,?,?,?)'
                )
                .bind(name, desc, cat, price, dur, image || null)
                .run();
            }
            await setFlash('success', 'Service saved successfully.');
            return redirectResponse(url, '/admin.php?page=services', newCookieToSend);
          }

          if (op === 'service_delete') {
            const id = Number(form.get('id') ?? 0) || 0;
            await db.prepare('UPDATE services SET active=0 WHERE id=?').bind(id).run();
            await setFlash('success', 'Service archived. Existing appointment history was preserved.');
            return redirectResponse(url, '/admin.php?page=services', newCookieToSend);
          }

          if (op === 'product_save') {
            const id = Number(form.get('id') ?? 0) || 0;
            const name = String(form.get('name') ?? '').trim();
            const cat = String(form.get('category') ?? 'Salon Product').trim() || 'Salon Product';
            const price = Math.max(0, Number(form.get('price') ?? 0) || 0);
            const stock = Math.max(0, Number.parseInt(String(form.get('stock') ?? '0'), 10) || 0);
            const unit = String(form.get('unit') ?? 'pcs').trim() || 'pcs';
            if (!name) throw new Error('Product name is required.');
            if (id) {
              await db
                .prepare(
                  'UPDATE products SET name=?,category=?,price=?,stock=?,unit=?,active=1 WHERE id=?'
                )
                .bind(name, cat, price, stock, unit, id)
                .run();
            } else {
              await db
                .prepare(
                  'INSERT INTO products(name,category,price,stock,unit) VALUES(?,?,?,?,?)'
                )
                .bind(name, cat, price, stock, unit)
                .run();
            }
            return redirectResponse(url, '/admin.php?page=products', newCookieToSend);
          }

          if (op === 'product_delete') {
            const id = Number(form.get('id') ?? 0) || 0;
            await db.prepare('UPDATE products SET active=0 WHERE id=?').bind(id).run();
            await setFlash('success', 'Product archived.');
            return redirectResponse(url, '/admin.php?page=products', newCookieToSend);
          }

          if (op === 'user_save') {
            let id = Number(form.get('id') ?? 0) || 0;
            const name = String(form.get('name') ?? '').trim();
            const email = String(form.get('email') ?? '').trim();
            const phone = String(form.get('phone') ?? '').trim();
            const role = String(form.get('role') ?? '');
            const status = String(form.get('status') ?? '');
            const pass = String(form.get('password') ?? '');
            if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
              throw new Error('Please enter a valid name and email.');
            }
            if (!['admin', 'client', 'staff'].includes(role)) throw new Error('Invalid user role.');
            if (!['active', 'inactive'].includes(status)) throw new Error('Invalid user status.');
            if (id) {
              if (pass) {
                if (pass.length < 6) throw new Error('Password must be at least 6 characters.');
                const hash = await hashPassword(pass);
                await db
                  .prepare(
                    'UPDATE users SET name=?,email=?,phone=?,role=?,status=?,password_hash=? WHERE id=?'
                  )
                  .bind(name, email, phone, role, status, hash, id)
                  .run();
              } else {
                await db
                  .prepare('UPDATE users SET name=?,email=?,phone=?,role=?,status=? WHERE id=?')
                  .bind(name, email, phone, role, status, id)
                  .run();
              }
            } else {
              if (pass.length < 6) {
                throw new Error('Password of at least 6 characters is required for new users.');
              }
              const hash = await hashPassword(pass);
              const resInsert = await db
                .prepare(
                  'INSERT INTO users(name,email,phone,password_hash,role,status) VALUES(?,?,?,?,?,?)'
                )
                .bind(name, email, phone, hash, role, status)
                .run();
              id = Number(resInsert.meta.last_row_id ?? 0);
            }
            if (role === 'staff') {
              await db
                .prepare(
                  "INSERT INTO staff(user_id,position,bio,active) VALUES(?,'Staff','G.R.L Saloon staff',1) ON CONFLICT(user_id) DO UPDATE SET active=1"
                )
                .bind(id)
                .run();
            } else {
              await db.prepare('UPDATE staff SET active=0 WHERE user_id=?').bind(id).run();
            }
            return redirectResponse(url, '/admin.php?page=users', newCookieToSend);
          }

          if (op === 'user_delete') {
            const id = Number(form.get('id') ?? 0) || 0;
            if (id && id !== me.id) {
              await db.prepare('DELETE FROM users WHERE id=?').bind(id).run();
            }
            return redirectResponse(url, '/admin.php?page=users', newCookieToSend);
          }

          if (op === 'staff_save') {
            const uid = Number(form.get('user_id') ?? 0) || 0;
            const pos = String(form.get('position') ?? '').trim() || 'Staff';
            const bio = String(form.get('bio') ?? '').trim();
            const chk = await db
              .prepare("SELECT id FROM users WHERE id=? AND role IN ('staff','admin') LIMIT 1")
              .bind(uid)
              .first();
            if (!chk) throw new Error('Select a valid staff user account.');
            await db
              .prepare(
                'INSERT INTO staff(user_id,position,bio,active) VALUES(?,?,?,1) ON CONFLICT(user_id) DO UPDATE SET position=excluded.position,bio=excluded.bio,active=1'
              )
              .bind(uid, pos, bio)
              .run();
            return redirectResponse(url, '/admin.php?page=staff', newCookieToSend);
          }

          if (op === 'payment_status') {
            const status = String(form.get('status') ?? '');
            const id = Number(form.get('id') ?? 0) || 0;
            if (!['Pending', 'Approved', 'Rejected'].includes(status)) {
              throw new Error('Invalid payment status.');
            }
            await db.prepare('UPDATE payments SET status=? WHERE id=?').bind(status, id).run();
            await setFlash('success', 'Payment status updated.');
            return redirectResponse(url, '/admin.php?page=appointments', newCookieToSend);
          }

          if (op === 'settings') {
            const keys = [
              'salon_name',
              'salon_address',
              'salon_phone',
              'salon_email',
              'salon_hours',
              'gcash_name',
              'gcash_number',
            ];
            for (const k of keys) {
              await setSetting(db, k, String(form.get(k) ?? '').trim());
            }
            await setFlash('success', 'Settings saved.');
            return redirectResponse(url, '/admin.php?page=settings', newCookieToSend);
          }

          if (op === 'admin_reply') {
            const cid = Number(form.get('client_id') ?? 0) || 0;
            const body = String(form.get('body') ?? '').trim();
            const chk = await db
              .prepare("SELECT id FROM users WHERE id=? AND role='client' LIMIT 1")
              .bind(cid)
              .first();
            if (!chk) throw new Error('Client not found.');
            if (body) {
              await db
                .prepare(
                  "INSERT INTO messages(client_id,sender_id,sender_role,body,is_auto) VALUES(?,?,'admin',?,0)"
                )
                .bind(cid, me.id, body)
                .run();
            }
            return redirectResponse(url, `/admin.php?page=messages&client_id=${cid}`, newCookieToSend);
          }
        }

        throw new Error('Unknown action.');
      } catch (err) {
        await setFlash('error', err instanceof Error ? err.message : 'Action failed.');
        if (me.role === 'admin') return redirectResponse(url, '/admin.php?page=dashboard', newCookieToSend);
        if (me.role === 'staff') return redirectResponse(url, '/staff.php?page=appointments', newCookieToSend);
        return redirectResponse(url, '/client.php?page=dashboard', newCookieToSend);
      }
    }

    return new Response('Not found', { status: 404 });
  },
};
