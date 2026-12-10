import crypto from 'crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import multer from 'multer';
import path from 'path';
import {
  autoReply,
  badgeHtml,
  escapeHtml,
  getSetting,
  hasAnyAdmin,
  hashPassword,
  initSaloonDb,
  money,
  safeJsonForJs,
  setSetting,
  verifyPassword,
  type UserRole,
  type UserRow,
} from './saloonDb';

const COOKIE_NAME = 'grl_sid';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_MEDIA_BYTES = 5 * 1024 * 1024;
const UPLOAD_DIR = path.resolve(process.cwd(), 'website_upload');
const STATIC_UPLOADS_DIR = path.resolve(process.cwd(), 'saloon_static', 'uploads');

interface SessionData {
  userId?: number;
  csrf: string;
  flash?: {
    success?: string;
    error?: string;
  };
}

interface SaloonRequest extends Request {
  saloonSid?: string;
  saloonSession?: SessionData;
  saloonUser?: UserRow | null;
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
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

function isHttpsRequest(req: Request): boolean {
  const proto = req.headers['x-forwarded-proto'];
  if (typeof proto === 'string' && proto.split(',')[0].trim() === 'https') {
    return true;
  }
  return Boolean(req.secure);
}

function setSessionCookie(req: Request, res: Response, sid: string): void {
  const parts = [
    `${COOKIE_NAME}=${encodeURIComponent(sid)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
  ];
  if (isHttpsRequest(req)) {
    parts.push('SameSite=None', 'Secure', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(req: Request, res: Response): void {
  const parts = [`${COOKIE_NAME}=`, 'Path=/', 'HttpOnly', 'Max-Age=0'];
  if (isHttpsRequest(req)) {
    parts.push('SameSite=None', 'Secure', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function loadOrCreateSession(req: SaloonRequest, res: Response): { sid: string; session: SessionData } {
  const db = initSaloonDb();
  const cookies = parseCookies(req.headers.cookie);
  const existingSid = cookies[COOKIE_NAME];
  const now = Date.now();

  if (existingSid && /^[a-f0-9]{48,64}$/i.test(existingSid)) {
    const row = db
      .prepare('SELECT data, expires_at FROM sessions WHERE id=? LIMIT 1')
      .get(existingSid) as { data: string; expires_at: number } | undefined;
    if (row && row.expires_at > now) {
      try {
        const parsed = JSON.parse(row.data) as SessionData;
        if (parsed && typeof parsed.csrf === 'string' && parsed.csrf.length > 0) {
          return { sid: existingSid, session: parsed };
        }
      } catch {
        // Recreate invalid session payload
      }
    }
  }

  const newSid = crypto.randomBytes(32).toString('hex');
  const session: SessionData = {
    csrf: crypto.randomBytes(24).toString('hex'),
    flash: {},
  };
  db.prepare('INSERT OR REPLACE INTO sessions(id, data, expires_at) VALUES(?, ?, ?)').run(
    newSid,
    JSON.stringify(session),
    now + SESSION_TTL_MS
  );
  setSessionCookie(req, res, newSid);
  return { sid: newSid, session };
}

function saveSession(sid: string, session: SessionData): void {
  const db = initSaloonDb();
  db.prepare('INSERT OR REPLACE INTO sessions(id, data, expires_at) VALUES(?, ?, ?)').run(
    sid,
    JSON.stringify(session),
    Date.now() + SESSION_TTL_MS
  );
}

function rotateSession(
  req: SaloonRequest,
  res: Response,
  oldSid: string | undefined,
  session: SessionData
): string {
  const db = initSaloonDb();
  if (oldSid) {
    db.prepare('DELETE FROM sessions WHERE id=?').run(oldSid);
  }
  const newSid = crypto.randomBytes(32).toString('hex');
  const nextSession: SessionData = {
    ...session,
    csrf: crypto.randomBytes(24).toString('hex'),
  };
  saveSession(newSid, nextSession);
  req.saloonSid = newSid;
  req.saloonSession = nextSession;
  setSessionCookie(req, res, newSid);
  return newSid;
}

function setFlash(req: SaloonRequest, key: 'success' | 'error', value: string): void {
  if (!req.saloonSession || !req.saloonSid) return;
  req.saloonSession.flash = req.saloonSession.flash || {};
  req.saloonSession.flash[key] = value;
  saveSession(req.saloonSid, req.saloonSession);
}

function consumeFlash(req: SaloonRequest, key: 'success' | 'error'): string {
  if (!req.saloonSession || !req.saloonSid) return '';
  const val = req.saloonSession.flash?.[key] ?? '';
  if (req.saloonSession.flash && key in req.saloonSession.flash) {
    delete req.saloonSession.flash[key];
    saveSession(req.saloonSid, req.saloonSession);
  }
  return val;
}

function verifyCsrf(req: SaloonRequest): boolean {
  const expected = req.saloonSession?.csrf ?? '';
  const provided = typeof req.body?._csrf === 'string' ? req.body._csrf : '';
  if (!expected || !provided) return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(provided, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function verifySameOrigin(req: Request): boolean {
  const origin = req.headers.origin;
  if (!origin) return true;
  const forwardedHost = req.headers['x-forwarded-host'];
  const host = (typeof forwardedHost === 'string' ? forwardedHost.split(',')[0].trim() : '') || req.headers.host || '';
  try {
    const parsed = new URL(origin);
    return parsed.host === host;
  } catch {
    return false;
  }
}

function safePage(raw: unknown, allowed: readonly string[]): string {
  const val = typeof raw === 'string' ? raw : '';
  return allowed.includes(val) ? val : allowed[0];
}

function formatDateReadable(raw: unknown, withTime = false): string {
  const s = String(raw ?? '').trim();
  if (!s) return '—';
  const normalized = s.includes('T') ? s : s.replace(' ', 'T');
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
  const normalized = s.includes('T') ? s : s.replace(' ', 'T');
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return escapeHtml(s);
  const md = d.toLocaleDateString('en-US', { month: 'short', day: '2-digit' });
  const tm = d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: true });
  return `${md}, ${tm}`;
}

function uploadedImageExists(relPath: string | null | undefined): boolean {
  if (!relPath || relPath.includes('\0') || relPath.includes('..') || path.isAbsolute(relPath)) {
    return false;
  }
  const cleanRel = relPath.replace(/^\/+/, '');
  const primary = path.resolve(UPLOAD_DIR, cleanRel);
  if (primary.startsWith(UPLOAD_DIR + path.sep) && fs.existsSync(primary) && fs.statSync(primary).isFile()) {
    return true;
  }
  if (cleanRel.startsWith('uploads/')) {
    const sub = cleanRel.slice('uploads/'.length);
    const fallback = path.resolve(STATIC_UPLOADS_DIR, sub);
    if (
      fallback.startsWith(STATIC_UPLOADS_DIR + path.sep) &&
      fs.existsSync(fallback) &&
      fs.statSync(fallback).isFile()
    ) {
      return true;
    }
  }
  return false;
}

function detectAllowedMediaExt(buf: Buffer, allowPdf: boolean): string | null {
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
    return 'png';
  }
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return 'jpg';
  }
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'webp';
  }
  if (allowPdf && buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-') {
    return 'pdf';
  }
  return null;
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

export function createSaloonRouter() {
  const db = initSaloonDb();
  const router = express.Router();

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: MAX_MEDIA_BYTES, files: 1 },
  });

  router.use(express.urlencoded({ extended: false }));

  // Attach session and active user to every request
  router.use((req: SaloonRequest, res: Response, next: NextFunction) => {
    const { sid, session } = loadOrCreateSession(req, res);
    req.saloonSid = sid;
    req.saloonSession = session;
    if (session.userId) {
      const user = db
        .prepare("SELECT * FROM users WHERE id=? AND status='active' LIMIT 1")
        .get(session.userId) as UserRow | undefined;
      if (user) {
        req.saloonUser = user;
      } else {
        delete session.userId;
        saveSession(sid, session);
        req.saloonUser = null;
      }
    } else {
      req.saloonUser = null;
    }
    next();
  });

  // Origin check for all POST requests
  router.use((req: Request, res: Response, next: NextFunction) => {
    if (req.method === 'POST' && !verifySameOrigin(req)) {
      res.status(403).send('Cross-origin POST blocked.');
      return;
    }
    next();
  });

  function requireLogin(req: SaloonRequest, res: Response): UserRow | null {
    if (!req.saloonUser) {
      res.redirect('/login.php');
      return null;
    }
    return req.saloonUser;
  }

  function requireRole(req: SaloonRequest, res: Response, role: UserRole): UserRow | null {
    const me = requireLogin(req, res);
    if (!me) return null;
    if (me.role !== role) {
      res.status(403).send('Access denied.');
      return null;
    }
    return me;
  }

  // Home Page
  router.get(['/', '/index.php'], (req: SaloonRequest, res: Response) => {
    const year = new Date().getFullYear();
    const isSignedIn = Boolean(req.saloonUser);
    const navButtons = isSignedIn
      ? `<a class="btn primary" href="dashboard.php">Dashboard</a><a class="btn light" href="logout.php">Logout</a>`
      : `<a class="btn light" href="login.php">Login</a><a class="btn primary" href="register.php">Register</a>`;

    res.type('html').send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>G.R.L Saloon</title><link rel="stylesheet" href="assets/style.css"></head><body>
<header class="topbar"><a class="brand" href="index.php"><div class="logo-mark">G</div><div><strong>G.R.L</strong><span>SALOON</span></div></a><div style="display:flex;gap:8px">${navButtons}</div></header>
<main class="content"><section class="hero"><div><div class="small hero-kicker">SALON MANAGEMENT SYSTEM</div><h2>Look Good • Feel Good • Be You</h2><p>Book salon services online, manage appointments, send messages, make payments, and find the salon location in one beautiful system.</p><div style="display:flex;gap:10px;flex-wrap:wrap"><a class="btn primary" href="${isSignedIn ? 'dashboard.php' : 'register.php'}">Book Your Appointment</a><a class="btn hero-light" href="${isSignedIn ? 'dashboard.php' : 'login.php'}">Client Login</a></div></div><div class="hero-art">✂️✦</div></section><br><div class="grid grid-4"><div class="card center"><div style="font-size:32px">📅</div><b>Online Booking</b><p class="small muted">Choose service, date and time.</p></div><div class="card center"><div style="font-size:32px">💬</div><b>Messaging</b><p class="small muted">Chat with G.R.L Saloon.</p></div><div class="card center"><div style="font-size:32px">💳</div><b>Payments</b><p class="small muted">Submit payment details and proof.</p></div><div class="card center"><div style="font-size:32px">📍</div><b>Salon Location</b><p class="small muted">Find the salon and contact details.</p></div></div><br><div class="card"><h2>Why use G.R.L Saloon System?</h2><div class="grid grid-3"><div><b>For Clients</b><p class="muted small">Register, log in, book, reschedule by messaging, check appointment status, pay, view history and update profile.</p></div><div><b>For Admin</b><p class="muted small">Manage users, clients, staff, services, products, appointments, payments, sales, reports and settings.</p></div><div><b>Automatic Assistance</b><p class="muted small">Client messages receive an instant salon reply for common questions about booking, prices, location, hours and payments.</p></div></div></div></main><div class="footer">© ${year} G.R.L Saloon • Professional Salon Management System</div></body></html>`);
  });

  // First-run setup route (only if no admin exists yet; never displays demo passwords)
  router.get('/install.php', (req: SaloonRequest, res: Response) => {
    if (hasAnyAdmin()) {
      res.redirect('/login.php');
      return;
    }
    const csrf = req.saloonSession?.csrf ?? '';
    const err = consumeFlash(req, 'error');
    res.type('html').send(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>System Setup • G.R.L Saloon</title><link rel="stylesheet" href="assets/style.css"></head><body class="auth-bg"><div class="auth-card"><div class="brand center"><div class="logo-mark">G</div><div><strong>G.R.L</strong><span>SALOON</span></div></div><h1>Admin Setup</h1><p class="muted">Create your initial administrator account.</p>${err ? `<div class="alert danger-box">${escapeHtml(err)}</div>` : ''}<form method="post" action="install.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><div class="field"><label>Admin Name</label><input name="name" value="G.R.L Administrator" required></div><div class="field"><label>Admin Email</label><input type="email" name="email" required placeholder="admin@grlsaloon.com"></div><div class="field"><label>Password</label><div class="password-wrap"><input id="setupPass" type="password" name="password" minlength="6" required><button type="button" class="password-toggle" data-password-toggle="setupPass" aria-label="Show password">👁</button></div></div><button class="btn primary full">Create Admin Account</button></form></div><script src="assets/app.js"></script></body></html>`);
  });

  router.post('/install.php', (req: SaloonRequest, res: Response) => {
    if (!verifyCsrf(req)) {
      res.status(419).send('Invalid security token.');
      return;
    }
    if (hasAnyAdmin()) {
      res.redirect('/login.php');
      return;
    }
    const name = String(req.body?.name ?? '').trim();
    const email = String(req.body?.email ?? '').trim();
    const password = String(req.body?.password ?? '');
    if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 6) {
      setFlash(req, 'error', 'Enter a valid name, email, and password (min 6 chars).');
      res.redirect('/install.php');
      return;
    }
    try {
      db.prepare(
        "INSERT INTO users(name,email,phone,password_hash,role,status) VALUES(?,?, '', ?, 'admin', 'active')"
      ).run(name, email, hashPassword(password));
      setFlash(req, 'success', 'Admin account created. You can now log in.');
      res.redirect('/login.php');
    } catch {
      setFlash(req, 'error', 'Could not create admin account. Email may already exist.');
      res.redirect('/install.php');
    }
  });

  // Login
  function renderLoginPage(req: SaloonRequest, errorMsg = '', successMsg = ''): string {
    const csrf = req.saloonSession?.csrf ?? '';
    return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Login • G.R.L Saloon</title><link rel="stylesheet" href="assets/style.css"></head><body class="auth-bg"><div class="auth-card"><div class="brand center"><div class="logo-mark">G</div><div><strong>G.R.L</strong><span>SALOON</span></div></div><h1>Welcome Back ✦</h1><p class="muted">Sign in to your salon account.</p>${successMsg ? `<div class="alert success-box">${escapeHtml(successMsg)}</div>` : ''}${errorMsg ? `<div class="alert danger-box">${escapeHtml(errorMsg)}</div>` : ''}<form method="post" action="login.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><div class="field"><label>Email</label><input type="email" name="email" required placeholder="you@example.com"></div><div class="field"><label>Password</label><div class="password-wrap"><input id="loginPassword" type="password" name="password" required placeholder="••••••••"><button type="button" class="password-toggle" data-password-toggle="loginPassword" aria-label="Show password">👁</button></div></div><button class="btn primary full">Login</button></form><p class="small center">No account? <a class="text-accent" href="register.php">Create one</a></p></div><script src="assets/app.js"></script></body></html>`;
  }

  router.get('/login.php', (req: SaloonRequest, res: Response) => {
    if (!hasAnyAdmin()) {
      res.redirect('/install.php');
      return;
    }
    if (req.saloonUser) {
      res.redirect('/dashboard.php');
      return;
    }
    const successMsg = consumeFlash(req, 'success');
    const errorMsg = consumeFlash(req, 'error');
    res.type('html').send(renderLoginPage(req, errorMsg, successMsg));
  });

  router.post('/login.php', (req: SaloonRequest, res: Response) => {
    if (!verifyCsrf(req)) {
      res.status(419).send('Invalid security token. Please go back and try again.');
      return;
    }
    const email = String(req.body?.email ?? '').trim();
    const pass = String(req.body?.password ?? '');
    const user = db
      .prepare("SELECT * FROM users WHERE lower(email)=lower(?) AND status='active' LIMIT 1")
      .get(email) as UserRow | undefined;

    if (user && verifyPassword(pass, user.password_hash)) {
      if (!user.password_hash.startsWith('scrypt$')) {
        db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hashPassword(pass), user.id);
      }
      const nextSession: SessionData = {
        userId: user.id,
        csrf: req.saloonSession?.csrf ?? crypto.randomBytes(24).toString('hex'),
        flash: {},
      };
      rotateSession(req, res, req.saloonSid, nextSession);
      res.redirect('/dashboard.php');
      return;
    }

    res.type('html').send(renderLoginPage(req, 'Incorrect email or password.'));
  });

  // Register
  function renderRegisterPage(req: SaloonRequest, errorMsg = ''): string {
    const csrf = req.saloonSession?.csrf ?? '';
    return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Register • G.R.L Saloon</title><link rel="stylesheet" href="assets/style.css"></head><body class="auth-bg"><div class="auth-card"><div class="brand center"><div class="logo-mark">G</div><div><strong>G.R.L</strong><span>SALOON</span></div></div><h1>Create Client Account</h1><p class="muted">Register to book appointments and manage your salon visits.</p>${errorMsg ? `<div class="alert danger-box">${escapeHtml(errorMsg)}</div>` : ''}<form method="post" action="register.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><div class="field"><label>Full Name</label><input name="name" required></div><div class="field"><label>Email</label><input type="email" name="email" required></div><div class="field"><label>Phone</label><input name="phone" required></div><div class="field"><label>Password</label><div class="password-wrap"><input id="registerPassword" type="password" name="password" minlength="6" required><button type="button" class="password-toggle" data-password-toggle="registerPassword" aria-label="Show password">👁</button></div></div><div class="field"><label>Confirm Password</label><div class="password-wrap"><input id="confirmPassword" type="password" name="confirm_password" minlength="6" required><button type="button" class="password-toggle" data-password-toggle="confirmPassword" aria-label="Show password">👁</button></div></div><button class="btn primary full">Register</button></form><p class="small center">Already registered? <a class="text-accent" href="login.php">Login</a></p></div><script src="assets/app.js"></script></body></html>`;
  }

  router.get('/register.php', (req: SaloonRequest, res: Response) => {
    if (req.saloonUser) {
      res.redirect('/dashboard.php');
      return;
    }
    res.type('html').send(renderRegisterPage(req));
  });

  router.post('/register.php', (req: SaloonRequest, res: Response) => {
    if (!verifyCsrf(req)) {
      res.status(419).send('Invalid security token. Please go back and try again.');
      return;
    }
    const name = String(req.body?.name ?? '').trim();
    const email = String(req.body?.email ?? '').trim();
    const phone = String(req.body?.phone ?? '').trim();
    const pass = String(req.body?.password ?? '');
    const confirm = String(req.body?.confirm_password ?? '');

    if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || pass.length < 6) {
      res
        .type('html')
        .send(
          renderRegisterPage(
            req,
            'Please enter a valid name, email and password of at least 6 characters.'
          )
        );
      return;
    }
    if (pass !== confirm) {
      res.type('html').send(renderRegisterPage(req, 'Passwords do not match.'));
      return;
    }

    try {
      db.prepare(
        "INSERT INTO users(name,email,phone,password_hash,role,status) VALUES(?,?,?,?, 'client', 'active')"
      ).run(name, email, phone, hashPassword(pass));
      setFlash(req, 'success', 'Registration successful. You can now log in.');
      res.redirect('/login.php');
    } catch (err) {
      const msg =
        err instanceof Error && err.message.includes('UNIQUE')
          ? 'Email is already registered.'
          : 'Registration failed.';
      res.type('html').send(renderRegisterPage(req, msg));
    }
  });

  // Logout
  router.all('/logout.php', (req: SaloonRequest, res: Response) => {
    if (req.saloonSid) {
      db.prepare('DELETE FROM sessions WHERE id=?').run(req.saloonSid);
    }
    clearSessionCookie(req, res);
    res.redirect('/login.php');
  });

  // Dashboard Router
  router.get('/dashboard.php', (req: SaloonRequest, res: Response) => {
    const me = requireLogin(req, res);
    if (!me) return;
    if (me.role === 'admin') res.redirect('/admin.php');
    else if (me.role === 'staff') res.redirect('/staff.php');
    else res.redirect('/client.php');
  });

  // Admin Portal
  router.get('/admin.php', (req: SaloonRequest, res: Response) => {
    const me = requireRole(req, res, 'admin');
    if (!me) return;

    const page = safePage(req.query.page, [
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
    const csrf = req.saloonSession?.csrf ?? '';
    const success = consumeFlash(req, 'success');
    const error = consumeFlash(req, 'error');

    let bodyHtml = '';

    if (page === 'dashboard') {
      const totalAppts = (
        db.prepare('SELECT COUNT(*) AS c FROM appointments').get() as { c: number }
      ).c;
      const totalClients = (
        db.prepare("SELECT COUNT(*) AS c FROM users WHERE role='client'").get() as { c: number }
      ).c;
      const totalSales = (
        db.prepare('SELECT COALESCE(SUM(total_amount),0) AS s FROM sales').get() as { s: number }
      ).s;
      const pendingReqs = (
        db
          .prepare("SELECT COUNT(*) AS c FROM appointments WHERE status='Pending'")
          .get() as { c: number }
      ).c;
      const upcoming = db
        .prepare(
          "SELECT a.*,u.name AS client,s.name AS service FROM appointments a JOIN users u ON u.id=a.client_id JOIN services s ON s.id=a.service_id WHERE a.appointment_date>=date('now','localtime') ORDER BY a.appointment_date,a.appointment_time LIMIT 6"
        )
        .all() as Array<Record<string, unknown>>;

      const upHtml =
        upcoming.length === 0
          ? `<div class="empty">No upcoming appointments.</div>`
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
      const staffList = db
        .prepare(
          "SELECT st.id,u.name,st.position FROM staff st JOIN users u ON u.id=st.user_id WHERE st.active=1 AND u.status='active' ORDER BY u.name"
        )
        .all() as Array<{ id: number; name: string; position: string }>;
      const rows = db
        .prepare(
          "SELECT a.*,u.name AS client,u.phone,s.name AS service,s.price,COALESCE(stu.name,'Unassigned') AS staff FROM appointments a JOIN users u ON u.id=a.client_id JOIN services s ON s.id=a.service_id LEFT JOIN staff st ON st.id=a.staff_id LEFT JOIN users stu ON stu.id=st.user_id ORDER BY a.appointment_date DESC,a.appointment_time DESC"
        )
        .all() as Array<Record<string, unknown>>;
      const payments = db
        .prepare(
          'SELECT p.*,u.name AS client,s.name AS service FROM payments p JOIN users u ON u.id=p.client_id JOIN appointments a ON a.id=p.appointment_id JOIN services s ON s.id=a.service_id ORDER BY p.id DESC'
        )
        .all() as Array<Record<string, unknown>>;

      const apptRowsHtml = rows
        .map((a) => {
          const staffOptions = staffList
            .map(
              (st) =>
                `<option value="${st.id}" ${Number(a.staff_id) === st.id ? 'selected' : ''}>${escapeHtml(st.name)}</option>`
            )
            .join('');
          const statuses = ['Pending', 'Confirmed', 'Completed', 'Cancelled']
            .map(
              (st) => `<option ${a.status === st ? 'selected' : ''}>${st}</option>`
            )
            .join('');
          return `<tr><td><b>${escapeHtml(a.client)}</b><br><span class="small muted">${escapeHtml(a.phone ?? '')}</span></td><td>${escapeHtml(a.service)}</td><td>${escapeHtml(a.appointment_date)}<br>${escapeHtml(String(a.appointment_time ?? '').slice(0, 5))}</td><td><form method="post" action="action.php" style="display:flex;gap:5px;align-items:center"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="assign_staff"><input type="hidden" name="id" value="${Number(a.id)}"><select name="staff_id" onchange="this.form.submit()"><option value="">Unassigned</option>${staffOptions}</select></form></td><td>${escapeHtml(money(a.price))}</td><td>${badgeHtml(a.status)}</td><td><form method="post" action="action.php" style="display:flex;gap:5px;flex-wrap:wrap"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="appointment_status"><input type="hidden" name="id" value="${Number(a.id)}"><select name="status" onchange="this.form.submit()">${statuses}</select></form></td></tr>`;
        })
        .join('');

      const payRowsHtml = payments
        .map((p) => {
          const pStatuses = ['Pending', 'Approved', 'Rejected']
            .map(
              (st) => `<option ${p.status === st ? 'selected' : ''}>${st}</option>`
            )
            .join('');
          return `<tr><td>${escapeHtml(p.client)}</td><td>${escapeHtml(p.service)}</td><td>${escapeHtml(money(p.amount))}</td><td>${escapeHtml(p.method)}</td><td>${escapeHtml(p.reference_no || '—')}</td><td>${badgeHtml(p.status)}</td><td><form method="post" action="action.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="payment_status"><input type="hidden" name="id" value="${Number(p.id)}"><select name="status" onchange="this.form.submit()">${pStatuses}</select></form></td></tr>`;
        })
        .join('');

      bodyHtml = `<div class="page-head"><div><h1>Appointments</h1><p class="muted">Review bookings, update status and verify payments.</p></div></div>
<div class="card"><div class="table-wrap"><table class="table"><thead><tr><th>Client</th><th>Service</th><th>Date / Time</th><th>Staff</th><th>Price</th><th>Status</th><th>Action</th></tr></thead><tbody>${apptRowsHtml}</tbody></table></div></div><br>
<div class="card"><h3>Payment Verification</h3><div class="table-wrap"><table class="table"><thead><tr><th>Client</th><th>Service</th><th>Amount</th><th>Method</th><th>Reference</th><th>Status</th><th>Action</th></tr></thead><tbody>${payRowsHtml}</tbody></table></div></div>`;
    } else if (page === 'services') {
      const rows = db
        .prepare('SELECT * FROM services WHERE active=1 ORDER BY id DESC')
        .all() as Array<Record<string, unknown>>;
      const cardsHtml = rows
        .map((r) => {
          const imgPath = typeof r.image === 'string' ? r.image : '';
          let photoHtml = '<div class="service-icon">💈</div>';
          if (imgPath && uploadedImageExists(imgPath)) {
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
      const rows = db
        .prepare(
          "SELECT u.*,COUNT(a.id) AS visits FROM users u LEFT JOIN appointments a ON a.client_id=u.id WHERE u.role='client' GROUP BY u.id ORDER BY u.id DESC"
        )
        .all() as Array<Record<string, unknown>>;
      const trs = rows
        .map(
          (r) =>
            `<tr><td><b>${escapeHtml(r.name)}</b></td><td>${escapeHtml(r.email)}<br>${escapeHtml(r.phone ?? '')}</td><td>${Number(r.visits)}</td><td>${badgeHtml(r.status)}</td><td>${escapeHtml(formatDateReadable(r.created_at))}</td></tr>`
        )
        .join('');
      bodyHtml = `<div class="page-head"><div><h1>Customers</h1><p class="muted">Client accounts and visit history.</p></div></div><div class="card"><div class="table-wrap"><table class="table"><thead><tr><th>Name</th><th>Contact</th><th>Visits</th><th>Status</th><th>Joined</th></tr></thead><tbody>${trs}</tbody></table></div></div>`;
    } else if (page === 'staff') {
      const rows = db
        .prepare(
          'SELECT st.*,u.name,u.email,u.phone,u.status FROM staff st JOIN users u ON u.id=st.user_id ORDER BY st.id DESC'
        )
        .all() as Array<Record<string, unknown>>;
      const users = db
        .prepare("SELECT id,name FROM users WHERE role IN ('staff','admin') ORDER BY name")
        .all() as Array<{ id: number; name: string }>;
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
      const rows = db
        .prepare('SELECT * FROM products WHERE active=1 ORDER BY id DESC')
        .all() as Array<Record<string, unknown>>;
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
      const rows = db
        .prepare(
          'SELECT sa.*,u.name AS client,s.name AS service FROM sales sa LEFT JOIN users u ON u.id=sa.client_id LEFT JOIN appointments a ON a.id=sa.appointment_id LEFT JOIN services s ON s.id=a.service_id ORDER BY sa.sold_at DESC'
        )
        .all() as Array<Record<string, unknown>>;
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
      const now = new Date();
      const month = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
      const monthLabel = now.toLocaleDateString('en-US', { month: 'long', year: 'numeric' });
      const total = (
        db
          .prepare("SELECT COALESCE(SUM(total_amount),0) AS s FROM sales WHERE strftime('%Y-%m', sold_at)=?")
          .get(month) as { s: number }
      ).s;
      const ap = (
        db
          .prepare("SELECT COUNT(*) AS c FROM appointments WHERE strftime('%Y-%m', appointment_date)=?")
          .get(month) as { c: number }
      ).c;
      const svcRows = db
        .prepare(
          "SELECT s.name,COUNT(a.id) AS cnt FROM services s LEFT JOIN appointments a ON a.service_id=s.id AND strftime('%Y-%m', a.appointment_date)=? GROUP BY s.id ORDER BY cnt DESC"
        )
        .all(month) as Array<{ name: string; cnt: number }>;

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
      const clients = db
        .prepare(
          "SELECT u.id,u.name,MAX(m.created_at) AS last_message FROM users u LEFT JOIN messages m ON m.client_id=u.id WHERE u.role='client' GROUP BY u.id ORDER BY last_message DESC"
        )
        .all() as Array<{ id: number; name: string; last_message: string | null }>;
      const cid = Number(req.query.client_id ?? (clients[0]?.id ?? 0)) || 0;
      const msgs = cid
        ? (db
            .prepare(
              'SELECT m.*,u.name AS sender FROM messages m LEFT JOIN users u ON u.id=m.sender_id WHERE m.client_id=? ORDER BY m.created_at'
            )
            .all(cid) as Array<Record<string, unknown>>)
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
      const rows = db
        .prepare('SELECT id,name,email,phone,role,status,created_at FROM users ORDER BY id DESC')
        .all() as Array<Record<string, unknown>>;
      const trs = rows
        .map(
          (r) =>
            `<tr><td>${escapeHtml(r.name)}</td><td>${escapeHtml(r.email)}</td><td>${badgeHtml(r.role)}</td><td>${badgeHtml(r.status)}</td><td><button class="btn small light" onclick='editUser(${safeJsonForJs(r)})'>Edit</button>${Number(r.id) !== me.id ? ` <form style="display:inline" method="post" action="action.php" onsubmit="return confirm('Delete user?')"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="user_delete"><input type="hidden" name="id" value="${Number(r.id)}"><button class="btn small danger">Delete</button></form>` : ''}</td></tr>`
        )
        .join('');

      bodyHtml = `<div class="page-head"><div><h1>User Management</h1><p class="muted">Admin can add, edit, deactivate and delete accounts.</p></div><button class="btn primary" onclick="openNewUser()">＋ Add User</button></div>
<div class="card"><div class="table-wrap"><table class="table"><thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Status</th><th>Action</th></tr></thead><tbody>${trs}</tbody></table></div></div>
<div id="userModal" class="modal"><div class="modal-box"><div class="modal-head"><h2>User</h2><button class="close" onclick="closeModal('userModal')">×</button></div><form method="post" action="action.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="user_save"><input type="hidden" id="uid" name="id"><div class="field"><label>Name</label><input id="uname" name="name" required></div><div class="field"><label>Email</label><input id="uemail" type="email" name="email" required></div><div class="field"><label>Phone</label><input id="uphone" name="phone"></div><div class="grid grid-2"><div class="field"><label>Role</label><select id="urole" name="role"><option>client</option><option>staff</option><option>admin</option></select></div><div class="field"><label>Status</label><select id="ustatus" name="status"><option>active</option><option>inactive</option></select></div></div><div class="field"><label>Password (leave blank when editing)</label><input id="upass" type="password" name="password"></div><button class="btn primary full">Save User</button></form></div></div>
<script>function openNewUser(){uid.value='';uname.value='';uemail.value='';uphone.value='';urole.value='client';ustatus.value='active';upass.value='';openModal('userModal');}function editUser(x){uid.value=x.id;uname.value=x.name;uemail.value=x.email;uphone.value=x.phone||'';urole.value=x.role;ustatus.value=x.status;upass.value='';openModal('userModal');}</script>`;
    } else {
      bodyHtml = `<div class="page-head"><div><h1>Settings</h1><p class="muted">Update salon information used throughout the client portal.</p></div></div>
<div class="card"><form method="post" action="action.php"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="settings"><div class="grid grid-2"><div class="field"><label>Salon Name</label><input name="salon_name" value="${escapeHtml(getSetting('salon_name', 'G.R.L Saloon'))}"></div><div class="field"><label>Phone</label><input name="salon_phone" value="${escapeHtml(getSetting('salon_phone', ''))}"></div><div class="field"><label>Email</label><input name="salon_email" value="${escapeHtml(getSetting('salon_email', ''))}"></div><div class="field"><label>Business Hours</label><input name="salon_hours" value="${escapeHtml(getSetting('salon_hours', 'Monday–Sunday, 9:00 AM–7:00 PM'))}"></div></div><div class="field"><label>Salon Address / Location</label><textarea name="salon_address" rows="3">${escapeHtml(getSetting('salon_address', 'Poblacion, Lakewood, Zamboanga del Sur, Philippines'))}</textarea></div><div class="grid grid-2"><div class="field"><label>GCash Account Name</label><input name="gcash_name" value="${escapeHtml(getSetting('gcash_name', ''))}"></div><div class="field"><label>GCash Number</label><input name="gcash_number" value="${escapeHtml(getSetting('gcash_number', ''))}"></div></div><button class="btn primary">Save Settings</button></form></div>`;
    }

    const alerts = `${success ? `<div class="alert success-box">${escapeHtml(success)}</div>` : ''}${error ? `<div class="alert danger-box">${escapeHtml(error)}</div>` : ''}`;
    const pageTitle = page.charAt(0).toUpperCase() + page.slice(1);
    res.type('html').send(
      `${renderShellStart(pageTitle)}${renderSidebar('admin', page)}<main class="main"><header class="topbar"><button class="btn light mobile-toggle" onclick="toggleSidebar()">☰</button><div><b>${escapeHtml(pageTitle)} • G.R.L Saloon</b><div class="small muted">Admin control center</div></div><div class="small">👑 ${escapeHtml(me.name)}</div></header><div class="content">${alerts}${bodyHtml}<div class="footer">G.R.L Saloon Admin • Secure salon management</div></div></main>${renderShellEnd()}`
    );
  });

  // Client Portal
  router.get('/client.php', (req: SaloonRequest, res: Response) => {
    const me = requireRole(req, res, 'client');
    if (!me) return;

    const page = safePage(req.query.page, [
      'dashboard',
      'book',
      'appointments',
      'services',
      'messages',
      'payments',
      'location',
      'profile',
    ]);
    const csrf = req.saloonSession?.csrf ?? '';
    const success = consumeFlash(req, 'success');
    const error = consumeFlash(req, 'error');
    const todayIso = new Date().toISOString().slice(0, 10);

    let bodyHtml = '';

    if (page === 'dashboard') {
      const rows = db
        .prepare(
          'SELECT a.*,s.name AS service,s.price FROM appointments a JOIN services s ON s.id=a.service_id WHERE a.client_id=? ORDER BY a.appointment_date DESC,a.appointment_time DESC LIMIT 5'
        )
        .all(me.id) as Array<Record<string, unknown>>;
      const vis = (
        db
          .prepare('SELECT COUNT(*) AS c FROM appointments WHERE client_id=?')
          .get(me.id) as { c: number }
      ).c;
      const balance = (
        db
          .prepare("SELECT COALESCE(SUM(amount),0) AS b FROM payments WHERE client_id=? AND status='Pending'")
          .get(me.id) as { b: number }
      ).b;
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
      const services = db
        .prepare('SELECT * FROM services WHERE active=1 ORDER BY name')
        .all() as Array<Record<string, unknown>>;
      const staff = db
        .prepare(
          "SELECT st.id,u.name,st.position FROM staff st JOIN users u ON u.id=st.user_id WHERE st.active=1 AND u.status='active' ORDER BY u.name"
        )
        .all() as Array<{ id: number; name: string; position: string }>;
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
      const rows = db
        .prepare(
          "SELECT a.*,s.name AS service,s.price,COALESCE(u.name,'Unassigned') AS staff FROM appointments a JOIN services s ON s.id=a.service_id LEFT JOIN staff st ON st.id=a.staff_id LEFT JOIN users u ON u.id=st.user_id WHERE a.client_id=? ORDER BY a.appointment_date DESC,a.appointment_time DESC"
        )
        .all(me.id) as Array<Record<string, unknown>>;
      const payStmt = db.prepare(
        'SELECT status FROM payments WHERE appointment_id=? ORDER BY id DESC LIMIT 1'
      );
      const trs = rows
        .map((a) => {
          const payRow = payStmt.get(a.id) as { status: string } | undefined;
          let payCell = '';
          if (payRow) {
            payCell = badgeHtml(payRow.status);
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
      const rows = db
        .prepare('SELECT * FROM services WHERE active=1 ORDER BY category,name')
        .all() as Array<Record<string, unknown>>;
      const cards = rows
        .map((r) => {
          const imgPath = typeof r.image === 'string' ? r.image : '';
          let photoHtml = '<div class="service-icon">✦</div>';
          if (imgPath && uploadedImageExists(imgPath)) {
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
      const msgs = db
        .prepare('SELECT * FROM messages WHERE client_id=? ORDER BY created_at')
        .all(me.id) as Array<Record<string, unknown>>;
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
      const aid = Number(req.query.appointment_id ?? 0) || 0;
      const aps = db
        .prepare(
          "SELECT a.*,s.name AS service,s.price FROM appointments a JOIN services s ON s.id=a.service_id WHERE a.client_id=? AND a.status!='Cancelled' ORDER BY a.appointment_date DESC"
        )
        .all(me.id) as Array<Record<string, unknown>>;
      const payments = db
        .prepare(
          'SELECT p.*,s.name AS service FROM payments p JOIN appointments a ON a.id=p.appointment_id JOIN services s ON s.id=a.service_id WHERE p.client_id=? ORDER BY p.id DESC'
        )
        .all(me.id) as Array<Record<string, unknown>>;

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

      bodyHtml = `<div class="page-head"><div><h1>Payments</h1><p class="muted">Submit your payment details for admin verification.</p></div></div>
<div class="grid grid-2"><div class="card"><h3>Make a Payment</h3><form method="post" action="action.php" enctype="multipart/form-data"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="pay"><div class="field"><label>Appointment</label><select name="appointment_id" required>${apOpts}</select></div><div class="field"><label>Payment Method</label><select name="method"><option>GCash</option><option>Maya</option><option>Bank Transfer</option><option>Cash</option></select></div><div class="field"><label>Reference Number</label><input name="reference_no" placeholder="e.g. GCash reference"></div><div class="field"><label>Payment Proof (optional)</label><input type="file" name="proof" accept="image/*,.pdf"></div><div class="notice small">GCash: ${escapeHtml(getSetting('gcash_name', 'G.R.L Saloon'))} • ${escapeHtml(getSetting('gcash_number', '0917 123 4567'))}</div><br><button class="btn primary">Submit Payment</button></form></div><div class="card"><h3>Payment History</h3><div class="list">${payListHtml}</div></div></div>`;
    } else if (page === 'location') {
      const salonName = getSetting('salon_name', 'G.R.L Saloon');
      const addr = getSetting('salon_address', 'Poblacion, Lakewood, Zamboanga del Sur, Philippines');
      const phone = getSetting('salon_phone', '0917 123 4567');
      const hours = getSetting('salon_hours', 'Monday–Sunday, 9:00 AM–7:00 PM');
      const lat = Number(getSetting('salon_lat', '7.853744')) || 7.853744;
      const lng = Number(getSetting('salon_lng', '123.156952')) || 123.156952;

      bodyHtml = `<div class="page-head"><div><h1>Salon Location</h1><p class="muted">Find G.R.L Saloon in Poblacion, Lakewood, Zamboanga del Sur.</p></div></div>
<div class="grid grid-2"><div class="card" style="padding:10px"><div id="salonMap" class="leaflet-map"></div></div><div class="card"><h2>📍 ${escapeHtml(salonName)}</h2><p>${escapeHtml(addr)}</p><p>📞 ${escapeHtml(phone)}</p><p>🕒 ${escapeHtml(hours)}</p><a class="btn primary" target="_blank" rel="noreferrer" href="https://www.openstreetmap.org/?mlat=${lat}&amp;mlon=${lng}#map=17/${lat}/${lng}">Open Map</a></div></div>
<script>document.addEventListener('DOMContentLoaded',function(){var map=L.map('salonMap').setView([${lat},${lng}],16);L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',{maxZoom:19,attribution:'&copy; OpenStreetMap contributors'}).addTo(map);var icon=L.divIcon({className:'grl-map-marker',html:'<div style="width:28px;height:28px;border-radius:50% 50% 50% 0;transform:rotate(-45deg);background:#2f80ed;border:3px solid #fff;box-shadow:0 6px 14px rgba(0,0,0,0.3);"></div>',iconSize:[28,28],iconAnchor:[14,28],popupAnchor:[0,-24]});var popupEl=document.createElement('div');var b=document.createElement('b');b.textContent=${safeJsonForJs(salonName)};popupEl.appendChild(b);popupEl.appendChild(document.createElement('br'));popupEl.appendChild(document.createTextNode('Poblacion, Lakewood, Zamboanga del Sur'));L.marker([${lat},${lng}],{icon:icon}).addTo(map).bindPopup(popupEl).openPopup();setTimeout(function(){map.invalidateSize();},250);});</script>`;
    } else {
      bodyHtml = `<div class="page-head"><div><h1>My Profile</h1><p class="muted">Update your client information.</p></div></div>
<div class="card"><form method="post" action="action.php" style="max-width:650px"><input type="hidden" name="_csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="op" value="profile"><div class="field"><label>Full Name</label><input name="name" value="${escapeHtml(me.name)}" required></div><div class="field"><label>Email</label><input value="${escapeHtml(me.email)}" disabled></div><div class="field"><label>Phone</label><input name="phone" value="${escapeHtml(me.phone ?? '')}"></div><div class="field"><label>New Password</label><input type="password" name="password" minlength="6" placeholder="Leave blank to keep current password"></div><button class="btn primary">Save Profile</button></form></div>`;
    }

    const alerts = `${success ? `<div class="alert success-box">${escapeHtml(success)}</div>` : ''}${error ? `<div class="alert danger-box">${escapeHtml(error)}</div>` : ''}`;
    const pageTitle = page.charAt(0).toUpperCase() + page.slice(1);
    res.type('html').send(
      `${renderShellStart(pageTitle, page === 'location')}${renderSidebar('client', page)}<main class="main"><header class="topbar"><button class="btn light mobile-toggle" onclick="toggleSidebar()">☰</button><div><b>${escapeHtml(pageTitle)} • G.R.L Saloon</b><div class="small muted">Your G.R.L Saloon client portal</div></div><div class="small">✦ ${escapeHtml(me.name)}</div></header><div class="content">${alerts}${bodyHtml}<div class="footer">G.R.L Saloon Client Portal • Professional Salon Management System</div></div></main>${renderShellEnd()}`
    );
  });

  // Staff Portal
  router.get('/staff.php', (req: SaloonRequest, res: Response) => {
    const me = requireRole(req, res, 'staff');
    if (!me) return;

    const page = safePage(req.query.page, ['dashboard', 'appointments', 'profile']);
    const csrf = req.saloonSession?.csrf ?? '';
    const success = consumeFlash(req, 'success');
    const error = consumeFlash(req, 'error');

    let staffRow = db
      .prepare('SELECT id, position, bio FROM staff WHERE user_id=? AND active=1 LIMIT 1')
      .get(me.id) as { id: number; position: string; bio: string | null } | undefined;
    if (!staffRow) {
      db.prepare(
        "INSERT INTO staff(user_id,position,bio,active) VALUES(?,'Staff','G.R.L Saloon staff',1) ON CONFLICT(user_id) DO UPDATE SET active=1"
      ).run(me.id);
      staffRow = db
        .prepare('SELECT id, position, bio FROM staff WHERE user_id=? LIMIT 1')
        .get(me.id) as { id: number; position: string; bio: string | null };
    }
    const staffId = staffRow.id;

    let bodyHtml = '';

    if (page === 'dashboard') {
      const todayCount = (
        db
          .prepare(
            "SELECT COUNT(*) AS c FROM appointments WHERE staff_id=? AND appointment_date=date('now','localtime') AND status IN ('Pending','Confirmed')"
          )
          .get(staffId) as { c: number }
      ).c;
      const doneCount = (
        db
          .prepare("SELECT COUNT(*) AS c FROM appointments WHERE staff_id=? AND status='Completed'")
          .get(staffId) as { c: number }
      ).c;
      const rows = db
        .prepare(
          'SELECT a.*,u.name AS client,s.name AS service,s.price FROM appointments a JOIN users u ON u.id=a.client_id JOIN services s ON s.id=a.service_id WHERE a.staff_id=? ORDER BY a.appointment_date DESC,a.appointment_time DESC LIMIT 8'
        )
        .all(staffId) as Array<Record<string, unknown>>;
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
      const rows = db
        .prepare(
          'SELECT a.*,u.name AS client,u.phone,s.name AS service,s.price FROM appointments a JOIN users u ON u.id=a.client_id JOIN services s ON s.id=a.service_id WHERE a.staff_id=? ORDER BY a.appointment_date DESC,a.appointment_time DESC'
        )
        .all(staffId) as Array<Record<string, unknown>>;
      const trs = rows
        .map((a) => {
          const statuses = ['Pending', 'Confirmed', 'Completed', 'Cancelled']
            .map(
              (st) => `<option ${a.status === st ? 'selected' : ''}>${st}</option>`
            )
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
    res.type('html').send(
      `${renderShellStart(pageTitle)}${renderSidebar('staff', page)}<main class="main"><header class="topbar"><button class="btn light mobile-toggle" onclick="toggleSidebar()">☰</button><div><b>${escapeHtml(pageTitle)} • G.R.L Saloon</b><div class="small muted">G.R.L Saloon staff portal</div></div><div class="small">✂ ${escapeHtml(me.name)}</div></header><div class="content">${alerts}${bodyHtml}<div class="footer">G.R.L Saloon Staff Portal</div></div></main>${renderShellEnd()}`
    );
  });

  // Action Handler (handles both urlencoded and multipart/form-data)
  router.post(
    '/action.php',
    (req: SaloonRequest, res: Response, next: NextFunction) => {
      if (req.is('multipart/form-data')) {
        upload.any()(req, res, (err) => {
          if (err) {
            setFlash(req, 'error', err instanceof Error ? err.message : 'File upload failed.');
            res.redirect('/dashboard.php');
            return;
          }
          next();
        });
      } else {
        next();
      }
    },
    (req: SaloonRequest, res: Response) => {
      const me = requireLogin(req, res);
      if (!me) return;

      if (!verifyCsrf(req)) {
        res.status(419).send('Invalid security token. Please go back and try again.');
        return;
      }

      const op = String(req.body?.op ?? '');
      const files = Array.isArray(req.files) ? (req.files as Express.Multer.File[]) : [];
      const uploadsRoot = path.resolve(UPLOAD_DIR, 'uploads');

      try {
        if (op === 'book' && me.role === 'client') {
          const serviceId = Number(req.body?.service_id ?? 0) || 0;
          const date = String(req.body?.appointment_date ?? '').trim();
          const time = String(req.body?.appointment_time ?? '').trim();
          const staffId = req.body?.staff_id ? Number(req.body.staff_id) || null : null;
          const notes = String(req.body?.notes ?? '').trim();
          const type = String(req.body?.type ?? 'Online');

          if (type !== 'Online' && type !== 'Walk-in') {
            throw new Error('Invalid appointment type.');
          }
          if (!serviceId || !/^\d{4}-\d{2}-\d{2}$/.test(date) || !/^\d{2}:\d{2}$/.test(time)) {
            throw new Error('Please complete the appointment form.');
          }
          const dt = new Date(`${date}T${time}:00`);
          if (Number.isNaN(dt.getTime()) || dt.getTime() < Date.now()) {
            throw new Error('Please choose a future date and time.');
          }
          const sv = db
            .prepare('SELECT id FROM services WHERE id=? AND active=1 LIMIT 1')
            .get(serviceId);
          if (!sv) {
            throw new Error('Selected service is no longer available.');
          }
          if (staffId !== null) {
            const st = db
              .prepare(
                "SELECT st.id FROM staff st JOIN users u ON u.id=st.user_id WHERE st.id=? AND st.active=1 AND u.status='active' LIMIT 1"
              )
              .get(staffId);
            if (!st) {
              throw new Error('Selected staff member is not available.');
            }
          }
          const conflict = db
            .prepare(
              "SELECT COUNT(*) AS c FROM appointments WHERE appointment_date=? AND appointment_time=? AND status IN ('Pending','Confirmed') AND staff_id IS ?"
            )
            .get(date, time, staffId) as { c: number };
          if (conflict.c > 0) {
            throw new Error('That time is already reserved. Please choose another time.');
          }

          db.prepare(
            'INSERT INTO appointments(client_id,service_id,staff_id,appointment_date,appointment_time,type,notes) VALUES(?,?,?,?,?,?,?)'
          ).run(me.id, serviceId, staffId, date, time, type, notes);
          setFlash(req, 'success', 'Appointment request submitted.');
          res.redirect('/client.php?page=appointments');
          return;
        }

        if (op === 'cancel_appointment' && me.role === 'client') {
          const id = Number(req.body?.id ?? 0) || 0;
          const info = db
            .prepare(
              "UPDATE appointments SET status='Cancelled' WHERE id=? AND client_id=? AND status IN ('Pending','Confirmed')"
            )
            .run(id, me.id);
          if (info.changes < 1) {
            throw new Error(
              'Appointment cannot be cancelled. It may already be completed or cancelled.'
            );
          }
          setFlash(req, 'success', 'Appointment cancelled successfully.');
          res.redirect('/client.php?page=appointments');
          return;
        }

        if (op === 'message' && me.role === 'client') {
          const body = String(req.body?.body ?? '').trim();
          if (!body) throw new Error('Message cannot be empty.');
          db.prepare(
            "INSERT INTO messages(client_id,sender_id,sender_role,body,is_auto) VALUES(?, ?, 'client', ?, 0)"
          ).run(me.id, me.id, body);
          const reply = autoReply(body);
          db.prepare(
            "INSERT INTO messages(client_id,sender_id,sender_role,body,is_auto) VALUES(?, NULL, 'admin', ?, 1)"
          ).run(me.id, reply);
          res.redirect('/client.php?page=messages');
          return;
        }

        if (op === 'pay' && me.role === 'client') {
          const aid = Number(req.body?.appointment_id ?? 0) || 0;
          const method = String(req.body?.method ?? '');
          const ref = String(req.body?.reference_no ?? '').trim();
          if (!['GCash', 'Maya', 'Bank Transfer', 'Cash'].includes(method)) {
            throw new Error('Invalid payment method.');
          }
          const appt = db
            .prepare(
              "SELECT a.id,a.status,s.price FROM appointments a JOIN services s ON s.id=a.service_id WHERE a.id=? AND a.client_id=? AND a.status!='Cancelled' LIMIT 1"
            )
            .get(aid, me.id) as { id: number; status: string; price: number } | undefined;
          if (!appt) {
            throw new Error('Appointment not found.');
          }
          const existing = db
            .prepare(
              "SELECT COUNT(*) AS c FROM payments WHERE appointment_id=? AND status IN ('Pending','Approved')"
            )
            .get(aid) as { c: number };
          if (existing.c > 0) {
            throw new Error('A payment has already been submitted for this appointment.');
          }

          let proofFile: string | null = null;
          const file = files.find((f) => f.fieldname === 'proof');
          if (file && file.size > 0) {
            const ext = detectAllowedMediaExt(file.buffer, true);
            if (!ext) throw new Error('Proof must be JPG, PNG, WEBP or PDF.');
            fs.mkdirSync(uploadsRoot, { recursive: true });
            const filename = `payment_${Date.now()}_${crypto.randomBytes(4).toString('hex')}.${ext}`;
            const target = path.resolve(uploadsRoot, filename);
            if (!target.startsWith(uploadsRoot + path.sep)) {
              throw new Error('Invalid upload path.');
            }
            fs.writeFileSync(target, file.buffer);
            proofFile = filename;
          }

          db.prepare(
            'INSERT INTO payments(appointment_id,client_id,amount,method,reference_no,proof_file) VALUES(?,?,?,?,?,?)'
          ).run(aid, me.id, appt.price, method, ref || null, proofFile);
          setFlash(req, 'success', 'Payment submitted for admin verification.');
          res.redirect('/client.php?page=payments');
          return;
        }

        if (op === 'profile' && me.role === 'client') {
          const name = String(req.body?.name ?? '').trim();
          const phone = String(req.body?.phone ?? '').trim();
          const newPass = String(req.body?.password ?? '');
          if (!name) throw new Error('Name cannot be empty.');
          if (newPass && newPass.length < 6) {
            throw new Error('New password must be at least 6 characters.');
          }
          if (newPass) {
            db.prepare('UPDATE users SET name=?,phone=?,password_hash=? WHERE id=?').run(
              name,
              phone,
              hashPassword(newPass),
              me.id
            );
          } else {
            db.prepare('UPDATE users SET name=?,phone=? WHERE id=?').run(name, phone, me.id);
          }
          setFlash(req, 'success', 'Profile updated.');
          res.redirect('/client.php?page=profile');
          return;
        }

        if (op === 'appointment_status' && (me.role === 'admin' || me.role === 'staff')) {
          const id = Number(req.body?.id ?? 0) || 0;
          const status = String(req.body?.status ?? '');
          if (!['Pending', 'Confirmed', 'Completed', 'Cancelled'].includes(status)) {
            throw new Error('Invalid appointment status.');
          }
          const appt =
            me.role === 'staff'
              ? (db
                  .prepare(
                    'SELECT a.id,a.client_id,s.price FROM appointments a JOIN staff st ON st.id=a.staff_id JOIN services s ON s.id=a.service_id WHERE a.id=? AND st.user_id=? AND st.active=1 LIMIT 1'
                  )
                  .get(id, me.id) as { id: number; client_id: number; price: number } | undefined)
              : (db
                  .prepare(
                    'SELECT a.id,a.client_id,s.price FROM appointments a JOIN services s ON s.id=a.service_id WHERE a.id=? LIMIT 1'
                  )
                  .get(id) as { id: number; client_id: number; price: number } | undefined);

          if (!appt) {
            throw new Error('Appointment not found or you are not allowed to update it.');
          }

          db.prepare('UPDATE appointments SET status=? WHERE id=?').run(status, id);
          if (status === 'Completed') {
            db.prepare(
              "INSERT INTO sales(appointment_id,client_id,total_amount,payment_status) SELECT ?,?,?,'Paid' WHERE NOT EXISTS (SELECT 1 FROM sales WHERE appointment_id=?)"
            ).run(appt.id, appt.client_id, appt.price, appt.id);
          }
          setFlash(req, 'success', 'Appointment updated successfully.');
          res.redirect(
            me.role === 'staff' ? '/staff.php?page=appointments' : '/admin.php?page=appointments'
          );
          return;
        }

        if (me.role === 'admin') {
          if (op === 'assign_staff') {
            const id = Number(req.body?.id ?? 0) || 0;
            const staffId = req.body?.staff_id ? Number(req.body.staff_id) || null : null;
            if (staffId !== null) {
              const st = db
                .prepare(
                  "SELECT st.id FROM staff st JOIN users u ON u.id=st.user_id WHERE st.id=? AND st.active=1 AND u.status='active' LIMIT 1"
                )
                .get(staffId);
              if (!st) throw new Error('Selected staff member is not available.');
            }
            const appt = db
              .prepare('SELECT appointment_date,appointment_time,status FROM appointments WHERE id=? LIMIT 1')
              .get(id) as
              | { appointment_date: string; appointment_time: string; status: string }
              | undefined;
            if (!appt) throw new Error('Appointment not found.');
            if (staffId !== null && (appt.status === 'Pending' || appt.status === 'Confirmed')) {
              const conflict = db
                .prepare(
                  "SELECT COUNT(*) AS c FROM appointments WHERE id<>? AND staff_id=? AND appointment_date=? AND appointment_time=? AND status IN ('Pending','Confirmed')"
                )
                .get(id, staffId, appt.appointment_date, appt.appointment_time) as { c: number };
              if (conflict.c > 0) {
                throw new Error('That staff member is already booked at the selected time.');
              }
            }
            db.prepare('UPDATE appointments SET staff_id=? WHERE id=?').run(staffId, id);
            setFlash(
              req,
              'success',
              staffId === null ? 'Staff assignment removed.' : 'Staff assigned successfully.'
            );
            res.redirect('/admin.php?page=appointments');
            return;
          }

          if (op === 'service_save') {
            const id = Number(req.body?.id ?? 0) || 0;
            const name = String(req.body?.name ?? '').trim();
            const desc = String(req.body?.description ?? '').trim();
            const cat = String(req.body?.category ?? 'Beauty').trim() || 'Beauty';
            const price = Math.max(0, Number(req.body?.price ?? 0) || 0);
            const dur = Math.max(1, Number.parseInt(String(req.body?.duration ?? '30'), 10) || 30);
            if (!name) throw new Error('Service name is required.');

            let image = '';
            const file = files.find((f) => f.fieldname === 'image');
            if (file && file.size > 0) {
              const ext = detectAllowedMediaExt(file.buffer, false);
              if (!ext) throw new Error('Service image must be JPG, PNG or WEBP.');
              const servicesDir = path.resolve(uploadsRoot, 'services');
              fs.mkdirSync(servicesDir, { recursive: true });
              const filename = `service_${Date.now()}_${crypto.randomBytes(5).toString('hex')}.${ext}`;
              const target = path.resolve(servicesDir, filename);
              if (!target.startsWith(uploadsRoot + path.sep)) {
                throw new Error('Invalid upload path.');
              }
              fs.writeFileSync(target, file.buffer);
              image = `uploads/services/${filename}`;
            }

            if (id) {
              if (image) {
                db.prepare(
                  'UPDATE services SET name=?,description=?,category=?,price=?,duration_minutes=?,image=?,active=1 WHERE id=?'
                ).run(name, desc, cat, price, dur, image, id);
              } else {
                db.prepare(
                  'UPDATE services SET name=?,description=?,category=?,price=?,duration_minutes=?,active=1 WHERE id=?'
                ).run(name, desc, cat, price, dur, id);
              }
            } else {
              db.prepare(
                'INSERT INTO services(name,description,category,price,duration_minutes,image) VALUES(?,?,?,?,?,?)'
              ).run(name, desc, cat, price, dur, image || null);
            }
            setFlash(req, 'success', 'Service saved successfully.');
            res.redirect('/admin.php?page=services');
            return;
          }

          if (op === 'service_delete') {
            const id = Number(req.body?.id ?? 0) || 0;
            db.prepare('UPDATE services SET active=0 WHERE id=?').run(id);
            setFlash(req, 'success', 'Service archived. Existing appointment history was preserved.');
            res.redirect('/admin.php?page=services');
            return;
          }

          if (op === 'product_save') {
            const id = Number(req.body?.id ?? 0) || 0;
            const name = String(req.body?.name ?? '').trim();
            const cat = String(req.body?.category ?? 'Salon Product').trim() || 'Salon Product';
            const price = Math.max(0, Number(req.body?.price ?? 0) || 0);
            const stock = Math.max(0, Number.parseInt(String(req.body?.stock ?? '0'), 10) || 0);
            const unit = String(req.body?.unit ?? 'pcs').trim() || 'pcs';
            if (!name) throw new Error('Product name is required.');
            if (id) {
              db.prepare(
                'UPDATE products SET name=?,category=?,price=?,stock=?,unit=?,active=1 WHERE id=?'
              ).run(name, cat, price, stock, unit, id);
            } else {
              db.prepare(
                'INSERT INTO products(name,category,price,stock,unit) VALUES(?,?,?,?,?)'
              ).run(name, cat, price, stock, unit);
            }
            res.redirect('/admin.php?page=products');
            return;
          }

          if (op === 'product_delete') {
            const id = Number(req.body?.id ?? 0) || 0;
            db.prepare('UPDATE products SET active=0 WHERE id=?').run(id);
            setFlash(req, 'success', 'Product archived.');
            res.redirect('/admin.php?page=products');
            return;
          }

          if (op === 'user_save') {
            let id = Number(req.body?.id ?? 0) || 0;
            const name = String(req.body?.name ?? '').trim();
            const email = String(req.body?.email ?? '').trim();
            const phone = String(req.body?.phone ?? '').trim();
            const role = String(req.body?.role ?? '');
            const status = String(req.body?.status ?? '');
            const pass = String(req.body?.password ?? '');
            if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
              throw new Error('Please enter a valid name and email.');
            }
            if (!['admin', 'client', 'staff'].includes(role)) {
              throw new Error('Invalid user role.');
            }
            if (!['active', 'inactive'].includes(status)) {
              throw new Error('Invalid user status.');
            }
            if (id) {
              if (pass) {
                if (pass.length < 6) throw new Error('Password must be at least 6 characters.');
                db.prepare(
                  'UPDATE users SET name=?,email=?,phone=?,role=?,status=?,password_hash=? WHERE id=?'
                ).run(name, email, phone, role, status, hashPassword(pass), id);
              } else {
                db.prepare(
                  'UPDATE users SET name=?,email=?,phone=?,role=?,status=? WHERE id=?'
                ).run(name, email, phone, role, status, id);
              }
            } else {
              if (pass.length < 6) {
                throw new Error('Password of at least 6 characters is required for new users.');
              }
              const resInsert = db
                .prepare(
                  'INSERT INTO users(name,email,phone,password_hash,role,status) VALUES(?,?,?,?,?,?)'
                )
                .run(name, email, phone, hashPassword(pass), role, status);
              id = Number(resInsert.lastInsertRowid);
            }
            if (role === 'staff') {
              db.prepare(
                "INSERT INTO staff(user_id,position,bio,active) VALUES(?,'Staff','G.R.L Saloon staff',1) ON CONFLICT(user_id) DO UPDATE SET active=1"
              ).run(id);
            } else {
              db.prepare('UPDATE staff SET active=0 WHERE user_id=?').run(id);
            }
            res.redirect('/admin.php?page=users');
            return;
          }

          if (op === 'user_delete') {
            const id = Number(req.body?.id ?? 0) || 0;
            if (id && id !== me.id) {
              db.prepare('DELETE FROM users WHERE id=?').run(id);
            }
            res.redirect('/admin.php?page=users');
            return;
          }

          if (op === 'staff_save') {
            const uid = Number(req.body?.user_id ?? 0) || 0;
            const pos = String(req.body?.position ?? '').trim() || 'Staff';
            const bio = String(req.body?.bio ?? '').trim();
            const chk = db
              .prepare("SELECT id FROM users WHERE id=? AND role IN ('staff','admin') LIMIT 1")
              .get(uid);
            if (!chk) throw new Error('Select a valid staff user account.');
            db.prepare(
              'INSERT INTO staff(user_id,position,bio,active) VALUES(?,?,?,1) ON CONFLICT(user_id) DO UPDATE SET position=excluded.position,bio=excluded.bio,active=1'
            ).run(uid, pos, bio);
            res.redirect('/admin.php?page=staff');
            return;
          }

          if (op === 'payment_status') {
            const status = String(req.body?.status ?? '');
            const id = Number(req.body?.id ?? 0) || 0;
            if (!['Pending', 'Approved', 'Rejected'].includes(status)) {
              throw new Error('Invalid payment status.');
            }
            db.prepare('UPDATE payments SET status=? WHERE id=?').run(status, id);
            setFlash(req, 'success', 'Payment status updated.');
            res.redirect('/admin.php?page=appointments');
            return;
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
              setSetting(k, String(req.body?.[k] ?? '').trim());
            }
            setFlash(req, 'success', 'Settings saved.');
            res.redirect('/admin.php?page=settings');
            return;
          }

          if (op === 'admin_reply') {
            const cid = Number(req.body?.client_id ?? 0) || 0;
            const body = String(req.body?.body ?? '').trim();
            const chk = db
              .prepare("SELECT id FROM users WHERE id=? AND role='client' LIMIT 1")
              .get(cid);
            if (!chk) throw new Error('Client not found.');
            if (body) {
              db.prepare(
                "INSERT INTO messages(client_id,sender_id,sender_role,body,is_auto) VALUES(?,?,'admin',?,0)"
              ).run(cid, me.id, body);
            }
            res.redirect(`/admin.php?page=messages&client_id=${cid}`);
            return;
          }
        }

        throw new Error('Unknown action.');
      } catch (err) {
        setFlash(req, 'error', err instanceof Error ? err.message : 'Action failed.');
        if (me.role === 'admin') res.redirect('/admin.php?page=dashboard');
        else if (me.role === 'staff') res.redirect('/staff.php?page=appointments');
        else res.redirect('/client.php?page=dashboard');
      }
    }
  );

  return router;
}
