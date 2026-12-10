import Database from 'better-sqlite3';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

export type UserRole = 'admin' | 'client' | 'staff';
export type UserStatus = 'active' | 'inactive';

export interface UserRow {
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

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'grl_saloon.sqlite');

let dbInstance: Database.Database | null = null;

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  if (!storedHash) return false;
  if (storedHash.startsWith('scrypt$')) {
    const parts = storedHash.split('$');
    if (parts.length !== 3) return false;
    const [, salt, hex] = parts;
    if (!salt || !hex) return false;
    try {
      const derived = crypto.scryptSync(password, salt, 64);
      const expected = Buffer.from(hex, 'hex');
      if (derived.length !== expected.length) return false;
      return crypto.timingSafeEqual(derived, expected);
    } catch {
      return false;
    }
  }
  const a = Buffer.from(password, 'utf8');
  const b = Buffer.from(storedHash, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function escapeHtml(val: unknown): string {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function safeJsonForJs(val: unknown): string {
  return JSON.stringify(val)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/'/g, '\\u0027');
}

export function money(n: unknown): string {
  const num = Number(n) || 0;
  return (
    '₱' +
    num.toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    })
  );
}

export function badgeHtml(status: unknown): string {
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

export function initSaloonDb(): Database.Database {
  if (dbInstance) return dbInstance;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      phone TEXT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'client' CHECK (role IN ('admin','client','staff')),
      avatar TEXT NULL,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','inactive')),
      created_at TEXT DEFAULT (datetime('now','localtime'))
    );
    CREATE TABLE IF NOT EXISTS staff (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL UNIQUE,
      position TEXT DEFAULT 'Staff',
      bio TEXT NULL,
      active INTEGER DEFAULT 1,
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS services (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      description TEXT NULL,
      category TEXT DEFAULT 'Beauty',
      price REAL NOT NULL DEFAULT 0,
      duration_minutes INTEGER NOT NULL DEFAULT 30,
      image TEXT NULL,
      active INTEGER DEFAULT 1,
      created_at TEXT DEFAULT (datetime('now','localtime'))
    );
    CREATE TABLE IF NOT EXISTS products (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      category TEXT DEFAULT 'Salon Product',
      price REAL NOT NULL DEFAULT 0,
      stock INTEGER NOT NULL DEFAULT 0,
      unit TEXT DEFAULT 'pcs',
      active INTEGER DEFAULT 1,
      created_at TEXT DEFAULT (datetime('now','localtime'))
    );
    CREATE TABLE IF NOT EXISTS appointments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      client_id INTEGER NOT NULL,
      service_id INTEGER NOT NULL,
      staff_id INTEGER NULL,
      appointment_date TEXT NOT NULL,
      appointment_time TEXT NOT NULL,
      type TEXT DEFAULT 'Online' CHECK (type IN ('Online','Walk-in')),
      notes TEXT NULL,
      status TEXT DEFAULT 'Pending' CHECK (status IN ('Pending','Confirmed','Completed','Cancelled')),
      created_at TEXT DEFAULT (datetime('now','localtime')),
      FOREIGN KEY(client_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY(service_id) REFERENCES services(id) ON DELETE RESTRICT,
      FOREIGN KEY(staff_id) REFERENCES staff(id) ON DELETE SET NULL
    );
    CREATE TABLE IF NOT EXISTS payments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      appointment_id INTEGER NOT NULL,
      client_id INTEGER NOT NULL,
      amount REAL NOT NULL,
      method TEXT DEFAULT 'GCash' CHECK (method IN ('GCash','Maya','Bank Transfer','Cash')),
      reference_no TEXT NULL,
      proof_file TEXT NULL,
      status TEXT DEFAULT 'Pending' CHECK (status IN ('Pending','Approved','Rejected')),
      paid_at TEXT DEFAULT (datetime('now','localtime')),
      FOREIGN KEY(appointment_id) REFERENCES appointments(id) ON DELETE CASCADE,
      FOREIGN KEY(client_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS sales (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      appointment_id INTEGER NULL,
      client_id INTEGER NULL,
      total_amount REAL NOT NULL,
      payment_status TEXT DEFAULT 'Paid',
      sold_at TEXT DEFAULT (datetime('now','localtime')),
      FOREIGN KEY(appointment_id) REFERENCES appointments(id) ON DELETE SET NULL,
      FOREIGN KEY(client_id) REFERENCES users(id) ON DELETE SET NULL
    );
    CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      client_id INTEGER NOT NULL,
      sender_id INTEGER NULL,
      sender_role TEXT NOT NULL CHECK (sender_role IN ('client','admin')),
      body TEXT NOT NULL,
      is_auto INTEGER DEFAULT 0,
      created_at TEXT DEFAULT (datetime('now','localtime')),
      FOREIGN KEY(client_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE SET NULL
    );
    CREATE TABLE IF NOT EXISTS settings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      key TEXT NOT NULL UNIQUE,
      value TEXT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      data TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    );
  `);

  // Ensure initial admin exists if configured via environment variable on empty database
  const userCount = (db.prepare('SELECT COUNT(*) AS cnt FROM users').get() as { cnt: number }).cnt;
  const envAdminPass = process.env.ADMIN_PASSWORD?.trim();
  if (userCount === 0 && envAdminPass && envAdminPass.length >= 6) {
    db.prepare(
      `INSERT INTO users(name,email,phone,password_hash,role,status) VALUES(?,?,?,?, 'admin', 'active')`
    ).run(
      'G.R.L Administrator',
      process.env.ADMIN_EMAIL?.trim() || 'admin@grlsaloon.com',
      '09170000001',
      hashPassword(envAdminPass)
    );
  }

  // Seed default services if empty
  const serviceCount = (db.prepare('SELECT COUNT(*) AS cnt FROM services').get() as { cnt: number })
    .cnt;
  if (serviceCount === 0) {
    const defaultServices: Array<[string, string, string, number, number, string | null]> = [
      ['Hair Cut', 'Classic and modern haircut styling', 'Hair Care', 150, 30, null],
      ['Hair Color', 'Professional hair coloring service', 'Hair Care', 500, 60, null],
      ['Manicure', 'Clean and polished nails', 'Nail Care', 200, 45, null],
      ['Pedicure', 'Relaxing foot and nail care', 'Nail Care', 250, 45, null],
      ['Facial', 'Refreshing facial treatment', 'Skin Care', 350, 60, null],
      ['Rebond', 'Smooth and straight hair treatment', 'Hair Care', 600, 120, null],
      [
        'Makeup',
        'Professional event and special occasion makeup',
        'Beauty',
        400,
        60,
        null,
      ],
    ];
    const insertSvc = db.prepare(
      'INSERT INTO services(name,description,category,price,duration_minutes,image) VALUES(?,?,?,?,?,?)'
    );
    for (const s of defaultServices) {
      insertSvc.run(...s);
    }
  }

  // Seed default settings if empty
  const settingsCount = (db.prepare('SELECT COUNT(*) AS cnt FROM settings').get() as { cnt: number })
    .cnt;
  if (settingsCount === 0) {
    const defaults: Array<[string, string]> = [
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
    const upsertSetting = db.prepare(
      'INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value'
    );
    for (const [k, v] of defaults) {
      upsertSetting.run(k, v);
    }
  }

  dbInstance = db;
  return db;
}

export function getSetting(key: string, defaultVal = ''): string {
  const db = initSaloonDb();
  const row = db.prepare('SELECT value FROM settings WHERE key=? LIMIT 1').get(key) as
    | { value: string | null }
    | undefined;
  return row?.value || defaultVal;
}

export function setSetting(key: string, value: string): void {
  const db = initSaloonDb();
  db.prepare(
    'INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value'
  ).run(key, value);
}

export function hasAnyAdmin(): boolean {
  const db = initSaloonDb();
  const row = db
    .prepare("SELECT COUNT(*) AS cnt FROM users WHERE role='admin' AND status='active'")
    .get() as { cnt: number };
  return row.cnt > 0;
}

export function autoReply(message: string): string {
  const m = message.toLowerCase();
  if (m.includes('price') || m.includes('pila') || m.includes('how much')) {
    return 'Hi! 💗 You can check our current service prices in Services. If you tell us the service you want, we can help you choose a schedule.';
  }
  if (m.includes('location') || m.includes('address') || m.includes('asa')) {
    return `We are located at ${getSetting('salon_address', 'Poblacion, Lakewood, Zamboanga del Sur, Philippines')}. Please open the Location page for the map and contact details. 📍`;
  }
  if (m.includes('book') || m.includes('appointment') || m.includes('schedule')) {
    return 'Sure! 💕 Open Book Appointment, choose your service, date and available time, then confirm. Your request will appear in our appointment list.';
  }
  if (m.includes('payment') || m.includes('gcash') || m.includes('pay')) {
    return 'We accept the payment methods shown on the Payment page. After paying, enter your reference number so our admin can verify it.';
  }
  if (m.includes('open') || m.includes('hour') || m.includes('time')) {
    return `Our current salon hours are ${getSetting('salon_hours', 'Monday–Sunday, 9:00 AM–7:00 PM')}. Please check before booking.`;
  }
  return 'Thank you for messaging G.R.L Saloon! 💗 Your message was received. You can also ask about services, prices, booking, payment, location, or salon hours.';
}
