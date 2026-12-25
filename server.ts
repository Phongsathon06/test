import dotenv from 'dotenv';
import express, { type Request, type Response, type NextFunction } from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { exec } from 'child_process';
import { fileURLToPath } from 'url';
import { createClient, type SupabaseClient } from '@supabase/supabase-js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Load .env from project root (works regardless of VS Code terminal working directory)
dotenv.config({ path: path.resolve(__dirname, '.env') });
dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

function cleanEnvVal(val: string | undefined): string {
  return (val || '').trim().replace(/;+\s*$/, '').replace(/^['"]|['"]$/g, '').trim();
}

// Read database credentials and nurse passcode strictly from server environment
const SUPABASE_URL = cleanEnvVal(process.env.SUPABASE_URL).replace(/\/+$/, '');
const SUPABASE_ANON_KEY = cleanEnvVal(process.env.SUPABASE_ANON_KEY);
const ENV_NURSE_PASSCODE = cleanEnvVal(process.env.NURSE_PASSCODE);
const HOSP_CODE = '10701';
const DEFAULT_ACTIVE_MONTH = '2026-09';
const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours
const PASSCODE_HASH_SETTING_KEY = 'nurse_passcode_hash';

// Ephemeral signing secret fallback when none provided in env
const SESSION_SECRET =
  (process.env.SESSION_SECRET || '').trim() || crypto.randomBytes(32).toString('hex');

const supabase: SupabaseClient | null =
  SUPABASE_URL && SUPABASE_ANON_KEY
    ? createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
        auth: { persistSession: false },
      })
    : null;

// In-memory session revocation & claimed hash fallback (never exposed to clients)
const activeSessions = new Map<string, number>();
let claimedPasscodeHashMemory: string | null = null;

// Simple in-memory rate limiter for passcode endpoints
const loginAttempts = new Map<string, { count: number; resetAt: number }>();
function checkRateLimit(ip: string): boolean {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now > entry.resetAt) {
    loginAttempts.set(ip, { count: 1, resetAt: now + 5 * 60 * 1000 });
    return true;
  }
  if (entry.count >= 12) return false;
  entry.count++;
  return true;
}

function hashPasscode(passcode: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16).toString('hex');
    crypto.scrypt(passcode, salt, 64, (err, derivedKey) => {
      if (err) reject(err);
      else resolve(`${salt}:${derivedKey.toString('hex')}`);
    });
  });
}

function verifyPasscodeHash(passcode: string, stored: string): Promise<boolean> {
  return new Promise((resolve) => {
    const parts = stored.split(':');
    if (parts.length !== 2) return resolve(false);
    const [salt, keyHex] = parts;
    crypto.scrypt(passcode, salt, 64, (err, derivedKey) => {
      if (err) return resolve(false);
      try {
        const keyBuf = Buffer.from(keyHex, 'hex');
        if (keyBuf.length !== derivedKey.length) return resolve(false);
        resolve(crypto.timingSafeEqual(keyBuf, derivedKey));
      } catch {
        resolve(false);
      }
    });
  });
}

function safeCompareStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function createSessionToken(): string {
  const id = crypto.randomBytes(32).toString('base64url');
  const expiresAt = Date.now() + SESSION_TTL_MS;
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`${id}.${expiresAt}`)
    .digest('base64url');
  const token = `${id}.${expiresAt}.${sig}`;
  activeSessions.set(token, expiresAt);
  return token;
}

function verifySessionToken(token: string): boolean {
  const expiry = activeSessions.get(token);
  if (!expiry) return false;
  if (Date.now() > expiry) {
    activeSessions.delete(token);
    return false;
  }
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  const [id, expStr, sig] = parts;
  const expected = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`${id}.${expStr}`)
    .digest('base64url');
  return safeCompareStrings(sig, expected);
}

function requireNurseAuth(req: Request, res: Response, next: NextFunction) {
  const header = req.headers.authorization || '';
  const match = header.match(/^Bearer\s+(.+)$/i);
  if (!match || !verifySessionToken(match[1].trim())) {
    res.status(401).json({ error: 'กรุณาเข้าสู่ระบบโซนพยาบาลก่อนทำรายการ' });
    return;
  }
  next();
}

function isValidMonthYear(val: unknown): val is string {
  return typeof val === 'string' && /^\d{4}-(0[1-9]|1[0-2])$/.test(val);
}

function cleanString(val: unknown, maxLen = 300): string {
  if (val === null || val === undefined) return '';
  return String(val).trim().slice(0, maxLen);
}

function cleanNumber(val: unknown): number | null {
  if (val === null || val === undefined || val === '') return null;
  const n = Number(val);
  return Number.isFinite(n) ? n : null;
}

function maskPidServer(pid: unknown): string {
  const cleaned = cleanString(pid, 40);
  if (!cleaned) return '';
  if (cleaned.length === 13 && /^\d+$/.test(cleaned)) {
    return `${cleaned.slice(0, 1)}-xxxx-xxxxx-${cleaned.slice(10, 12)}-${cleaned.slice(12)}`;
  }
  if (cleaned.length > 6) {
    return `${cleaned.slice(0, 2)}xxxxx${cleaned.slice(-3)}`;
  }
  return cleaned;
}

function sanitizeRecordInput(raw: Record<string, unknown>, forceMonthYear?: string) {
  const monthYear = forceMonthYear || cleanString(raw.month_year, 7);
  return {
    hosp_code: HOSP_CODE,
    id_card: cleanString(raw.id_card, 40),
    fullname: cleanString(raw.fullname, 160),
    age: cleanNumber(raw.age) !== null ? Math.round(Number(raw.age)) : null,
    house_no: cleanString(raw.house_no, 60),
    village_no: cleanNumber(raw.village_no) !== null ? Math.round(Number(raw.village_no)) : null,
    subdistrict: cleanString(raw.subdistrict, 100),
    month_year: monthYear,
    weight: cleanNumber(raw.weight),
    height: cleanNumber(raw.height),
    bp1: cleanString(raw.bp1, 30),
    bp2: cleanString(raw.bp2, 30),
    pulse: cleanNumber(raw.pulse) !== null ? Math.round(Number(raw.pulse)) : null,
    fbs: cleanString(raw.fbs, 30) || '-',
    smoking: cleanString(raw.smoking, 60),
    drinking: cleanString(raw.drinking, 60),
    next_appointment_date:
      typeof raw.next_appointment_date === 'string' &&
      /^\d{4}-\d{2}-\d{2}$/.test(raw.next_appointment_date.trim())
        ? raw.next_appointment_date.trim()
        : null,
    doctor_note: cleanString(raw.doctor_note, 600),
    diseases: cleanString(raw.diseases ?? raw.underlying_diseases, 300),
    underlying_diseases: cleanString(raw.underlying_diseases ?? raw.diseases, 300),
    appoint_status: cleanString(raw.appoint_status, 40),
    see_doctor: cleanString(raw.see_doctor ?? raw.doctor_visit, 40),
    doctor_visit: cleanString(raw.doctor_visit ?? raw.see_doctor, 40),
  };
}

function getImportOrderKey(month: string): string {
  return `excel_order_${month}`;
}

function parseImportOrderValue(raw: unknown): string[] {
  if (typeof raw !== 'string' || !raw.trim()) return [];
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

async function getMonthImportOrder(month: string): Promise<string[]> {
  if (!supabase || !isValidMonthYear(month)) return [];
  try {
    const { data, error } = await supabase
      .from('system_settings')
      .select('value')
      .eq('key', getImportOrderKey(month))
      .maybeSingle();
    if (error || !data?.value) return [];
    return parseImportOrderValue(data.value);
  } catch {
    return [];
  }
}

function sortRecordsByOriginalOrder(
  rows: Record<string, unknown>[],
  orderPids: string[]
): Record<string, unknown>[] {
  if (rows.length <= 1) return rows;
  const orderIndex = new Map<string, number>();
  for (let i = 0; i < orderPids.length; i++) {
    if (!orderIndex.has(orderPids[i])) {
      orderIndex.set(orderPids[i], i);
    }
  }

  return [...rows].sort((a, b) => {
    const pidA = String(a.id_card || '').trim();
    const pidB = String(b.id_card || '').trim();
    const idxA = orderIndex.has(pidA) ? orderIndex.get(pidA)! : Number.MAX_SAFE_INTEGER;
    const idxB = orderIndex.has(pidB) ? orderIndex.get(pidB)! : Number.MAX_SAFE_INTEGER;
    if (idxA !== idxB) return idxA - idxB;

    const idA = Number(a.id ?? Number.MAX_SAFE_INTEGER);
    const idB = Number(b.id ?? Number.MAX_SAFE_INTEGER);
    if (Number.isFinite(idA) && Number.isFinite(idB) && idA !== idB) return idA - idB;
    return 0;
  });
}

async function getSystemSettings(): Promise<{
  activeMonth: string;
  formStatus: 'open' | 'closed';
  asomPidMode: 'full' | 'masked';
  claimedHash: string | null;
  dbError: string | null;
}> {
  let activeMonth = DEFAULT_ACTIVE_MONTH;
  let formStatus: 'open' | 'closed' = 'open';
  let asomPidMode: 'full' | 'masked' = 'full';
  let claimedHash = claimedPasscodeHashMemory;
  let dbError: string | null = null;

  if (!supabase) return { activeMonth, formStatus, asomPidMode, claimedHash, dbError };

  try {
    const { data, error } = await supabase
      .from('system_settings')
      .select('key, value')
      .in('key', [
        'active_health_month',
        'asom_form_status',
        'asom_pid_mode',
        PASSCODE_HASH_SETTING_KEY,
      ]);

    if (error) {
      dbError = error.message;
      console.error('Supabase system_settings error:', error.message);
    } else if (data) {
      for (const row of data) {
        if (row.key === 'active_health_month' && isValidMonthYear(row.value)) {
          activeMonth = row.value;
        } else if (
          row.key === 'asom_form_status' &&
          (row.value === 'open' || row.value === 'closed')
        ) {
          formStatus = row.value;
        } else if (
          row.key === 'asom_pid_mode' &&
          (row.value === 'full' || row.value === 'masked')
        ) {
          asomPidMode = row.value;
        } else if (row.key === PASSCODE_HASH_SETTING_KEY && typeof row.value === 'string' && row.value) {
          claimedHash = row.value;
          claimedPasscodeHashMemory = row.value;
        }
      }
    }
  } catch (err) {
    dbError = err instanceof Error ? err.message : 'ไม่สามารถเชื่อมต่อ Supabase ได้';
    console.error('Failed to read system_settings:', dbError);
  }
  return { activeMonth, formStatus, asomPidMode, claimedHash, dbError };
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

const ALLOWED_ORIGINS = new Set(
  [
    'https://phongsathon06.github.io',
    ...(process.env.ALLOWED_ORIGIN || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  ]
);

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  }
  if (req.method === 'OPTIONS' && req.path.startsWith('/api/')) {
    res.status(204).end();
    return;
  }
  next();
});

app.use(express.json({ limit: '5mb' }));

// ---------- PUBLIC STATUS ----------
app.get('/api/status', async (_req, res) => {
  const { activeMonth, formStatus, asomPidMode, claimedHash, dbError } = await getSystemSettings();
  const passcodeConfigured = Boolean(ENV_NURSE_PASSCODE || claimedHash);
  res.json({
    supabaseConfigured: Boolean(supabase),
    passcodeConfigured,
    passcodeSource: ENV_NURSE_PASSCODE ? 'env' : claimedHash ? 'claimed' : 'none',
    activeMonth,
    formStatus,
    asomPidMode,
    ...(dbError ? { dbError } : {}),
  });
});

// ---------- PUBLIC ASOM ENDPOINTS ----------
app.get('/api/asom/records', async (req, res) => {
  if (!supabase) {
    res.status(503).json({
      error: 'ยังไม่ได้ตั้งค่า SUPABASE_URL และ SUPABASE_ANON_KEY ในระบบหลังบ้าน',
    });
    return;
  }

  const requestedMonth = cleanString(req.query.month, 7);
  const queryText = cleanString(req.query.q, 80).toLowerCase();
  const { activeMonth, asomPidMode } = await getSystemSettings();
  const month = isValidMonthYear(requestedMonth) ? requestedMonth : activeMonth;

  const [{ data, error }, orderPids] = await Promise.all([
    supabase
      .from('health_records')
      .select('*')
      .eq('month_year', month)
      .order('id', { ascending: true }),
    getMonthImportOrder(month),
  ]);

  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }

  let rows = sortRecordsByOriginalOrder(
    (data || []) as Record<string, unknown>[],
    orderPids
  );
  if (queryText) {
    const queryDigits = queryText.replace(/[^0-9]/g, '');
    rows = rows.filter((item) => {
      const fullname = String(item.fullname || '').toLowerCase();
      const houseNo = String(item.house_no || '').toLowerCase();
      const realPid = String(item.id_card || '').toLowerCase();
      return (
        fullname.includes(queryText) ||
        houseNo.includes(queryText) ||
        realPid.includes(queryText) ||
        (queryDigits.length >= 2 && realPid.replace(/[^0-9]/g, '').includes(queryDigits))
      );
    });
  }

  const normalized = rows.map((item) => ({
    id: item.id,
    id_card: asomPidMode === 'masked' ? maskPidServer(item.id_card) : item.id_card || '',
    fullname: item.fullname || '',
    age: item.age ?? null,
    house_no: item.house_no || '',
    village_no: item.village_no ?? null,
    subdistrict: item.subdistrict || '',
    month_year: item.month_year || month,
    weight: item.weight ?? null,
    height: item.height ?? null,
    bp1: item.bp1 || '',
    bp2: item.bp2 || '',
    pulse: item.pulse ?? null,
    fbs: item.fbs || '-',
    smoking: item.smoking || '',
    drinking: item.drinking || '',
    next_appointment_date: item.next_appointment_date || null,
    doctor_note: item.doctor_note || '',
    diseases: item.diseases || item.underlying_diseases || '',
    underlying_diseases: item.diseases || item.underlying_diseases || '',
    appoint_status: item.appoint_status || '',
    see_doctor: item.see_doctor || item.doctor_visit || '',
    doctor_visit: item.see_doctor || item.doctor_visit || '',
  }));

  res.json({ records: normalized, month, pidMode: asomPidMode });
});

app.post('/api/asom/records', async (req, res) => {
  if (!supabase) {
    res.status(503).json({
      error: 'ยังไม่ได้ตั้งค่าการเชื่อมต่อฐานข้อมูลในระบบหลังบ้าน',
    });
    return;
  }

  const { activeMonth, formStatus, asomPidMode } = await getSystemSettings();
  if (formStatus === 'closed') {
    res.status(403).json({ error: 'ระบบปิดรับข้อมูลแล้ว ไม่สามารถบันทึกเพิ่มได้' });
    return;
  }

  const body = (req.body || {}) as Record<string, unknown>;
  const recordId = cleanNumber(body.id);
  let idCard = cleanString(body.id_card, 40);
  const fullname = cleanString(body.fullname, 160);
  const weight = cleanNumber(body.weight);
  const height = cleanNumber(body.height);
  const bp1 = cleanString(body.bp1, 30);
  const bp2 = cleanString(body.bp2, 30);
  const pulse = cleanNumber(body.pulse);

  // Resolve real id_card from DB by record id so masked mode never overwrites real PID
  if (recordId !== null && recordId > 0) {
    const { data: existing, error: lookupErr } = await supabase
      .from('health_records')
      .select('id_card')
      .eq('id', Math.round(recordId))
      .eq('month_year', activeMonth)
      .maybeSingle();
    if (!lookupErr && existing?.id_card) {
      idCard = String(existing.id_card).trim();
    }
  } else if (idCard.includes('x')) {
    res.status(400).json({ error: 'ไม่พบข้อมูลรหัสผู้ป่วย กรุณารีเฟรชหน้าแล้วลองใหม่' });
    return;
  }

  if (!idCard || !fullname || weight === null || height === null || !bp1 || !bp2 || pulse === null) {
    res.status(400).json({ error: 'กรุณากรอกข้อมูลสำคัญให้ครบถ้วน' });
    return;
  }

  const bpRegex = /^\d{2,3}\s*\/\s*\d{2,3}$/;
  if (!bpRegex.test(bp1) || !bpRegex.test(bp2)) {
    res.status(400).json({ error: 'รูปแบบความดันไม่ถูกต้อง ต้องมี / คั่น เช่น 120/80' });
    return;
  }
  const normalizedBp1 = bp1.replace(/\s+/g, '');
  const normalizedBp2 = bp2.replace(/\s+/g, '');

  const payload = {
    hosp_code: HOSP_CODE,
    id_card: idCard,
    fullname,
    age: cleanNumber(body.age) !== null ? Math.round(Number(body.age)) : null,
    house_no: cleanString(body.house_no, 60),
    village_no: cleanNumber(body.village_no) !== null ? Math.round(Number(body.village_no)) : null,
    subdistrict: cleanString(body.subdistrict, 100),
    weight,
    height,
    bp1: normalizedBp1,
    bp2: normalizedBp2,
    pulse: Math.round(pulse),
    fbs: cleanString(body.fbs, 30) || '-',
    smoking: cleanString(body.smoking, 60),
    drinking: cleanString(body.drinking, 60),
    doctor_note: cleanString(body.doctor_note, 600),
    month_year: activeMonth,
  };

  const { error } = await supabase
    .from('health_records')
    .upsert([payload], { onConflict: 'id_card, month_year' });

  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }

  res.json({
    ok: true,
    record: {
      ...payload,
      id: recordId !== null && recordId > 0 ? Math.round(recordId) : undefined,
      id_card: asomPidMode === 'masked' ? maskPidServer(idCard) : idCard,
    },
  });
});

// ---------- NURSE AUTH ----------
app.post('/api/nurse/claim', async (req, res) => {
  const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
  if (!checkRateLimit(clientIp)) {
    res.status(429).json({ error: 'ลองบ่อยเกินไป กรุณารอสักครู่แล้วลองใหม่' });
    return;
  }

  const { claimedHash } = await getSystemSettings();
  if (ENV_NURSE_PASSCODE || claimedHash) {
    res.status(403).json({ error: 'รหัสผ่านโซนพยาบาลถูกตั้งค่าไว้แล้ว' });
    return;
  }

  const passcode = cleanString((req.body as Record<string, unknown>)?.passcode, 64);
  if (passcode.length < 4) {
    res.status(400).json({ error: 'กรุณาตั้งรหัสผ่านอย่างน้อย 4 ตัวอักษร' });
    return;
  }

  const hashed = await hashPasscode(passcode);
  claimedPasscodeHashMemory = hashed;

  if (supabase) {
    const { error } = await supabase.from('system_settings').upsert({
      key: PASSCODE_HASH_SETTING_KEY,
      value: hashed,
      updated_at: new Date().toISOString(),
    });
    if (error) {
      console.error('Could not persist passcode hash to system_settings:', error.message);
    }
  }

  const token = createSessionToken();
  res.json({ ok: true, token });
});

app.post('/api/nurse/login', async (req, res) => {
  const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
  if (!checkRateLimit(clientIp)) {
    res.status(429).json({ error: 'กรอกรหัสผิดหลายครั้ง กรุณารอ 5 นาทีแล้วลองใหม่' });
    return;
  }

  const passcode = cleanString((req.body as Record<string, unknown>)?.passcode, 64);
  if (!passcode) {
    res.status(400).json({ error: 'กรุณากรอกรหัสผ่าน' });
    return;
  }

  let valid = false;
  if (ENV_NURSE_PASSCODE) {
    valid = safeCompareStrings(passcode, ENV_NURSE_PASSCODE);
  } else {
    const { claimedHash } = await getSystemSettings();
    if (!claimedHash) {
      res.status(409).json({ error: 'ยังไม่ได้ตั้งรหัสผ่านโซนพยาบาลครั้งแรก', needsSetup: true });
      return;
    }
    valid = await verifyPasscodeHash(passcode, claimedHash);
  }

  if (!valid) {
    res.status(401).json({ error: 'รหัสผ่านไม่ถูกต้อง กรุณาลองใหม่อีกครั้ง' });
    return;
  }

  const token = createSessionToken();
  res.json({ ok: true, token });
});

app.post('/api/nurse/logout', (req, res) => {
  const header = req.headers.authorization || '';
  const match = header.match(/^Bearer\s+(.+)$/i);
  if (match) activeSessions.delete(match[1].trim());
  res.json({ ok: true });
});

// ---------- PROTECTED NURSE ENDPOINTS ----------
app.get('/api/nurse/stats', requireNurseAuth, async (_req, res) => {
  if (!supabase) {
    res.status(503).json({ error: 'ยังไม่ได้ตั้งค่าฐานข้อมูล' });
    return;
  }
  const { count, error } = await supabase
    .from('health_records')
    .select('*', { count: 'exact', head: true });
  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }
  res.json({ totalRecords: count || 0 });
});

app.get('/api/nurse/records', requireNurseAuth, async (req, res) => {
  if (!supabase) {
    res.status(503).json({ error: 'ยังไม่ได้ตั้งค่าฐานข้อมูล' });
    return;
  }
  const month = cleanString(req.query.month, 7);
  if (!isValidMonthYear(month)) {
    res.status(400).json({ error: 'รูปแบบเดือนไม่ถูกต้อง (YYYY-MM)' });
    return;
  }

  const [{ data, error }, orderPids] = await Promise.all([
    supabase
      .from('health_records')
      .select('*')
      .eq('month_year', month)
      .order('id', { ascending: true }),
    getMonthImportOrder(month),
  ]);

  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }
  const ordered = sortRecordsByOriginalOrder(
    (data || []) as Record<string, unknown>[],
    orderPids
  );
  res.json({ records: ordered });
});

app.post('/api/nurse/records', requireNurseAuth, async (req, res) => {
  if (!supabase) {
    res.status(503).json({ error: 'ยังไม่ได้ตั้งค่าฐานข้อมูล' });
    return;
  }
  const body = (req.body || {}) as Record<string, unknown>;
  const month = cleanString(body.month_year, 7);
  if (!isValidMonthYear(month)) {
    res.status(400).json({ error: 'รูปแบบเดือนไม่ถูกต้อง' });
    return;
  }
  const sanitized = sanitizeRecordInput(body, month);
  if (!sanitized.id_card || !sanitized.fullname) {
    res.status(400).json({ error: 'กรุณากรอกชื่อและเลขบัตรประชาชน' });
    return;
  }

  const { data, error } = await supabase
    .from('health_records')
    .upsert([sanitized], { onConflict: 'id_card, month_year' })
    .select('*');

  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }
  res.json({ record: data?.[0] || sanitized });
});

app.post('/api/nurse/records/batch', requireNurseAuth, async (req, res) => {
  if (!supabase) {
    res.status(503).json({ error: 'ยังไม่ได้ตั้งค่าฐานข้อมูล' });
    return;
  }
  const body = (req.body || {}) as { month_year?: unknown; rows?: unknown };
  const month = cleanString(body.month_year, 7);
  if (!isValidMonthYear(month) || !Array.isArray(body.rows)) {
    res.status(400).json({ error: 'ข้อมูลชุดนำเข้าไม่ถูกต้อง' });
    return;
  }
  if (body.rows.length > 250) {
    res.status(400).json({ error: 'นำเข้าได้สูงสุด 250 รายการต่อชุด' });
    return;
  }

  const sanitizedRows = body.rows
    .filter((r): r is Record<string, unknown> => Boolean(r) && typeof r === 'object')
    .map((r) => sanitizeRecordInput(r, month))
    .filter((r) => r.id_card && r.fullname);

  if (sanitizedRows.length === 0) {
    res.status(400).json({ error: 'ไม่พบข้อมูลที่ถูกต้องในชุดนี้' });
    return;
  }

  const { error } = await supabase
    .from('health_records')
    .upsert(sanitizedRows, { onConflict: 'id_card, month_year' });

  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }
  res.json({ ok: true, count: sanitizedRows.length });
});

app.put('/api/nurse/records/order', requireNurseAuth, async (req, res) => {
  if (!supabase) {
    res.status(503).json({ error: 'ยังไม่ได้ตั้งค่าฐานข้อมูล' });
    return;
  }
  const body = (req.body || {}) as { month_year?: unknown; order?: unknown };
  const month = cleanString(body.month_year, 7);
  if (!isValidMonthYear(month) || !Array.isArray(body.order)) {
    res.status(400).json({ error: 'ข้อมูลลำดับรายชื่อไม่ถูกต้อง' });
    return;
  }

  const seen = new Set<string>();
  const deduped: string[] = [];
  for (const item of body.order.slice(0, 10000)) {
    const pid = cleanString(item, 40).replace(/,/g, '');
    if (pid && !seen.has(pid)) {
      seen.add(pid);
      deduped.push(pid);
    }
  }

  const { error } = await supabase.from('system_settings').upsert({
    key: getImportOrderKey(month),
    value: deduped.join(','),
    updated_at: new Date().toISOString(),
  });

  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }
  res.json({ ok: true, count: deduped.length });
});

app.patch('/api/nurse/records/:id', requireNurseAuth, async (req, res) => {
  if (!supabase) {
    res.status(503).json({ error: 'ยังไม่ได้ตั้งค่าฐานข้อมูล' });
    return;
  }
  const id = Number.parseInt(req.params.id, 10);
  if (!Number.isFinite(id) || id <= 0) {
    res.status(400).json({ error: 'รหัสรายการไม่ถูกต้อง' });
    return;
  }

  const raw = (req.body || {}) as Record<string, unknown>;
  const rawBp1 = cleanString(raw.bp1, 30);
  const rawBp2 = cleanString(raw.bp2, 30);
  const bpRegex = /^\d{2,3}\s*\/\s*\d{2,3}$/;
  if ((rawBp1 && !bpRegex.test(rawBp1)) || (rawBp2 && !bpRegex.test(rawBp2))) {
    res.status(400).json({ error: 'รูปแบบความดันไม่ถูกต้อง ต้องมี / คั่น เช่น 120/80' });
    return;
  }

  const updated: Record<string, unknown> = {
    age: cleanNumber(raw.age) !== null ? Math.round(Number(raw.age)) : null,
    weight: cleanNumber(raw.weight),
    height: cleanNumber(raw.height),
    pulse: cleanNumber(raw.pulse) !== null ? Math.round(Number(raw.pulse)) : null,
    bp1: rawBp1 ? rawBp1.replace(/\s+/g, '') : '',
    bp2: rawBp2 ? rawBp2.replace(/\s+/g, '') : '',
    fbs: cleanString(raw.fbs, 30) || '-',
    next_appointment_date:
      typeof raw.next_appointment_date === 'string' &&
      /^\d{4}-\d{2}-\d{2}$/.test(raw.next_appointment_date.trim())
        ? raw.next_appointment_date.trim()
        : null,
    doctor_note: cleanString(raw.doctor_note, 600),
    diseases: cleanString(raw.diseases ?? raw.underlying_diseases, 300),
    underlying_diseases: cleanString(raw.underlying_diseases ?? raw.diseases, 300),
    appoint_status: cleanString(raw.appoint_status, 40),
    see_doctor: cleanString(raw.see_doctor ?? raw.doctor_visit, 40),
    doctor_visit: cleanString(raw.doctor_visit ?? raw.see_doctor, 40),
  };

  const { error } = await supabase.from('health_records').update(updated).eq('id', id);
  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }
  res.json({ ok: true });
});

app.delete('/api/nurse/records/:id', requireNurseAuth, async (req, res) => {
  if (!supabase) {
    res.status(503).json({ error: 'ยังไม่ได้ตั้งค่าฐานข้อมูล' });
    return;
  }
  const id = Number.parseInt(req.params.id, 10);
  if (!Number.isFinite(id) || id <= 0) {
    res.status(400).json({ error: 'รหัสรายการไม่ถูกต้อง' });
    return;
  }

  const { error } = await supabase.from('health_records').delete().eq('id', id);
  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }
  res.json({ ok: true });
});

app.delete('/api/nurse/records', requireNurseAuth, async (req, res) => {
  if (!supabase) {
    res.status(503).json({ error: 'ยังไม่ได้ตั้งค่าฐานข้อมูล' });
    return;
  }
  const month = cleanString(req.query.month, 7);
  if (!isValidMonthYear(month)) {
    res.status(400).json({ error: 'รูปแบบเดือนไม่ถูกต้อง' });
    return;
  }

  const { error } = await supabase.from('health_records').delete().eq('month_year', month);
  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }
  await supabase.from('system_settings').delete().eq('key', getImportOrderKey(month));
  res.json({ ok: true });
});

app.put('/api/nurse/settings', requireNurseAuth, async (req, res) => {
  if (!supabase) {
    res.status(503).json({ error: 'ยังไม่ได้ตั้งค่าฐานข้อมูล' });
    return;
  }
  const body = (req.body || {}) as { key?: unknown; value?: unknown };
  const key = cleanString(body.key, 60);
  const value = cleanString(body.value, 60);

  if (key === 'active_health_month' && !isValidMonthYear(value)) {
    res.status(400).json({ error: 'รูปแบบเดือนไม่ถูกต้อง' });
    return;
  }
  if (key === 'asom_form_status' && value !== 'open' && value !== 'closed') {
    res.status(400).json({ error: 'สถานะต้องเป็น open หรือ closed เท่านั้น' });
    return;
  }
  if (key === 'asom_pid_mode' && value !== 'full' && value !== 'masked') {
    res.status(400).json({ error: 'โหมดแสดงเลขบัตรต้องเป็น full หรือ masked เท่านั้น' });
    return;
  }
  if (
    key !== 'active_health_month' &&
    key !== 'asom_form_status' &&
    key !== 'asom_pid_mode'
  ) {
    res.status(400).json({ error: 'ไม่อนุญาตให้แก้ไขการตั้งค่านี้' });
    return;
  }

  const { error } = await supabase.from('system_settings').upsert({
    key,
    value,
    updated_at: new Date().toISOString(),
  });
  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }
  res.json({ ok: true });
});

// Unknown API routes return clean JSON 404
app.all('/api/*', (_req, res) => {
  res.status(404).json({ error: 'ไม่พบ API ที่ร้องขอ' });
});

// Mount Vite in dev, or serve static dist in production (home page = asom.html)
async function startServer() {
  if (!isProduction && fs.existsSync(path.resolve(__dirname, 'vite.config.ts'))) {
    app.get('/', (_req, res) => {
      res.redirect(302, '/asom.html');
    });
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      root: __dirname,
      server: { middlewareMode: true },
      appType: 'mpa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir, { index: 'asom.html' }));
    app.get('*', (_req, res) => {
      const asomPath = path.join(distDir, 'asom.html');
      const fallbackPath = path.join(distDir, 'index.html');
      res.sendFile(fs.existsSync(asomPath) ? asomPath : fallbackPath);
    });
  }

  const url = `http://127.0.0.1:${PORT}/asom.html`;
  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on ${url}`);
    if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
      const hasEnvFile = fs.existsSync(path.resolve(__dirname, '.env'));
      console.warn(
        hasEnvFile
          ? '⚠️ พบไฟล์ .env แล้ว แต่ยังไม่พบค่า SUPABASE_URL หรือ SUPABASE_ANON_KEY'
          : '⚠️ ยังไม่พบไฟล์ .env — กรุณาคัดลอก .env.example เป็น .env แล้วใส่ค่า SUPABASE_URL, SUPABASE_ANON_KEY และ NURSE_PASSCODE'
      );
    } else {
      console.log('✅ โหลดค่าเชื่อมต่อฐานข้อมูลจาก environment แล้ว');
    }
    if (process.env.OPEN_BROWSER === '1' && process.platform === 'win32') {
      exec(`start "" "${url}"`);
    }
  });

  server.on('error', (err: NodeJS.ErrnoException) => {
    if (err.code === 'EADDRINUSE') {
      console.log(`Server already running on ${url}`);
      if (process.env.OPEN_BROWSER === '1' && process.platform === 'win32') {
        exec(`start "" "${url}"`);
      }
      return;
    }
    console.error('Server failed to start:', err.message);
    process.exit(1);
  });
}

startServer();
