import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express, { NextFunction, Request, Response } from 'express';
import mysql, { Pool, ResultSetHeader, RowDataPacket } from 'mysql2/promise';
import { createServer as createViteServer } from 'vite';
import { createSampleEquipment } from './src/data/seedData.ts';
import type {
  AdminAccount,
  BorrowRequest,
  Equipment,
  EquipmentCategory,
  EquipmentCondition,
  StudentAccount,
  TransactionLog,
  WaitlistEntry,
} from './src/types/lab.ts';
import {
  validateAssetCode,
  validateCourseYear,
  validateFullName,
  validateMeaningfulText,
  validatePassword,
  validateRoleTitle,
  validateStudentId,
  validateUsername,
} from './src/utils/validation.ts';

dotenv.config({ quiet: true });

const PORT = 3000;
const TOKEN_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const STORE_DIR = path.resolve(process.cwd(), 'data');
const STORE_PATH = path.join(STORE_DIR, 'labvault-store.json');

interface StoredAdmin extends AdminAccount {
  passwordHash: string;
}

interface StoredStudent extends StudentAccount {
  passwordHash: string;
}

interface LocalStore {
  admins: StoredAdmin[];
  students: StoredStudent[];
  equipment: Equipment[];
  requests: BorrowRequest[];
  waitlist: WaitlistEntry[];
  logs: TransactionLog[];
  seeded: boolean;
}

interface SessionClaims {
  role: 'admin' | 'student';
  sub: string;
  exp: number;
}

interface AuthedRequest extends Request {
  session?: SessionClaims;
}

const VALID_CONDITIONS: EquipmentCondition[] = ['Good', 'Damaged', 'Under Repair'];

async function ensureDynamicCategoryColumns(pool: Pool): Promise<void> {
  try {
    const dbName = process.env.MYSQL_DATABASE;
    if (!dbName) return;
    const [eqCol] = await pool.execute<RowDataPacket[]>(
      "SELECT DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'equipment' AND COLUMN_NAME = 'category' LIMIT 1",
      [dbName]
    );
    if (String(eqCol[0]?.DATA_TYPE ?? '').toLowerCase() === 'enum') {
      await pool.execute('ALTER TABLE equipment MODIFY COLUMN category VARCHAR(80) NOT NULL');
    }
    const [reqCol] = await pool.execute<RowDataPacket[]>(
      "SELECT DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'borrow_requests' AND COLUMN_NAME = 'equipment_category' LIMIT 1",
      [dbName]
    );
    if (String(reqCol[0]?.DATA_TYPE ?? '').toLowerCase() === 'enum') {
      await pool.execute(
        'ALTER TABLE borrow_requests MODIFY COLUMN equipment_category VARCHAR(80) NOT NULL'
      );
    }
  } catch {
    return;
  }
}

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derived = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derived.length) return false;
  return crypto.timingSafeEqual(keyBuf, derived);
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function signToken(claims: Omit<SessionClaims, 'exp'>): string {
  const payload: SessionClaims = {
    ...claims,
    exp: Date.now() + 1000 * 60 * 60 * 12,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifyToken(token: string): SessionClaims | null {
  const [encoded, sig] = token.split('.');
  if (!encoded || !sig) return null;
  const expected = crypto.createHmac('sha256', TOKEN_SECRET).update(encoded).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const claims = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SessionClaims;
    if (!claims.exp || claims.exp < Date.now()) return null;
    return claims;
  } catch {
    return null;
  }
}

function todayISO(): string {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, '0');
  const d = String(now.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function nowLabel(): string {
  const now = new Date();
  return `${todayISO()} ${String(now.getHours()).padStart(2, '0')}:${String(
    now.getMinutes()
  ).padStart(2, '0')}`;
}

function makeId(prefix: string): string {
  return `${prefix}-${Date.now()}-${Math.floor(100 + Math.random() * 900)}`;
}

function clampStr(value: string, max: number): string {
  return value.trim().slice(0, max);
}

function validateSafeImageUrl(raw?: string): { ok: boolean; value?: string; error?: string } {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return { ok: true, value: undefined };
  if (trimmed.length > 200000) {
    return { ok: false, error: 'Equipment image exceeds 200KB limit.' };
  }
  if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(trimmed)) {
    return { ok: true, value: trimmed };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return { ok: true, value: parsed.toString() };
    }
  } catch {
    return { ok: false, error: 'Image URL must use https://, http://, or an uploaded PNG/JPG/WebP image.' };
  }
  return { ok: false, error: 'Image URL must use https://, http://, or an uploaded PNG/JPG/WebP image.' };
}

function isMysqlConfigured(): boolean {
  return Boolean(process.env.MYSQL_USER?.trim() && process.env.MYSQL_DATABASE?.trim());
}

function createMysqlPool(): Pool | null {
  if (!isMysqlConfigured()) return null;
  return mysql.createPool({
    host: process.env.MYSQL_HOST || '127.0.0.1',
    port: Number(process.env.MYSQL_PORT || '3306'),
    user: process.env.MYSQL_USER,
    password: process.env.MYSQL_PASSWORD ?? '',
    database: process.env.MYSQL_DATABASE,
    waitForConnections: true,
    connectionLimit: 10,
  });
}

function readLocalStore(): LocalStore {
  if (!fs.existsSync(STORE_DIR)) {
    fs.mkdirSync(STORE_DIR, { recursive: true });
  }
  if (!fs.existsSync(STORE_PATH)) {
    const initial: LocalStore = {
      admins: [],
      students: [],
      equipment: createSampleEquipment(new Date()),
      requests: [],
      waitlist: [],
      logs: [],
      seeded: true,
    };
    fs.writeFileSync(STORE_PATH, JSON.stringify(initial, null, 2), 'utf8');
    return initial;
  }
  const raw = fs.readFileSync(STORE_PATH, 'utf8');
  const parsed = JSON.parse(raw) as Partial<LocalStore>;
  return {
    admins: Array.isArray(parsed.admins) ? parsed.admins : [],
    students: Array.isArray(parsed.students) ? parsed.students : [],
    equipment: Array.isArray(parsed.equipment) ? parsed.equipment : [],
    requests: Array.isArray(parsed.requests) ? parsed.requests : [],
    waitlist: Array.isArray(parsed.waitlist) ? parsed.waitlist : [],
    logs: Array.isArray(parsed.logs) ? parsed.logs : [],
    seeded: Boolean(parsed.seeded),
  };
}

function writeLocalStore(store: LocalStore): void {
  if (!fs.existsSync(STORE_DIR)) {
    fs.mkdirSync(STORE_DIR, { recursive: true });
  }
  const tmpPath = `${STORE_PATH}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(store, null, 2), 'utf8');
  fs.renameSync(tmpPath, STORE_PATH);
}

let storeQueue = Promise.resolve();

function withLocalStore<T>(fn: (store: LocalStore) => T | Promise<T>): Promise<T> {
  const run = storeQueue.then(async () => {
    const store = readLocalStore();
    const result = await fn(store);
    writeLocalStore(store);
    return result;
  });
  storeQueue = run.then(
    () => undefined,
    () => undefined
  );
  return run;
}

function applyOverdueStatus(reqRow: BorrowRequest, today: string): BorrowRequest {
  if (reqRow.status === 'Borrowed' && reqRow.returnDate < today) {
    return { ...reqRow, status: 'Overdue' };
  }
  return reqRow;
}

function sanitizeAdmin(admin: StoredAdmin): AdminAccount {
  return {
    id: admin.id,
    uid: admin.uid,
    email: admin.email,
    username: admin.username,
    fullName: admin.fullName,
    title: admin.title,
  };
}

function sanitizeStudent(student: StoredStudent): StudentAccount {
  return {
    id: student.id,
    ownerUid: student.ownerUid,
    studentId: student.studentId,
    fullName: student.fullName,
    courseYear: student.courseYear,
    email: student.email,
    isBlocked: Boolean(student.isBlocked),
    blockedReason: student.blockedReason,
    registeredAt: student.registeredAt,
  };
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const claims = verifyToken(header.slice(7));
  if (!claims) {
    res.status(401).json({ error: 'Invalid or expired session. Please sign in again.' });
    return;
  }
  req.session = claims;
  next();
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction) {
  if (!req.session || req.session.role !== 'admin') {
    res.status(403).json({ error: 'Lab Custodian privileges required.' });
    return;
  }
  next();
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  const pool = createMysqlPool();
  if (pool) {
    await ensureDynamicCategoryColumns(pool);
  }
  const envAdminPasscode = (process.env.ADMIN_PASSCODE ?? '').trim();

  app.get('/api/auth/status', async (_req: Request, res: Response) => {
    try {
      let adminInitialized = false;
      if (pool) {
        const [rows] = await pool.execute<RowDataPacket[]>('SELECT COUNT(*) AS cnt FROM admins');
        adminInitialized = Number(rows[0]?.cnt ?? 0) > 0;
      } else {
        adminInitialized = readLocalStore().admins.length > 0;
      }
      res.json({
        adminInitialized,
        envPasscodeActive: envAdminPasscode.length > 0,
        databaseMode: pool ? 'mariadb' : 'local',
      });
    } catch {
      res.status(500).json({ error: 'Failed to check authentication status.' });
    }
  });

  app.post('/api/auth/setup-admin', async (req: Request, res: Response) => {
    if (envAdminPasscode.length > 0) {
      res.status(403).json({
        error: 'Admin sign-in is configured via ADMIN_PASSCODE environment variable.',
      });
      return;
    }

    const { username, fullName, title, password } = req.body as Record<string, string>;
    const cleanUsername = clampStr(username ?? '', 60).toLowerCase();
    const cleanName = clampStr((fullName ?? '').replace(/\s+/g, ' '), 120);
    const cleanTitle = clampStr((title ?? '').replace(/\s+/g, ' '), 120);

    const uCheck = validateUsername(cleanUsername);
    if (!uCheck.valid) {
      res.status(400).json({ error: uCheck.message || 'Invalid admin username.' });
      return;
    }
    const nameCheck = validateFullName(cleanName, 'Custodian Full Name');
    if (!nameCheck.valid) {
      res.status(400).json({ error: nameCheck.message || 'Invalid custodian full name.' });
      return;
    }
    const titleCheck = validateRoleTitle(cleanTitle);
    if (!titleCheck.valid) {
      res.status(400).json({ error: titleCheck.message || 'Invalid custodian title.' });
      return;
    }
    const pwCheck = validatePassword(password ?? '');
    if (!pwCheck.valid) {
      res.status(400).json({ error: pwCheck.message || 'Invalid password.' });
      return;
    }

    const adminId = makeId('adm');
    const pwHash = hashPassword(password);

    if (pool) {
      const conn = await pool.getConnection();
      try {
        await conn.beginTransaction();
        const [rows] = await conn.execute<RowDataPacket[]>(
          'SELECT COUNT(*) AS cnt FROM admins FOR UPDATE'
        );
        if (Number(rows[0]?.cnt ?? 0) > 0) {
          await conn.rollback();
          res.status(409).json({ error: 'An administrator account has already been initialized.' });
          return;
        }
        await conn.execute<ResultSetHeader>(
          'INSERT INTO admins (id, username, full_name, title, email, password_hash) VALUES (?, ?, ?, ?, ?, ?)',
          [adminId, cleanUsername, cleanName, cleanTitle, null, pwHash]
        );
        await conn.commit();
        const admin: AdminAccount = {
          id: adminId,
          uid: adminId,
          email: '',
          username: cleanUsername,
          fullName: cleanName,
          title: cleanTitle,
        };
        res.status(201).json({
          token: signToken({ role: 'admin', sub: adminId }),
          admin,
        });
      } catch {
        await conn.rollback();
        res.status(500).json({ error: 'Failed to initialize admin account.' });
      } finally {
        conn.release();
      }
      return;
    }

    try {
      const outcome = await withLocalStore((store) => {
        if (store.admins.length > 0) {
          return { conflict: true as const };
        }
        const stored: StoredAdmin = {
          id: adminId,
          uid: adminId,
          email: '',
          username: cleanUsername,
          fullName: cleanName,
          title: cleanTitle,
          passwordHash: pwHash,
        };
        store.admins.push(stored);
        store.logs.unshift({
          id: makeId('LOG'),
          ownerUid: adminId,
          timestamp: nowLabel(),
          actor: cleanName,
          action: 'CUSTODIAN_UPDATED',
          summary: `Initialized primary Lab Custodian account (@${cleanUsername})`,
        });
        return { conflict: false as const, admin: sanitizeAdmin(stored) };
      });
      if (outcome.conflict) {
        res.status(409).json({ error: 'An administrator account has already been initialized.' });
        return;
      }
      res.status(201).json({
        token: signToken({ role: 'admin', sub: adminId }),
        admin: outcome.admin,
      });
    } catch {
      res.status(500).json({ error: 'Failed to initialize admin account.' });
    }
  });

  app.post('/api/auth/admin/login', async (req: Request, res: Response) => {
    const { username, password } = req.body as Record<string, string>;
    const cleanUser = clampStr(username ?? '', 60).toLowerCase();
    if (!cleanUser || /\s/.test(cleanUser) || !password || password.trim().length === 0 || /\s/.test(password)) {
      res.status(400).json({ error: 'Valid username and non-whitespace password are required.' });
      return;
    }

    if (pool) {
      try {
        const [rows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, username, full_name, title, email, password_hash FROM admins WHERE username = ? LIMIT 1',
          [cleanUser]
        );
        let adminRow = rows[0];

        if (!adminRow && envAdminPasscode.length > 0) {
          const [countRows] = await pool.execute<RowDataPacket[]>('SELECT COUNT(*) AS cnt FROM admins');
          if (Number(countRows[0]?.cnt ?? 0) === 0 && constantTimeStringEqual(password, envAdminPasscode)) {
            const adminId = makeId('adm');
            await pool.execute<ResultSetHeader>(
              'INSERT INTO admins (id, username, full_name, title, email, password_hash) VALUES (?, ?, ?, ?, ?, ?)',
              [adminId, cleanUser, 'Lab Custodian', 'Lead Lab Custodian', null, hashPassword(password)]
            );
            const [createdRows] = await pool.execute<RowDataPacket[]>(
              'SELECT id, username, full_name, title, email, password_hash FROM admins WHERE id = ? LIMIT 1',
              [adminId]
            );
            adminRow = createdRows[0];
          }
        }

        if (!adminRow || !verifyPassword(password, String(adminRow.password_hash))) {
          res.status(401).json({ error: 'Invalid admin username or password.' });
          return;
        }
        const admin: AdminAccount = {
          id: String(adminRow.id),
          uid: String(adminRow.id),
          email: String(adminRow.email ?? ''),
          username: String(adminRow.username),
          fullName: String(adminRow.full_name),
          title: String(adminRow.title),
        };
        res.json({
          token: signToken({ role: 'admin', sub: admin.id }),
          admin,
        });
      } catch {
        res.status(500).json({ error: 'Admin authentication query failed.' });
      }
      return;
    }

    try {
      const outcome = await withLocalStore((store) => {
        let admin = store.admins.find((a) => a.username === cleanUser);
        if (!admin && store.admins.length === 0 && envAdminPasscode.length > 0) {
          if (constantTimeStringEqual(password, envAdminPasscode)) {
            const adminId = makeId('adm');
            admin = {
              id: adminId,
              uid: adminId,
              email: '',
              username: cleanUser,
              fullName: 'Lab Custodian',
              title: 'Lead Lab Custodian',
              passwordHash: hashPassword(password),
            };
            store.admins.push(admin);
          }
        }
        if (!admin || !verifyPassword(password, admin.passwordHash)) {
          return null;
        }
        return sanitizeAdmin(admin);
      });

      if (!outcome) {
        res.status(401).json({ error: 'Invalid admin username or password.' });
        return;
      }
      res.json({
        token: signToken({ role: 'admin', sub: outcome.id }),
        admin: outcome,
      });
    } catch {
      res.status(500).json({ error: 'Failed to authenticate admin account.' });
    }
  });

  app.post('/api/auth/student/register', async (req: Request, res: Response) => {
    const { studentId, fullName, courseYear, password } = req.body as Record<string, string>;
    const cleanId = clampStr(studentId ?? '', 40);
    const cleanName = clampStr((fullName ?? '').replace(/\s+/g, ' '), 120);
    const cleanCourse = clampStr((courseYear ?? '').replace(/\s+/g, ' '), 80);

    const idCheck = validateStudentId(cleanId);
    if (!idCheck.valid) {
      res.status(400).json({ error: idCheck.message || 'Invalid Student ID.' });
      return;
    }
    const nameCheck = validateFullName(cleanName);
    if (!nameCheck.valid) {
      res.status(400).json({ error: nameCheck.message || 'Invalid Full Name.' });
      return;
    }
    const courseCheck = validateCourseYear(cleanCourse);
    if (!courseCheck.valid) {
      res.status(400).json({ error: courseCheck.message || 'Invalid Course & Year.' });
      return;
    }
    const pwCheck = validatePassword(password ?? '');
    if (!pwCheck.valid) {
      res.status(400).json({ error: pwCheck.message || 'Invalid password.' });
      return;
    }

    const stuId = makeId('stu');
    const pwHash = hashPassword(password);
    const regDate = todayISO();

    if (pool) {
      try {
        await pool.execute<ResultSetHeader>(
          'INSERT INTO students (id, student_id, full_name, course_year, password_hash, is_blocked, registered_at) VALUES (?, ?, ?, ?, ?, 0, ?)',
          [stuId, cleanId, cleanName, cleanCourse, pwHash, regDate]
        );
        const student: StudentAccount = {
          id: stuId,
          ownerUid: cleanId,
          studentId: cleanId,
          fullName: cleanName,
          courseYear: cleanCourse,
          isBlocked: false,
          registeredAt: regDate,
        };
        res.status(201).json({
          token: signToken({ role: 'student', sub: cleanId }),
          student,
        });
      } catch {
        res.status(409).json({ error: 'Student ID is already registered or unavailable.' });
      }
      return;
    }

    try {
      const outcome = await withLocalStore((store) => {
        if (store.students.some((s) => s.studentId === cleanId)) {
          return { duplicate: true as const };
        }
        const created: StoredStudent = {
          id: stuId,
          ownerUid: cleanId,
          studentId: cleanId,
          fullName: cleanName,
          courseYear: cleanCourse,
          passwordHash: pwHash,
          isBlocked: false,
          registeredAt: regDate,
        };
        store.students.push(created);
        return { duplicate: false as const, student: sanitizeStudent(created) };
      });
      if (outcome.duplicate) {
        res.status(409).json({ error: 'This Student ID is already registered. Please sign in instead.' });
        return;
      }
      res.status(201).json({
        token: signToken({ role: 'student', sub: cleanId }),
        student: outcome.student,
      });
    } catch {
      res.status(500).json({ error: 'Failed to register student account.' });
    }
  });

  app.post('/api/auth/student/login', async (req: Request, res: Response) => {
    const { studentId, password } = req.body as Record<string, string>;
    const cleanId = clampStr(studentId ?? '', 40);
    if (!cleanId || /\s/.test(cleanId) || !password || password.trim().length === 0 || /\s/.test(password)) {
      res.status(400).json({ error: 'Valid Student ID and non-whitespace password are required.' });
      return;
    }

    if (pool) {
      try {
        const [rows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, student_id, full_name, course_year, email, password_hash, is_blocked, blocked_reason, DATE_FORMAT(registered_at, "%Y-%m-%d") AS registeredAt FROM students WHERE student_id = ? LIMIT 1',
          [cleanId]
        );
        const row = rows[0];
        if (!row) {
          res.status(401).json({ error: 'Invalid Student ID or password.' });
          return;
        }
        if (!row.password_hash) {
          res.status(401).json({
            error: 'This imported student record has no password set yet. Please register a new student account.',
          });
          return;
        }
        if (!verifyPassword(password, String(row.password_hash))) {
          res.status(401).json({ error: 'Invalid Student ID or password.' });
          return;
        }
        const student: StudentAccount = {
          id: String(row.id),
          ownerUid: String(row.student_id),
          studentId: String(row.student_id),
          fullName: String(row.full_name),
          courseYear: String(row.course_year),
          email: row.email ? String(row.email) : undefined,
          isBlocked: Boolean(row.is_blocked),
          blockedReason: row.blocked_reason ? String(row.blocked_reason) : undefined,
          registeredAt: String(row.registeredAt || todayISO()),
        };
        res.json({
          token: signToken({ role: 'student', sub: student.studentId }),
          student,
        });
      } catch {
        res.status(500).json({ error: 'Student authentication query failed.' });
      }
      return;
    }

    const store = readLocalStore();
    const match = store.students.find((s) => s.studentId === cleanId);
    if (!match || !verifyPassword(password, match.passwordHash)) {
      res.status(401).json({ error: 'Invalid Student ID or password.' });
      return;
    }
    res.json({
      token: signToken({ role: 'student', sub: match.studentId }),
      student: sanitizeStudent(match),
    });
  });

  app.get('/api/state', requireAuth, async (req: AuthedRequest, res: Response) => {
    if (!req.session) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    const today = todayISO();

    if (pool) {
      try {
        const [eqRows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, asset_code AS assetCode, name, category, specs, total_quantity AS totalQuantity, available_quantity AS availableQuantity, condition_status AS `condition`, location, image_url AS imageUrl, DATE_FORMAT(updated_at, "%Y-%m-%d") AS updatedAt FROM equipment ORDER BY created_at DESC'
        );
        const equipment = eqRows.map((r) => ({
          id: String(r.id),
          assetCode: String(r.assetCode),
          name: String(r.name),
          category: r.category as EquipmentCategory,
          specs: String(r.specs),
          totalQuantity: Number(r.totalQuantity),
          availableQuantity: Number(r.availableQuantity),
          condition: r.condition as EquipmentCondition,
          location: String(r.location),
          imageUrl: r.imageUrl ? String(r.imageUrl) : undefined,
          updatedAt: String(r.updatedAt || today),
        }));

        if (req.session.role === 'student') {
          const [stuRows] = await pool.execute<RowDataPacket[]>(
            'SELECT id, student_id AS studentId, full_name AS fullName, course_year AS courseYear, email, is_blocked AS isBlocked, blocked_reason AS blockedReason, DATE_FORMAT(registered_at, "%Y-%m-%d") AS registeredAt FROM students WHERE student_id = ? LIMIT 1',
            [req.session.sub]
          );
          const stu = stuRows[0];
          if (!stu) {
            res.status(401).json({ error: 'Student profile no longer exists.' });
            return;
          }
          const [reqRows] = await pool.execute<RowDataPacket[]>(
            'SELECT id, student_id AS studentId, student_name AS studentName, equipment_id AS equipmentId, equipment_name AS equipmentName, equipment_category AS equipmentCategory, quantity, DATE_FORMAT(borrow_date, "%Y-%m-%d") AS borrowDate, DATE_FORMAT(return_date, "%Y-%m-%d") AS returnDate, purpose, status, DATE_FORMAT(created_at, "%Y-%m-%d") AS createdAt, DATE_FORMAT(approved_at, "%Y-%m-%d") AS approvedAt, DATE_FORMAT(borrowed_at, "%Y-%m-%d") AS borrowedAt, DATE_FORMAT(returned_at, "%Y-%m-%d") AS returnedAt, return_condition AS returnCondition, admin_note AS adminNote FROM borrow_requests WHERE student_id = ? ORDER BY created_at DESC',
            [req.session.sub]
          );
          const [wlRows] = await pool.execute<RowDataPacket[]>(
            'SELECT id, equipment_id AS equipmentId, equipment_name AS equipmentName, student_id AS studentId, student_name AS studentName, requested_qty AS requestedQty, DATE_FORMAT(preferred_borrow_date, "%Y-%m-%d") AS preferredBorrowDate, DATE_FORMAT(preferred_return_date, "%Y-%m-%d") AS preferredReturnDate, purpose, DATE_FORMAT(joined_at, "%Y-%m-%d") AS joinedAt, status FROM waitlist_entries WHERE student_id = ?',
            [req.session.sub]
          );
          res.json({
            role: 'student',
            todayStr: today,
            currentStudent: {
              id: String(stu.id),
              ownerUid: String(stu.studentId),
              studentId: String(stu.studentId),
              fullName: String(stu.fullName),
              courseYear: String(stu.courseYear),
              email: stu.email ? String(stu.email) : undefined,
              isBlocked: Boolean(stu.isBlocked),
              blockedReason: stu.blockedReason ? String(stu.blockedReason) : undefined,
              registeredAt: String(stu.registeredAt || today),
            },
            equipment,
            requests: reqRows.map((r) =>
              applyOverdueStatus(
                {
                  id: String(r.id),
                  ownerUid: String(r.studentId),
                  studentId: String(r.studentId),
                  studentName: String(r.studentName),
                  equipmentId: String(r.equipmentId),
                  equipmentName: String(r.equipmentName),
                  equipmentCategory: r.equipmentCategory as EquipmentCategory,
                  quantity: Number(r.quantity),
                  borrowDate: String(r.borrowDate),
                  returnDate: String(r.returnDate),
                  purpose: String(r.purpose),
                  status: r.status as BorrowRequest['status'],
                  createdAt: String(r.createdAt),
                  approvedAt: r.approvedAt ? String(r.approvedAt) : undefined,
                  borrowedAt: r.borrowedAt ? String(r.borrowedAt) : undefined,
                  returnedAt: r.returnedAt ? String(r.returnedAt) : undefined,
                  returnCondition: r.returnCondition as EquipmentCondition | undefined,
                  adminNote: r.adminNote ? String(r.adminNote) : undefined,
                },
                today
              )
            ),
            waitlist: wlRows.map((w) => ({
              id: String(w.id),
              ownerUid: String(w.studentId),
              equipmentId: String(w.equipmentId),
              equipmentName: String(w.equipmentName),
              studentId: String(w.studentId),
              studentName: String(w.studentName),
              requestedQty: Number(w.requestedQty),
              preferredBorrowDate: String(w.preferredBorrowDate),
              preferredReturnDate: String(w.preferredReturnDate),
              purpose: String(w.purpose),
              joinedAt: String(w.joinedAt),
              status: w.status as 'Waiting' | 'Notified',
            })),
          });
          return;
        }

        const [admRows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, username, full_name AS fullName, title, email FROM admins WHERE id = ? LIMIT 1',
          [req.session.sub]
        );
        const adm = admRows[0];
        if (!adm) {
          res.status(401).json({ error: 'Admin profile no longer exists.' });
          return;
        }
        const [stuRows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, student_id AS studentId, full_name AS fullName, course_year AS courseYear, email, is_blocked AS isBlocked, blocked_reason AS blockedReason, DATE_FORMAT(registered_at, "%Y-%m-%d") AS registeredAt FROM students ORDER BY created_at DESC'
        );
        const [reqRows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, student_id AS studentId, student_name AS studentName, equipment_id AS equipmentId, equipment_name AS equipmentName, equipment_category AS equipmentCategory, quantity, DATE_FORMAT(borrow_date, "%Y-%m-%d") AS borrowDate, DATE_FORMAT(return_date, "%Y-%m-%d") AS returnDate, purpose, status, DATE_FORMAT(created_at, "%Y-%m-%d") AS createdAt, DATE_FORMAT(approved_at, "%Y-%m-%d") AS approvedAt, DATE_FORMAT(borrowed_at, "%Y-%m-%d") AS borrowedAt, DATE_FORMAT(returned_at, "%Y-%m-%d") AS returnedAt, return_condition AS returnCondition, admin_note AS adminNote FROM borrow_requests ORDER BY created_at DESC'
        );
        const [wlRows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, equipment_id AS equipmentId, equipment_name AS equipmentName, student_id AS studentId, student_name AS studentName, requested_qty AS requestedQty, DATE_FORMAT(preferred_borrow_date, "%Y-%m-%d") AS preferredBorrowDate, DATE_FORMAT(preferred_return_date, "%Y-%m-%d") AS preferredReturnDate, purpose, DATE_FORMAT(joined_at, "%Y-%m-%d") AS joinedAt, status FROM waitlist_entries'
        );
        const [logRows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, timestamp_label AS timestamp, actor, action, summary, equipment_name AS equipmentName, student_id AS studentId, status_after AS statusAfter FROM transaction_logs ORDER BY created_at DESC LIMIT 120'
        );

        res.json({
          role: 'admin',
          todayStr: today,
          currentAdmin: {
            id: String(adm.id),
            uid: String(adm.id),
            email: String(adm.email ?? ''),
            username: String(adm.username),
            fullName: String(adm.fullName),
            title: String(adm.title),
          },
          equipment,
          students: stuRows.map((s) => ({
            id: String(s.id),
            ownerUid: String(s.studentId),
            studentId: String(s.studentId),
            fullName: String(s.fullName),
            courseYear: String(s.courseYear),
            email: s.email ? String(s.email) : undefined,
            isBlocked: Boolean(s.isBlocked),
            blockedReason: s.blockedReason ? String(s.blockedReason) : undefined,
            registeredAt: String(s.registeredAt || today),
          })),
          requests: reqRows.map((r) =>
            applyOverdueStatus(
              {
                id: String(r.id),
                ownerUid: String(r.studentId),
                studentId: String(r.studentId),
                studentName: String(r.studentName),
                equipmentId: String(r.equipmentId),
                equipmentName: String(r.equipmentName),
                equipmentCategory: r.equipmentCategory as EquipmentCategory,
                quantity: Number(r.quantity),
                borrowDate: String(r.borrowDate),
                returnDate: String(r.returnDate),
                purpose: String(r.purpose),
                status: r.status as BorrowRequest['status'],
                createdAt: String(r.createdAt),
                approvedAt: r.approvedAt ? String(r.approvedAt) : undefined,
                borrowedAt: r.borrowedAt ? String(r.borrowedAt) : undefined,
                returnedAt: r.returnedAt ? String(r.returnedAt) : undefined,
                returnCondition: r.returnCondition as EquipmentCondition | undefined,
                adminNote: r.adminNote ? String(r.adminNote) : undefined,
              },
              today
            )
          ),
          waitlist: wlRows.map((w) => ({
            id: String(w.id),
            ownerUid: String(w.studentId),
            equipmentId: String(w.equipmentId),
            equipmentName: String(w.equipmentName),
            studentId: String(w.studentId),
            studentName: String(w.studentName),
            requestedQty: Number(w.requestedQty),
            preferredBorrowDate: String(w.preferredBorrowDate),
            preferredReturnDate: String(w.preferredReturnDate),
            purpose: String(w.purpose),
            joinedAt: String(w.joinedAt),
            status: w.status as 'Waiting' | 'Notified',
          })),
          logs: logRows.map((l) => ({
            id: String(l.id),
            ownerUid: String(adm.id),
            timestamp: String(l.timestamp),
            actor: String(l.actor),
            action: l.action as TransactionLog['action'],
            summary: String(l.summary),
            equipmentName: l.equipmentName ? String(l.equipmentName) : undefined,
            studentId: l.studentId ? String(l.studentId) : undefined,
            statusAfter: l.statusAfter as BorrowRequest['status'] | undefined,
          })),
        });
      } catch {
        res.status(500).json({ error: 'Failed to load database state.' });
      }
      return;
    }

    const store = readLocalStore();
    if (req.session.role === 'student') {
      const stu = store.students.find((s) => s.studentId === req.session?.sub);
      if (!stu) {
        res.status(401).json({ error: 'Student profile no longer exists.' });
        return;
      }
      res.json({
        role: 'student',
        todayStr: today,
        currentStudent: sanitizeStudent(stu),
        equipment: store.equipment,
        requests: store.requests
          .filter((r) => r.studentId === stu.studentId)
          .map((r) => applyOverdueStatus(r, today)),
        waitlist: store.waitlist.filter((w) => w.studentId === stu.studentId),
      });
      return;
    }

    const adm = store.admins.find((a) => a.id === req.session?.sub);
    if (!adm) {
      res.status(401).json({ error: 'Admin profile no longer exists.' });
      return;
    }
    res.json({
      role: 'admin',
      todayStr: today,
      currentAdmin: sanitizeAdmin(adm),
      equipment: store.equipment,
      students: store.students.map(sanitizeStudent),
      requests: store.requests.map((r) => applyOverdueStatus(r, today)),
      waitlist: store.waitlist,
      logs: store.logs,
    });
  });

  app.post('/api/requests', requireAuth, async (req: AuthedRequest, res: Response) => {
    if (!req.session || req.session.role !== 'student') {
      res.status(403).json({ error: 'Student sign-in required.' });
      return;
    }
    const { equipmentId, quantity, borrowDate, returnDate, purpose } = req.body as {
      equipmentId?: string;
      quantity?: number;
      borrowDate?: string;
      returnDate?: string;
      purpose?: string;
    };

    const today = todayISO();
    const qty = Math.floor(Number(quantity));
    const cleanPurpose = clampStr((purpose ?? '').replace(/\s+/g, ' '), 500);
    const purposeCheck = validateMeaningfulText(cleanPurpose, 'Borrow Purpose', 5, 500);

    if (!equipmentId?.trim() || !Number.isFinite(qty) || qty < 1) {
      res.status(400).json({ error: 'Select valid equipment and quantity.' });
      return;
    }
    if (!borrowDate || borrowDate < today) {
      res.status(400).json({ error: 'Borrow date cannot be in the past.' });
      return;
    }
    if (!returnDate || returnDate < borrowDate) {
      res.status(400).json({ error: 'Return date must be on or after the borrow date.' });
      return;
    }
    if (!purposeCheck.valid) {
      res.status(400).json({ error: purposeCheck.message || 'Invalid borrow purpose.' });
      return;
    }

    const reqId = makeId('REQ');
    const logId = makeId('LOG');

    if (pool) {
      try {
        const [stuRows] = await pool.execute<RowDataPacket[]>(
          'SELECT student_id, full_name, is_blocked, blocked_reason FROM students WHERE student_id = ? LIMIT 1',
          [req.session.sub]
        );
        const student = stuRows[0];
        if (!student) {
          res.status(404).json({ error: 'Student account not found.' });
          return;
        }
        if (student.is_blocked) {
          res.status(403).json({
            error: String(student.blocked_reason || 'Your borrowing privileges are currently blocked.'),
          });
          return;
        }
        const [eqRows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, name, category, available_quantity, condition_status FROM equipment WHERE id = ? LIMIT 1',
          [equipmentId.trim()]
        );
        const item = eqRows[0];
        if (!item) {
          res.status(404).json({ error: 'Selected equipment could not be found.' });
          return;
        }
        if (item.condition_status !== 'Good') {
          res.status(400).json({ error: `${item.name} is currently ${item.condition_status}.` });
          return;
        }
        if (Number(item.available_quantity) < qty) {
          res.status(400).json({
            error: `Requested quantity (${qty}) exceeds available units (${item.available_quantity}).`,
          });
          return;
        }

        await pool.execute(
          'INSERT INTO borrow_requests (id, student_id, student_name, equipment_id, equipment_name, equipment_category, quantity, borrow_date, return_date, purpose, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
          [
            reqId,
            student.student_id,
            student.full_name,
            item.id,
            item.name,
            item.category,
            qty,
            borrowDate,
            returnDate,
            cleanPurpose,
            'Pending',
            today,
          ]
        );
        await pool.execute(
          'DELETE FROM waitlist_entries WHERE equipment_id = ? AND student_id = ?',
          [item.id, student.student_id]
        );
        await pool.execute(
          'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary, equipment_name, student_id, status_after) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
          [
            logId,
            nowLabel(),
            student.full_name,
            'REQUEST_SUBMITTED',
            clampStr(`Submitted borrow request ${reqId} for ${qty}x ${item.name}`, 500),
            item.name,
            student.student_id,
            'Pending',
          ]
        );
        res.status(201).json({ id: reqId, message: `Borrow request ${reqId} submitted for admin review.` });
      } catch {
        res.status(500).json({ error: 'Failed to submit borrow request.' });
      }
      return;
    }

    const result = await withLocalStore((store) => {
      const student = store.students.find((s) => s.studentId === req.session?.sub);
      if (!student) return { status: 404, error: 'Student account not found.' };
      if (student.isBlocked) {
        return {
          status: 403,
          error: student.blockedReason || 'Your borrowing privileges are currently blocked.',
        };
      }
      const item = store.equipment.find((e) => e.id === equipmentId.trim());
      if (!item) return { status: 404, error: 'Selected equipment could not be found.' };
      if (item.condition !== 'Good') {
        return { status: 400, error: `${item.name} is currently ${item.condition}.` };
      }
      if (qty > item.availableQuantity) {
        return {
          status: 400,
          error: `Requested quantity (${qty}) exceeds available units (${item.availableQuantity}).`,
        };
      }
      store.requests.unshift({
        id: reqId,
        ownerUid: student.studentId,
        studentId: student.studentId,
        studentName: student.fullName,
        equipmentId: item.id,
        equipmentName: item.name,
        equipmentCategory: item.category,
        quantity: qty,
        borrowDate,
        returnDate,
        purpose: cleanPurpose,
        status: 'Pending',
        createdAt: today,
      });
      store.waitlist = store.waitlist.filter(
        (w) => !(w.equipmentId === item.id && w.studentId === student.studentId)
      );
      store.logs.unshift({
        id: logId,
        ownerUid: student.studentId,
        timestamp: nowLabel(),
        actor: student.fullName,
        action: 'REQUEST_SUBMITTED',
        summary: clampStr(`Submitted borrow request ${reqId} for ${qty}x ${item.name}`, 500),
        equipmentName: item.name,
        studentId: student.studentId,
        statusAfter: 'Pending',
      });
      return { status: 201, id: reqId, message: `Borrow request ${reqId} submitted for admin review.` };
    });

    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.status(201).json({ id: result.id, message: result.message });
  });

  app.delete('/api/requests/:id', requireAuth, async (req: AuthedRequest, res: Response) => {
    if (!req.session || req.session.role !== 'student') {
      res.status(403).json({ error: 'Student session required.' });
      return;
    }
    const requestId = req.params.id;
    if (pool) {
      try {
        const [rows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, student_id, status FROM borrow_requests WHERE id = ? LIMIT 1',
          [requestId]
        );
        const row = rows[0];
        if (!row || row.student_id !== req.session.sub) {
          res.status(404).json({ error: 'Request not found.' });
          return;
        }
        if (row.status !== 'Pending') {
          res.status(400).json({ error: 'Only Pending requests can be cancelled.' });
          return;
        }
        await pool.execute('DELETE FROM borrow_requests WHERE id = ? AND student_id = ?', [
          requestId,
          req.session.sub,
        ]);
        res.json({ message: `Request ${requestId} cancelled.` });
      } catch {
        res.status(500).json({ error: 'Failed to cancel borrow request.' });
      }
      return;
    }

    const result = await withLocalStore((store) => {
      const target = store.requests.find(
        (r) => r.id === requestId && r.studentId === req.session?.sub
      );
      if (!target) return { status: 404, error: 'Request not found.' };
      if (target.status !== 'Pending') {
        return { status: 400, error: 'Only Pending requests can be cancelled.' };
      }
      store.requests = store.requests.filter((r) => r.id !== requestId);
      return { status: 200, message: `Request ${requestId} cancelled.` };
    });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.json({ message: result.message });
  });

  app.post('/api/waitlist', requireAuth, async (req: AuthedRequest, res: Response) => {
    if (!req.session || req.session.role !== 'student') {
      res.status(403).json({ error: 'Student session required.' });
      return;
    }
    const { equipmentId, requestedQty, preferredBorrowDate, preferredReturnDate, purpose } =
      req.body as {
        equipmentId?: string;
        requestedQty?: number;
        preferredBorrowDate?: string;
        preferredReturnDate?: string;
        purpose?: string;
      };
    const today = todayISO();
    const qty = Math.max(1, Math.min(100, Math.floor(Number(requestedQty) || 1)));
    const cleanPurpose = clampStr((purpose ?? '').replace(/\s+/g, ' '), 500);
    const purposeCheck = validateMeaningfulText(cleanPurpose, 'Waitlist Purpose', 5, 500);

    if (!equipmentId?.trim()) {
      res.status(400).json({ error: 'Equipment is required.' });
      return;
    }
    if (!preferredBorrowDate || preferredBorrowDate < today) {
      res.status(400).json({ error: 'Preferred borrow date cannot be in the past.' });
      return;
    }
    if (!preferredReturnDate || preferredReturnDate < preferredBorrowDate) {
      res.status(400).json({ error: 'Preferred return date must be on or after the borrow date.' });
      return;
    }
    if (!purposeCheck.valid) {
      res.status(400).json({ error: purposeCheck.message || 'Invalid waitlist purpose.' });
      return;
    }

    const wlId = makeId('WL');
    const logId = makeId('LOG');

    if (pool) {
      try {
        const [stuRows] = await pool.execute<RowDataPacket[]>(
          'SELECT student_id, full_name, is_blocked FROM students WHERE student_id = ? LIMIT 1',
          [req.session.sub]
        );
        const student = stuRows[0];
        if (!student) {
          res.status(404).json({ error: 'Student account not found.' });
          return;
        }
        if (student.is_blocked) {
          res.status(403).json({ error: 'Blocked accounts cannot join the equipment waitlist.' });
          return;
        }
        const [eqRows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, name, condition_status FROM equipment WHERE id = ? LIMIT 1',
          [equipmentId.trim()]
        );
        const item = eqRows[0];
        if (!item) {
          res.status(404).json({ error: 'Equipment not found.' });
          return;
        }
        if (item.condition_status !== 'Good') {
          res.status(400).json({ error: 'Cannot join waitlist for Damaged or Under Repair equipment.' });
          return;
        }
        const [existingWl] = await pool.execute<RowDataPacket[]>(
          'SELECT id FROM waitlist_entries WHERE equipment_id = ? AND student_id = ? LIMIT 1',
          [item.id, student.student_id]
        );
        if (existingWl.length > 0) {
          res.status(409).json({ error: 'You are already on the waitlist for this equipment.' });
          return;
        }
        await pool.execute(
          'INSERT INTO waitlist_entries (id, equipment_id, equipment_name, student_id, student_name, requested_qty, preferred_borrow_date, preferred_return_date, purpose, joined_at, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
          [
            wlId,
            item.id,
            item.name,
            student.student_id,
            student.full_name,
            qty,
            preferredBorrowDate,
            preferredReturnDate,
            cleanPurpose,
            today,
            'Waiting',
          ]
        );
        await pool.execute(
          'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary, equipment_name, student_id) VALUES (?, ?, ?, ?, ?, ?, ?)',
          [
            logId,
            nowLabel(),
            student.full_name,
            'WAITLIST_JOINED',
            clampStr(`Joined waitlist for ${item.name} (${qty} unit)`, 500),
            item.name,
            student.student_id,
          ]
        );
        res.status(201).json({ id: wlId, message: `Added to waitlist for ${item.name}.` });
      } catch {
        res.status(500).json({ error: 'Failed to join waitlist.' });
      }
      return;
    }

    const result = await withLocalStore((store) => {
      const student = store.students.find((s) => s.studentId === req.session?.sub);
      if (!student) return { status: 404, error: 'Student account not found.' };
      if (student.isBlocked) {
        return { status: 403, error: 'Blocked accounts cannot join the equipment waitlist.' };
      }
      const item = store.equipment.find((e) => e.id === equipmentId.trim());
      if (!item) return { status: 404, error: 'Equipment not found.' };
      if (item.condition !== 'Good') {
        return { status: 400, error: 'Cannot join waitlist for Damaged or Under Repair equipment.' };
      }
      if (store.waitlist.some((w) => w.equipmentId === item.id && w.studentId === student.studentId)) {
        return { status: 409, error: 'You are already on the waitlist for this equipment.' };
      }
      store.waitlist.push({
        id: wlId,
        ownerUid: student.studentId,
        equipmentId: item.id,
        equipmentName: item.name,
        studentId: student.studentId,
        studentName: student.fullName,
        requestedQty: qty,
        preferredBorrowDate,
        preferredReturnDate,
        purpose: cleanPurpose,
        joinedAt: today,
        status: 'Waiting',
      });
      store.logs.unshift({
        id: logId,
        ownerUid: student.studentId,
        timestamp: nowLabel(),
        actor: student.fullName,
        action: 'WAITLIST_JOINED',
        summary: clampStr(`Joined waitlist for ${item.name} (${qty} unit)`, 500),
        equipmentName: item.name,
        studentId: student.studentId,
      });
      return { status: 201, id: wlId, message: `Added to waitlist for ${item.name}.` };
    });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.status(201).json({ id: result.id, message: result.message });
  });

  app.delete('/api/waitlist/:id', requireAuth, async (req: AuthedRequest, res: Response) => {
    if (!req.session || req.session.role !== 'student') {
      res.status(403).json({ error: 'Student session required.' });
      return;
    }
    const wlId = req.params.id;
    if (pool) {
      try {
        const [rows] = await pool.execute<RowDataPacket[]>(
          'SELECT id FROM waitlist_entries WHERE id = ? AND student_id = ? LIMIT 1',
          [wlId, req.session.sub]
        );
        if (rows.length === 0) {
          res.status(404).json({ error: 'Waitlist entry not found.' });
          return;
        }
        await pool.execute('DELETE FROM waitlist_entries WHERE id = ? AND student_id = ?', [
          wlId,
          req.session.sub,
        ]);
        res.json({ message: 'Removed from waitlist.' });
      } catch {
        res.status(500).json({ error: 'Failed to leave waitlist.' });
      }
      return;
    }

    const result = await withLocalStore((store) => {
      const idx = store.waitlist.findIndex(
        (w) => w.id === wlId && w.studentId === req.session?.sub
      );
      if (idx === -1) return { status: 404, error: 'Waitlist entry not found.' };
      store.waitlist.splice(idx, 1);
      return { status: 200, message: 'Removed from waitlist.' };
    });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.json({ message: result.message });
  });

  app.post('/api/requests/:id/approve', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    const requestId = req.params.id;
    const today = todayISO();

    if (pool) {
      const conn = await pool.getConnection();
      try {
        await conn.beginTransaction();
        const [admRows] = await conn.execute<RowDataPacket[]>(
          'SELECT full_name FROM admins WHERE id = ? LIMIT 1',
          [req.session?.sub ?? '']
        );
        const actorName = String(admRows[0]?.full_name || 'Lab Custodian');
        const [reqRows] = await conn.execute<RowDataPacket[]>(
          'SELECT * FROM borrow_requests WHERE id = ? FOR UPDATE',
          [requestId]
        );
        const requestRow = reqRows[0];
        if (!requestRow || requestRow.status !== 'Pending') {
          await conn.rollback();
          res.status(400).json({ error: 'Request is not in Pending state.' });
          return;
        }
        const [stuRows] = await conn.execute<RowDataPacket[]>(
          'SELECT full_name, is_blocked FROM students WHERE student_id = ? LIMIT 1',
          [requestRow.student_id]
        );
        if (stuRows[0]?.is_blocked) {
          await conn.rollback();
          res.status(400).json({
            error: `Cannot approve: Student ${stuRows[0].full_name} is currently blocked.`,
          });
          return;
        }
        const [eqRows] = await conn.execute<RowDataPacket[]>(
          'SELECT * FROM equipment WHERE id = ? FOR UPDATE',
          [requestRow.equipment_id]
        );
        const equipRow = eqRows[0];
        if (!equipRow) {
          await conn.rollback();
          res.status(404).json({ error: 'Referenced equipment no longer exists.' });
          return;
        }
        if (equipRow.condition_status !== 'Good') {
          await conn.rollback();
          res.status(400).json({ error: `Cannot approve: ${equipRow.name} is currently ${equipRow.condition_status}.` });
          return;
        }
        if (Number(equipRow.available_quantity) < Number(requestRow.quantity)) {
          await conn.rollback();
          res.status(400).json({
            error: `Insufficient stock (${equipRow.available_quantity} available, ${requestRow.quantity} requested).`,
          });
          return;
        }
        await conn.execute(
          'UPDATE equipment SET available_quantity = available_quantity - ?, updated_at = ? WHERE id = ?',
          [requestRow.quantity, today, equipRow.id]
        );
        await conn.execute(
          'UPDATE borrow_requests SET status = ?, approved_at = ? WHERE id = ?',
          ['Approved', today, requestId]
        );
        await conn.execute(
          'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary, equipment_name, student_id, status_after) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
          [
            makeId('LOG'),
            nowLabel(),
            actorName,
            'REQUEST_APPROVED',
            clampStr(`Approved ${requestId}: reserved ${requestRow.quantity}x ${equipRow.name} for ${requestRow.student_name}`, 500),
            equipRow.name,
            requestRow.student_id,
            'Approved',
          ]
        );
        await conn.commit();
        res.json({ message: `Request ${requestId} approved and units reserved.` });
      } catch {
        await conn.rollback();
        res.status(500).json({ error: 'Failed to approve borrow request.' });
      } finally {
        conn.release();
      }
      return;
    }

    const result = await withLocalStore((store) => {
      const admin = store.admins.find((a) => a.id === req.session?.sub);
      const actorName = admin?.fullName || 'Lab Custodian';
      const target = store.requests.find((r) => r.id === requestId);
      if (!target || target.status !== 'Pending') {
        return { status: 400, error: 'Request is not in Pending state.' };
      }
      const student = store.students.find((s) => s.studentId === target.studentId);
      if (student?.isBlocked) {
        return {
          status: 400,
          error: `Cannot approve: Student ${student.fullName} is currently blocked.`,
        };
      }
      const item = store.equipment.find((e) => e.id === target.equipmentId);
      if (!item) return { status: 404, error: 'Referenced equipment no longer exists.' };
      if (item.condition !== 'Good') {
        return { status: 400, error: `Cannot approve: ${item.name} is currently ${item.condition}.` };
      }
      if (item.availableQuantity < target.quantity) {
        return {
          status: 400,
          error: `Insufficient stock (${item.availableQuantity} available, ${target.quantity} requested).`,
        };
      }
      item.availableQuantity -= target.quantity;
      item.updatedAt = today;
      target.status = 'Approved';
      target.approvedAt = today;
      store.logs.unshift({
        id: makeId('LOG'),
        ownerUid: admin?.id || 'admin',
        timestamp: nowLabel(),
        actor: actorName,
        action: 'REQUEST_APPROVED',
        summary: clampStr(
          `Approved ${target.id}: reserved ${target.quantity}x ${item.name} for ${target.studentName}`,
          500
        ),
        equipmentName: item.name,
        studentId: target.studentId,
        statusAfter: 'Approved',
      });
      return { status: 200, message: `Request ${target.id} approved and units reserved.` };
    });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.json({ message: result.message });
  });

  app.post('/api/requests/:id/reject', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    const requestId = req.params.id;
    const { adminNote } = req.body as { adminNote?: string };
    const cleanNote = clampStr((adminNote ?? '').replace(/\s+/g, ' '), 500);
    const noteCheck = validateMeaningfulText(cleanNote, 'Rejection reason', 4, 500);
    if (!noteCheck.valid) {
      res.status(400).json({ error: noteCheck.message || 'Provide a valid reason for rejection.' });
      return;
    }

    if (pool) {
      try {
        const [admRows] = await pool.execute<RowDataPacket[]>(
          'SELECT full_name FROM admins WHERE id = ? LIMIT 1',
          [req.session?.sub ?? '']
        );
        const actorName = String(admRows[0]?.full_name || 'Lab Custodian');
        const [reqRows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, student_id, student_name, equipment_name, status FROM borrow_requests WHERE id = ? LIMIT 1',
          [requestId]
        );
        const row = reqRows[0];
        if (!row || row.status !== 'Pending') {
          res.status(400).json({ error: 'Only Pending requests can be rejected.' });
          return;
        }
        await pool.execute('UPDATE borrow_requests SET status = ?, admin_note = ? WHERE id = ?', [
          'Rejected',
          cleanNote,
          requestId,
        ]);
        await pool.execute(
          'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary, equipment_name, student_id, status_after) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
          [
            makeId('LOG'),
            nowLabel(),
            actorName,
            'REQUEST_REJECTED',
            clampStr(`Rejected ${requestId} (${row.equipment_name} for ${row.student_name}): ${cleanNote}`, 500),
            row.equipment_name,
            row.student_id,
            'Rejected',
          ]
        );
        res.json({ message: `Request ${requestId} rejected.` });
      } catch {
        res.status(500).json({ error: 'Failed to reject request.' });
      }
      return;
    }

    const result = await withLocalStore((store) => {
      const admin = store.admins.find((a) => a.id === req.session?.sub);
      const target = store.requests.find((r) => r.id === requestId);
      if (!target || target.status !== 'Pending') {
        return { status: 400, error: 'Only Pending requests can be rejected.' };
      }
      target.status = 'Rejected';
      target.adminNote = cleanNote;
      store.logs.unshift({
        id: makeId('LOG'),
        ownerUid: admin?.id || 'admin',
        timestamp: nowLabel(),
        actor: admin?.fullName || 'Lab Custodian',
        action: 'REQUEST_REJECTED',
        summary: clampStr(
          `Rejected ${target.id} (${target.equipmentName} for ${target.studentName}): ${cleanNote}`,
          500
        ),
        equipmentName: target.equipmentName,
        studentId: target.studentId,
        statusAfter: 'Rejected',
      });
      return { status: 200, message: `Request ${target.id} rejected.` };
    });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.json({ message: result.message });
  });

  app.post('/api/requests/:id/borrow', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    const requestId = req.params.id;
    const today = todayISO();

    if (pool) {
      try {
        const [admRows] = await pool.execute<RowDataPacket[]>(
          'SELECT full_name FROM admins WHERE id = ? LIMIT 1',
          [req.session?.sub ?? '']
        );
        const actorName = String(admRows[0]?.full_name || 'Lab Custodian');
        const [reqRows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, student_id, student_name, equipment_name, quantity, status FROM borrow_requests WHERE id = ? LIMIT 1',
          [requestId]
        );
        const row = reqRows[0];
        if (!row || row.status !== 'Approved') {
          res.status(400).json({ error: 'Only Approved requests can be marked as Borrowed.' });
          return;
        }
        await pool.execute('UPDATE borrow_requests SET status = ?, borrowed_at = ? WHERE id = ?', [
          'Borrowed',
          today,
          requestId,
        ]);
        await pool.execute(
          'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary, equipment_name, student_id, status_after) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
          [
            makeId('LOG'),
            nowLabel(),
            actorName,
            'MARKED_BORROWED',
            clampStr(`Released ${row.quantity}x ${row.equipment_name} to ${row.student_name} (${requestId})`, 500),
            row.equipment_name,
            row.student_id,
            'Borrowed',
          ]
        );
        res.json({ message: `${requestId} marked as Borrowed.` });
      } catch {
        res.status(500).json({ error: 'Failed to mark request as Borrowed.' });
      }
      return;
    }

    const result = await withLocalStore((store) => {
      const admin = store.admins.find((a) => a.id === req.session?.sub);
      const target = store.requests.find((r) => r.id === requestId);
      if (!target || target.status !== 'Approved') {
        return { status: 400, error: 'Only Approved requests can be marked as Borrowed.' };
      }
      target.status = 'Borrowed';
      target.borrowedAt = today;
      store.logs.unshift({
        id: makeId('LOG'),
        ownerUid: admin?.id || 'admin',
        timestamp: nowLabel(),
        actor: admin?.fullName || 'Lab Custodian',
        action: 'MARKED_BORROWED',
        summary: clampStr(
          `Released ${target.quantity}x ${target.equipmentName} to ${target.studentName} (${target.id})`,
          500
        ),
        equipmentName: target.equipmentName,
        studentId: target.studentId,
        statusAfter: 'Borrowed',
      });
      return { status: 200, message: `${target.id} marked as Borrowed.` };
    });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.json({ message: result.message });
  });

  app.post('/api/requests/:id/return', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    const requestId = req.params.id;
    const { returnCondition, adminNote } = req.body as {
      returnCondition?: string;
      adminNote?: string;
    };
    const cleanCond: EquipmentCondition = VALID_CONDITIONS.includes(
      returnCondition as EquipmentCondition
    )
      ? (returnCondition as EquipmentCondition)
      : 'Good';
    const cleanNote = clampStr((adminNote ?? '').replace(/\s+/g, ' '), 500);
    if (cleanNote) {
      const noteCheck = validateMeaningfulText(cleanNote, 'Inspection Note', 3, 500);
      if (!noteCheck.valid) {
        res.status(400).json({ error: noteCheck.message || 'Invalid inspection note.' });
        return;
      }
    }
    const today = todayISO();

    if (pool) {
      const conn = await pool.getConnection();
      try {
        await conn.beginTransaction();
        const [admRows] = await conn.execute<RowDataPacket[]>(
          'SELECT full_name FROM admins WHERE id = ? LIMIT 1',
          [req.session?.sub ?? '']
        );
        const actorName = String(admRows[0]?.full_name || 'Lab Custodian');
        const [reqRows] = await conn.execute<RowDataPacket[]>(
          'SELECT * FROM borrow_requests WHERE id = ? FOR UPDATE',
          [requestId]
        );
        const requestRow = reqRows[0];
        if (!requestRow || (requestRow.status !== 'Borrowed' && requestRow.status !== 'Overdue')) {
          await conn.rollback();
          res.status(400).json({ error: 'Only Borrowed or Overdue items can be marked as Returned.' });
          return;
        }
        await conn.execute(
          'UPDATE equipment SET available_quantity = LEAST(total_quantity, available_quantity + ?), condition_status = ?, updated_at = ? WHERE id = ?',
          [requestRow.quantity, cleanCond, today, requestRow.equipment_id]
        );
        await conn.execute(
          'UPDATE borrow_requests SET status = ?, returned_at = ?, return_condition = ?, admin_note = ? WHERE id = ?',
          ['Returned', today, cleanCond, cleanNote || null, requestId]
        );
        if (cleanCond === 'Good') {
          await conn.execute(
            'UPDATE waitlist_entries SET status = ? WHERE equipment_id = ? AND status = ?',
            ['Notified', requestRow.equipment_id, 'Waiting']
          );
        }
        await conn.execute(
          'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary, equipment_name, student_id, status_after) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
          [
            makeId('LOG'),
            nowLabel(),
            actorName,
            'MARKED_RETURNED',
            clampStr(
              `Returned ${requestRow.quantity}x ${requestRow.equipment_name} from ${requestRow.student_name} in ${cleanCond} condition (${requestId})`,
              500
            ),
            requestRow.equipment_name,
            requestRow.student_id,
            'Returned',
          ]
        );
        await conn.commit();
        res.json({ message: `${requestId} marked as Returned (${cleanCond}).` });
      } catch {
        await conn.rollback();
        res.status(500).json({ error: 'Failed to mark equipment as returned.' });
      } finally {
        conn.release();
      }
      return;
    }

    const result = await withLocalStore((store) => {
      const admin = store.admins.find((a) => a.id === req.session?.sub);
      const target = store.requests.find((r) => r.id === requestId);
      if (!target || (target.status !== 'Borrowed' && target.status !== 'Overdue')) {
        return { status: 400, error: 'Only Borrowed or Overdue items can be marked as Returned.' };
      }
      const item = store.equipment.find((e) => e.id === target.equipmentId);
      if (item) {
        item.availableQuantity = Math.min(item.totalQuantity, item.availableQuantity + target.quantity);
        item.condition = cleanCond;
        item.updatedAt = today;
      }
      target.status = 'Returned';
      target.returnedAt = today;
      target.returnCondition = cleanCond;
      if (cleanNote) target.adminNote = cleanNote;
      if (cleanCond === 'Good') {
        for (const w of store.waitlist) {
          if (w.equipmentId === target.equipmentId && w.status === 'Waiting') {
            w.status = 'Notified';
          }
        }
      }
      store.logs.unshift({
        id: makeId('LOG'),
        ownerUid: admin?.id || 'admin',
        timestamp: nowLabel(),
        actor: admin?.fullName || 'Lab Custodian',
        action: 'MARKED_RETURNED',
        summary: clampStr(
          `Returned ${target.quantity}x ${target.equipmentName} from ${target.studentName} in ${cleanCond} condition (${target.id})`,
          500
        ),
        equipmentName: target.equipmentName,
        studentId: target.studentId,
        statusAfter: 'Returned',
      });
      return { status: 200, message: `${target.id} marked as Returned (${cleanCond}).` };
    });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.json({ message: result.message });
  });

  app.post('/api/requests/scan-overdue', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    const today = todayISO();

    if (pool) {
      try {
        const [rows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, student_id, student_name, equipment_name FROM borrow_requests WHERE status = ? AND return_date < ?',
          ['Borrowed', today]
        );
        for (const r of rows) {
          await pool.execute('UPDATE borrow_requests SET status = ? WHERE id = ?', ['Overdue', r.id]);
          await pool.execute(
            'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary, equipment_name, student_id, status_after) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            [
              makeId('LOG'),
              nowLabel(),
              'System Overdue Detector',
              'OVERDUE_DETECTED',
              clampStr(
                `${r.id} (${r.equipment_name}) flagged Overdue for ${r.student_name} (${r.student_id})`,
                500
              ),
              r.equipment_name,
              r.student_id,
              'Overdue',
            ]
          );
        }
        res.json({ count: rows.length });
      } catch {
        res.status(500).json({ error: 'Overdue scan failed.' });
      }
      return;
    }

    const count = await withLocalStore((store) => {
      let flagged = 0;
      for (const r of store.requests) {
        if (r.status === 'Borrowed' && r.returnDate < today) {
          r.status = 'Overdue';
          flagged += 1;
          store.logs.unshift({
            id: makeId('LOG'),
            ownerUid: req.session?.sub || 'admin',
            timestamp: nowLabel(),
            actor: 'System Overdue Detector',
            action: 'OVERDUE_DETECTED',
            summary: clampStr(
              `${r.id} (${r.equipmentName}) flagged Overdue for ${r.studentName} (${r.studentId})`,
              500
            ),
            equipmentName: r.equipmentName,
            studentId: r.studentId,
            statusAfter: 'Overdue',
          });
        }
      }
      return flagged;
    });
    res.json({ count });
  });

  app.post('/api/equipment', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    const { assetCode, name, category, specs, totalQuantity, condition, location, imageUrl } =
      req.body as {
        assetCode?: string;
        name?: string;
        category?: string;
        specs?: string;
        totalQuantity?: number;
        condition?: string;
        location?: string;
        imageUrl?: string;
      };
    const cleanCode = clampStr(assetCode ?? '', 40).toUpperCase();
    const cleanName = clampStr((name ?? '').replace(/\s+/g, ' '), 160);
    const cleanSpecs = clampStr((specs ?? '').replace(/\s+/g, ' '), 500);
    const cleanLoc = clampStr((location ?? '').replace(/\s+/g, ' '), 160);
    const cleanCat = clampStr((category ?? '').replace(/\s+/g, ' '), 80);
    const cleanCond: EquipmentCondition = VALID_CONDITIONS.includes(condition as EquipmentCondition)
      ? (condition as EquipmentCondition)
      : 'Good';
    const totalQty = Math.floor(Number(totalQuantity));

    const codeCheck = validateAssetCode(cleanCode);
    if (!codeCheck.valid) {
      res.status(400).json({ error: codeCheck.message || 'Invalid Asset Code.' });
      return;
    }
    const catCheck = validateMeaningfulText(cleanCat, 'Category', 2, 80);
    if (!catCheck.valid) {
      res.status(400).json({ error: catCheck.message || 'Invalid Equipment Category.' });
      return;
    }
    const nameCheck = validateMeaningfulText(cleanName, 'Equipment Name', 3, 160);
    if (!nameCheck.valid) {
      res.status(400).json({ error: nameCheck.message || 'Invalid Equipment Name.' });
      return;
    }
    const specsCheck = validateMeaningfulText(cleanSpecs, 'Specifications', 4, 500);
    if (!specsCheck.valid) {
      res.status(400).json({ error: specsCheck.message || 'Invalid Specifications.' });
      return;
    }
    const locCheck = validateMeaningfulText(cleanLoc, 'Storage Location', 3, 160);
    if (!locCheck.valid) {
      res.status(400).json({ error: locCheck.message || 'Invalid Storage Location.' });
      return;
    }
    if (!Number.isFinite(totalQty) || totalQty < 1 || totalQty > 10000) {
      res.status(400).json({ error: 'Quantity must be between 1 and 10000.' });
      return;
    }
    const imgCheck = validateSafeImageUrl(imageUrl);
    if (!imgCheck.ok) {
      res.status(400).json({ error: imgCheck.error || 'Invalid image URL.' });
      return;
    }

    const eqId = makeId('eq');
    const today = todayISO();

    if (pool) {
      try {
        const [admRows] = await pool.execute<RowDataPacket[]>(
          'SELECT full_name FROM admins WHERE id = ? LIMIT 1',
          [req.session?.sub ?? '']
        );
        const actorName = String(admRows[0]?.full_name || 'Lab Custodian');
        await pool.execute<ResultSetHeader>(
          'INSERT INTO equipment (id, asset_code, name, category, specs, total_quantity, available_quantity, condition_status, location, image_url, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
          [
            eqId,
            cleanCode,
            cleanName,
            cleanCat,
            cleanSpecs,
            totalQty,
            totalQty,
            cleanCond,
            cleanLoc,
            imgCheck.value ?? null,
            today,
          ]
        );
        await pool.execute(
          'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary, equipment_name) VALUES (?, ?, ?, ?, ?, ?)',
          [
            makeId('LOG'),
            nowLabel(),
            actorName,
            'EQUIPMENT_ADDED',
            clampStr(`Added new equipment ${cleanCode} — ${cleanName} (Qty: ${totalQty}, ${cleanCond})`, 500),
            cleanName,
          ]
        );
        res.status(201).json({ id: eqId, message: `${cleanName} added to inventory.` });
      } catch {
        res.status(409).json({ error: 'Asset code already exists or failed to add equipment.' });
      }
      return;
    }

    const result = await withLocalStore((store) => {
      if (store.equipment.some((e) => e.assetCode === cleanCode)) {
        return { status: 409, error: `Asset code ${cleanCode} already exists.` };
      }
      const admin = store.admins.find((a) => a.id === req.session?.sub);
      store.equipment.unshift({
        id: eqId,
        assetCode: cleanCode,
        name: cleanName,
        category: cleanCat,
        specs: cleanSpecs,
        totalQuantity: totalQty,
        availableQuantity: totalQty,
        condition: cleanCond,
        location: cleanLoc,
        imageUrl: imgCheck.value,
        updatedAt: today,
      });
      store.logs.unshift({
        id: makeId('LOG'),
        ownerUid: admin?.id || 'admin',
        timestamp: nowLabel(),
        actor: admin?.fullName || 'Lab Custodian',
        action: 'EQUIPMENT_ADDED',
        summary: clampStr(
          `Added new equipment ${cleanCode} — ${cleanName} (Qty: ${totalQty}, ${cleanCond})`,
          500
        ),
        equipmentName: cleanName,
      });
      return { status: 201, id: eqId, message: `${cleanName} added to inventory.` };
    });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.status(201).json({ id: result.id, message: result.message });
  });

  app.put('/api/equipment/:id', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    const equipmentId = req.params.id;
    const {
      assetCode,
      name,
      category,
      specs,
      totalQuantity,
      availableQuantity,
      condition,
      location,
      imageUrl,
    } = req.body as {
      assetCode?: string;
      name?: string;
      category?: string;
      specs?: string;
      totalQuantity?: number;
      availableQuantity?: number;
      condition?: string;
      location?: string;
      imageUrl?: string;
    };

    const cleanCode = clampStr(assetCode ?? '', 40).toUpperCase();
    const cleanName = clampStr((name ?? '').replace(/\s+/g, ' '), 160);
    const cleanSpecs = clampStr((specs ?? '').replace(/\s+/g, ' '), 500);
    const cleanLoc = clampStr((location ?? '').replace(/\s+/g, ' '), 160);
    const cleanCat = clampStr((category ?? '').replace(/\s+/g, ' '), 80);
    const cleanCond: EquipmentCondition = VALID_CONDITIONS.includes(condition as EquipmentCondition)
      ? (condition as EquipmentCondition)
      : 'Good';
    const totalQty = Math.floor(Number(totalQuantity));
    const availQty = Math.floor(Number(availableQuantity));

    const codeCheck = validateAssetCode(cleanCode);
    if (!codeCheck.valid) {
      res.status(400).json({ error: codeCheck.message || 'Invalid Asset Code.' });
      return;
    }
    const catCheck = validateMeaningfulText(cleanCat, 'Category', 2, 80);
    if (!catCheck.valid) {
      res.status(400).json({ error: catCheck.message || 'Invalid Equipment Category.' });
      return;
    }
    const nameCheck = validateMeaningfulText(cleanName, 'Equipment Name', 3, 160);
    if (!nameCheck.valid) {
      res.status(400).json({ error: nameCheck.message || 'Invalid Equipment Name.' });
      return;
    }
    const specsCheck = validateMeaningfulText(cleanSpecs, 'Specifications', 4, 500);
    if (!specsCheck.valid) {
      res.status(400).json({ error: specsCheck.message || 'Invalid Specifications.' });
      return;
    }
    const locCheck = validateMeaningfulText(cleanLoc, 'Storage Location', 3, 160);
    if (!locCheck.valid) {
      res.status(400).json({ error: locCheck.message || 'Invalid Storage Location.' });
      return;
    }
    if (!Number.isFinite(totalQty) || !Number.isFinite(availQty) || totalQty < 0 || availQty < 0 || totalQty > 10000) {
      res.status(400).json({ error: 'Provide valid non-negative quantities.' });
      return;
    }
    if (availQty > totalQty) {
      res.status(400).json({ error: 'Available quantity cannot exceed total quantity.' });
      return;
    }
    const imgCheck = validateSafeImageUrl(imageUrl);
    if (!imgCheck.ok) {
      res.status(400).json({ error: imgCheck.error || 'Invalid image URL.' });
      return;
    }
    const today = todayISO();

    if (pool) {
      try {
        const [admRows] = await pool.execute<RowDataPacket[]>(
          'SELECT full_name FROM admins WHERE id = ? LIMIT 1',
          [req.session?.sub ?? '']
        );
        const actorName = String(admRows[0]?.full_name || 'Lab Custodian');
        const [eqRows] = await pool.execute<RowDataPacket[]>(
          'SELECT id FROM equipment WHERE id = ? LIMIT 1',
          [equipmentId]
        );
        if (eqRows.length === 0) {
          res.status(404).json({ error: 'Equipment not found.' });
          return;
        }
        await pool.execute(
          'UPDATE equipment SET asset_code = ?, name = ?, category = ?, specs = ?, total_quantity = ?, available_quantity = ?, condition_status = ?, location = ?, image_url = ?, updated_at = ? WHERE id = ?',
          [
            cleanCode,
            cleanName,
            cleanCat,
            cleanSpecs,
            totalQty,
            availQty,
            cleanCond,
            cleanLoc,
            imgCheck.value ?? null,
            today,
            equipmentId,
          ]
        );
        if (cleanCond === 'Good' && availQty > 0) {
          await pool.execute(
            'UPDATE waitlist_entries SET status = ? WHERE equipment_id = ? AND status = ?',
            ['Notified', equipmentId, 'Waiting']
          );
        }
        await pool.execute(
          'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary, equipment_name) VALUES (?, ?, ?, ?, ?, ?)',
          [
            makeId('LOG'),
            nowLabel(),
            actorName,
            'EQUIPMENT_UPDATED',
            clampStr(`Updated ${cleanName} (Avail: ${availQty}/${totalQty}, Condition: ${cleanCond})`, 500),
            cleanName,
          ]
        );
        res.json({ message: `${cleanName} updated.` });
      } catch {
        res.status(500).json({ error: 'Failed to update equipment.' });
      }
      return;
    }

    const result = await withLocalStore((store) => {
      const admin = store.admins.find((a) => a.id === req.session?.sub);
      const existing = store.equipment.find((e) => e.id === equipmentId);
      if (!existing) return { status: 404, error: 'Equipment not found.' };
      if (store.equipment.some((e) => e.id !== equipmentId && e.assetCode === cleanCode)) {
        return { status: 409, error: `Asset code ${cleanCode} already belongs to another item.` };
      }
      existing.assetCode = cleanCode;
      existing.name = cleanName;
      existing.category = cleanCat;
      existing.specs = cleanSpecs;
      existing.totalQuantity = totalQty;
      existing.availableQuantity = availQty;
      existing.condition = cleanCond;
      existing.location = cleanLoc;
      existing.imageUrl = imgCheck.value;
      existing.updatedAt = today;
      if (cleanCond === 'Good' && availQty > 0) {
        for (const w of store.waitlist) {
          if (w.equipmentId === equipmentId && w.status === 'Waiting') {
            w.status = 'Notified';
          }
        }
      }
      store.logs.unshift({
        id: makeId('LOG'),
        ownerUid: admin?.id || 'admin',
        timestamp: nowLabel(),
        actor: admin?.fullName || 'Lab Custodian',
        action: 'EQUIPMENT_UPDATED',
        summary: clampStr(
          `Updated ${cleanName} (Avail: ${availQty}/${totalQty}, Condition: ${cleanCond})`,
          500
        ),
        equipmentName: cleanName,
      });
      return { status: 200, message: `${cleanName} updated.` };
    });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.json({ message: result.message });
  });

  app.delete('/api/equipment/:id', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    const equipmentId = req.params.id;
    if (pool) {
      try {
        const [admRows] = await pool.execute<RowDataPacket[]>(
          'SELECT full_name FROM admins WHERE id = ? LIMIT 1',
          [req.session?.sub ?? '']
        );
        const actorName = String(admRows[0]?.full_name || 'Lab Custodian');
        const [eqRows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, asset_code, name FROM equipment WHERE id = ? LIMIT 1',
          [equipmentId]
        );
        const existing = eqRows[0];
        if (!existing) {
          res.status(404).json({ error: 'Equipment not found.' });
          return;
        }
        const [activeRows] = await pool.execute<RowDataPacket[]>(
          "SELECT COUNT(*) AS cnt FROM borrow_requests WHERE equipment_id = ? AND status IN ('Approved', 'Borrowed', 'Overdue')",
          [equipmentId]
        );
        if (Number(activeRows[0]?.cnt ?? 0) > 0) {
          res.status(400).json({
            error: 'Cannot delete equipment while units are Approved, Borrowed, or Overdue.',
          });
          return;
        }
        await pool.execute('DELETE FROM waitlist_entries WHERE equipment_id = ?', [equipmentId]);
        await pool.execute('DELETE FROM borrow_requests WHERE equipment_id = ?', [equipmentId]);
        await pool.execute('DELETE FROM equipment WHERE id = ?', [equipmentId]);
        await pool.execute(
          'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary, equipment_name) VALUES (?, ?, ?, ?, ?, ?)',
          [
            makeId('LOG'),
            nowLabel(),
            actorName,
            'EQUIPMENT_DELETED',
            clampStr(`Deleted equipment ${existing.asset_code} — ${existing.name}`, 500),
            existing.name,
          ]
        );
        res.json({ message: `${existing.name} removed from inventory.` });
      } catch {
        res.status(500).json({ error: 'Failed to delete equipment.' });
      }
      return;
    }

    const result = await withLocalStore((store) => {
      const admin = store.admins.find((a) => a.id === req.session?.sub);
      const existing = store.equipment.find((e) => e.id === equipmentId);
      if (!existing) return { status: 404, error: 'Equipment not found.' };
      const hasActive = store.requests.some(
        (r) =>
          r.equipmentId === equipmentId &&
          (r.status === 'Approved' || r.status === 'Borrowed' || r.status === 'Overdue')
      );
      if (hasActive) {
        return {
          status: 400,
          error: 'Cannot delete equipment while units are Approved, Borrowed, or Overdue.',
        };
      }
      store.equipment = store.equipment.filter((e) => e.id !== equipmentId);
      store.waitlist = store.waitlist.filter((w) => w.equipmentId !== equipmentId);
      store.logs.unshift({
        id: makeId('LOG'),
        ownerUid: admin?.id || 'admin',
        timestamp: nowLabel(),
        actor: admin?.fullName || 'Lab Custodian',
        action: 'EQUIPMENT_DELETED',
        summary: clampStr(`Deleted equipment ${existing.assetCode} — ${existing.name}`, 500),
        equipmentName: existing.name,
      });
      return { status: 200, message: `${existing.name} removed from inventory.` };
    });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.json({ message: result.message });
  });

  app.post('/api/equipment/seed', requireAuth, requireAdmin, async (_req: AuthedRequest, res: Response) => {
    const samples = createSampleEquipment(new Date());
    if (pool) {
      try {
        const [rows] = await pool.execute<RowDataPacket[]>('SELECT COUNT(*) AS cnt FROM equipment');
        if (Number(rows[0]?.cnt ?? 0) > 0) {
          res.status(400).json({ error: 'Equipment catalog already contains items.' });
          return;
        }
        for (const item of samples) {
          await pool.execute(
            'INSERT INTO equipment (id, asset_code, name, category, specs, total_quantity, available_quantity, condition_status, location, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
              item.id,
              item.assetCode,
              item.name,
              item.category,
              item.specs,
              item.totalQuantity,
              item.availableQuantity,
              item.condition,
              item.location,
              item.updatedAt,
            ]
          );
        }
        res.json({ message: `Loaded ${samples.length} sample laboratory equipment items.` });
      } catch {
        res.status(500).json({ error: 'Failed to load sample equipment.' });
      }
      return;
    }

    const result = await withLocalStore((store) => {
      if (store.equipment.length > 0) {
        return { status: 400, error: 'Equipment catalog already contains items.' };
      }
      store.equipment.push(...samples);
      store.seeded = true;
      return {
        status: 200,
        message: `Loaded ${samples.length} sample laboratory equipment items.`,
      };
    });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.json({ message: result.message });
  });

  app.post(
    '/api/students/:studentId/toggle-block',
    requireAuth,
    requireAdmin,
    async (req: AuthedRequest, res: Response) => {
      const studentId = req.params.studentId;
      const { reason } = req.body as { reason?: string };

      if (pool) {
        try {
          const [admRows] = await pool.execute<RowDataPacket[]>(
            'SELECT full_name FROM admins WHERE id = ? LIMIT 1',
            [req.session?.sub ?? '']
          );
          const actorName = String(admRows[0]?.full_name || 'Lab Custodian');
          const [stuRows] = await pool.execute<RowDataPacket[]>(
            'SELECT id, student_id, full_name, is_blocked FROM students WHERE student_id = ? LIMIT 1',
            [studentId]
          );
          const target = stuRows[0];
          if (!target) {
            res.status(404).json({ error: 'Student not found.' });
            return;
          }
          const nextBlocked = !target.is_blocked;
          const blockReason = nextBlocked
            ? clampStr(reason || 'Blocked by Lab Admin due to overdue equipment.', 500)
            : null;
          await pool.execute('UPDATE students SET is_blocked = ?, blocked_reason = ? WHERE student_id = ?', [
            nextBlocked ? 1 : 0,
            blockReason,
            studentId,
          ]);
          await pool.execute(
            'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary, student_id) VALUES (?, ?, ?, ?, ?, ?)',
            [
              makeId('LOG'),
              nowLabel(),
              actorName,
              nextBlocked ? 'STUDENT_BLOCKED' : 'STUDENT_UNBLOCKED',
              clampStr(
                nextBlocked
                  ? `Blocked student ${target.student_id} (${target.full_name}): ${blockReason}`
                  : `Unblocked student ${target.student_id} (${target.full_name})`,
                500
              ),
              target.student_id,
            ]
          );
          res.json({
            message: nextBlocked
              ? `${target.full_name} has been blocked from borrowing.`
              : `${target.full_name} has been unblocked.`,
          });
        } catch {
          res.status(500).json({ error: 'Failed to update student status.' });
        }
        return;
      }

      const result = await withLocalStore((store) => {
        const admin = store.admins.find((a) => a.id === req.session?.sub);
        const target = store.students.find((s) => s.studentId === studentId);
        if (!target) return { status: 404, error: 'Student not found.' };
        const nextBlocked = !target.isBlocked;
        const blockReason = nextBlocked
          ? clampStr(reason || 'Blocked by Lab Admin due to overdue equipment.', 500)
          : undefined;
        target.isBlocked = nextBlocked;
        target.blockedReason = blockReason;
        store.logs.unshift({
          id: makeId('LOG'),
          ownerUid: admin?.id || 'admin',
          timestamp: nowLabel(),
          actor: admin?.fullName || 'Lab Custodian',
          action: nextBlocked ? 'STUDENT_BLOCKED' : 'STUDENT_UNBLOCKED',
          summary: clampStr(
            nextBlocked
              ? `Blocked student ${target.studentId} (${target.fullName}): ${blockReason}`
              : `Unblocked student ${target.studentId} (${target.fullName})`,
            500
          ),
          studentId: target.studentId,
        });
        return {
          status: 200,
          message: nextBlocked
            ? `${target.fullName} has been blocked from borrowing.`
            : `${target.fullName} has been unblocked.`,
        };
      });
      if ('error' in result) {
        res.status(result.status).json({ error: result.error });
        return;
      }
      res.json({ message: result.message });
    }
  );

  app.delete('/api/students/:studentId', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    const studentId = req.params.studentId;
    if (pool) {
      try {
        const [admRows] = await pool.execute<RowDataPacket[]>(
          'SELECT full_name FROM admins WHERE id = ? LIMIT 1',
          [req.session?.sub ?? '']
        );
        const actorName = String(admRows[0]?.full_name || 'Lab Custodian');
        const [stuRows] = await pool.execute<RowDataPacket[]>(
          'SELECT student_id, full_name FROM students WHERE student_id = ? LIMIT 1',
          [studentId]
        );
        const target = stuRows[0];
        if (!target) {
          res.status(404).json({ error: 'Student not found.' });
          return;
        }
        const [activeRows] = await pool.execute<RowDataPacket[]>(
          "SELECT COUNT(*) AS cnt FROM borrow_requests WHERE student_id = ? AND status IN ('Approved', 'Borrowed', 'Overdue')",
          [studentId]
        );
        if (Number(activeRows[0]?.cnt ?? 0) > 0) {
          res.status(400).json({
            error: 'Cannot delete student while they have Approved, Borrowed, or Overdue equipment.',
          });
          return;
        }
        await pool.execute('DELETE FROM waitlist_entries WHERE student_id = ?', [studentId]);
        await pool.execute('DELETE FROM borrow_requests WHERE student_id = ?', [studentId]);
        await pool.execute('DELETE FROM students WHERE student_id = ?', [studentId]);
        await pool.execute(
          'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary, student_id) VALUES (?, ?, ?, ?, ?, ?)',
          [
            makeId('LOG'),
            nowLabel(),
            actorName,
            'STUDENT_DELETED',
            clampStr(`Deleted student ${target.student_id} (${target.full_name})`, 500),
            target.student_id,
          ]
        );
        res.json({ message: `${target.full_name} (${target.student_id}) removed from student roster.` });
      } catch {
        res.status(500).json({ error: 'Failed to delete student.' });
      }
      return;
    }

    const result = await withLocalStore((store) => {
      const admin = store.admins.find((a) => a.id === req.session?.sub);
      const target = store.students.find((s) => s.studentId === studentId);
      if (!target) return { status: 404, error: 'Student not found.' };
      const hasActive = store.requests.some(
        (r) =>
          r.studentId === studentId &&
          (r.status === 'Approved' || r.status === 'Borrowed' || r.status === 'Overdue')
      );
      if (hasActive) {
        return {
          status: 400,
          error: 'Cannot delete student while they have Approved, Borrowed, or Overdue equipment.',
        };
      }
      store.students = store.students.filter((s) => s.studentId !== studentId);
      store.requests = store.requests.filter(
        (r) => !(r.studentId === studentId && r.status === 'Pending')
      );
      store.waitlist = store.waitlist.filter((w) => w.studentId !== studentId);
      store.logs.unshift({
        id: makeId('LOG'),
        ownerUid: admin?.id || 'admin',
        timestamp: nowLabel(),
        actor: admin?.fullName || 'Lab Custodian',
        action: 'STUDENT_DELETED',
        summary: clampStr(`Deleted student ${target.studentId} (${target.fullName})`, 500),
        studentId: target.studentId,
      });
      return {
        status: 200,
        message: `${target.fullName} (${target.studentId}) removed from student roster.`,
      };
    });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.json({ message: result.message });
  });

  app.put('/api/admin/profile', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    const { fullName, title, username } = req.body as Record<string, string>;
    const cleanName = clampStr((fullName ?? '').replace(/\s+/g, ' '), 120);
    const cleanTitle = clampStr((title ?? '').replace(/\s+/g, ' '), 120);
    const cleanUsername = clampStr(username ?? '', 60).toLowerCase();

    const nameCheck = validateFullName(cleanName, 'Custodian Full Name');
    if (!nameCheck.valid) {
      res.status(400).json({ error: nameCheck.message || 'Invalid custodian full name.' });
      return;
    }
    const titleCheck = validateRoleTitle(cleanTitle);
    if (!titleCheck.valid) {
      res.status(400).json({ error: titleCheck.message || 'Invalid custodian role title.' });
      return;
    }
    const usernameCheck = validateUsername(cleanUsername);
    if (!usernameCheck.valid) {
      res.status(400).json({ error: usernameCheck.message || 'Invalid custodian username.' });
      return;
    }

    if (pool) {
      try {
        await pool.execute(
          'UPDATE admins SET full_name = ?, title = ?, username = ? WHERE id = ?',
          [cleanName, cleanTitle, cleanUsername, req.session?.sub ?? '']
        );
        await pool.execute(
          'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary) VALUES (?, ?, ?, ?, ?)',
          [
            makeId('LOG'),
            nowLabel(),
            cleanName,
            'CUSTODIAN_UPDATED',
            clampStr(`Updated lab custodian profile: ${cleanName} (${cleanTitle}, @${cleanUsername})`, 500),
          ]
        );
        res.json({ message: 'Laboratory custodian profile updated.' });
      } catch {
        res.status(409).json({ error: 'Username already taken or failed to update profile.' });
      }
      return;
    }

    const result = await withLocalStore((store) => {
      const admin = store.admins.find((a) => a.id === req.session?.sub);
      if (!admin) return { status: 404, error: 'Admin account not found.' };
      if (store.admins.some((a) => a.id !== admin.id && a.username === cleanUsername)) {
        return { status: 409, error: `Username @${cleanUsername} is already taken.` };
      }
      admin.fullName = cleanName;
      admin.title = cleanTitle;
      admin.username = cleanUsername;
      store.logs.unshift({
        id: makeId('LOG'),
        ownerUid: admin.id,
        timestamp: nowLabel(),
        actor: cleanName,
        action: 'CUSTODIAN_UPDATED',
        summary: clampStr(
          `Updated lab custodian profile: ${cleanName} (${cleanTitle}, @${cleanUsername})`,
          500
        ),
      });
      return { status: 200, message: 'Laboratory custodian profile updated.' };
    });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.json({ message: result.message });
  });

  app.put('/api/admin/credentials', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    const { currentPassword, newUsername, newPassword } = req.body as Record<string, string>;
    if (!currentPassword || currentPassword.trim().length === 0 || /\s/.test(currentPassword)) {
      res.status(400).json({ error: 'Current password is required without spaces.' });
      return;
    }
    const cleanUsername = clampStr(newUsername ?? '', 60).toLowerCase();
    const uCheck = validateUsername(cleanUsername);
    if (!uCheck.valid) {
      res.status(400).json({ error: uCheck.message || 'Invalid new username.' });
      return;
    }
    const pwCheck = validatePassword(newPassword ?? '');
    if (!pwCheck.valid) {
      res.status(400).json({ error: pwCheck.message || 'Invalid new password.' });
      return;
    }

    const newHash = hashPassword(newPassword);

    if (pool) {
      try {
        const [rows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, full_name, title, email, password_hash FROM admins WHERE id = ? LIMIT 1',
          [req.session?.sub ?? '']
        );
        const adminRow = rows[0];
        if (!adminRow || !verifyPassword(currentPassword, String(adminRow.password_hash))) {
          res.status(401).json({ error: 'Current password is incorrect.' });
          return;
        }
        await pool.execute(
          'UPDATE admins SET username = ?, password_hash = ? WHERE id = ?',
          [cleanUsername, newHash, adminRow.id]
        );
        await pool.execute(
          'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary) VALUES (?, ?, ?, ?, ?)',
          [
            makeId('LOG'),
            nowLabel(),
            String(adminRow.full_name),
            'CUSTODIAN_UPDATED',
            clampStr(`Updated admin sign-in credentials for @${cleanUsername}`, 500),
          ]
        );
        res.json({
          message: 'Admin login credentials updated successfully.',
          token: signToken({ role: 'admin', sub: String(adminRow.id) }),
          admin: {
            id: String(adminRow.id),
            uid: String(adminRow.id),
            email: String(adminRow.email ?? ''),
            username: cleanUsername,
            fullName: String(adminRow.full_name),
            title: String(adminRow.title),
          },
        });
      } catch {
        res.status(409).json({ error: 'Failed to update admin credentials.' });
      }
      return;
    }

    const result = await withLocalStore((store) => {
      const admin = store.admins.find((a) => a.id === req.session?.sub);
      if (!admin) return { status: 404, error: 'Admin account not found.' };
      if (!verifyPassword(currentPassword, admin.passwordHash)) {
        return { status: 401, error: 'Current password is incorrect.' };
      }
      if (store.admins.some((a) => a.id !== admin.id && a.username === cleanUsername)) {
        return { status: 409, error: `Username @${cleanUsername} is already taken.` };
      }
      admin.username = cleanUsername;
      admin.passwordHash = newHash;
      store.logs.unshift({
        id: makeId('LOG'),
        ownerUid: admin.id,
        timestamp: nowLabel(),
        actor: admin.fullName,
        action: 'CUSTODIAN_UPDATED',
        summary: clampStr(`Updated admin sign-in credentials for @${cleanUsername}`, 500),
      });
      return {
        status: 200,
        message: 'Admin login credentials updated successfully.',
        token: signToken({ role: 'admin', sub: admin.id }),
        admin: sanitizeAdmin(admin),
      };
    });
    if ('error' in result) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    res.json({
      message: result.message,
      token: result.token,
      admin: result.admin,
    });
  });

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`\nLabVault server ready (${pool ? 'MariaDB/MySQL' : 'Local Store'})`);
    console.log(`  ➜  Local:   http://localhost:${PORT}/\n`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start LabVault server:', err);
  process.exit(1);
});
