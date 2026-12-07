import crypto from 'node:crypto';
import dotenv from 'dotenv';
import express, { NextFunction, Request, Response } from 'express';
import mysql, { Pool, ResultSetHeader, RowDataPacket } from 'mysql2/promise';
import { createServer as createViteServer } from 'vite';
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

function getPool(): Pool {
  const host = process.env.MYSQL_HOST || '127.0.0.1';
  const port = Number(process.env.MYSQL_PORT || '3306');
  const user = process.env.MYSQL_USER;
  const password = process.env.MYSQL_PASSWORD ?? '';
  const database = process.env.MYSQL_DATABASE;

  if (!user || !database) {
    throw new Error('MYSQL_USER and MYSQL_DATABASE must be set in your .env file.');
  }

  return mysql.createPool({
    host,
    port,
    user,
    password,
    database,
    waitForConnections: true,
    connectionLimit: 10,
  });
}

const pool = getPool();

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derived = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derived.length) return false;
  return crypto.timingSafeEqual(keyBuf, derived);
}

interface SessionClaims {
  role: 'admin' | 'student';
  sub: string;
  exp: number;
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

interface AuthedRequest extends Request {
  session?: SessionClaims;
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }
  const claims = verifyToken(header.slice(7));
  if (!claims) {
    res.status(401).json({ error: 'Invalid or expired session token' });
    return;
  }
  req.session = claims;
  next();
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction) {
  if (!req.session || req.session.role !== 'admin') {
    res.status(403).json({ error: 'Admin privileges required' });
    return;
  }
  next();
}

function todayISO(): string {
  return new Date().toISOString().slice(0, 10);
}

function nowLabel(): string {
  const now = new Date();
  return `${now.toISOString().slice(0, 10)} ${String(now.getHours()).padStart(2, '0')}:${String(
    now.getMinutes()
  ).padStart(2, '0')}`;
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.post('/api/auth/setup-admin', async (req: Request, res: Response) => {
    const { username, fullName, title, password } = req.body as Record<string, string>;
    const uCheck = validateUsername(username ?? '');
    if (!uCheck.valid) {
      res.status(400).json({ error: uCheck.message || 'Invalid admin username.' });
      return;
    }
    const nameCheck = validateFullName(fullName ?? '', 'Admin Full Name');
    if (!nameCheck.valid) {
      res.status(400).json({ error: nameCheck.message || 'Invalid admin full name.' });
      return;
    }
    const titleCheck = validateRoleTitle(title ?? '');
    if (!titleCheck.valid) {
      res.status(400).json({ error: titleCheck.message || 'Invalid admin title.' });
      return;
    }
    const pwCheck = validatePassword(password ?? '');
    if (!pwCheck.valid) {
      res.status(400).json({ error: pwCheck.message || 'Invalid password.' });
      return;
    }

    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      const [rows] = await conn.execute<RowDataPacket[]>('SELECT COUNT(*) AS cnt FROM admins FOR UPDATE');
      if (Number(rows[0]?.cnt ?? 0) > 0) {
        await conn.rollback();
        res.status(409).json({ error: 'Admin account is already initialized.' });
        return;
      }
      const adminId = `adm-${Date.now()}`;
      await conn.execute<ResultSetHeader>(
        'INSERT INTO admins (id, username, full_name, title, password_hash) VALUES (?, ?, ?, ?, ?)',
        [
          adminId,
          username.trim().toLowerCase(),
          fullName.trim().replace(/\s+/g, ' '),
          title.trim().replace(/\s+/g, ' '),
          hashPassword(password),
        ]
      );
      await conn.commit();
      res.status(201).json({ token: signToken({ role: 'admin', sub: adminId }) });
    } catch {
      await conn.rollback();
      res.status(500).json({ error: 'Failed to initialize admin account.' });
    } finally {
      conn.release();
    }
  });

  app.post('/api/auth/admin/login', async (req: Request, res: Response) => {
    const { username, password } = req.body as Record<string, string>;
    if (!username?.trim() || !password || password.trim().length === 0 || /\s/.test(password)) {
      res.status(400).json({ error: 'Valid username and non-whitespace password are required.' });
      return;
    }
    try {
      const [rows] = await pool.execute<RowDataPacket[]>(
        'SELECT id, username, full_name, title, password_hash FROM admins WHERE username = ? LIMIT 1',
        [username.trim().toLowerCase()]
      );
      const admin = rows[0];
      if (!admin || !verifyPassword(password, String(admin.password_hash))) {
        res.status(401).json({ error: 'Invalid admin credentials.' });
        return;
      }
      res.json({
        token: signToken({ role: 'admin', sub: String(admin.id) }),
        admin: {
          id: admin.id,
          username: admin.username,
          fullName: admin.full_name,
          title: admin.title,
        },
      });
    } catch {
      res.status(500).json({ error: 'Authentication query failed.' });
    }
  });

  app.post('/api/auth/student/register', async (req: Request, res: Response) => {
    const { studentId, fullName, courseYear, password } = req.body as Record<string, string>;
    const idCheck = validateStudentId(studentId ?? '');
    if (!idCheck.valid) {
      res.status(400).json({ error: idCheck.message || 'Invalid Student ID.' });
      return;
    }
    const nameCheck = validateFullName(fullName ?? '');
    if (!nameCheck.valid) {
      res.status(400).json({ error: nameCheck.message || 'Invalid Full Name.' });
      return;
    }
    const courseCheck = validateCourseYear(courseYear ?? '');
    if (!courseCheck.valid) {
      res.status(400).json({ error: courseCheck.message || 'Invalid Course & Year.' });
      return;
    }
    const pwCheck = validatePassword(password ?? '');
    if (!pwCheck.valid) {
      res.status(400).json({ error: pwCheck.message || 'Invalid password.' });
      return;
    }
    try {
      const id = `stu-${Date.now()}`;
      await pool.execute<ResultSetHeader>(
        'INSERT INTO students (id, student_id, full_name, course_year, password_hash, is_blocked, registered_at) VALUES (?, ?, ?, ?, ?, 0, ?)',
        [
          id,
          studentId.trim(),
          fullName.trim().replace(/\s+/g, ' '),
          courseYear.trim().replace(/\s+/g, ' '),
          hashPassword(password),
          todayISO(),
        ]
      );
      res.status(201).json({ token: signToken({ role: 'student', sub: studentId.trim() }) });
    } catch {
      res.status(409).json({ error: 'Student ID already exists or registration failed.' });
    }
  });

  app.post('/api/auth/student/login', async (req: Request, res: Response) => {
    const { studentId, password } = req.body as Record<string, string>;
    if (!studentId?.trim() || !password || password.trim().length === 0 || /\s/.test(password)) {
      res.status(400).json({ error: 'Valid Student ID and non-whitespace password are required.' });
      return;
    }
    try {
      const [rows] = await pool.execute<RowDataPacket[]>(
        'SELECT id, student_id, full_name, course_year, password_hash, is_blocked, blocked_reason FROM students WHERE student_id = ? LIMIT 1',
        [studentId.trim()]
      );
      const student = rows[0];
      if (!student || !student.password_hash || !verifyPassword(password, String(student.password_hash))) {
        res.status(401).json({ error: 'Invalid Student ID or password.' });
        return;
      }
      res.json({
        token: signToken({ role: 'student', sub: String(student.student_id) }),
        student: {
          id: student.id,
          studentId: student.student_id,
          fullName: student.full_name,
          courseYear: student.course_year,
          isBlocked: Boolean(student.is_blocked),
          blockedReason: student.blocked_reason || undefined,
        },
      });
    } catch {
      res.status(500).json({ error: 'Authentication query failed.' });
    }
  });

  app.get('/api/equipment', requireAuth, async (_req: AuthedRequest, res: Response) => {
    try {
      const [rows] = await pool.execute<RowDataPacket[]>(
        'SELECT id, asset_code AS assetCode, name, category, specs, total_quantity AS totalQuantity, available_quantity AS availableQuantity, condition_status AS `condition`, location, image_url AS imageUrl, DATE_FORMAT(updated_at, "%Y-%m-%d") AS updatedAt FROM equipment ORDER BY created_at DESC'
      );
      res.json(rows);
    } catch {
      res.status(500).json({ error: 'Failed to load equipment.' });
    }
  });

  app.post('/api/equipment', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    const { assetCode, name, category, specs, totalQuantity, condition, location, imageUrl } = req.body as {
      assetCode?: string;
      name?: string;
      category?: string;
      specs?: string;
      totalQuantity?: number;
      condition?: string;
      location?: string;
      imageUrl?: string;
    };
    const validConditions = ['Good', 'Damaged', 'Under Repair'];
    const qty = Number(totalQuantity);
    const cleanCode = (assetCode ?? '').trim().toUpperCase();
    const cleanName = (name ?? '').trim().replace(/\s+/g, ' ');
    const cleanSpecs = (specs ?? '').trim().replace(/\s+/g, ' ');
    const cleanLoc = (location ?? '').trim().replace(/\s+/g, ' ');
    const cleanCat = (category ?? '').trim().replace(/\s+/g, ' ').slice(0, 80);
    const cleanCond = validConditions.includes(condition ?? '') ? condition! : 'Good';

    const codeCheck = validateAssetCode(cleanCode);
    const catCheck = validateMeaningfulText(cleanCat, 'Category', 2, 80);
    const nameCheck = validateMeaningfulText(cleanName, 'Equipment Name', 3, 160);
    const specsCheck = validateMeaningfulText(cleanSpecs, 'Specifications', 4, 500);
    const locCheck = validateMeaningfulText(cleanLoc, 'Storage Location', 3, 160);
    if (!codeCheck.valid || !catCheck.valid || !nameCheck.valid || !specsCheck.valid || !locCheck.valid || !Number.isInteger(qty) || qty < 1 || qty > 10000) {
      res.status(400).json({ error: codeCheck.message || catCheck.message || nameCheck.message || specsCheck.message || locCheck.message || 'Valid asset code, category, name, specs, location, and quantity (1-10000) required.' });
      return;
    }
    const cleanImage = imageUrl?.trim();
    if (cleanImage && cleanImage.length > 200000) {
      res.status(400).json({ error: 'Image payload exceeds 200KB limit.' });
      return;
    }

    const id = `eq-${Date.now()}`;
    try {
      await pool.execute<ResultSetHeader>(
        'INSERT INTO equipment (id, asset_code, name, category, specs, total_quantity, available_quantity, condition_status, location, image_url, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        [
          id,
          cleanCode,
          cleanName,
          cleanCat,
          cleanSpecs,
          qty,
          qty,
          cleanCond,
          cleanLoc,
          cleanImage || null,
          todayISO(),
        ]
      );
      res.status(201).json({ id });
    } catch {
      res.status(500).json({ error: 'Failed to insert equipment.' });
    }
  });

  app.get('/api/requests', requireAuth, async (req: AuthedRequest, res: Response) => {
    if (!req.session) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    try {
      if (req.session.role === 'admin') {
        const [rows] = await pool.execute<RowDataPacket[]>(
          'SELECT id, student_id AS studentId, student_name AS studentName, equipment_id AS equipmentId, equipment_name AS equipmentName, equipment_category AS equipmentCategory, quantity, DATE_FORMAT(borrow_date, "%Y-%m-%d") AS borrowDate, DATE_FORMAT(return_date, "%Y-%m-%d") AS returnDate, purpose, status, DATE_FORMAT(created_at, "%Y-%m-%d") AS createdAt FROM borrow_requests ORDER BY created_at DESC'
        );
        res.json(rows);
        return;
      }
      const [rows] = await pool.execute<RowDataPacket[]>(
        'SELECT id, student_id AS studentId, student_name AS studentName, equipment_id AS equipmentId, equipment_name AS equipmentName, equipment_category AS equipmentCategory, quantity, DATE_FORMAT(borrow_date, "%Y-%m-%d") AS borrowDate, DATE_FORMAT(return_date, "%Y-%m-%d") AS returnDate, purpose, status, DATE_FORMAT(created_at, "%Y-%m-%d") AS createdAt FROM borrow_requests WHERE student_id = ? ORDER BY created_at DESC',
        [req.session.sub]
      );
      res.json(rows);
    } catch {
      res.status(500).json({ error: 'Failed to load borrow requests.' });
    }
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
    const qty = Number(quantity);
    const cleanPurpose = (purpose ?? '').trim().replace(/\s+/g, ' ');
    const purposeCheck = validateMeaningfulText(cleanPurpose, 'Borrow Purpose', 5, 500);
    if (!equipmentId?.trim() || !Number.isInteger(qty) || qty < 1 || !borrowDate || borrowDate < todayISO() || !returnDate || returnDate < borrowDate || !purposeCheck.valid) {
      res.status(400).json({ error: purposeCheck.message || 'Invalid borrow request fields.' });
      return;
    }
    try {
      const [stuRows] = await pool.execute<RowDataPacket[]>(
        'SELECT student_id, full_name, is_blocked FROM students WHERE student_id = ? LIMIT 1',
        [req.session.sub]
      );
      const student = stuRows[0];
      if (!student || student.is_blocked) {
        res.status(403).json({ error: 'Student account not found or blocked.' });
        return;
      }
      const [eqRows] = await pool.execute<RowDataPacket[]>(
        'SELECT id, name, category, available_quantity, condition_status FROM equipment WHERE id = ? LIMIT 1',
        [equipmentId.trim()]
      );
      const item = eqRows[0];
      if (!item || item.condition_status !== 'Good' || Number(item.available_quantity) < qty) {
        res.status(400).json({ error: 'Equipment unavailable or insufficient stock.' });
        return;
      }
      const reqId = `REQ-${Date.now()}`;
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
          cleanPurpose.slice(0, 500),
          'Pending',
          todayISO(),
        ]
      );
      res.status(201).json({ id: reqId });
    } catch {
      res.status(500).json({ error: 'Failed to submit borrow request.' });
    }
  });

  app.post('/api/requests/:id/approve', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    const requestId = req.params.id;
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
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

      const [eqRows] = await conn.execute<RowDataPacket[]>(
        'SELECT * FROM equipment WHERE id = ? FOR UPDATE',
        [requestRow.equipment_id]
      );
      const equipRow = eqRows[0];
      if (!equipRow || equipRow.condition_status !== 'Good' || Number(equipRow.available_quantity) < Number(requestRow.quantity)) {
        await conn.rollback();
        res.status(400).json({ error: 'Equipment unavailable or insufficient stock.' });
        return;
      }

      await conn.execute(
        'UPDATE equipment SET available_quantity = available_quantity - ?, updated_at = ? WHERE id = ?',
        [requestRow.quantity, todayISO(), equipRow.id]
      );
      await conn.execute(
        'UPDATE borrow_requests SET status = ?, approved_at = ? WHERE id = ?',
        ['Approved', todayISO(), requestId]
      );
      await conn.execute(
        'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary, equipment_name, student_id, status_after) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        [
          `LOG-${Date.now()}`,
          nowLabel(),
          req.session?.sub || 'admin',
          'REQUEST_APPROVED',
          `Approved ${requestId} for ${requestRow.student_name}`,
          equipRow.name,
          requestRow.student_id,
          'Approved',
        ]
      );
      await conn.commit();
      res.json({ ok: true });
    } catch {
      await conn.rollback();
      res.status(500).json({ error: 'Failed to approve borrow request.' });
    } finally {
      conn.release();
    }
  });

  app.post('/api/requests/:id/return', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    const requestId = req.params.id;
    const { returnCondition, adminNote } = req.body as { returnCondition?: string; adminNote?: string };
    const validConditions = ['Good', 'Damaged', 'Under Repair'];
    const cleanCond = validConditions.includes(returnCondition ?? '') ? returnCondition! : 'Good';

    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      const [reqRows] = await conn.execute<RowDataPacket[]>(
        'SELECT * FROM borrow_requests WHERE id = ? FOR UPDATE',
        [requestId]
      );
      const requestRow = reqRows[0];
      if (!requestRow || (requestRow.status !== 'Borrowed' && requestRow.status !== 'Overdue')) {
        await conn.rollback();
        res.status(400).json({ error: 'Only Borrowed or Overdue requests can be returned.' });
        return;
      }
      await conn.execute(
        'UPDATE equipment SET available_quantity = LEAST(total_quantity, available_quantity + ?), condition_status = ?, updated_at = ? WHERE id = ?',
        [requestRow.quantity, cleanCond, todayISO(), requestRow.equipment_id]
      );
      await conn.execute(
        'UPDATE borrow_requests SET status = ?, returned_at = ?, return_condition = ?, admin_note = ? WHERE id = ?',
        ['Returned', todayISO(), cleanCond, adminNote?.trim().slice(0, 500) || null, requestId]
      );
      await conn.execute(
        'INSERT INTO transaction_logs (id, timestamp_label, actor, action, summary, equipment_name, student_id, status_after) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        [
          `LOG-${Date.now()}`,
          nowLabel(),
          req.session?.sub || 'admin',
          'MARKED_RETURNED',
          `Returned ${requestId} (${cleanCond})`,
          requestRow.equipment_name,
          requestRow.student_id,
          'Returned',
        ]
      );
      await conn.commit();
      res.json({ ok: true });
    } catch {
      await conn.rollback();
      res.status(500).json({ error: 'Failed to mark request as returned.' });
    } finally {
      conn.release();
    }
  });

  const vite = await createViteServer({
    server: { middlewareMode: true },
    appType: 'spa',
  });
  app.use(vite.middlewares);

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`LabVault MariaDB/MySQL server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start MariaDB server:', err);
  process.exit(1);
});
