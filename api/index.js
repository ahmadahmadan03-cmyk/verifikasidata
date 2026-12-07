import { createClient } from '@libsql/client';
import crypto from 'node:crypto';

const COOKIE_NAME = 'ptk_verif_session';
const SESSION_TTL_SECONDS = 60 * 60 * 8; // 8 jam
const MAX_FILE_BYTES = 2 * 1024 * 1024; // 2 MB
const MAX_LOGIN_ATTEMPTS = 5;
const LOCK_DURATION_MS = 15 * 60 * 1000; // 15 menit

const ALLOWED_MIMES = new Set(['application/pdf', 'image/jpeg', 'image/png']);
const ALLOWED_PTK_STATUS = new Set(['Aktif', 'Tidak Aktif', 'Mengundurkan Diri']);

let dbClient = null;
function getDb() {
  if (!dbClient) {
    const url = process.env.TURSO_DATABASE_URL;
    const authToken = process.env.TURSO_AUTH_TOKEN;
    if (!url || !authToken) {
      throw new Error('Environment variable TURSO_DATABASE_URL / TURSO_AUTH_TOKEN belum diatur.');
    }
    dbClient = createClient({ url, authToken });
  }
  return dbClient;
}

function getJwtSecret() {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret.length < 16) {
    throw new Error('Environment variable JWT_SECRET wajib diisi minimal 16 karakter.');
  }
  return secret;
}

function getNowWib() {
  const now = new Date();
  const datePart = new Intl.DateTimeFormat('id-ID', {
    timeZone: 'Asia/Jakarta',
    day: '2-digit',
    month: 'short',
    year: 'numeric'
  }).format(now);
  const timePart = new Intl.DateTimeFormat('id-ID', {
    timeZone: 'Asia/Jakarta',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false
  }).format(now);
  return `${datePart}, ${timePart.replace('.', ':')} WIB`;
}

function generateId(prefix) {
  return `${prefix}-${Date.now()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derivedBuf = crypto.scryptSync(String(password), salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

function b64url(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function signToken(payload) {
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = b64url(
    JSON.stringify({
      ...payload,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS
    })
  );
  const sig = crypto
    .createHmac('sha256', getJwtSecret())
    .update(`${header}.${body}`)
    .digest('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
  return `${header}.${body}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = crypto
    .createHmac('sha256', getJwtSecret())
    .update(`${header}.${body}`)
    .digest('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');

  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const decoded = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!decoded.exp || decoded.exp < Math.floor(Date.now() / 1000)) return null;
    return decoded;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const cookies = {};
  header.split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx > -1) {
      const k = part.slice(0, idx).trim();
      const v = decodeURIComponent(part.slice(idx + 1).trim());
      cookies[k] = v;
    }
  });
  return cookies;
}

function setSessionCookie(req, res, token) {
  const isHttps = req.headers['x-forwarded-proto'] === 'https' || process.env.NODE_ENV === 'production';
  const attrs = [
    `${COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${SESSION_TTL_SECONDS}`
  ];
  if (isHttps) attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}

function clearSessionCookie(req, res) {
  const isHttps = req.headers['x-forwarded-proto'] === 'https' || process.env.NODE_ENV === 'production';
  const attrs = [`${COOKIE_NAME}=`, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
  if (isHttps) attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || 'unknown';
}

function validateFileUpload(fileObj) {
  if (!fileObj || !fileObj.fileName || !fileObj.mimeType || !fileObj.base64Data) {
    return { ok: false, error: 'Data file tidak lengkap.' };
  }
  if (!ALLOWED_MIMES.has(fileObj.mimeType)) {
    return { ok: false, error: 'Format file hanya boleh PDF, JPG, atau PNG.' };
  }

  const cleanBase64 = String(fileObj.base64Data).replace(/^data:[^;]+;base64,/, '');
  const buffer = Buffer.from(cleanBase64, 'base64');

  if (buffer.length === 0 || buffer.length > MAX_FILE_BYTES) {
    return { ok: false, error: 'Ukuran file maksimal 2 MB.' };
  }

  // Validasi Magic Bytes (mencegah file palsu)
  const isPdf = buffer.slice(0, 5).toString('ascii') === '%PDF-';
  const isPng = buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47;
  const isJpg = buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;

  if (
    (fileObj.mimeType === 'application/pdf' && !isPdf) ||
    (fileObj.mimeType === 'image/png' && !isPng) ||
    (fileObj.mimeType === 'image/jpeg' && !isJpg)
  ) {
    return { ok: false, error: 'Isi file tidak cocok dengan format PDF/JPG/PNG yang valid.' };
  }

  const safeName = String(fileObj.fileName).replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 120);
  return {
    ok: true,
    fileName: safeName,
    mimeType: fileObj.mimeType,
    fileSize: buffer.length,
    cleanBase64
  };
}

async function addLog(db, text, type = 'info', actorRole = null, actorId = null) {
  await db.execute({
    sql: `INSERT INTO activity_logs (id, time_label, text, type, actor_role, actor_id, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?)`,
    args: [generateId('LOG'), getNowWib(), text, type, actorRole, actorId, Date.now()]
  });
}

async function ensureInitialAdmin(db) {
  const existing = await db.execute('SELECT COUNT(*) AS cnt FROM admins');
  const count = Number(existing.rows[0]?.cnt || 0);
  if (count === 0) {
    const initPass = process.env.ADMIN_INIT_PASSWORD;
    if (!initPass || initPass.length < 8) {
      throw new Error('Tabel admins kosong dan ADMIN_INIT_PASSWORD (min. 8 karakter) belum diatur di Vercel.');
    }
    await db.execute({
      sql: `INSERT INTO admins (id, username, password_hash, full_name, is_active, created_at)
            VALUES (?, ?, ?, ?, 1, ?)`,
      args: ['ADM-001', 'admin_dinas', hashPassword(initPass), 'Administrator Dinas', getNowWib()]
    });
  }
}

async function checkBruteForce(db, key) {
  const res = await db.execute({
    sql: 'SELECT attempts, locked_until FROM login_attempts WHERE attempt_key = ?',
    args: [key]
  });
  if (res.rows.length === 0) return { locked: false };
  const lockedUntil = Number(res.rows[0].locked_until || 0);
  if (lockedUntil > Date.now()) {
    const mins = Math.ceil((lockedUntil - Date.now()) / 60000);
    return { locked: true, message: `Terlalu banyak percobaan gagal. Coba lagi dalam ${mins} menit.` };
  }
  return { locked: false };
}

async function recordFailedLogin(db, key) {
  const res = await db.execute({
    sql: 'SELECT attempts FROM login_attempts WHERE attempt_key = ?',
    args: [key]
  });
  const nextAttempts = (Number(res.rows[0]?.attempts || 0) % MAX_LOGIN_ATTEMPTS) + 1;
  const lockedUntil = nextAttempts >= MAX_LOGIN_ATTEMPTS ? Date.now() + LOCK_DURATION_MS : 0;

  await db.execute({
    sql: `INSERT INTO login_attempts (attempt_key, attempts, locked_until, updated_at)
          VALUES (?, ?, ?, ?)
          ON CONFLICT(attempt_key) DO UPDATE SET
            attempts = excluded.attempts,
            locked_until = excluded.locked_until,
            updated_at = excluded.updated_at`,
    args: [key, nextAttempts, lockedUntil, Date.now()]
  });
}

async function clearFailedLogin(db, key) {
  await db.execute({
    sql: 'DELETE FROM login_attempts WHERE attempt_key = ?',
    args: [key]
  });
}

async function getSettings(db) {
  const res = await db.execute('SELECT dinas_name, announcement, deadline, updated_at FROM settings WHERE id = 1');
  if (res.rows.length === 0) {
    return {
      dinasName: 'Dinas Pendidikan',
      announcement: 'Belum ada pengumuman.',
      deadline: '',
      updatedAt: '-'
    };
  }
  const r = res.rows[0];
  return {
    dinasName: r.dinas_name,
    announcement: r.announcement,
    deadline: r.deadline,
    updatedAt: r.updated_at
  };
}

function isPastDeadline(deadlineStr) {
  if (!deadlineStr) return false;
  const target = new Date(`${deadlineStr}:00+07:00`).getTime();
  if (Number.isNaN(target)) return false;
  return Date.now() > target;
}

function mapSchoolRow(r) {
  return {
    id: r.id,
    npsn: r.npsn,
    name: r.name,
    jenjang: r.jenjang,
    kecamatan: r.kecamatan,
    principal: r.principal,
    operatorName: r.operator_name,
    username: r.username,
    submissionStatus: r.submission_status,
    sptjmDocId: r.sptjm_doc_id || null,
    sptjmFile: r.sptjm_file || null,
    sptjmUploadedAt: r.sptjm_uploaded_at || null,
    dinasVerifiedAt: r.dinas_verified_at || null,
    dinasNote: r.dinas_note || ''
  };
}

function mapPtkRow(r) {
  return {
    id: r.id,
    schoolId: r.school_id,
    nik: r.nik,
    nuptk: r.nuptk || '',
    name: r.name,
    position: r.position,
    status: r.status,
    notes: r.notes || '',
    resignationDocId: r.resignation_doc_id || null,
    resignationLetter: r.resignation_letter || null,
    verifiedBySchool: Number(r.verified_by_school) === 1,
    updatedAt: r.updated_at
  };
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');

  try {
    const db = getDb();
    const action = req.query.action || '';
    const cookies = parseCookies(req);
    const session = verifyToken(cookies[COOKIE_NAME]);

    // 1. PUBLIC INFO (Hanya pengumuman & deadline untuk halaman login)
    if (req.method === 'GET' && action === 'public_info') {
      const settings = await getSettings(db);
      return res.status(200).json({ ok: true, settings });
    }

    // 2. LOGIN (Admin Dinas / Sekolah)
    if (req.method === 'POST' && action === 'login') {
      const { role, username, password } = req.body || {};
      const cleanUser = String(username || '').trim();
      const cleanPass = String(password || '');

      if (!cleanUser || !cleanPass || !['admin_dinas', 'sekolah'].includes(role)) {
        return res.status(400).json({ ok: false, error: 'Role, username/NPSN, dan password wajib diisi.' });
      }

      const attemptKey = `${getClientIp(req)}:${role}:${cleanUser.toLowerCase()}`;
      const lockCheck = await checkBruteForce(db, attemptKey);
      if (lockCheck.locked) {
        return res.status(429).json({ ok: false, error: lockCheck.message });
      }

      if (role === 'admin_dinas') {
        await ensureInitialAdmin(db);
        const found = await db.execute({
          sql: 'SELECT id, username, password_hash, full_name FROM admins WHERE username = ? AND is_active = 1',
          args: [cleanUser]
        });
        const admin = found.rows[0];
        if (!admin || !verifyPassword(cleanPass, admin.password_hash)) {
          await recordFailedLogin(db, attemptKey);
          return res.status(401).json({ ok: false, error: 'Username atau password Administrator Dinas salah.' });
        }

        await clearFailedLogin(db, attemptKey);
        const token = signToken({
          role: 'admin_dinas',
          userId: admin.id,
          userName: admin.full_name,
          schoolId: null
        });
        setSessionCookie(req, res, token);
        await addLog(db, `${admin.full_name} masuk ke sistem.`, 'info', 'admin_dinas', admin.id);
        return res.status(200).json({ ok: true, role: 'admin_dinas', userName: admin.full_name });
      }

      // Login Sekolah (bisa pakai username atau NPSN)
      const foundSchool = await db.execute({
        sql: 'SELECT id, name, username, password_hash FROM schools WHERE username = ? OR npsn = ?',
        args: [cleanUser, cleanUser]
      });
      const sch = foundSchool.rows[0];
      if (!sch || !verifyPassword(cleanPass, sch.password_hash)) {
        await recordFailedLogin(db, attemptKey);
        return res.status(401).json({ ok: false, error: 'Username/NPSN atau password sekolah salah.' });
      }

      await clearFailedLogin(db, attemptKey);
      const token = signToken({
        role: 'sekolah',
        userId: sch.id,
        userName: sch.name,
        schoolId: sch.id
      });
      setSessionCookie(req, res, token);
      await addLog(db, `Verifikator ${sch.name} masuk ke sistem.`, 'info', 'sekolah', sch.id);
      return res.status(200).json({ ok: true, role: 'sekolah', userName: sch.name, schoolId: sch.id });
    }

    // 3. LOGOUT
    if (req.method === 'POST' && action === 'logout') {
      clearSessionCookie(req, res);
      return res.status(200).json({ ok: true });
    }

    // === SEMUA ENDPOINT DI BAWAH INI WAJIB LOGIN ===
    if (!session) {
      return res.status(401).json({ ok: false, error: 'Sesi tidak valid atau telah berakhir. Silakan login kembali.' });
    }

    // 4. BOOTSTRAP STATE (Data disesuaikan dengan Role)
    if (req.method === 'GET' && action === 'bootstrap') {
      const settings = await getSettings(db);

      if (session.role === 'admin_dinas') {
        const [schoolsRes, ptkRes, logsRes] = await Promise.all([
          db.execute('SELECT * FROM schools ORDER BY name ASC'),
          db.execute('SELECT * FROM ptk_list ORDER BY name ASC'),
          db.execute('SELECT id, time_label, text, type FROM activity_logs ORDER BY created_at DESC LIMIT 40')
        ]);

        return res.status(200).json({
          ok: true,
          session: {
            isAuthenticated: true,
            role: 'admin_dinas',
            userName: session.userName,
            schoolId: null
          },
          settings,
          schools: schoolsRes.rows.map(mapSchoolRow),
          ptkList: ptkRes.rows.map(mapPtkRow),
          activityLogs: logsRes.rows.map((l) => ({
            id: l.id,
            time: l.time_label,
            text: l.text,
            type: l.type
          }))
        });
      }

      // Role Sekolah: hanya mengambil data sekolah sendiri!
      const [schoolRes, ptkRes] = await Promise.all([
        db.execute({ sql: 'SELECT * FROM schools WHERE id = ?', args: [session.schoolId] }),
        db.execute({ sql: 'SELECT * FROM ptk_list WHERE school_id = ? ORDER BY name ASC', args: [session.schoolId] })
      ]);

      return res.status(200).json({
        ok: true,
        session: {
          isAuthenticated: true,
          role: 'sekolah',
          userName: session.userName,
          schoolId: session.schoolId
        },
        settings,
        schools: schoolRes.rows.map(mapSchoolRow),
        ptkList: ptkRes.rows.map(mapPtkRow),
        activityLogs: []
      });
    }

    // 5. DOWNLOAD DOKUMEN ASLI (SPTJM / Surat Pengunduran Diri)
    if (req.method === 'GET' && action === 'download_document') {
      const docId = String(req.query.id || '').trim();
      if (!docId) return res.status(400).json({ ok: false, error: 'ID dokumen wajib disertakan.' });

      const docRes = await db.execute({
        sql: 'SELECT school_id, file_name, mime_type, file_base64 FROM documents WHERE id = ?',
        args: [docId]
      });
      const doc = docRes.rows[0];
      if (!doc) return res.status(404).json({ ok: false, error: 'Dokumen tidak ditemukan.' });

      if (session.role === 'sekolah' && doc.school_id !== session.schoolId) {
        return res.status(403).json({ ok: false, error: 'Akses ditolak untuk dokumen sekolah lain.' });
      }

      const fileBuffer = Buffer.from(doc.file_base64, 'base64');
      res.setHeader('Content-Type', doc.mime_type);
      res.setHeader('Content-Disposition', `attachment; filename="${doc.file_name}"`);
      return res.status(200).send(fileBuffer);
    }

    // 6. GANTI PASSWORD AKUN SENDIRI (Admin & Sekolah)
    if (req.method === 'POST' && action === 'change_password') {
      const { oldPassword, newPassword } = req.body || {};
      if (!oldPassword || !newPassword || String(newPassword).length < 8) {
        return res.status(400).json({ ok: false, error: 'Password baru minimal 8 karakter.' });
      }

      const table = session.role === 'admin_dinas' ? 'admins' : 'schools';
      const userRes = await db.execute({
        sql: `SELECT password_hash FROM ${table} WHERE id = ?`,
        args: [session.userId]
      });
      if (!userRes.rows[0] || !verifyPassword(oldPassword, userRes.rows[0].password_hash)) {
        return res.status(400).json({ ok: false, error: 'Password lama tidak sesuai.' });
      }

      await db.execute({
        sql: `UPDATE ${table} SET password_hash = ? WHERE id = ?`,
        args: [hashPassword(newPassword), session.userId]
      });
      return res.status(200).json({ ok: true, message: 'Password berhasil diperbarui.' });
    }

    // =========================================================================
    // ENDPOINT KHUSUS SEKOLAH (VERIFIKATOR)
    // =========================================================================
    if (req.method === 'POST' && action === 'verify_ptk') {
      if (session.role !== 'sekolah') {
        return res.status(403).json({ ok: false, error: 'Hanya akun sekolah yang dapat memverifikasi PTK.' });
      }

      const { ptkId, status, notes, resignationFile } = req.body || {};
      if (!ptkId || !ALLOWED_PTK_STATUS.has(status) || !String(notes || '').trim()) {
        return res.status(400).json({ ok: false, error: 'Status keaktifan dan keterangan wajib diisi dengan valid.' });
      }

      const [settings, schoolRes, ptkRes] = await Promise.all([
        getSettings(db),
        db.execute({ sql: 'SELECT id, name, submission_status FROM schools WHERE id = ?', args: [session.schoolId] }),
        db.execute({
          sql: 'SELECT id, name, school_id, resignation_doc_id, resignation_letter FROM ptk_list WHERE id = ?',
          args: [ptkId]
        })
      ]);

      const sch = schoolRes.rows[0];
      const ptk = ptkRes.rows[0];
      if (!sch || !ptk || ptk.school_id !== session.schoolId) {
        return res.status(403).json({ ok: false, error: 'Data PTK tidak ditemukan atau bukan milik sekolah Anda.' });
      }

      if (isPastDeadline(settings.deadline) && sch.submission_status !== 'revision') {
        return res.status(403).json({ ok: false, error: 'Batas waktu verifikasi telah berakhir.' });
      }

      let nextDocId = ptk.resignation_doc_id || null;
      let nextFileName = ptk.resignation_letter || null;
      const nowStr = getNowWib();

      if (status === 'Mengundurkan Diri') {
        if (resignationFile) {
          const valid = validateFileUpload(resignationFile);
          if (!valid.ok) return res.status(400).json({ ok: false, error: valid.error });

          const newDocId = generateId('DOC');
          await db.execute({
            sql: `INSERT INTO documents (id, school_id, doc_type, file_name, mime_type, file_size, file_base64, uploaded_at)
                  VALUES (?, ?, 'resignation_letter', ?, ?, ?, ?, ?)`,
            args: [newDocId, session.schoolId, valid.fileName, valid.mimeType, valid.fileSize, valid.cleanBase64, nowStr]
          });
          nextDocId = newDocId;
          nextFileName = valid.fileName;
        }
        if (!nextDocId) {
          return res.status(400).json({
            ok: false,
            error: 'Surat Pengunduran Diri (PDF/JPG/PNG) wajib diunggah untuk PTK yang Mengundurkan Diri.'
          });
        }
      } else {
        nextDocId = null;
        nextFileName = null;
      }

      await db.execute({
        sql: `UPDATE ptk_list
              SET status = ?, notes = ?, resignation_doc_id = ?, resignation_letter = ?, verified_by_school = 1, updated_at = ?
              WHERE id = ? AND school_id = ?`,
        args: [status, String(notes).trim(), nextDocId, nextFileName, nowStr, ptk.id, session.schoolId]
      });

      if (sch.submission_status === 'approved') {
        await db.execute({
          sql: `UPDATE schools SET submission_status = 'submitted', dinas_verified_at = NULL WHERE id = ?`,
          args: [session.schoolId]
        });
      }

      await addLog(
        db,
        `Sekolah ${sch.name} memperbarui verifikasi PTK "${ptk.name}" menjadi ${status}.`,
        'info',
        'sekolah',
        session.schoolId
      );

      return res.status(200).json({ ok: true, message: `Data verifikasi PTK "${ptk.name}" berhasil disimpan.` });
    }

    if (req.method === 'POST' && action === 'upload_sptjm') {
      if (session.role !== 'sekolah') {
        return res.status(403).json({ ok: false, error: 'Hanya akun sekolah yang dapat mengunggah SPTJM.' });
      }

      const { sptjmFile } = req.body || {};
      const [settings, schoolRes, countRes] = await Promise.all([
        getSettings(db),
        db.execute({ sql: 'SELECT id, name, submission_status FROM schools WHERE id = ?', args: [session.schoolId] }),
        db.execute({
          sql: `SELECT COUNT(*) AS total,
                       SUM(CASE WHEN verified_by_school = 1 THEN 1 ELSE 0 END) AS verified
                FROM ptk_list WHERE school_id = ?`,
          args: [session.schoolId]
        })
      ]);

      const sch = schoolRes.rows[0];
      if (!sch) return res.status(404).json({ ok: false, error: 'Sekolah tidak ditemukan.' });

      if (isPastDeadline(settings.deadline) && sch.submission_status !== 'revision') {
        return res.status(403).json({ ok: false, error: 'Batas waktu pengiriman SPTJM telah berakhir.' });
      }

      const total = Number(countRes.rows[0]?.total || 0);
      const verified = Number(countRes.rows[0]?.verified || 0);
      if (total === 0 || verified < total) {
        return res.status(400).json({
          ok: false,
          error: `Upload SPTJM terkunci: baru ${verified} dari ${total} PTK Non-ASN yang diverifikasi.`
        });
      }

      const valid = validateFileUpload(sptjmFile);
      if (!valid.ok) return res.status(400).json({ ok: false, error: valid.error });

      const nowStr = getNowWib();
      const docId = generateId('DOC');

      await db.batch([
        {
          sql: `INSERT INTO documents (id, school_id, doc_type, file_name, mime_type, file_size, file_base64, uploaded_at)
                VALUES (?, ?, 'sptjm', ?, ?, ?, ?, ?)`,
          args: [docId, session.schoolId, valid.fileName, valid.mimeType, valid.fileSize, valid.cleanBase64, nowStr]
        },
        {
          sql: `UPDATE schools
                SET sptjm_doc_id = ?, sptjm_file = ?, sptjm_uploaded_at = ?, submission_status = 'submitted', dinas_verified_at = NULL
                WHERE id = ?`,
          args: [docId, valid.fileName, nowStr, session.schoolId]
        }
      ]);

      await addLog(
        db,
        `${sch.name} mengunggah SPTJM (${valid.fileName}) dan mengirimkan hasil verifikasi ke Dinas.`,
        'info',
        'sekolah',
        session.schoolId
      );

      return res.status(200).json({ ok: true, message: `SPTJM dan hasil verifikasi ${sch.name} berhasil dikirim ke Dinas.` });
    }

    // =========================================================================
    // ENDPOINT KHUSUS ADMINISTRATOR DINAS
    // =========================================================================
    if (session.role !== 'admin_dinas') {
      return res.status(403).json({ ok: false, error: 'Akses khusus Administrator Dinas.' });
    }

    if (req.method === 'POST' && action === 'update_settings') {
      const { dinasName, deadline, announcement } = req.body || {};
      if (!String(dinasName || '').trim() || !String(announcement || '').trim() || !deadline) {
        return res.status(400).json({ ok: false, error: 'Nama dinas, batas waktu, dan pengumuman wajib diisi.' });
      }

      const nowStr = getNowWib();
      await db.execute({
        sql: `INSERT INTO settings (id, dinas_name, announcement, deadline, updated_at)
              VALUES (1, ?, ?, ?, ?)
              ON CONFLICT(id) DO UPDATE SET
                dinas_name = excluded.dinas_name,
                announcement = excluded.announcement,
                deadline = excluded.deadline,
                updated_at = excluded.updated_at`,
        args: [String(dinasName).trim(), String(announcement).trim(), String(deadline).trim(), nowStr]
      });

      await addLog(db, 'Admin Dinas memperbarui pengumuman dan batas waktu verifikasi.', 'info', 'admin_dinas', session.userId);
      return res.status(200).json({ ok: true, message: 'Pengaturan berhasil disimpan.' });
    }

    if (req.method === 'POST' && action === 'create_school') {
      const { npsn, name, jenjang, kecamatan, principal, username, password } = req.body || {};
      const cleanNpsn = String(npsn || '').trim();
      const cleanName = String(name || '').trim();
      const cleanUser = String(username || '').trim();
      const cleanPass = String(password || '');

      if (!cleanNpsn || !cleanName || !cleanUser || cleanPass.length < 6) {
        return res.status(400).json({ ok: false, error: 'NPSN, Nama Sekolah, Username, dan Password (min. 6 karakter) wajib diisi.' });
      }

      const dup = await db.execute({
        sql: 'SELECT id FROM schools WHERE npsn = ? OR username = ?',
        args: [cleanNpsn, cleanUser]
      });
      if (dup.rows.length > 0) {
        return res.status(409).json({ ok: false, error: 'NPSN atau Username sekolah sudah terdaftar.' });
      }

      await db.execute({
        sql: `INSERT INTO schools (id, npsn, name, jenjang, kecamatan, principal, operator_name, username, password_hash, created_at)
              VALUES (?, ?, ?, ?, ?, ?, 'Operator Sekolah', ?, ?, ?)`,
        args: [
          generateId('SCH'),
          cleanNpsn,
          cleanName,
          String(jenjang || 'SD').trim(),
          String(kecamatan || '-').trim(),
          String(principal || 'Kepala Sekolah').trim(),
          cleanUser,
          hashPassword(cleanPass),
          getNowWib()
        ]
      });

      await addLog(db, `Admin Dinas membuat akun sekolah baru: ${cleanName} (NPSN ${cleanNpsn}).`, 'success', 'admin_dinas', session.userId);
      return res.status(200).json({ ok: true, message: `Akun sekolah "${cleanName}" berhasil dibuat.` });
    }

    if (req.method === 'POST' && action === 'reset_school_password') {
      const { schoolId, newPassword } = req.body || {};
      if (!schoolId || String(newPassword || '').length < 6) {
        return res.status(400).json({ ok: false, error: 'ID sekolah dan password baru (min. 6 karakter) wajib diisi.' });
      }

      await db.execute({
        sql: 'UPDATE schools SET password_hash = ? WHERE id = ?',
        args: [hashPassword(newPassword), schoolId]
      });
      await addLog(db, `Admin Dinas mereset password akun sekolah (${schoolId}).`, 'warning', 'admin_dinas', session.userId);
      return res.status(200).json({ ok: true, message: 'Password akun sekolah berhasil direset.' });
    }

    if (req.method === 'POST' && action === 'import_schools') {
      const rows = Array.isArray(req.body?.rows) ? req.body.rows : [];
      if (rows.length === 0) return res.status(400).json({ ok: false, error: 'Data akun sekolah kosong.' });

      const statements = [];
      const nowStr = getNowWib();
      let prepared = 0;

      for (const r of rows) {
        const npsn = String(r.npsn || '').trim();
        const name = String(r.name || '').trim();
        if (!npsn || !name) continue;
        const username = String(r.username || `sch_${npsn}`).trim();
        const password = String(r.password || `PTK@${npsn}`).trim();

        statements.push({
          sql: `INSERT OR IGNORE INTO schools
                (id, npsn, name, jenjang, kecamatan, principal, operator_name, username, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'Operator Sekolah', ?, ?, ?)`,
          args: [
            generateId('SCH'),
            npsn,
            name,
            String(r.jenjang || 'SD').trim(),
            String(r.kecamatan || '-').trim(),
            String(r.principal || 'Kepala Sekolah').trim(),
            username,
            hashPassword(password),
            nowStr
          ]
        });
        prepared++;
      }

      if (statements.length > 0) {
        const results = await db.batch(statements);
        const inserted = results.reduce((sum, r) => sum + Number(r.rowsAffected || 0), 0);
        await addLog(db, `Admin Dinas mengimpor ${inserted} akun sekolah baru.`, 'success', 'admin_dinas', session.userId);
        return res.status(200).json({
          ok: true,
          inserted,
          skipped: prepared - inserted,
          message: `Import selesai: ${inserted} akun baru ditambahkan (${prepared - inserted} sudah ada/dilewati).`
        });
      }
      return res.status(400).json({ ok: false, error: 'Tidak ada baris valid untuk diimpor.' });
    }

    if (req.method === 'POST' && action === 'import_ptk') {
      const rows = Array.isArray(req.body?.rows) ? req.body.rows : [];
      if (rows.length === 0) return res.status(400).json({ ok: false, error: 'Data PTK kosong.' });

      const schoolsRes = await db.execute('SELECT id, npsn FROM schools');
      const npsnMap = new Map(schoolsRes.rows.map((s) => [String(s.npsn), s.id]));

      const statements = [];
      let skippedNoSchool = 0;
      const nowStr = getNowWib();

      for (const r of rows) {
        const npsn = String(r.npsn || '').trim();
        const nik = String(r.nik || '').trim();
        const name = String(r.name || '').trim();
        if (!npsn || !nik || !name) continue;

        const schoolId = npsnMap.get(npsn);
        if (!schoolId) {
          skippedNoSchool++;
          continue;
        }

        const status = ALLOWED_PTK_STATUS.has(r.status) ? r.status : 'Aktif';
        statements.push({
          sql: `INSERT OR IGNORE INTO ptk_list
                (id, school_id, nik, nuptk, name, position, status, notes, verified_by_school, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
          args: [
            generateId('PTK'),
            schoolId,
            nik,
            String(r.nuptk || '').trim(),
            name,
            String(r.position || 'Guru / Tenaga Kependidikan').trim(),
            status,
            String(r.notes || 'Data diimpor oleh Administrator Dinas.').trim(),
            nowStr
          ]
        });
      }

      let inserted = 0;
      if (statements.length > 0) {
        const results = await db.batch(statements);
        inserted = results.reduce((sum, r) => sum + Number(r.rowsAffected || 0), 0);
      }

      await addLog(db, `Admin Dinas mengimpor ${inserted} data PTK Non-ASN lintas sekolah.`, 'success', 'admin_dinas', session.userId);
      return res.status(200).json({
        ok: true,
        inserted,
        skippedNoSchool,
        message: `Berhasil mengimpor ${inserted} PTK Non-ASN (${skippedNoSchool} dilewati karena NPSN belum terdaftar).`
      });
    }

    if (req.method === 'POST' && action === 'review_school') {
      const { schoolId, decision, note } = req.body || {};
      if (!schoolId || !['approved', 'revision'].includes(decision)) {
        return res.status(400).json({ ok: false, error: 'Parameter review tidak valid.' });
      }

      const schRes = await db.execute({ sql: 'SELECT id, name FROM schools WHERE id = ?', args: [schoolId] });
      const sch = schRes.rows[0];
      if (!sch) return res.status(404).json({ ok: false, error: 'Sekolah tidak ditemukan.' });

      const nowStr = getNowWib();
      const cleanNote =
        String(note || '').trim() ||
        (decision === 'approved'
          ? 'Data telah diverifikasi dan dinyatakan sesuai oleh Dinas.'
          : 'Silakan periksa kembali kelengkapan data PTK dan dokumen pendukung.');

      const batchQueries = [
        {
          sql: `UPDATE schools SET submission_status = ?, dinas_verified_at = ?, dinas_note = ? WHERE id = ?`,
          args: [decision, nowStr, cleanNote, schoolId]
        }
      ];

      if (decision === 'approved') {
        batchQueries.push({
          sql: `UPDATE ptk_list SET verified_by_school = 1, updated_at = ? WHERE school_id = ? AND verified_by_school = 0`,
          args: [nowStr, schoolId]
        });
      }

      await db.batch(batchQueries);
      await addLog(
        db,
        decision === 'approved'
          ? `Admin Dinas menyetujui data PTK Non-ASN ${sch.name} dan menyatakan data sesuai.`
          : `Admin Dinas meminta revisi data kepada ${sch.name}.`,
        decision === 'approved' ? 'success' : 'warning',
        'admin_dinas',
        session.userId
      );

      return res.status(200).json({
        ok: true,
        message:
          decision === 'approved'
            ? `Data ${sch.name} telah disetujui dan dinyatakan sesuai.`
            : `Status ${sch.name} diubah menjadi Perlu Revisi.`
      });
    }

    return res.status(404).json({ ok: false, error: 'Endpoint tidak ditemukan.' });
  } catch (err) {
    console.error('[API ERROR]', err);
    return res.status(500).json({ ok: false, error: 'Terjadi kesalahan pada server. Periksa log Vercel.' });
  }
}
