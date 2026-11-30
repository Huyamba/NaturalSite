require('dotenv').config();
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcrypt');
const Database = require('better-sqlite3');
const multer = require('multer');
const marked = require('marked');
const sanitizeHtml = require('sanitize-html');
const { body, validationResult } = require('express-validator');

const app = express();
app.set('trust proxy', 1);
const PORT = process.env.PORT || 3000;
const sessionSecret = process.env.SESSION_SECRET || 'change-this-development-secret';
const db = new Database(process.env.DB_PATH || './data.sqlite');
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

const migration = fs.readFileSync(path.join(__dirname, 'migrations', '001_initial.sql'), 'utf8');
db.exec(migration);

function seed() {
  const count = db.prepare('SELECT COUNT(*) AS c FROM users').get().c;
  if (count === 0) {
    const hash = bcrypt.hashSync('Admin123!', 10);
    db.prepare('INSERT INTO users(name,email,password_hash,grade,role) VALUES (?,?,?,?,?)')
      .run('School Admin', 'admin@school.local', hash, 'Faculty', 'admin');
  }
  if (db.prepare('SELECT COUNT(*) AS c FROM subjects').get().c === 0) {
    const insSubject = db.prepare('INSERT INTO subjects(title,description,order_number) VALUES (?,?,?)');
    const insUnit = db.prepare('INSERT INTO units(subject_id,title,description,order_number) VALUES (?,?,?,?,?)'.replace('VALUES (?,?,?,?,?)','VALUES (?,?,?,?)'));
    const insTopic = db.prepare('INSERT INTO topics(unit_id,title,content_markdown,order_number) VALUES (?,?,?,?)');
    const math = insSubject.run('Mathematics', 'Problem-solving foundations for olympiad mathematics.', 1).lastInsertRowid;
    const sci = insSubject.run('Science', 'Physics and scientific reasoning for competitions.', 2).lastInsertRowid;
    const mathUnits = [
      ['Number Theory', 'Integers, divisibility, modular arithmetic'],
      ['Combinatorics', 'Counting and discrete reasoning'],
      ['Geometry', 'Classical and coordinate geometry']
    ];
    const sciUnits = [
      ['Mechanics', 'Motion, forces and energy'],
      ['Waves & Optics', 'Light and wave phenomena'],
      ['Experimental Science', 'Design and analysis of experiments']
    ];
    const seedTopics = {
      'Number Theory': ['Divisibility', 'Prime Factorization', 'Modular Arithmetic'],
      'Combinatorics': ['Permutations', 'Combinations', 'The Pigeonhole Principle'],
      'Geometry': ['Triangles', 'Circles', 'Coordinate Geometry'],
      'Mechanics': ['Kinematics', 'Newton’s Laws', 'Work and Energy'],
      'Waves & Optics': ['Wave Properties', 'Reflection and Refraction', 'Lenses'],
      'Experimental Science': ['Hypothesis Testing', 'Data Analysis', 'Lab Report Writing']
    };
    for (const [title, description] of mathUnits) {
      const id = insUnit.run(math, title, description, mathUnits.indexOf([title, description]) + 1).lastInsertRowid;
      seedTopics[title].forEach((topic, i) => insTopic.run(id, topic, `# ${topic}\n\n## Learning goals\n- Understand the central idea\n- Practice with olympiad-style problems\n\n## Example\nExplain the concept and attempt a challenge problem.`, i + 1));
    }
    for (let i = 0; i < sciUnits.length; i++) {
      const [title, description] = sciUnits[i];
      const id = insUnit.run(sci, title, description, i + 1).lastInsertRowid;
      seedTopics[title].forEach((topic, j) => insTopic.run(id, topic, `# ${topic}\n\n## Learning goals\n- Understand the central idea\n- Apply the idea to a real problem\n\n## Activity\nWrite down assumptions and test a prediction.`, j + 1));
    }
  }
}
seed();

app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], styleSrc: ["'self'"], scriptSrc: ["'self'"], imgSrc: ["'self'", 'data:'], frameSrc: ["'self'"] } } }));
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: false, limit: '2mb' }));
app.use(session({
  name: 'och_session',
  secret: sessionSecret,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production', maxAge: 1000 * 60 * 60 * 8 }
}));
app.use(express.static(path.join(__dirname, 'public')));

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });

function csrf(req, res, next) {
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) && !isValidCsrfToken(req.get('x-csrf-token'))) {
    return res.status(403).json({ error: 'Invalid CSRF token' });
  }
  next();
}
function createCsrfToken() {
  const nonce = crypto.randomBytes(32).toString('hex');
  const signature = crypto.createHmac('sha256', sessionSecret).update(nonce).digest('hex');
  return `${nonce}.${signature}`;
}
function isValidCsrfToken(token) {
  if (typeof token !== 'string') return false;
  const [nonce, signature, ...extra] = token.split('.');
  if (extra.length || !/^[a-f0-9]{64}$/.test(nonce || '') || !/^[a-f0-9]{64}$/.test(signature || '')) return false;
  const expected = crypto.createHmac('sha256', sessionSecret).update(nonce).digest();
  return crypto.timingSafeEqual(expected, Buffer.from(signature, 'hex'));
}
app.use('/api', csrf);

function requireAuth(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: 'Login required' });
  next();
}
function requireAdmin(req, res, next) {
  if (!req.session.user || req.session.user.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  next();
}
function validate(req, res, next) {
  const result = validationResult(req);
  if (!result.isEmpty()) return res.status(400).json({ error: result.array()[0].msg });
  next();
}
function cleanText(value) { return String(value ?? '').trim(); }

app.get('/api/csrf', (req, res) => res.set('Cache-Control', 'no-store').json({ token: createCsrfToken() }));
app.get('/api/me', (req, res) => res.json({ user: req.session.user || null }));

app.post('/api/register', loginLimiter,
  body('name').trim().isLength({ min: 2, max: 80 }),
  body('email').trim().isEmail().normalizeEmail(),
  body('password').isLength({ min: 8, max: 128 }),
  body('grade').trim().isLength({ min: 1, max: 30 }), validate,
  async (req, res) => {
    const { name, email, password, grade } = req.body;
    if (db.prepare('SELECT id FROM users WHERE email=?').get(email)) return res.status(409).json({ error: 'Email already registered' });
    const password_hash = await bcrypt.hash(password, 12);
    const result = db.prepare('INSERT INTO users(name,email,password_hash,grade,role) VALUES (?,?,?,?,?)').run(cleanText(name), email, password_hash, cleanText(grade), 'student');
    req.session.user = { id: result.lastInsertRowid, name: cleanText(name), email, grade: cleanText(grade), role: 'student' };
    res.status(201).json({ user: req.session.user });
  });

app.post('/api/login', loginLimiter,
  body('email').trim().isEmail().normalizeEmail(), body('password').isLength({ min: 1, max: 128 }), validate,
  async (req, res) => {
    const user = db.prepare('SELECT * FROM users WHERE email=?').get(req.body.email);
    if (!user || !(await bcrypt.compare(req.body.password, user.password_hash))) return res.status(401).json({ error: 'Invalid email or password' });
    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'Session error' });
      req.session.user = { id: user.id, name: user.name, email: user.email, grade: user.grade, role: user.role };
      res.json({ user: req.session.user });
    });
  });
app.post('/api/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));

app.delete('/api/account', requireAuth, (req, res) => {
  db.prepare('DELETE FROM users WHERE id=?').run(req.session.user.id);
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/curriculum', requireAuth, (req, res) => {
  const subjects = db.prepare('SELECT * FROM subjects ORDER BY order_number,title').all();
  const result = subjects.map(subject => ({
    ...subject,
    units: db.prepare('SELECT * FROM units WHERE subject_id=? ORDER BY order_number,title').all(subject.id).map(unit => ({
      ...unit,
      topics: db.prepare('SELECT id,unit_id,title,order_number,updated_at,attachment_name,attachment_type FROM topics WHERE unit_id=? ORDER BY order_number,title').all(unit.id)
    }))
  }));
  res.json({ subjects: result });
});

app.get('/api/topics/:id', requireAuth, (req, res) => {
  const topic = db.prepare('SELECT t.*, u.title AS unit_title, u.subject_id, s.title AS subject_title FROM topics t JOIN units u ON u.id=t.unit_id JOIN subjects s ON s.id=u.subject_id WHERE t.id=?').get(req.params.id);
  if (!topic) return res.status(404).json({ error: 'Topic not found' });
  const uid = req.session.user.id;
  const progress = db.prepare('SELECT * FROM user_progress WHERE user_id=? AND topic_id=?').get(uid, topic.id);
  const note = db.prepare('SELECT content FROM notes WHERE user_id=? AND topic_id=?').get(uid, topic.id);
  const missed = db.prepare('SELECT 1 AS flagged FROM missed_flags WHERE user_id=? AND topic_id=?').get(uid, topic.id);
  topic.content_html = sanitizeHtml(marked.parse(topic.content_markdown || ''), { allowedTags: sanitizeHtml.defaults.allowedTags.concat(['h1','h2','img','table','thead','tbody','tr','th','td']), allowedAttributes: { a: ['href','name','target','rel'], img: ['src','alt','title'] } });
  res.json({ topic, progress: progress || { studied: 0, studied_at: null }, note: note?.content || '', missed: !!missed });
});

app.get('/api/search', requireAuth, (req, res) => {
  const q = cleanText(req.query.q);
  const filter = cleanText(req.query.filter);
  const uid = req.session.user.id;
  let rows = db.prepare(`SELECT t.id,t.title,t.unit_id,u.title AS unit_title,u.subject_id,s.title AS subject_title,
    COALESCE(p.studied,0) studied FROM topics t JOIN units u ON u.id=t.unit_id JOIN subjects s ON s.id=u.subject_id
    LEFT JOIN user_progress p ON p.topic_id=t.id AND p.user_id=? WHERE (?='' OR t.title LIKE ? OR t.content_markdown LIKE ?) ORDER BY s.order_number,u.order_number,t.order_number`).all(uid, q, `%${q}%`, `%${q}%`);
  if (filter === 'studied') rows = rows.filter(r => r.studied);
  if (filter === 'not-studied') rows = rows.filter(r => !r.studied);
  res.json({ results: rows });
});

app.get('/api/dashboard', requireAuth, (req, res) => {
  const uid = req.session.user.id;
  const total = db.prepare('SELECT COUNT(*) c FROM topics').get().c;
  const studied = db.prepare('SELECT COUNT(*) c FROM user_progress WHERE user_id=? AND studied=1').get(uid).c;
  const subjectRows = db.prepare(`SELECT s.id,s.title,COUNT(t.id) total,COALESCE(SUM(CASE WHEN p.studied=1 THEN 1 ELSE 0 END),0) studied
    FROM subjects s JOIN units u ON u.subject_id=s.id JOIN topics t ON t.unit_id=u.id
    LEFT JOIN user_progress p ON p.topic_id=t.id AND p.user_id=? GROUP BY s.id ORDER BY s.order_number`).all(uid);
  const unitRows = db.prepare(`SELECT u.id,u.title,u.subject_id,COUNT(t.id) total,COALESCE(SUM(CASE WHEN p.studied=1 THEN 1 ELSE 0 END),0) studied
    FROM units u JOIN topics t ON t.unit_id=u.id LEFT JOIN user_progress p ON p.topic_id=t.id AND p.user_id=? GROUP BY u.id ORDER BY u.order_number`).all(uid);
  const unstudied = db.prepare(`SELECT t.id,t.title,u.title unit_title,s.title subject_title FROM topics t JOIN units u ON u.id=t.unit_id JOIN subjects s ON s.id=u.subject_id
    LEFT JOIN user_progress p ON p.topic_id=t.id AND p.user_id=? WHERE COALESCE(p.studied,0)=0 ORDER BY s.order_number,u.order_number,t.order_number LIMIT 20`).all(uid);
  const missed = db.prepare(`SELECT t.id,t.title,u.title unit_title,s.title subject_title,m.flagged_at FROM missed_flags m JOIN topics t ON t.id=m.topic_id JOIN units u ON u.id=t.unit_id JOIN subjects s ON s.id=u.subject_id WHERE m.user_id=? ORDER BY m.flagged_at DESC`).all(uid);
  const last = db.prepare(`SELECT t.id,t.title,p.studied_at FROM user_progress p JOIN topics t ON t.id=p.topic_id WHERE p.user_id=? AND p.studied=1 ORDER BY p.studied_at DESC LIMIT 1`).get(uid);
  res.json({ total, studied, percent: total ? Math.round(studied / total * 100) : 0, subjects: subjectRows, units: unitRows, unstudied, missed, continueTopic: last || null });
});

app.put('/api/progress/:topicId', requireAuth, body('studied').isBoolean(), validate, (req, res) => {
  const topicId = Number(req.params.topicId);
  if (!db.prepare('SELECT id FROM topics WHERE id=?').get(topicId)) return res.status(404).json({ error: 'Topic not found' });
  const studied = req.body.studied === true || req.body.studied === 'true';
  db.prepare(`INSERT INTO user_progress(user_id,topic_id,studied,studied_at) VALUES (?,?,?,?) ON CONFLICT(user_id,topic_id) DO UPDATE SET studied=excluded.studied,studied_at=excluded.studied_at`).run(req.session.user.id, topicId, studied ? 1 : 0, studied ? new Date().toISOString() : null);
  res.json({ ok: true, studied });
});
app.put('/api/notes/:topicId', requireAuth, body('content').isString().isLength({ max: 10000 }), validate, (req, res) => {
  const topicId = Number(req.params.topicId);
  db.prepare(`INSERT INTO notes(user_id,topic_id,content) VALUES (?,?,?) ON CONFLICT(user_id,topic_id) DO UPDATE SET content=excluded.content,updated_at=CURRENT_TIMESTAMP`).run(req.session.user.id, topicId, req.body.content);
  res.json({ ok: true });
});
app.put('/api/missed/:topicId', requireAuth, body('flagged').isBoolean(), validate, (req, res) => {
  const topicId = Number(req.params.topicId);
  const flagged = req.body.flagged === true || req.body.flagged === 'true';
  if (flagged) db.prepare('INSERT OR IGNORE INTO missed_flags(user_id,topic_id) VALUES (?,?)').run(req.session.user.id, topicId);
  else db.prepare('DELETE FROM missed_flags WHERE user_id=? AND topic_id=?').run(req.session.user.id, topicId);
  res.json({ ok: true, flagged });
});

app.post('/api/admin/subjects', requireAdmin,
  body('title').trim().isLength({ min: 1, max: 120 }), body('description').optional().isString().isLength({ max: 2000 }), body('order_number').optional().isInt({ min: 0 }), validate,
  (req, res) => res.status(201).json(db.prepare('INSERT INTO subjects(title,description,order_number) VALUES (?,?,?)').run(cleanText(req.body.title), cleanText(req.body.description), Number(req.body.order_number || 0))));
app.put('/api/admin/subjects/:id', requireAdmin,
  body('title').trim().isLength({ min: 1, max: 120 }), body('description').optional().isString().isLength({ max: 2000 }), body('order_number').optional().isInt({ min: 0 }), validate,
  (req, res) => { db.prepare('UPDATE subjects SET title=?,description=?,order_number=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(cleanText(req.body.title), cleanText(req.body.description), Number(req.body.order_number || 0), req.params.id); res.json({ ok: true }); });
app.delete('/api/admin/subjects/:id', requireAdmin, (req, res) => { db.prepare('DELETE FROM subjects WHERE id=?').run(req.params.id); res.json({ ok: true }); });

app.post('/api/admin/units', requireAdmin,
  body('subject_id').isInt(), body('title').trim().isLength({ min: 1, max: 120 }), body('description').optional().isString().isLength({ max: 2000 }), body('order_number').optional().isInt({ min: 0 }), validate,
  (req, res) => res.status(201).json(db.prepare('INSERT INTO units(subject_id,title,description,order_number) VALUES (?,?,?,?)').run(req.body.subject_id, cleanText(req.body.title), cleanText(req.body.description), Number(req.body.order_number || 0))));
app.put('/api/admin/units/:id', requireAdmin,
  body('subject_id').isInt(), body('title').trim().isLength({ min: 1, max: 120 }), body('description').optional().isString().isLength({ max: 2000 }), body('order_number').optional().isInt({ min: 0 }), validate,
  (req, res) => { db.prepare('UPDATE units SET subject_id=?,title=?,description=?,order_number=? WHERE id=?').run(req.body.subject_id, cleanText(req.body.title), cleanText(req.body.description), Number(req.body.order_number || 0), req.params.id); res.json({ ok: true }); });
app.delete('/api/admin/units/:id', requireAdmin, (req, res) => { db.prepare('DELETE FROM units WHERE id=?').run(req.params.id); res.json({ ok: true }); });

app.post('/api/admin/topics', requireAdmin,
  body('unit_id').isInt(), body('title').trim().isLength({ min: 1, max: 160 }), body('content_markdown').optional().isString().isLength({ max: 100000 }), body('order_number').optional().isInt({ min: 0 }), validate,
  (req, res) => res.status(201).json(db.prepare('INSERT INTO topics(unit_id,title,content_markdown,order_number) VALUES (?,?,?,?)').run(req.body.unit_id, cleanText(req.body.title), req.body.content_markdown || '', Number(req.body.order_number || 0))));
app.put('/api/admin/topics/:id', requireAdmin,
  body('unit_id').isInt(), body('title').trim().isLength({ min: 1, max: 160 }), body('content_markdown').optional().isString().isLength({ max: 100000 }), body('order_number').optional().isInt({ min: 0 }), validate,
  (req, res) => { db.prepare('UPDATE topics SET unit_id=?,title=?,content_markdown=?,order_number=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(req.body.unit_id, cleanText(req.body.title), req.body.content_markdown || '', Number(req.body.order_number || 0), req.params.id); res.json({ ok: true }); });
app.delete('/api/admin/topics/:id', requireAdmin, (req, res) => { db.prepare('DELETE FROM topics WHERE id=?').run(req.params.id); res.json({ ok: true }); });

const uploadDir = path.join(__dirname, 'uploads');
fs.mkdirSync(uploadDir, { recursive: true });
const upload = multer({ dest: uploadDir, limits: { fileSize: 15 * 1024 * 1024 }, fileFilter: (req, file, cb) => {
  const ok = ['application/pdf','application/vnd.openxmlformats-officedocument.wordprocessingml.document','text/markdown','text/plain'].includes(file.mimetype) || /\.(pdf|docx|md|markdown)$/i.test(file.originalname);
  cb(ok ? null : new Error('Only PDF, DOCX, and Markdown files are allowed'), ok);
}});

app.post('/api/admin/topics/:id/upload', requireAdmin, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'File is required' });
  const topic = db.prepare('SELECT id FROM topics WHERE id=?').get(req.params.id);
  if (!topic) { fs.unlinkSync(req.file.path); return res.status(404).json({ error: 'Topic not found' }); }
  if (/\.md|\.markdown$/i.test(req.file.originalname)) req.file.content = fs.readFileSync(req.file.path, 'utf8').slice(0, 100000);
  db.prepare('UPDATE topics SET attachment_name=?,attachment_path=?,attachment_type=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(req.file.originalname, req.file.filename, req.file.mimetype, req.params.id);
  if (req.file.content !== undefined) db.prepare('UPDATE topics SET content_markdown=? WHERE id=?').run(req.file.content, req.params.id);
  res.json({ ok: true, name: req.file.originalname });
});
app.get('/api/attachments/:topicId', requireAuth, (req, res) => {
  const topic = db.prepare('SELECT * FROM topics WHERE id=?').get(req.params.id || req.params.topicId);
  if (!topic || !topic.attachment_path) return res.status(404).send('Attachment not found');
  const file = path.join(uploadDir, path.basename(topic.attachment_path));
  res.setHeader('Content-Disposition', `inline; filename="${topic.attachment_name.replace(/[\\r\\n"]/g,'')}"`);
  res.sendFile(file);
});

app.post('/api/admin/import', requireAdmin, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Import file is required' });
  try {
    const raw = fs.readFileSync(req.file.path, 'utf8');
    let items;
    if (/\.json$/i.test(req.file.originalname) || req.file.mimetype === 'application/json') items = JSON.parse(raw);
    else {
      const { parse } = require('csv-parse/sync');
      items = parse(raw, { columns: true, skip_empty_lines: true });
    }
    if (!Array.isArray(items)) return res.status(400).json({ error: 'JSON must be an array' });
    const insS = db.prepare('INSERT OR IGNORE INTO subjects(title,description,order_number) VALUES (?,?,?)');
    const insU = db.prepare('INSERT INTO units(subject_id,title,description,order_number) VALUES (?,?,?,?)');
    const insT = db.prepare('INSERT INTO topics(unit_id,title,content_markdown,order_number) VALUES (?,?,?,?)');
    let added = 0;
    const tx = db.transaction(() => {
      for (const row of items) {
        if (!row.subject && !row.subject_title) continue;
        const subjectTitle = cleanText(row.subject || row.subject_title);
        let subject = db.prepare('SELECT id FROM subjects WHERE title=?').get(subjectTitle);
        if (!subject) subject = insS.run(subjectTitle, '', Number(row.subject_order || 0));
        const subjectId = subject.id || subject.lastInsertRowid;
        const unitTitle = cleanText(row.unit || row.unit_title || 'Imported Unit');
        let unit = db.prepare('SELECT id FROM units WHERE subject_id=? AND title=?').get(subjectId, unitTitle);
        if (!unit) unit = insU.run(subjectId, unitTitle, '', Number(row.unit_order || 0));
        const unitId = unit.id || unit.lastInsertRowid;
        if (cleanText(row.topic || row.title)) { insT.run(unitId, cleanText(row.topic || row.title), cleanText(row.content || row.content_markdown || ''), Number(row.topic_order || row.order_number || 0)); added++; }
      }
    });
    tx();
    res.json({ ok: true, added });
  } catch (e) { res.status(400).json({ error: e.message }); }
  finally { if (req.file) fs.unlink(req.file.path, () => {}); }
});

app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError || err.message?.includes('Only PDF')) return res.status(400).json({ error: err.message });
  console.error(err);
  res.status(500).json({ error: 'Server error' });
});

app.listen(PORT, () => console.log(`Olympiad Curriculum Hub running at http://localhost:${PORT}`));
