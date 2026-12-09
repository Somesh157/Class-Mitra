require('dotenv').config({ path: __dirname + '/.env' });

const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const { rateLimit } = require('express-rate-limit');
const crypto = require('node:crypto');

const app = express();
app.use(express.json({ limit: '14mb' }));

const isProduction = process.env.NODE_ENV === 'production';
const trustProxyHops = process.env.TRUST_PROXY_HOPS;
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map((origin) => origin.trim())
  .filter(Boolean);

if (isProduction && trustProxyHops && (!Number.isInteger(Number(trustProxyHops)) || Number(trustProxyHops) < 1)) {
  throw new Error('TRUST_PROXY_HOPS must be a positive integer when set.');
}
if (isProduction) app.set('trust proxy', trustProxyHops ? Number(trustProxyHops) : 'loopback');

app.use((req, res, next) => {
  if (isProduction && !req.secure) {
    return res.status(426).json({ error: 'HTTPS is required' });
  }
  next();
});

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin) || (!isProduction && !allowedOrigins.length)) callback(null, true);
    else callback(new Error('Origin is not allowed'));
  },
}));

const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  loginId: { type: String, unique: true, sparse: true, lowercase: true, trim: true },
  passwordHash: { type: String, required: true },
  role: { type: String, enum: ['admin', 'teacher'], required: true },
  name: { type: String, required: true },
  subject: { type: String, trim: true },
  gradeRange: { type: String, trim: true },
  school: { type: String, trim: true },
  profileComplete: { type: Boolean, default: false },
  photoData: { type: String, maxlength: 1398104 },
  photoMimeType: { type: String, enum: ['image/jpeg', 'image/png'] },
  tokenVersion: { type: Number, default: 0 },
}, { timestamps: true });

const classSchema = new mongoose.Schema({
  grade: { type: String, required: true },
  section: { type: String, required: true },
  subject: { type: String, required: true },
  teacherId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
}, { timestamps: true });

const studentSchema = new mongoose.Schema({
  name: { type: String, required: true },
  rollNumber: { type: String, required: true },
  classId: { type: mongoose.Schema.Types.ObjectId, ref: 'Class', required: true },
  note: { type: String, default: '' },
}, { timestamps: true });

const studentAccessSchema = new mongoose.Schema({
  teacherId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  studentKey: { type: String, required: true },
  loginIdHash: { type: String, required: true, unique: true },
  name: { type: String, required: true },
  rollNumber: { type: String, required: true },
  classLabel: { type: String, required: true },
}, { timestamps: true });
studentAccessSchema.index({ teacherId: 1, studentKey: 1 }, { unique: true });

const User = mongoose.model('User', userSchema);
const ClassModel = mongoose.model('Class', classSchema);
const Student = mongoose.model('Student', studentSchema);
const StudentAccess = mongoose.model('StudentAccess', studentAccessSchema);

const installationSchema = new mongoose.Schema({
  installationId: { type: String, required: true, unique: true },
  loginCount: { type: Number, default: 0 },
  teacherLoginCount: { type: Number, default: 0 },
  studentLoginCount: { type: Number, default: 0 },
  lastLoginAt: { type: Date },
  lastSeenAt: { type: Date, default: Date.now },
}, { timestamps: true });

const Installation = mongoose.model('Installation', installationSchema);

const sharedResourceSchema = new mongoose.Schema({
  category: { type: String, required: true },
  name: { type: String, required: true, trim: true, maxlength: 100 },
  mimeType: { type: String, required: true, enum: ['application/pdf'] },
  size: { type: Number, required: true, max: 10 * 1024 * 1024 },
  fileData: { type: Buffer, required: true },
  uploadedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
}, { timestamps: true });

const SharedResource = mongoose.model('SharedResource', sharedResourceSchema);
const RESOURCE_CATEGORIES = new Set([
  'books',
  'solutions',
  'notes',
  'questions',
  'mcq',
  'cbse-papers',
  'cbse-papers-quarterly',
  'cbse-papers-half-yearly',
  'cbse-papers-pre-board',
  'cbse-papers-final',
]);
const MAX_RESOURCE_SIZE = 10 * 1024 * 1024;

const MIN_ADMIN_PASSWORD_LENGTH = 12;
const MAX_ADMIN_PASSWORD_BYTES = 72;
const MIN_TEACHER_PASSWORD_LENGTH = 4;
const MAX_TEACHER_PASSWORD_LENGTH = 8;
const MAX_PROFILE_PHOTO_BYTES = 1024 * 1024;

function isValidAdminPassword(password) {
  return Array.from(password).length >= MIN_ADMIN_PASSWORD_LENGTH &&
    Buffer.byteLength(password, 'utf8') <= MAX_ADMIN_PASSWORD_BYTES;
}

function isValidTeacherPassword(password) {
  const length = Array.from(password).length;
  return length >= MIN_TEACHER_PASSWORD_LENGTH && length <= MAX_TEACHER_PASSWORD_LENGTH;
}

const authRequestLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'Too many authentication requests. Try again later.' },
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'Too many sign-in attempts. Try again in 15 minutes.' },
});

function requireRole(role, { allowIncompleteTeacherProfile = false } = {}) {
  return async (req, res, next) => {
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (!token) return res.status(401).json({ error: 'Authentication required' });

    let payload;
    try {
      payload = jwt.verify(token, process.env.JWT_SECRET);
    } catch {
      return res.status(401).json({ error: 'Invalid or expired session' });
    }

    if (typeof payload !== 'object' || payload.role !== role) {
      return res.status(403).json({ error: `${role} access required` });
    }

    try {
      const user = await User.findById(payload.sub).select('role tokenVersion profileComplete loginId');
      if (!user || user.role !== role || payload.tokenVersion !== user.tokenVersion) {
        return res.status(401).json({ error: 'Invalid or expired session' });
      }
      if (role === 'teacher' &&
          user.loginId !== String(process.env.TEACHER_ID || '').trim().toLowerCase()) {
        return res.status(401).json({ error: 'Invalid or expired session' });
      }
      if (role === 'teacher' && !allowIncompleteTeacherProfile && !user.profileComplete) {
        return res.status(403).json({ error: 'Complete your teacher profile before using the workspace.' });
      }
      req.user = payload;
      next();
    } catch (error) {
      next(error);
    }
  };
}

const requireAdmin = requireRole('admin');
const requireTeacher = requireRole('teacher');
const requireTeacherProfile = requireRole('teacher', { allowIncompleteTeacherProfile: true });

app.use('/api/auth', authRequestLimiter);

app.get('/', (_req, res) => {
  res.json({
    service: 'Class Mitra API',
    message: 'Backend is running. Use the /api endpoints for application data.',
    health: '/api/health',
  });
});

app.get('/api/health', (_req, res) => {
  const connected = mongoose.connection.readyState === 1;
  res.status(connected ? 200 : 503).json({
    ok: connected,
    database: connected ? 'connected' : 'disconnected',
  });
});

app.get('/api/auth/teacher/profile', requireTeacherProfile, async (req, res) => {
  const user = await User.findById(req.user.sub)
    .select('name subject gradeRange school profileComplete photoData photoMimeType');
  if (!user) return res.status(404).json({ error: 'Teacher account not found.' });
  res.json({
    profileComplete: user.profileComplete === true,
    profile: {
      name: user.name || '',
      subject: user.subject || '',
      gradeRange: user.gradeRange || '',
      school: user.school || '',
      photoData: user.photoData || null,
      photoMimeType: user.photoMimeType || null,
    },
  });
});

app.post('/api/auth/teacher/profile', requireTeacherProfile, async (req, res) => {
  const name = typeof req.body.name === 'string' ? req.body.name.trim() : '';
  const school = typeof req.body.school === 'string' ? req.body.school.trim() : '';
  const subject = typeof req.body.subject === 'string' ? req.body.subject.trim() : '';
  const gradeRange = typeof req.body.gradeRange === 'string' ? req.body.gradeRange.trim() : '';
  if (!name || name.length > 100 || !school || school.length > 150 || !subject || subject.length > 100 ||
      !gradeRange || gradeRange.length > 100) {
    return res.status(400).json({ error: 'Enter your name, school, subject, and grade range within the allowed lengths.' });
  }

  const update = {
    name,
    school,
    subject,
    gradeRange,
    profileComplete: true,
  };
  if (req.body.photoData !== undefined || req.body.photoMimeType !== undefined) {
    const photoData = req.body.photoData;
    const photoMimeType = req.body.photoMimeType;
    if (typeof photoData !== 'string' || typeof photoMimeType !== 'string' ||
        photoData.length > 1398104 ||
        !['image/jpeg', 'image/png'].includes(photoMimeType) ||
        !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(photoData)) {
      return res.status(400).json({ error: 'Upload a valid JPEG or PNG profile photo.' });
    }
    const photoBuffer = Buffer.from(photoData, 'base64');
    const isJpeg = photoMimeType === 'image/jpeg' &&
      photoBuffer.length >= 3 && photoBuffer[0] === 0xff && photoBuffer[1] === 0xd8 && photoBuffer[2] === 0xff;
    const isPng = photoMimeType === 'image/png' &&
      photoBuffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
    if (!photoBuffer.length || photoBuffer.length > MAX_PROFILE_PHOTO_BYTES || (!isJpeg && !isPng)) {
      return res.status(400).json({ error: 'Profile photos must be valid JPEG or PNG images no larger than 1 MB.' });
    }
    update.photoData = photoData;
    update.photoMimeType = photoMimeType;
  }

  const user = await User.findOneAndUpdate(
    { _id: req.user.sub, role: 'teacher', profileComplete: { $ne: true } },
    { $set: update },
    { new: true, runValidators: true },
  );
  if (!user) return res.status(409).json({ error: 'Teacher profile has already been completed.' });
  res.json({
    profileComplete: true,
    user: {
      name: user.name,
      subject: user.subject,
      gradeRange: user.gradeRange,
      school: user.school || '',
      photoData: user.photoData || null,
      photoMimeType: user.photoMimeType || null,
    },
  });
});

app.post('/api/analytics/installation', async (req, res) => {
  const installationId = String(req.body.installationId || '').trim().slice(0, 128);
  if (!installationId) return res.status(400).json({ error: 'Installation ID is required' });
  await Installation.findOneAndUpdate(
    { installationId },
    { $set: { lastSeenAt: new Date() }, $setOnInsert: { loginCount: 0, teacherLoginCount: 0, studentLoginCount: 0 } },
    { upsert: true, new: true, setDefaultsOnInsert: true },
  );
  res.status(204).end();
});

app.post('/api/analytics/login', async (req, res) => {
  const installationId = String(req.body.installationId || '').trim().slice(0, 128);
  const role = req.body.role === 'student' ? 'student' : req.body.role === 'teacher' ? 'teacher' : '';
  if (!installationId || !role) return res.status(400).json({ error: 'Installation ID and role are required' });
  const update = {
    $inc: { loginCount: 1, [`${role}LoginCount`]: 1 },
    $set: { lastLoginAt: new Date(), lastSeenAt: new Date() },
  };
  await Installation.findOneAndUpdate(
    { installationId },
    update,
    { upsert: true, setDefaultsOnInsert: true },
  );
  res.status(204).end();
});

app.get('/api/calendar/india-holidays', async (req, res) => {
  const year = /^\d{4}$/.test(String(req.query.year || '')) ? Number(req.query.year) : new Date().getFullYear();
  if (year < 2020 || year > 2100) return res.status(400).json({ error: 'Invalid year' });

  try {
    const calendarUrl = 'https://calendar.google.com/calendar/ical/en.indian%23holiday@group.v.calendar.google.com/public/basic.ics';
    const response = await fetch(calendarUrl);
    if (!response.ok) throw new Error('Google Calendar unavailable');
    const ics = await response.text();
    const events = ics.split('BEGIN:VEVENT').slice(1).map((block) => block.split('END:VEVENT')[0]);
    const holidays = [];
    for (const event of events) {
      const dateLine = event.match(/^DTSTART(?:;[^:]*)?:([0-9]{8})/m);
      const summaryLine = event.match(/^SUMMARY(?:;[^:]*)?:(.+)$/m);
      if (!dateLine || !summaryLine) continue;
      const rawDate = dateLine[1];
      const eventYear = Number(rawDate.slice(0, 4));
      if (eventYear !== year) continue;
      holidays.push({
        date: `${rawDate.slice(0, 4)}-${rawDate.slice(4, 6)}-${rawDate.slice(6, 8)}`,
        name: summaryLine[1].replace(/\\,/g, ',').replace(/\\\\/g, '\\').trim(),
      });
    }
    res.json({ holidays });
  } catch (error) {
    res.status(502).json({ error: error instanceof Error ? error.message : 'Could not load holidays' });
  }
});

app.post('/api/auth/login', loginLimiter, async (req, res) => {
  const identifier = String(req.body.loginId || req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const user = await User.findOne({
    $or: [{ email: identifier, role: 'admin' }, { loginId: identifier }],
  });
  if (!user ||
      (user.role === 'teacher' && user.loginId !== String(process.env.TEACHER_ID || '').trim().toLowerCase()) ||
      !(await bcrypt.compare(password, user.passwordHash))) {
    return res.status(401).json({ error: 'Invalid ID or password' });
  }
  if (user.role === 'teacher' && !isValidTeacherPassword(password)) {
    return res.status(403).json({ error: 'Teacher password must be 4–8 characters.' });
  }
  if (user.role === 'admin' && !isValidAdminPassword(password)) {
    return res.status(403).json({ error: 'Admin password must be at least 12 characters and no more than 72 bytes.' });
  }
  const token = jwt.sign(
    {
      sub: user.id,
      loginId: user.loginId,
      email: user.role === 'admin' ? user.email : null,
      role: user.role,
      name: user.name,
      tokenVersion: user.tokenVersion,
    },
    process.env.JWT_SECRET,
    { expiresIn: '8h' },
  );
  res.json({
    token,
    user: {
      id: user.id,
      email: user.role === 'admin' ? user.email : null,
      loginId: user.loginId,
      role: user.role,
      name: user.name,
      subject: user.subject,
      gradeRange: user.gradeRange,
      school: user.school,
      profileComplete: user.role === 'teacher' && user.profileComplete === true,
      photoData: user.photoData || null,
      photoMimeType: user.photoMimeType || null,
    },
  });
});

app.post('/api/auth/student-login', async (req, res) => {
  const loginId = String(req.body.loginId || '').trim().toUpperCase();
  if (!/^STU-[A-F0-9]{32}$/.test(loginId)) {
    return res.status(401).json({ error: 'Invalid student ID' });
  }

  const loginIdHash = crypto.createHash('sha256').update(loginId).digest('hex');
  const student = await StudentAccess.findOne({ loginIdHash });
  if (!student) return res.status(401).json({ error: 'Invalid student ID' });

  const token = jwt.sign(
    { sub: student.id, role: 'student', teacherId: student.teacherId, name: student.name },
    process.env.JWT_SECRET,
    { expiresIn: '8h' },
  );
  res.json({
    token,
    student: {
      id: student.studentKey,
      name: student.name,
      rollNumber: student.rollNumber,
      classLabel: student.classLabel,
    },
  });
});

app.post('/api/teacher/students/:studentKey/access-id', requireTeacher, async (req, res) => {
  const studentKey = String(req.params.studentKey || '').trim();
  const name = String(req.body.name || '').trim();
  const rollNumber = String(req.body.rollNumber || '').trim();
  const classLabel = String(req.body.classLabel || '').trim();
  if (!studentKey || studentKey.length > 128 || !name || !rollNumber || !classLabel) {
    return res.status(400).json({ error: 'Student name, roll number, class, and student key are required' });
  }

  const loginId = `STU-${crypto.randomBytes(16).toString('hex').toUpperCase()}`;
  const loginIdHash = crypto.createHash('sha256').update(loginId).digest('hex');
  await StudentAccess.findOneAndUpdate(
    { teacherId: req.user.sub, studentKey },
    { loginIdHash, name, rollNumber, classLabel },
    { upsert: true, new: true, runValidators: true, setDefaultsOnInsert: true },
  );
  res.status(201).json({ loginId });
});

app.delete('/api/teacher/students/:studentKey/access-id', requireTeacher, async (req, res) => {
  await StudentAccess.deleteOne({
    teacherId: req.user.sub,
    studentKey: String(req.params.studentKey || ''),
  });
  res.status(204).end();
});

app.get('/api/admin/classes', requireAdmin, async (_req, res) => {
  res.json(await ClassModel.find().populate('teacherId', 'name email').sort({ grade: 1, section: 1 }));
});

app.post('/api/admin/classes', requireAdmin, async (req, res) => {
  const created = await ClassModel.create({
    grade: String(req.body.grade || '').trim(),
    section: String(req.body.section || '').trim(),
    subject: String(req.body.subject || '').trim(),
  });
  res.status(201).json(created);
});

app.delete('/api/admin/classes/:id', requireAdmin, async (req, res) => {
  await Student.deleteMany({ classId: req.params.id });
  const deleted = await ClassModel.findByIdAndDelete(req.params.id);
  if (!deleted) return res.status(404).json({ error: 'Class not found' });
  res.status(204).end();
});

app.get('/api/admin/analytics', requireAdmin, async (_req, res) => {
  const [downloads, totalLogins, teacherLogins, studentLogins, recentInstalls] = await Promise.all([
    Installation.countDocuments(),
    Installation.aggregate([{ $group: { _id: null, value: { $sum: '$loginCount' } } }]),
    Installation.aggregate([{ $group: { _id: null, value: { $sum: '$teacherLoginCount' } } }]),
    Installation.aggregate([{ $group: { _id: null, value: { $sum: '$studentLoginCount' } } }]),
    Installation.find().sort({ lastSeenAt: -1 }).limit(10).select('installationId loginCount teacherLoginCount studentLoginCount lastLoginAt lastSeenAt createdAt'),
  ]);
  res.json({
    downloads,
    totalLogins: totalLogins[0]?.value ?? 0,
    teacherLogins: teacherLogins[0]?.value ?? 0,
    studentLogins: studentLogins[0]?.value ?? 0,
    recentInstalls,
  });
});

function resourceSummary(resource) {
  return {
    id: resource.id,
    category: resource.category,
    name: resource.name,
    mimeType: resource.mimeType,
    size: resource.size,
    uploadedAt: resource.createdAt,
  };
}

app.get('/api/resources', async (_req, res) => {
  const resources = await SharedResource.find().select('-fileData').sort({ createdAt: -1 });
  res.json(resources.map(resourceSummary));
});

app.get('/api/resources/:id/file', async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(404).json({ error: 'Resource not found' });
  const resource = await SharedResource.findById(req.params.id).select('name mimeType size fileData');
  if (!resource) return res.status(404).json({ error: 'Resource not found' });
  res.set({
    'Content-Type': resource.mimeType,
    'Content-Length': resource.size,
    'Content-Disposition': 'inline',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'public, max-age=3600',
  });
  res.send(resource.fileData);
});

app.get('/api/admin/resources', requireAdmin, async (_req, res) => {
  const resources = await SharedResource.find().select('-fileData').sort({ createdAt: -1 });
  res.json(resources.map(resourceSummary));
});

async function createSharedResource(req, res) {
  const category = String(req.body.category || '');
  const name = String(req.body.name || '').trim();
  const encodedFile = req.body.fileData;
  if (!RESOURCE_CATEGORIES.has(category)) return res.status(400).json({ error: 'Choose a valid resource category' });
  if (!name || name.length > 100) return res.status(400).json({ error: 'Resource title must be between 1 and 100 characters' });
  if (typeof encodedFile !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encodedFile)) {
    return res.status(400).json({ error: 'A valid PDF file is required' });
  }
  if (encodedFile.length > 4 * Math.ceil(MAX_RESOURCE_SIZE / 3)) {
    return res.status(413).json({ error: 'PDF files must be 10 MB or smaller' });
  }
  const fileData = Buffer.from(encodedFile, 'base64');
  if (fileData.length === 0 || fileData.length > MAX_RESOURCE_SIZE || fileData.subarray(0, 5).toString('ascii') !== '%PDF-') {
    return res.status(400).json({ error: 'The selected file is not a valid PDF up to 10 MB' });
  }

  const resource = await SharedResource.create({
    category,
    name,
    mimeType: 'application/pdf',
    size: fileData.length,
    fileData,
    uploadedBy: req.user.sub,
  });
  res.status(201).json(resourceSummary(resource));
}

app.post('/api/admin/resources', requireAdmin, createSharedResource);
app.post('/api/teacher/resources', requireTeacher, createSharedResource);

app.delete('/api/admin/resources/:id', requireAdmin, async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(404).json({ error: 'Resource not found' });
  const deleted = await SharedResource.findByIdAndDelete(req.params.id);
  if (!deleted) return res.status(404).json({ error: 'Resource not found' });
  res.status(204).end();
});

app.get('/api/admin/students', requireAdmin, async (req, res) => {
  const filter = req.query.classId ? { classId: req.query.classId } : {};
  res.json(await Student.find(filter).populate('classId', 'grade section subject').sort({ name: 1 }));
});

app.post('/api/admin/students', requireAdmin, async (req, res) => {
  const created = await Student.create({
    name: String(req.body.name || '').trim(),
    rollNumber: String(req.body.rollNumber || '').trim(),
    classId: req.body.classId,
    note: String(req.body.note || '').trim(),
  });
  res.status(201).json(created);
});

app.delete('/api/admin/students/:id', requireAdmin, async (req, res) => {
  const deleted = await Student.findByIdAndDelete(req.params.id);
  if (!deleted) return res.status(404).json({ error: 'Student not found' });
  res.status(204).end();
});

app.use((error, _req, res, _next) => {
  if (error?.code === 11000) return res.status(409).json({ error: 'A record with that value already exists' });
  res.status(error.status || 500).json({ error: error.message || 'Server error' });
});

async function start() {
  if (!process.env.MONGODB_URI) throw new Error('MONGODB_URI is required in the environment');
  if (!process.env.JWT_SECRET) throw new Error('JWT_SECRET is required in the environment');
  if (!/^[a-z0-9._-]{3,32}$/i.test(String(process.env.TEACHER_ID || '').trim())) {
    throw new Error('TEACHER_ID is required and must be 3–32 letters, numbers, dots, underscores, or hyphens.');
  }
  if (isProduction) {
    if (Buffer.byteLength(process.env.JWT_SECRET, 'utf8') < 32) {
      throw new Error('Production JWT_SECRET must contain at least 32 bytes.');
    }
    if (allowedOrigins.some((origin) => {
      try {
        return new URL(origin).protocol !== 'https:' || new URL(origin).origin !== origin;
      } catch {
        return true;
      }
    })) {
      throw new Error('Production ALLOWED_ORIGINS must contain only exact HTTPS origins.');
    }
  }
  const port = Number(process.env.PORT || 4000);
  const host = process.env.API_HOST || '0.0.0.0';
  app.listen(port, host, () => console.log(`Class Mitra API listening on ${host}:${port}`));
  await mongoose.connect(process.env.MONGODB_URI);
}

start().catch((error) => {
  console.error(error.message);
  process.exit(1);
});
