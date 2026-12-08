require('dotenv').config({ path: __dirname + '/.env' });

const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');

async function seed() {
  if (!process.env.MONGODB_URI) throw new Error('MONGODB_URI is required in the environment');
  const loginId = String(process.env.TEACHER_ID || '').trim().toLowerCase();
  const password = String(process.env.TEACHER_PASSWORD || '');
  if (!/^[a-z0-9._-]{3,32}$/.test(loginId)) {
    throw new Error('TEACHER_ID is required and must be 3–32 letters, numbers, dots, underscores, or hyphens');
  }
  const passwordLength = Array.from(password).length;
  if (passwordLength < 4 || passwordLength > 8) {
    throw new Error('TEACHER_PASSWORD must be between 4 and 8 characters');
  }

  const emailKey = `${loginId}@teacher.classmitra.local`;
  await mongoose.connect(process.env.MONGODB_URI);
  const db = mongoose.connection.db;
  const existing = await db.collection('users').findOne({ loginId });
  if (existing && existing.role !== 'teacher') {
    throw new Error('TEACHER_ID is already assigned to a non-teacher account');
  }
  const emailOwner = await db.collection('users').findOne({ email: emailKey, loginId: { $ne: loginId } });
  if (emailOwner) throw new Error('TEACHER_ID conflicts with an existing account');

  await db.collection('users').updateOne(
    { loginId },
    {
      $set: {
        email: emailKey,
        loginId,
        role: 'teacher',
        passwordHash: await bcrypt.hash(password, 12),
        updatedAt: new Date(),
      },
      $setOnInsert: {
        name: '',
        profileComplete: false,
        createdAt: new Date(),
      },
      $inc: { tokenVersion: 1 },
    },
    { upsert: true },
  );
  console.log(`Teacher account provisioned: ${loginId}`);
  await mongoose.disconnect();
}

seed().catch(async (error) => {
  console.error(error.message);
  await mongoose.disconnect().catch(() => undefined);
  process.exit(1);
});
