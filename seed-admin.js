require('dotenv').config({ path: __dirname + '/.env' });

const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');

async function seed() {
  if (!process.env.MONGODB_URI) throw new Error('MONGODB_URI is required in the environment');
  await mongoose.connect(process.env.MONGODB_URI);
  const db = mongoose.connection.db;
  const email = String(process.env.ADMIN_EMAIL || 'admin@classmitra.local').trim().toLowerCase();
  const password = String(process.env.ADMIN_PASSWORD || '');
  if (Array.from(password).length < 12 || Buffer.byteLength(password, 'utf8') > 72) {
    throw new Error('ADMIN_PASSWORD must be at least 12 characters and no more than 72 bytes');
  }

  await db.collection('users').updateOne(
    { email },
    {
      $set: {
        email,
        name: 'Class Mitra Admin',
        role: 'admin',
        passwordHash: await bcrypt.hash(password, 12),
        updatedAt: new Date(),
      },
      $setOnInsert: { createdAt: new Date() },
      $inc: { tokenVersion: 1 },
    },
    { upsert: true },
  );
  console.log(`Admin ready: ${email}`);
  await mongoose.disconnect();
}

seed().catch((error) => {
  console.error(error.message);
  process.exit(1);
});
