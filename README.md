# Class Mitra Backend

Express API backed by MongoDB. This folder can be used as a standalone repository; it contains its own package manifest, environment example, and deployment blueprint.

## Run locally

Requirements: Node.js 22.13.x or 24.3+ and npm.

In the monorepo, install both projects once from the repository root with `npm install`. When this folder is a standalone repository, run:

```bash
npm install
cp .env.example .env
```

Set `MONGODB_URI`, `JWT_SECRET` (at least 32 random bytes), `ADMIN_EMAIL`, and a strong `ADMIN_PASSWORD` in `.env`. Never commit `.env` or put MongoDB credentials in the frontend.

Start the API:

```bash
npm run server
```

The API listens on port 4000 by default. Check `http://localhost:4000/api/health`; the response should contain `"database":"connected"`.

Seed initial accounts after MongoDB is available:

```bash
npm run seed:admin
npm run seed:teacher
```

Set `TEACHER_ID` and a `TEACHER_PASSWORD` of 4–8 characters before seeding the teacher. Re-running either seed rotates that account's password and invalidates prior sessions.

On Windows, the launcher can start a stopped local MongoDB service after administrator approval. Atlas deployments must use a Database Access user and allow the deployment's outbound IP addresses in Atlas Network Access.

## Deploy

Use [`render.yaml`](./render.yaml) when this folder is deployed as its own repository. The monorepo deployment blueprint remains at the repository root.

[`schema.sql`](./schema.sql) is a PostgreSQL starting schema for a future backend; the current API uses MongoDB.
