import { randomBytes } from 'node:crypto';
import { createApp } from './app.js';
import { openDb } from './db.js';

const port = Number(process.env.PORT ?? 3000);
const dbPath = process.env.DB_PATH ?? 'store.db';
let secret = process.env.TOKEN_SECRET;
if (!secret) {
  secret = randomBytes(32).toString('hex');
  console.warn('TOKEN_SECRET is not set: using a random one, so sign-ins reset when the server restarts.');
}

const db = openDb(dbPath);
const server = createApp({ db, secret });
server.listen(port, () => console.log(`Store API on http://localhost:${port} (database: ${dbPath})`));

function shutdown() {
  server.close(() => {
    db.close();
    process.exit(0);
  });
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
