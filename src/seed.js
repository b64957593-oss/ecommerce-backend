/**
 * Fill the database with demo data: an admin account, categories, products and a coupon.
 *   node src/seed.js            (uses DB_PATH or store.db)
 * Set ADMIN_EMAIL / ADMIN_PASSWORD to choose the admin login; otherwise a password
 * is generated and printed once.
 */
import { randomBytes } from 'node:crypto';
import { hashPassword } from './auth.js';
import { openDb, transaction } from './db.js';
import { slugify } from './http.js';

const CATALOG = {
  'Audio': [
    ['Studio Headphones', 'Closed-back headphones with a flat response for mixing.', 12900, 25],
    ['Pocket Speaker', 'Waterproof Bluetooth speaker with 12-hour battery.', 4900, 60],
    ['USB Microphone', 'Cardioid condenser mic for podcasts and calls.', 8900, 3],
  ],
  'Home Office': [
    ['Standing Desk Frame', 'Dual-motor frame, 71-121 cm height range.', 34900, 8],
    ['Ergonomic Chair', 'Mesh back, adjustable lumbar support and armrests.', 27900, 12],
    ['Desk Lamp', 'Dimmable LED lamp with adjustable colour temperature.', 3900, 40],
  ],
  'Books': [
    ['Designing Data Systems', 'A practical guide to storage engines, replication and streams.', 4500, 30],
    ['The Pragmatic Coder', 'Habits for writing software that lasts.', 3200, 0],
  ],
  'Kitchen': [
    ['Pour-Over Coffee Set', 'Glass dripper, kettle and 100 filters.', 5900, 18],
    ['Cast Iron Skillet', 'Pre-seasoned 26 cm skillet.', 3400, 22],
  ],
};

const db = openDb(process.env.DB_PATH ?? 'store.db');
const email = process.env.ADMIN_EMAIL ?? 'admin@example.com';
const password = process.env.ADMIN_PASSWORD ?? randomBytes(9).toString('base64url');

transaction(db, () => {
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existing) {
    console.log(`Admin ${email} already exists; leaving its password unchanged.`);
  } else {
    db.prepare("INSERT INTO users (email, name, password_hash, role) VALUES (?, 'Store Admin', ?, 'admin')")
      .run(email, hashPassword(password));
    console.log(`Created admin ${email} with password: ${password}`);
  }

  const addCategory = db.prepare('INSERT OR IGNORE INTO categories (name, slug) VALUES (?, ?)');
  const findCategory = db.prepare('SELECT id FROM categories WHERE slug = ?');
  const addProduct = db.prepare(`INSERT OR IGNORE INTO products (name, slug, description, price_cents, stock, category_id)
                                 VALUES (?, ?, ?, ?, ?, ?)`);
  let added = 0;
  for (const [category, products] of Object.entries(CATALOG)) {
    addCategory.run(category, slugify(category));
    const { id } = findCategory.get(slugify(category));
    for (const [name, description, price, stock] of products) {
      added += Number(addProduct.run(name, slugify(name), description, price, stock, id).changes);
    }
  }
  db.prepare("INSERT OR IGNORE INTO coupons (code, percent_off) VALUES ('WELCOME10', 10)").run();
  console.log(`Added ${added} products and the WELCOME10 coupon.`);
});
db.close();
