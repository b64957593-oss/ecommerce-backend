import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { hashPassword } from '../src/auth.js';
import { createApp } from '../src/app.js';
import { openDb } from '../src/db.js';

let server;
let base;
let db;

async function api(method, path, { token, body } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : undefined };
}

const address = { fullName: 'Ada Lovelace', line1: '12 St James Sq', city: 'London', postalCode: 'SW1Y 4JH', country: 'gb' };

let adminToken;
let customerToken;
let otherToken;
let categoryId;
let headphones;
let lamp;

before(async () => {
  db = openDb(':memory:');
  db.prepare("INSERT INTO users (email, name, password_hash, role) VALUES ('admin@test.local', 'Admin', ?, 'admin')")
    .run(hashPassword('admin-pass-123'));
  server = createApp({ db, secret: 'test-secret', loginLimit: 5 });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;

  adminToken = (await api('POST', '/api/auth/login', { body: { email: 'admin@test.local', password: 'admin-pass-123' } })).body.token;
  customerToken = (await api('POST', '/api/auth/register', { body: { email: 'ada@test.local', name: 'Ada', password: 'correct-horse' } })).body.token;
  otherToken = (await api('POST', '/api/auth/register', { body: { email: 'bob@test.local', name: 'Bob', password: 'battery-staple' } })).body.token;
});

after(() => {
  server.close();
  db.close();
});

describe('auth', () => {
  it('rejects duplicate emails regardless of case', async () => {
    const r = await api('POST', '/api/auth/register', { body: { email: 'ADA@test.local', name: 'A', password: 'whatever123' } });
    assert.equal(r.status, 409);
  });

  it('validates input with field-level errors', async () => {
    const r = await api('POST', '/api/auth/register', { body: { email: 'nope', password: 'short' } });
    assert.equal(r.status, 400);
    assert.deepEqual(Object.keys(r.body.details).sort(), ['email', 'name', 'password']);
  });

  it('returns the signed-in user and rejects forged tokens', async () => {
    const me = await api('GET', '/api/me', { token: customerToken });
    assert.equal(me.body.user.email, 'ada@test.local');
    assert.equal(me.body.user.password_hash, undefined);
    const [h, p] = customerToken.split('.');
    const forgedPayload = Buffer.from(JSON.stringify({ sub: 1, role: 'admin', exp: 9e9 })).toString('base64url');
    assert.equal((await api('GET', '/api/me', { token: `${h}.${forgedPayload}.${customerToken.split('.')[2]}` })).status, 401);
    assert.equal((await api('GET', '/api/me', { token: `${h}.${p}.bad` })).status, 401);
  });

  it('keeps customers out of admin routes', async () => {
    const r = await api('POST', '/api/products', { token: customerToken, body: { name: 'X', priceCents: 1 } });
    assert.equal(r.status, 403);
  });

  it('rate limits login attempts', async () => {
    let last;
    for (let i = 0; i < 6; i++) {
      last = await api('POST', '/api/auth/login', { body: { email: 'ada@test.local', password: 'wrong-password' } });
    }
    assert.equal(last.status, 429);
  });
});

describe('catalog', () => {
  it('lets admins create categories and products', async () => {
    const cat = await api('POST', '/api/categories', { token: adminToken, body: { name: 'Audio Gear' } });
    assert.equal(cat.status, 201);
    assert.equal(cat.body.category.slug, 'audio-gear');
    categoryId = cat.body.category.id;

    const p1 = await api('POST', '/api/products', {
      token: adminToken, body: { name: 'Studio Headphones', priceCents: 12900, stock: 3, categoryId },
    });
    assert.equal(p1.status, 201);
    headphones = p1.body.product;
    assert.equal(headphones.slug, 'studio-headphones');
    assert.equal(headphones.category.name, 'Audio Gear');

    lamp = (await api('POST', '/api/products', {
      token: adminToken, body: { name: 'Desk Lamp', description: 'Warm 100% dimmable light', priceCents: 3900, stock: 10 },
    })).body.product;
    const dup = await api('POST', '/api/products', { token: adminToken, body: { name: 'Desk Lamp', priceCents: 1 } });
    assert.equal(dup.body.product.slug, 'desk-lamp-2');
    await api('DELETE', `/api/products/${dup.body.product.id}`, { token: adminToken });
  });

  it('rejects bad product data', async () => {
    const r = await api('POST', '/api/products', { token: adminToken, body: { name: 'Bad', priceCents: -5, categoryId: 999 } });
    assert.equal(r.status, 400);
    assert.ok(r.body.details.priceCents);
  });

  it('searches, filters, sorts and paginates', async () => {
    const all = await api('GET', '/api/products?sort=price_asc');
    assert.deepEqual(all.body.products.map((p) => p.name), ['Desk Lamp', 'Studio Headphones']);
    assert.equal(all.body.pagination.total, 2);

    assert.equal((await api('GET', '/api/products?q=dimmable')).body.products[0].name, 'Desk Lamp');
    assert.equal((await api('GET', '/api/products?q=100%25')).body.products.length, 1, 'LIKE wildcards are escaped');
    assert.equal((await api('GET', '/api/products?category=audio-gear')).body.products.length, 1);
    assert.equal((await api('GET', '/api/products?minPrice=5000')).body.products[0].name, 'Studio Headphones');

    const page2 = await api('GET', '/api/products?sort=name&limit=1&page=2');
    assert.equal(page2.body.products[0].name, 'Studio Headphones');
    assert.equal(page2.body.pagination.totalPages, 2);

    assert.equal((await api('GET', '/api/products?sort=bogus')).status, 400);
    assert.equal((await api('GET', '/api/products/999')).status, 404);
    assert.equal((await api('GET', '/api/products/abc')).status, 404);
  });

  it('updates products partially', async () => {
    const r = await api('PATCH', `/api/products/${lamp.id}`, { token: adminToken, body: { priceCents: 3500 } });
    assert.equal(r.body.product.priceCents, 3500);
    assert.equal(r.body.product.name, 'Desk Lamp');
    lamp = r.body.product;
  });
});

describe('cart and checkout', () => {
  let orderId;

  it('needs a signed-in user', async () => {
    assert.equal((await api('GET', '/api/cart')).status, 401);
  });

  it('adds, merges and updates cart lines', async () => {
    await api('POST', '/api/cart/items', { token: customerToken, body: { productId: headphones.id, quantity: 1 } });
    let r = await api('POST', '/api/cart/items', { token: customerToken, body: { productId: headphones.id, quantity: 1 } });
    assert.equal(r.body.cart.items[0].quantity, 2);
    r = await api('POST', '/api/cart/items', { token: customerToken, body: { productId: lamp.id, quantity: 2 } });
    assert.equal(r.body.cart.itemCount, 4);
    assert.equal(r.body.cart.subtotalCents, 2 * 12900 + 2 * 3500);

    r = await api('PATCH', `/api/cart/items/${lamp.id}`, { token: customerToken, body: { quantity: 1 } });
    assert.equal(r.body.cart.subtotalCents, 2 * 12900 + 3500);
  });

  it('will not put more in the cart than is in stock', async () => {
    const r = await api('POST', '/api/cart/items', { token: customerToken, body: { productId: headphones.id, quantity: 5 } });
    assert.equal(r.status, 409);
  });

  it('rejects an unknown coupon without creating an order', async () => {
    const r = await api('POST', '/api/orders', { token: customerToken, body: { shippingAddress: address, couponCode: 'FAKE' } });
    assert.equal(r.status, 400);
    assert.equal((await api('GET', '/api/cart', { token: customerToken })).body.cart.items.length, 2);
  });

  it('checks out with a coupon, reserves stock and empties the cart', async () => {
    await api('POST', '/api/coupons', { token: adminToken, body: { code: 'save20', percentOff: 20 } });
    const r = await api('POST', '/api/orders', { token: customerToken, body: { shippingAddress: address, couponCode: 'SAVE20' } });
    assert.equal(r.status, 201);
    const order = r.body.order;
    orderId = order.id;
    assert.equal(order.status, 'pending');
    assert.equal(order.subtotalCents, 29300);
    assert.equal(order.discountCents, 5860);
    assert.equal(order.totalCents, 23440);
    assert.equal(order.shippingAddress.country, 'GB');
    assert.equal(order.items.length, 2);

    assert.equal((await api('GET', `/api/products/${headphones.id}`)).body.product.stock, 1);
    assert.equal((await api('GET', '/api/cart', { token: customerToken })).body.cart.items.length, 0);
    assert.equal((await api('POST', '/api/orders', { token: customerToken, body: { shippingAddress: address } })).status, 400);
  });

  it('does not oversell when stock runs out between add-to-cart and checkout', async () => {
    await api('POST', '/api/cart/items', { token: otherToken, body: { productId: headphones.id, quantity: 1 } });
    await api('PATCH', `/api/products/${headphones.id}`, { token: adminToken, body: { stock: 0 } });
    const r = await api('POST', '/api/orders', { token: otherToken, body: { shippingAddress: address } });
    assert.equal(r.status, 409);
    await api('PATCH', `/api/products/${headphones.id}`, { token: adminToken, body: { stock: 1 } });
    await api('DELETE', '/api/cart', { token: otherToken });
  });

  it('hides other customers\' orders', async () => {
    assert.equal((await api('GET', `/api/orders/${orderId}`, { token: otherToken })).status, 404);
    assert.equal((await api('GET', `/api/orders/${orderId}`, { token: adminToken })).status, 200);
    assert.equal((await api('GET', '/api/orders', { token: otherToken })).body.orders.length, 0);
  });

  it('only allows reviews from buyers', async () => {
    const early = await api('POST', `/api/products/${headphones.id}/reviews`, { token: customerToken, body: { rating: 5 } });
    assert.equal(early.status, 403, 'a pending order does not count as bought');
  });

  it('moves orders through their lifecycle', async () => {
    assert.equal((await api('POST', `/api/orders/${orderId}/pay`, { token: customerToken })).body.order.status, 'paid');
    assert.equal((await api('POST', `/api/orders/${orderId}/cancel`, { token: customerToken })).status, 409);
    const bad = await api('PATCH', `/api/orders/${orderId}/status`, { token: adminToken, body: { status: 'delivered' } });
    assert.equal(bad.status, 409);
    await api('PATCH', `/api/orders/${orderId}/status`, { token: adminToken, body: { status: 'shipped' } });
    const done = await api('PATCH', `/api/orders/${orderId}/status`, { token: adminToken, body: { status: 'delivered' } });
    assert.equal(done.body.order.status, 'delivered');
  });

  it('accepts one review per buyer and shows the average', async () => {
    const r = await api('POST', `/api/products/${headphones.id}/reviews`, { token: customerToken, body: { rating: 4, comment: 'Great' } });
    assert.equal(r.status, 201);
    assert.equal((await api('POST', `/api/products/${headphones.id}/reviews`, { token: customerToken, body: { rating: 1 } })).status, 409);
    const p = await api('GET', `/api/products/${headphones.id}`);
    assert.deepEqual(p.body.product.rating, { average: 4, count: 1 });
    assert.equal(p.body.reviews[0].author, 'Ada');
  });

  it('restocks when a pending order is cancelled', async () => {
    await api('POST', '/api/cart/items', { token: otherToken, body: { productId: lamp.id, quantity: 3 } });
    const order = (await api('POST', '/api/orders', { token: otherToken, body: { shippingAddress: address } })).body.order;
    assert.equal((await api('GET', `/api/products/${lamp.id}`)).body.product.stock, 6);
    const r = await api('POST', `/api/orders/${order.id}/cancel`, { token: otherToken });
    assert.equal(r.body.order.status, 'cancelled');
    assert.equal((await api('GET', `/api/products/${lamp.id}`)).body.product.stock, 9);
  });

  it('reports sales stats to admins', async () => {
    const s = (await api('GET', '/api/admin/stats', { token: adminToken })).body;
    assert.equal(s.revenueCents, 23440);
    assert.equal(s.paidOrders, 1);
    assert.equal(s.ordersByStatus.delivered, 1);
    assert.equal(s.ordersByStatus.cancelled, 1);
    assert.equal(s.topProducts[0].name, 'Studio Headphones');
  });
});

describe('http edges', () => {
  it('handles unknown routes, wrong methods and bad JSON', async () => {
    assert.equal((await api('GET', '/api/nope')).status, 404);
    assert.equal((await api('PUT', '/api/products')).status, 405);
    const res = await fetch(`${base}/api/auth/login`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{not json',
    });
    assert.equal(res.status, 400);
  });
});
