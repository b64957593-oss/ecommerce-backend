import { createServer } from 'node:http';
import { createRateLimiter, createTokenService, hashPassword, verifyPassword } from './auth.js';
import { transaction } from './db.js';
import { HttpError, Router, badRequest, notFound, readJson, sendJson, slugify, validate } from './http.js';

const ORDER_STATUSES = ['pending', 'paid', 'shipped', 'delivered', 'cancelled'];
// Which status an order may move to from each status.
const TRANSITIONS = {
  pending: ['paid', 'cancelled'],
  paid: ['shipped', 'cancelled'],
  shipped: ['delivered'],
  delivered: [],
  cancelled: [],
};
const MAX_PAGE_SIZE = 100;

// ---------------------------------------------------------------- shaping --

const publicUser = (u) => ({ id: u.id, email: u.email, name: u.name, role: u.role, createdAt: u.created_at });

const shapeProduct = (p) => ({
  id: p.id,
  name: p.name,
  slug: p.slug,
  description: p.description,
  priceCents: p.price_cents,
  stock: p.stock,
  inStock: p.stock > 0,
  category: p.category_id ? { id: p.category_id, name: p.category_name, slug: p.category_slug } : null,
  imageUrl: p.image_url,
  rating: p.review_count ? { average: Math.round(p.avg_rating * 10) / 10, count: p.review_count } : null,
  active: Boolean(p.active),
  createdAt: p.created_at,
  updatedAt: p.updated_at,
});

const PRODUCT_SELECT = `
  SELECT p.*, c.name AS category_name, c.slug AS category_slug,
         r.avg_rating, COALESCE(r.review_count, 0) AS review_count
  FROM products p
  LEFT JOIN categories c ON c.id = p.category_id
  LEFT JOIN (SELECT product_id, AVG(rating) AS avg_rating, COUNT(*) AS review_count
             FROM reviews GROUP BY product_id) r ON r.product_id = p.id`;

// -------------------------------------------------------------------- app --

/**
 * Build the HTTP server. Everything it needs is passed in, so tests can use an
 * in-memory database and a fixed secret.
 */
export function createApp({ db, secret, loginLimit = 10, loginWindowMs = 60_000 }) {
  const tokens = createTokenService(secret);
  const allowLogin = createRateLimiter({ limit: loginLimit, windowMs: loginWindowMs });
  const router = new Router();

  const q = (sql) => db.prepare(sql);
  const getProduct = (id, { includeInactive = false } = {}) => {
    const row = q(`${PRODUCT_SELECT} WHERE p.id = ? ${includeInactive ? '' : 'AND p.active = 1'}`).get(id);
    if (!row) throw notFound('Product');
    return row;
  };
  const parseId = (raw, what) => {
    if (!/^\d+$/.test(raw)) throw notFound(what);
    return Number(raw);
  };

  // ------------------------------------------------------------ middleware --

  function auth(ctx) {
    const header = ctx.req.headers.authorization ?? '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    const payload = token && tokens.verify(token);
    if (!payload) throw new HttpError(401, 'Sign in required: send Authorization: Bearer <token>');
    const user = q('SELECT * FROM users WHERE id = ?').get(payload.sub);
    if (!user) throw new HttpError(401, 'Account no longer exists');
    ctx.user = user;
  }

  function admin(ctx) {
    auth(ctx);
    if (ctx.user.role !== 'admin') throw new HttpError(403, 'Admin access required');
  }

  // ------------------------------------------------------------------ auth --

  router.get('/health', () => ({ status: 'ok' }));

  router.post('/api/auth/register', ({ body }) => {
    const data = validate(body, {
      email: { type: 'email', required: true, max: 254 },
      name: { type: 'string', required: true, min: 1, max: 100 },
      password: { type: 'string', required: true, min: 8, max: 200 },
    });
    if (q('SELECT 1 FROM users WHERE email = ?').get(data.email)) {
      throw new HttpError(409, 'An account with that email already exists');
    }
    const { lastInsertRowid } = q('INSERT INTO users (email, name, password_hash) VALUES (?, ?, ?)')
      .run(data.email, data.name, hashPassword(data.password));
    const user = q('SELECT * FROM users WHERE id = ?').get(lastInsertRowid);
    return { status: 201, body: { user: publicUser(user), token: tokens.issue(user) } };
  });

  router.post('/api/auth/login', ({ body, ip }) => {
    if (!allowLogin(ip)) throw new HttpError(429, 'Too many login attempts, try again in a minute');
    const data = validate(body, {
      email: { type: 'string', required: true },
      password: { type: 'string', required: true },
    });
    const user = q('SELECT * FROM users WHERE email = ?').get(data.email);
    // Hash even when the user doesn't exist, so response time doesn't reveal which emails are registered.
    const ok = verifyPassword(data.password, user?.password_hash ?? hashPassword('timing-dummy'));
    if (!user || !ok) throw new HttpError(401, 'Wrong email or password');
    return { user: publicUser(user), token: tokens.issue(user) };
  });

  router.get('/api/me', auth, ({ user }) => ({ user: publicUser(user) }));

  // ------------------------------------------------------------ categories --

  router.get('/api/categories', () => ({
    categories: q(`SELECT c.id, c.name, c.slug, COUNT(p.id) AS productCount
                   FROM categories c LEFT JOIN products p ON p.category_id = c.id AND p.active = 1
                   GROUP BY c.id ORDER BY c.name`).all(),
  }));

  router.post('/api/categories', admin, ({ body }) => {
    const { name } = validate(body, { name: { type: 'string', required: true, min: 1, max: 60 } });
    const slug = slugify(name);
    if (q('SELECT 1 FROM categories WHERE name = ? OR slug = ?').get(name, slug)) {
      throw new HttpError(409, 'Category already exists');
    }
    const { lastInsertRowid } = q('INSERT INTO categories (name, slug) VALUES (?, ?)').run(name, slug);
    return { status: 201, body: { category: { id: Number(lastInsertRowid), name, slug } } };
  });

  // -------------------------------------------------------------- products --

  router.get('/api/products', ({ query }) => {
    const f = validate(Object.fromEntries(query), {
      q: { type: 'string', max: 100 },
      category: { type: 'string', max: 60 },
      minPrice: { type: 'int', min: 0 },
      maxPrice: { type: 'int', min: 0 },
      inStock: { type: 'string', enum: ['true', 'false'] },
      sort: { type: 'string', enum: ['newest', 'price_asc', 'price_desc', 'rating', 'name'], default: 'newest' },
      page: { type: 'int', min: 1, default: 1 },
      limit: { type: 'int', min: 1, max: MAX_PAGE_SIZE, default: 20 },
    });
    const where = ['p.active = 1'];
    const params = [];
    if (f.q) {
      where.push("(p.name LIKE ? ESCAPE '\\' OR p.description LIKE ? ESCAPE '\\')");
      const like = `%${f.q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
      params.push(like, like);
    }
    if (f.category) { where.push('c.slug = ?'); params.push(f.category); }
    if (f.minPrice !== undefined) { where.push('p.price_cents >= ?'); params.push(f.minPrice); }
    if (f.maxPrice !== undefined) { where.push('p.price_cents <= ?'); params.push(f.maxPrice); }
    if (f.inStock === 'true') where.push('p.stock > 0');
    if (f.inStock === 'false') where.push('p.stock = 0');

    const order = {
      newest: 'p.created_at DESC, p.id DESC',
      price_asc: 'p.price_cents ASC, p.id',
      price_desc: 'p.price_cents DESC, p.id',
      rating: 'COALESCE(r.avg_rating, 0) DESC, review_count DESC, p.id',
      name: 'p.name COLLATE NOCASE, p.id',
    }[f.sort];

    const whereSql = `WHERE ${where.join(' AND ')}`;
    const { total } = q(`SELECT COUNT(*) AS total FROM products p
                         LEFT JOIN categories c ON c.id = p.category_id ${whereSql}`).get(...params);
    const rows = q(`${PRODUCT_SELECT} ${whereSql} ORDER BY ${order} LIMIT ? OFFSET ?`)
      .all(...params, f.limit, (f.page - 1) * f.limit);
    return {
      products: rows.map(shapeProduct),
      pagination: { page: f.page, limit: f.limit, total, totalPages: Math.ceil(total / f.limit) },
    };
  });

  router.get('/api/products/:id', ({ params }) => {
    const product = shapeProduct(getProduct(parseId(params.id, 'Product')));
    const reviews = q(`SELECT r.id, r.rating, r.comment, r.created_at AS createdAt, u.name AS author
                       FROM reviews r JOIN users u ON u.id = r.user_id
                       WHERE r.product_id = ? ORDER BY r.created_at DESC, r.id DESC LIMIT 20`).all(product.id);
    return { product, reviews };
  });

  const productSchema = {
    name: { type: 'string', required: true, min: 1, max: 200 },
    description: { type: 'string', max: 5000, default: '' },
    priceCents: { type: 'int', required: true, min: 0, max: 100_000_000 },
    stock: { type: 'int', min: 0, max: 1_000_000, default: 0 },
    categoryId: { type: 'int', min: 1 },
    imageUrl: { type: 'string', max: 2000 },
    active: { type: 'bool' },
  };

  const checkCategory = (id) => {
    if (id !== undefined && !q('SELECT 1 FROM categories WHERE id = ?').get(id)) {
      throw badRequest('Validation failed', { categoryId: 'no such category' });
    }
  };

  const uniqueSlug = (name, exceptId = 0) => {
    const base = slugify(name);
    let slug = base;
    for (let n = 2; q('SELECT 1 FROM products WHERE slug = ? AND id != ?').get(slug, exceptId); n++) slug = `${base}-${n}`;
    return slug;
  };

  router.post('/api/products', admin, ({ body }) => {
    const d = validate(body, productSchema);
    checkCategory(d.categoryId);
    const { lastInsertRowid } = q(`INSERT INTO products (name, slug, description, price_cents, stock, category_id, image_url, active)
                                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(d.name, uniqueSlug(d.name), d.description, d.priceCents, d.stock,
        d.categoryId ?? null, d.imageUrl ?? null, d.active === false ? 0 : 1);
    return { status: 201, body: { product: shapeProduct(getProduct(lastInsertRowid, { includeInactive: true })) } };
  });

  router.patch('/api/products/:id', admin, ({ params, body }) => {
    const id = parseId(params.id, 'Product');
    getProduct(id, { includeInactive: true });
    const d = validate(body, productSchema, { partial: true });
    checkCategory(d.categoryId);
    const columns = {
      name: 'name', description: 'description', priceCents: 'price_cents', stock: 'stock',
      categoryId: 'category_id', imageUrl: 'image_url', active: 'active',
    };
    const sets = [];
    const values = [];
    for (const [field, column] of Object.entries(columns)) {
      if (d[field] === undefined) continue;
      sets.push(`${column} = ?`);
      values.push(typeof d[field] === 'boolean' ? Number(d[field]) : d[field]);
    }
    if (d.name !== undefined) { sets.push('slug = ?'); values.push(uniqueSlug(d.name, id)); }
    if (!sets.length) throw badRequest('Nothing to update');
    q(`UPDATE products SET ${sets.join(', ')}, updated_at = CURRENT_TIMESTAMP WHERE id = ?`).run(...values, id);
    return { product: shapeProduct(getProduct(id, { includeInactive: true })) };
  });

  // Soft delete: past orders still point at the product.
  router.delete('/api/products/:id', admin, ({ params }) => {
    const id = parseId(params.id, 'Product');
    getProduct(id, { includeInactive: true });
    transaction(db, () => {
      q('UPDATE products SET active = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(id);
      q('DELETE FROM cart_items WHERE product_id = ?').run(id);
    });
    return { status: 204 };
  });

  // --------------------------------------------------------------- reviews --

  router.post('/api/products/:id/reviews', auth, ({ params, body, user }) => {
    const productId = parseId(params.id, 'Product');
    getProduct(productId);
    const d = validate(body, {
      rating: { type: 'int', required: true, min: 1, max: 5 },
      comment: { type: 'string', max: 2000, default: '' },
    });
    const bought = q(`SELECT 1 FROM orders o JOIN order_items i ON i.order_id = o.id
                      WHERE o.user_id = ? AND i.product_id = ? AND o.status IN ('paid', 'shipped', 'delivered')`)
      .get(user.id, productId);
    if (!bought) throw new HttpError(403, 'You can only review products you have bought');
    if (q('SELECT 1 FROM reviews WHERE product_id = ? AND user_id = ?').get(productId, user.id)) {
      throw new HttpError(409, 'You already reviewed this product');
    }
    const { lastInsertRowid } = q('INSERT INTO reviews (product_id, user_id, rating, comment) VALUES (?, ?, ?, ?)')
      .run(productId, user.id, d.rating, d.comment);
    return { status: 201, body: { review: { id: Number(lastInsertRowid), productId, rating: d.rating, comment: d.comment } } };
  });

  // ------------------------------------------------------------------ cart --

  const cartFor = (userId) => {
    const items = q(`SELECT ci.product_id AS productId, ci.quantity, p.name, p.price_cents AS unitPriceCents,
                            p.stock, p.image_url AS imageUrl
                     FROM cart_items ci JOIN products p ON p.id = ci.product_id
                     WHERE ci.user_id = ? AND p.active = 1 ORDER BY p.name`).all(userId)
      .map((i) => ({ ...i, lineTotalCents: i.unitPriceCents * i.quantity, available: i.stock >= i.quantity }));
    return {
      items,
      itemCount: items.reduce((n, i) => n + i.quantity, 0),
      subtotalCents: items.reduce((n, i) => n + i.lineTotalCents, 0),
    };
  };

  const quantityRule = { type: 'int', required: true, min: 1, max: 99 };

  router.get('/api/cart', auth, ({ user }) => ({ cart: cartFor(user.id) }));

  router.post('/api/cart/items', auth, ({ user, body }) => {
    const d = validate(body, { productId: { type: 'int', required: true, min: 1 }, quantity: { ...quantityRule, default: 1 } });
    const product = getProduct(d.productId);
    const existing = q('SELECT quantity FROM cart_items WHERE user_id = ? AND product_id = ?').get(user.id, d.productId);
    const quantity = Math.min((existing?.quantity ?? 0) + d.quantity, 99);
    if (quantity > product.stock) throw new HttpError(409, `Only ${product.stock} of "${product.name}" in stock`);
    q(`INSERT INTO cart_items (user_id, product_id, quantity) VALUES (?, ?, ?)
       ON CONFLICT (user_id, product_id) DO UPDATE SET quantity = excluded.quantity`).run(user.id, d.productId, quantity);
    return { status: 201, body: { cart: cartFor(user.id) } };
  });

  router.patch('/api/cart/items/:productId', auth, ({ user, params, body }) => {
    const productId = parseId(params.productId, 'Cart item');
    const { quantity } = validate(body, { quantity: quantityRule });
    if (!q('SELECT 1 FROM cart_items WHERE user_id = ? AND product_id = ?').get(user.id, productId)) throw notFound('Cart item');
    const product = getProduct(productId);
    if (quantity > product.stock) throw new HttpError(409, `Only ${product.stock} of "${product.name}" in stock`);
    q('UPDATE cart_items SET quantity = ? WHERE user_id = ? AND product_id = ?').run(quantity, user.id, productId);
    return { cart: cartFor(user.id) };
  });

  router.delete('/api/cart/items/:productId', auth, ({ user, params }) => {
    const productId = parseId(params.productId, 'Cart item');
    const { changes } = q('DELETE FROM cart_items WHERE user_id = ? AND product_id = ?').run(user.id, productId);
    if (!changes) throw notFound('Cart item');
    return { cart: cartFor(user.id) };
  });

  router.delete('/api/cart', auth, ({ user }) => {
    q('DELETE FROM cart_items WHERE user_id = ?').run(user.id);
    return { status: 204 };
  });

  // ---------------------------------------------------------------- orders --

  const shapeOrder = (o) => ({
    id: o.id,
    userId: o.user_id,
    status: o.status,
    items: q(`SELECT product_id AS productId, name, unit_price_cents AS unitPriceCents, quantity,
                     unit_price_cents * quantity AS lineTotalCents
              FROM order_items WHERE order_id = ? ORDER BY name`).all(o.id),
    subtotalCents: o.subtotal_cents,
    discountCents: o.discount_cents,
    totalCents: o.total_cents,
    couponCode: o.coupon_code,
    shippingAddress: JSON.parse(o.shipping_address),
    createdAt: o.created_at,
    updatedAt: o.updated_at,
  });

  const findOrder = (rawId, user) => {
    const order = q('SELECT * FROM orders WHERE id = ?').get(parseId(rawId, 'Order'));
    // Customers get a 404, not a 403, for other people's orders, so ids can't be probed.
    if (!order || (user.role !== 'admin' && order.user_id !== user.id)) throw notFound('Order');
    return order;
  };

  const addressSchema = {
    fullName: { type: 'string', required: true, min: 1, max: 100 },
    line1: { type: 'string', required: true, min: 1, max: 200 },
    line2: { type: 'string', max: 200 },
    city: { type: 'string', required: true, min: 1, max: 100 },
    postalCode: { type: 'string', required: true, min: 2, max: 20 },
    country: { type: 'string', required: true, min: 2, max: 2 },
  };

  // Checkout: turn the cart into an order. Stock is reserved atomically, so two
  // shoppers can't both buy the last unit.
  router.post('/api/orders', auth, ({ user, body }) => {
    const { couponCode } = validate(body, { couponCode: { type: 'string', max: 40 } });
    if (typeof body.shippingAddress !== 'object' || body.shippingAddress === null) {
      throw badRequest('Validation failed', { shippingAddress: 'is required' });
    }
    const address = validate(body.shippingAddress, addressSchema);
    address.country = address.country.toUpperCase();

    const order = transaction(db, () => {
      const cart = cartFor(user.id);
      if (!cart.items.length) throw badRequest('Your cart is empty');

      let percentOff = 0;
      if (couponCode) {
        const coupon = q(`SELECT * FROM coupons WHERE code = ? AND active = 1
                          AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)`).get(couponCode);
        if (!coupon) throw badRequest('Coupon code is invalid or expired');
        percentOff = coupon.percent_off;
      }

      for (const item of cart.items) {
        const { changes } = q('UPDATE products SET stock = stock - ? WHERE id = ? AND active = 1 AND stock >= ?')
          .run(item.quantity, item.productId, item.quantity);
        if (!changes) throw new HttpError(409, `Not enough stock for "${item.name}"`);
      }

      const discount = Math.round((cart.subtotalCents * percentOff) / 100);
      const { lastInsertRowid: orderId } = q(`INSERT INTO orders
          (user_id, subtotal_cents, discount_cents, total_cents, coupon_code, shipping_address)
          VALUES (?, ?, ?, ?, ?, ?)`)
        .run(user.id, cart.subtotalCents, discount, cart.subtotalCents - discount,
          percentOff ? couponCode.toUpperCase() : null, JSON.stringify(address));
      const addItem = q('INSERT INTO order_items (order_id, product_id, name, unit_price_cents, quantity) VALUES (?, ?, ?, ?, ?)');
      for (const item of cart.items) addItem.run(orderId, item.productId, item.name, item.unitPriceCents, item.quantity);
      q('DELETE FROM cart_items WHERE user_id = ?').run(user.id);
      return q('SELECT * FROM orders WHERE id = ?').get(orderId);
    });
    return { status: 201, body: { order: shapeOrder(order) } };
  });

  router.get('/api/orders', auth, ({ user, query }) => {
    const f = validate(Object.fromEntries(query), {
      status: { type: 'string', enum: ORDER_STATUSES },
      all: { type: 'string', enum: ['true'] },
      page: { type: 'int', min: 1, default: 1 },
      limit: { type: 'int', min: 1, max: MAX_PAGE_SIZE, default: 20 },
    });
    const where = [];
    const params = [];
    if (!(f.all && user.role === 'admin')) { where.push('user_id = ?'); params.push(user.id); }
    if (f.status) { where.push('status = ?'); params.push(f.status); }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const { total } = q(`SELECT COUNT(*) AS total FROM orders ${whereSql}`).get(...params);
    const rows = q(`SELECT * FROM orders ${whereSql} ORDER BY id DESC LIMIT ? OFFSET ?`)
      .all(...params, f.limit, (f.page - 1) * f.limit);
    return {
      orders: rows.map(shapeOrder),
      pagination: { page: f.page, limit: f.limit, total, totalPages: Math.ceil(total / f.limit) },
    };
  });

  router.get('/api/orders/:id', auth, ({ user, params }) => ({ order: shapeOrder(findOrder(params.id, user)) }));

  function changeStatus(order, next) {
    if (!TRANSITIONS[order.status].includes(next)) {
      throw new HttpError(409, `Cannot move an order from "${order.status}" to "${next}"`);
    }
    transaction(db, () => {
      if (next === 'cancelled') {
        const restock = q('UPDATE products SET stock = stock + ? WHERE id = ?');
        for (const item of q('SELECT product_id, quantity FROM order_items WHERE order_id = ?').all(order.id)) {
          restock.run(item.quantity, item.product_id);
        }
      }
      q('UPDATE orders SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(next, order.id);
    });
    return { order: shapeOrder(q('SELECT * FROM orders WHERE id = ?').get(order.id)) };
  }

  // Simulated payment: a real store would confirm this from a payment provider's webhook.
  router.post('/api/orders/:id/pay', auth, ({ user, params }) => changeStatus(findOrder(params.id, user), 'paid'));

  router.post('/api/orders/:id/cancel', auth, ({ user, params }) => {
    const order = findOrder(params.id, user);
    if (user.role !== 'admin' && order.status !== 'pending') {
      throw new HttpError(409, 'Only pending orders can be cancelled; contact support for paid orders');
    }
    return changeStatus(order, 'cancelled');
  });

  router.patch('/api/orders/:id/status', admin, ({ user, params, body }) => {
    const { status } = validate(body, { status: { type: 'string', required: true, enum: ORDER_STATUSES } });
    return changeStatus(findOrder(params.id, user), status);
  });

  // ----------------------------------------------------------------- admin --

  router.post('/api/coupons', admin, ({ body }) => {
    const d = validate(body, {
      code: { type: 'string', required: true, min: 3, max: 40 },
      percentOff: { type: 'int', required: true, min: 1, max: 100 },
      expiresAt: { type: 'string', max: 30 },
    });
    if (!/^[A-Za-z0-9_-]+$/.test(d.code)) throw badRequest('Validation failed', { code: 'use letters, digits, - and _ only' });
    if (d.expiresAt && Number.isNaN(Date.parse(d.expiresAt))) throw badRequest('Validation failed', { expiresAt: 'must be a date' });
    const expires = d.expiresAt ? new Date(d.expiresAt).toISOString().replace('T', ' ').slice(0, 19) : null;
    if (q('SELECT 1 FROM coupons WHERE code = ?').get(d.code)) throw new HttpError(409, 'Coupon already exists');
    q('INSERT INTO coupons (code, percent_off, expires_at) VALUES (?, ?, ?)').run(d.code.toUpperCase(), d.percentOff, expires);
    return { status: 201, body: { coupon: { code: d.code.toUpperCase(), percentOff: d.percentOff, expiresAt: expires } } };
  });

  router.get('/api/admin/stats', admin, () => {
    const totals = q(`SELECT COUNT(*) AS orders, COALESCE(SUM(total_cents), 0) AS revenueCents
                      FROM orders WHERE status IN ('paid', 'shipped', 'delivered')`).get();
    const byStatus = Object.fromEntries(ORDER_STATUSES.map((s) => [s, 0]));
    for (const row of q('SELECT status, COUNT(*) AS n FROM orders GROUP BY status').all()) byStatus[row.status] = row.n;
    return {
      revenueCents: totals.revenueCents,
      paidOrders: totals.orders,
      averageOrderCents: totals.orders ? Math.round(totals.revenueCents / totals.orders) : 0,
      ordersByStatus: byStatus,
      customers: q("SELECT COUNT(*) AS n FROM users WHERE role = 'customer'").get().n,
      topProducts: q(`SELECT i.product_id AS productId, i.name, SUM(i.quantity) AS unitsSold,
                             SUM(i.quantity * i.unit_price_cents) AS revenueCents
                      FROM order_items i JOIN orders o ON o.id = i.order_id
                      WHERE o.status IN ('paid', 'shipped', 'delivered')
                      GROUP BY i.product_id ORDER BY unitsSold DESC LIMIT 5`).all(),
      lowStock: q('SELECT id, name, stock FROM products WHERE active = 1 AND stock < 5 ORDER BY stock, name').all(),
    };
  });

  // ------------------------------------------------------------- dispatch --

  return createServer(async (req, res) => {
    const started = process.hrtime.bigint();
    try {
      const url = new URL(req.url, 'http://localhost');
      const { handlers, params, allowed } = router.match(req.method, url.pathname);
      if (!handlers) {
        if (allowed.length) {
          res.setHeader('Allow', allowed.join(', '));
          throw new HttpError(405, `Method ${req.method} not allowed`);
        }
        throw notFound('Route');
      }
      const ctx = {
        req,
        params,
        query: url.searchParams,
        ip: req.socket.remoteAddress,
        body: ['POST', 'PATCH', 'PUT'].includes(req.method) ? await readJson(req) : {},
      };
      let result;
      for (const handler of handlers) result = await handler(ctx);
      if (result && typeof result.status === 'number' && Object.keys(result).every((k) => k === 'status' || k === 'body')) {
        sendJson(res, result.status, result.body);
      } else {
        sendJson(res, 200, result);
      }
    } catch (err) {
      if (err instanceof HttpError) {
        sendJson(res, err.status, { error: err.message, ...(err.details && { details: err.details }) });
      } else {
        console.error(err);
        sendJson(res, 500, { error: 'Internal server error' });
      }
    } finally {
      if (process.env.LOG_REQUESTS === '1') {
        const ms = Number(process.hrtime.bigint() - started) / 1e6;
        console.log(`${req.method} ${req.url} ${res.statusCode} ${ms.toFixed(1)}ms`);
      }
    }
  });
}
