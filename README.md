# E-commerce Backend

A REST API for an online store: catalog, cart, checkout, orders, coupons and reviews.
It is built only on Node's own modules (`node:http`, `node:sqlite`, `node:crypto`,
`node:test`), so there's no `npm install` and no dependencies to keep up to date.

![A real shopping session against the API: browse, register, add to cart, check out with a coupon, a stock check refusing an oversized order, payment and admin stats](docs/screenshot.png)

## Features

- **Accounts:** register and log in. Passwords are hashed with scrypt, and sign-ins
  use signed HS256 bearer tokens. Login attempts are rate-limited per IP.
- **Roles:** customers and admins. Catalog, coupon and order-status routes are admin-only.
- **Catalog:** categories and products, with search, category and price filters, an
  in-stock filter, five sort orders and pagination. Product ratings come from reviews.
- **Cart:** add, update and remove items, with stock checks.
- **Checkout:** one SQLite transaction reserves stock with a conditional update
  (`stock >= qty`), applies a coupon, snapshots prices into the order and empties the
  cart. Two shoppers can never both buy the last unit. If any item is short, nothing
  changes.
- **Order lifecycle:** `pending → paid → shipped → delivered`, with cancellation from
  `pending` or `paid`. Cancelling puts the stock back. Illegal moves return 409.
- **Reviews:** only from customers who bought the product, one per customer.
- **Admin stats:** revenue, average order value, orders by status, top sellers and low stock.
- Money is stored in integer cents, never floats.
- Validation errors list what is wrong with each field. Other people's orders return 404,
  so order ids can't be probed. Request bodies are capped at 1 MB.

## Run it

Needs Node 22.13 or later (built-in SQLite).

```bash
npm run seed     # creates store.db with demo products, an admin account and the WELCOME10 coupon
npm start        # http://localhost:3000
```

The seed script prints the admin password once. You can choose it with `ADMIN_EMAIL` /
`ADMIN_PASSWORD`. Other settings: `PORT`, `DB_PATH`, `LOG_REQUESTS=1`, and `TOKEN_SECRET`.
Set `TOKEN_SECRET` in production. Without it, the server picks a random secret on
start-up, which signs everyone out on every restart.

## Tests

```bash
npm test
```

The tests run against an in-memory database through real HTTP calls. They cover auth,
permissions, catalog queries, the full purchase flow, atomic checkout when stock runs
out, cancellation and restocking, order privacy and rate limiting.

## API

All bodies are JSON. 🔒 = needs `Authorization: Bearer <token>`, 👑 = admin only.

| Method | Path | Notes |
|---|---|---|
| POST | `/api/auth/register` | `{ email, name, password }` → `{ user, token }` |
| POST | `/api/auth/login` | `{ email, password }` → `{ user, token }` |
| GET | `/api/me` 🔒 | Current user |
| GET | `/api/categories` | With product counts |
| POST | `/api/categories` 👑 | `{ name }` |
| GET | `/api/products` | `q, category, minPrice, maxPrice, inStock, sort, page, limit` |
| GET | `/api/products/:id` | Product and latest reviews |
| POST | `/api/products` 👑 | `{ name, priceCents, stock, description, categoryId, imageUrl }` |
| PATCH | `/api/products/:id` 👑 | Any of the fields above, plus `active` |
| DELETE | `/api/products/:id` 👑 | Soft delete (past orders keep pointing at it) |
| POST | `/api/products/:id/reviews` 🔒 | `{ rating: 1-5, comment }`, buyers only |
| GET | `/api/cart` 🔒 | Items, count and subtotal |
| POST | `/api/cart/items` 🔒 | `{ productId, quantity }`, adds to an existing line |
| PATCH | `/api/cart/items/:productId` 🔒 | `{ quantity }` |
| DELETE | `/api/cart/items/:productId` 🔒 | Remove a line |
| DELETE | `/api/cart` 🔒 | Empty the cart |
| POST | `/api/orders` 🔒 | Checkout: `{ shippingAddress, couponCode? }` |
| GET | `/api/orders` 🔒 | Your orders (`?status=`; admins can add `?all=true`) |
| GET | `/api/orders/:id` 🔒 | |
| POST | `/api/orders/:id/pay` 🔒 | Simulated payment |
| POST | `/api/orders/:id/cancel` 🔒 | Pending orders only (admins can also cancel paid ones) |
| PATCH | `/api/orders/:id/status` 👑 | `{ status }`, following the lifecycle |
| POST | `/api/coupons` 👑 | `{ code, percentOff, expiresAt? }` |
| GET | `/api/admin/stats` 👑 | Sales dashboard numbers |
| GET | `/health` | Liveness check |

### Example

```bash
TOKEN=$(curl -s localhost:3000/api/auth/register -H 'content-type: application/json' \
  -d '{"email":"sam@example.com","name":"Sam","password":"a-long-password"}' | jq -r .token)

curl -s localhost:3000/api/cart/items -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"productId":1,"quantity":2}'

curl -s localhost:3000/api/orders -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"couponCode":"WELCOME10","shippingAddress":{"fullName":"Sam","line1":"1 Main St","city":"Pune","postalCode":"411001","country":"IN"}}'
```

## Layout

```
src/
  server.js   entry point: config, start-up and graceful shutdown
  app.js      routes and business rules
  http.js     router, JSON body parsing, validation, errors
  auth.js     password hashing, tokens, rate limiter
  db.js       schema and transaction helper
  seed.js     demo data
test/api.test.js
```

Payment is simulated. A real store would mark orders paid from a payment provider's webhook.

## Author

Made by [b64957593-oss](https://github.com/b64957593-oss).
