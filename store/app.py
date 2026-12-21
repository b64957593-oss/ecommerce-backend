"""Routes and business rules."""

import json
import math
import re
from datetime import datetime, timezone

from .auth import RateLimiter, TokenService, hash_password, verify_password
from .web import (HttpError, Request, Router, bad_request, not_found, parse_json_body, slugify,
                  validate)

ORDER_STATUSES = ["pending", "paid", "shipped", "delivered", "cancelled"]
# Which statuses an order may move to from each status.
TRANSITIONS = {
    "pending": ["paid", "cancelled"],
    "paid": ["shipped", "cancelled"],
    "shipped": ["delivered"],
    "delivered": [],
    "cancelled": [],
}
MAX_PAGE_SIZE = 100
MAX_CART_QUANTITY = 99

router = Router()
route = router.route


class App:
    """Everything a request needs. Passed in, so tests can use an in-memory database."""

    def __init__(self, db, secret, login_limit=10, login_window_seconds=60):
        self.db = db
        self.tokens = TokenService(secret)
        self.logins = RateLimiter(login_limit, login_window_seconds)
        self._dummy_hash = hash_password("timing-dummy")

    def dispatch(self, method, path, query, headers, raw_body, ip):
        """Run one request and return (status, body)."""
        handler, access, params = router.match(method, path)
        body = parse_json_body(raw_body, headers.get("Content-Type")) if method in ("POST", "PATCH") else {}
        req = Request(self, method, path, query, headers, body, ip)
        req.params = params
        if access != "public":
            req.user = self._authenticate(headers.get("Authorization") or "")
            if access == "admin" and req.user["role"] != "admin":
                raise HttpError(403, "Admin access required")
        result = handler(req)
        return result if isinstance(result, tuple) else (200, result)

    def _authenticate(self, header):
        scheme, _, token = header.partition(" ")
        claims = self.tokens.verify(token) if scheme.lower() == "bearer" else None
        if not claims:
            raise HttpError(401, "Sign in required: send Authorization: Bearer <token>")
        user = self.db.one("SELECT * FROM users WHERE id = ?", claims["sub"])
        if not user:
            raise HttpError(401, "Account no longer exists")
        return user


# ----------------------------------------------------------------- helpers --


def parse_id(raw, what):
    if not re.fullmatch(r"[0-9]{1,15}", raw):
        raise not_found(what)
    return int(raw)


def round_div(numerator, denominator):
    """Integer division rounded half up, so money never touches a float."""
    return (2 * numerator + denominator) // (2 * denominator)


def pagination(filters, total):
    page, limit = filters["page"], filters["limit"]
    return {"page": page, "limit": limit, "total": total, "totalPages": math.ceil(total / limit)}


PAGE_RULES = {
    "page": {"type": "int", "min": 1, "max": 1_000_000, "default": 1},
    "limit": {"type": "int", "min": 1, "max": MAX_PAGE_SIZE, "default": 20},
}


def public_user(user):
    return {"id": user["id"], "email": user["email"], "name": user["name"], "role": user["role"],
            "createdAt": user["created_at"]}


# -------------------------------------------------------------------- auth --


@route("GET", "/health")
def health(req):
    return {"status": "ok"}


@route("POST", "/api/auth/register")
def register(req):
    data = validate(req.body, {
        "email": {"type": "email", "required": True, "max": 254},
        "name": {"type": "string", "required": True, "min": 1, "max": 100},
        "password": {"type": "string", "required": True, "min": 8, "max": 200},
    })
    password_hash = hash_password(data["password"])  # slow on purpose, so outside the transaction
    with req.db.transaction() as db:
        if db.one("SELECT 1 FROM users WHERE email = ?", data["email"]):
            raise HttpError(409, "An account with that email already exists")
        user_id = db.insert("INSERT INTO users (email, name, password_hash) VALUES (?, ?, ?)",
                            data["email"], data["name"], password_hash)
        user = db.one("SELECT * FROM users WHERE id = ?", user_id)
    return 201, {"user": public_user(user), "token": req.app.tokens.issue(user)}


@route("POST", "/api/auth/login")
def login(req):
    if not req.app.logins.allow(req.ip):
        raise HttpError(429, "Too many login attempts, try again in a minute")
    data = validate(req.body, {
        "email": {"type": "string", "required": True},
        "password": {"type": "string", "required": True},
    })
    user = req.db.one("SELECT * FROM users WHERE email = ?", data["email"])
    # Check a hash even when there is no such user, so timing doesn't reveal which emails exist.
    ok = verify_password(data["password"], user["password_hash"] if user else req.app._dummy_hash)
    if not user or not ok:
        raise HttpError(401, "Wrong email or password")
    return {"user": public_user(user), "token": req.app.tokens.issue(user)}


@route("GET", "/api/me", access="user")
def me(req):
    return {"user": public_user(req.user)}


# -------------------------------------------------------------- categories --


@route("GET", "/api/categories")
def list_categories(req):
    return {"categories": req.db.all(
        """SELECT c.id, c.name, c.slug, COUNT(p.id) AS productCount
           FROM categories c LEFT JOIN products p ON p.category_id = c.id AND p.active = 1
           GROUP BY c.id ORDER BY c.name""")}


@route("POST", "/api/categories", access="admin")
def create_category(req):
    name = validate(req.body, {"name": {"type": "string", "required": True, "min": 1, "max": 60}})["name"]
    slug = slugify(name)
    with req.db.transaction() as db:
        if db.one("SELECT 1 FROM categories WHERE name = ? OR slug = ?", name, slug):
            raise HttpError(409, "Category already exists")
        category_id = db.insert("INSERT INTO categories (name, slug) VALUES (?, ?)", name, slug)
    return 201, {"category": {"id": category_id, "name": name, "slug": slug}}


# ---------------------------------------------------------------- products --

PRODUCT_SELECT = """
  SELECT p.*, c.name AS category_name, c.slug AS category_slug,
         r.avg_rating, COALESCE(r.review_count, 0) AS review_count
  FROM products p
  LEFT JOIN categories c ON c.id = p.category_id
  LEFT JOIN (SELECT product_id, AVG(rating) AS avg_rating, COUNT(*) AS review_count
             FROM reviews GROUP BY product_id) r ON r.product_id = p.id"""

PRODUCT_ORDER = {
    "newest": "p.created_at DESC, p.id DESC",
    "price_asc": "p.price_cents ASC, p.id",
    "price_desc": "p.price_cents DESC, p.id",
    "rating": "COALESCE(r.avg_rating, 0) DESC, review_count DESC, p.id",
    "name": "p.name COLLATE NOCASE, p.id",
}

PRODUCT_RULES = {
    "name": {"type": "string", "required": True, "min": 1, "max": 200},
    "description": {"type": "string", "max": 5000, "default": ""},
    "priceCents": {"type": "int", "required": True, "min": 0, "max": 100_000_000},
    "stock": {"type": "int", "min": 0, "max": 1_000_000, "default": 0},
    "categoryId": {"type": "int", "min": 1},
    "imageUrl": {"type": "string", "max": 2000},
    "active": {"type": "bool"},
}
PRODUCT_COLUMNS = {
    "name": "name", "description": "description", "priceCents": "price_cents", "stock": "stock",
    "categoryId": "category_id", "imageUrl": "image_url", "active": "active",
}


def shape_product(p):
    category = None
    if p["category_id"]:
        category = {"id": p["category_id"], "name": p["category_name"], "slug": p["category_slug"]}
    rating = None
    if p["review_count"]:
        rating = {"average": math.floor(p["avg_rating"] * 10 + 0.5) / 10, "count": p["review_count"]}
    return {
        "id": p["id"], "name": p["name"], "slug": p["slug"], "description": p["description"],
        "priceCents": p["price_cents"], "stock": p["stock"], "inStock": p["stock"] > 0,
        "category": category, "imageUrl": p["image_url"], "rating": rating,
        "active": bool(p["active"]), "createdAt": p["created_at"], "updatedAt": p["updated_at"],
    }


def get_product(db, product_id, include_inactive=False):
    condition = "" if include_inactive else " AND p.active = 1"
    row = db.one(f"{PRODUCT_SELECT} WHERE p.id = ?{condition}", product_id)
    if not row:
        raise not_found("Product")
    return row


def check_category(db, category_id):
    if category_id is not None and not db.one("SELECT 1 FROM categories WHERE id = ?", category_id):
        raise bad_request("Validation failed", {"categoryId": "no such category"})


def unique_slug(db, name, except_id=0):
    base = slug = slugify(name)
    n = 2
    while db.one("SELECT 1 FROM products WHERE slug = ? AND id != ?", slug, except_id):
        slug = f"{base}-{n}"
        n += 1
    return slug


@route("GET", "/api/products")
def list_products(req):
    f = validate(req.query, {
        "q": {"type": "string", "max": 100},
        "category": {"type": "string", "max": 60},
        "minPrice": {"type": "int", "min": 0},
        "maxPrice": {"type": "int", "min": 0},
        "inStock": {"type": "string", "enum": ["true", "false"]},
        "sort": {"type": "string", "enum": list(PRODUCT_ORDER), "default": "newest"},
        **PAGE_RULES,
    })
    where, params = ["p.active = 1"], []
    if f.get("q"):
        where.append(r"(p.name LIKE ? ESCAPE '\' OR p.description LIKE ? ESCAPE '\')")
        params += ["%" + re.sub(r"([\\%_])", r"\\\1", f["q"]) + "%"] * 2
    if "category" in f:
        where.append("c.slug = ?")
        params.append(f["category"])
    if "minPrice" in f:
        where.append("p.price_cents >= ?")
        params.append(f["minPrice"])
    if "maxPrice" in f:
        where.append("p.price_cents <= ?")
        params.append(f["maxPrice"])
    if "inStock" in f:
        where.append("p.stock > 0" if f["inStock"] == "true" else "p.stock = 0")

    where_sql = "WHERE " + " AND ".join(where)
    total = req.db.one(f"""SELECT COUNT(*) AS n FROM products p
                           LEFT JOIN categories c ON c.id = p.category_id {where_sql}""", *params)["n"]
    rows = req.db.all(f"{PRODUCT_SELECT} {where_sql} ORDER BY {PRODUCT_ORDER[f['sort']]} LIMIT ? OFFSET ?",
                      *params, f["limit"], (f["page"] - 1) * f["limit"])
    return {"products": [shape_product(p) for p in rows], "pagination": pagination(f, total)}


@route("GET", "/api/products/{id}")
def show_product(req):
    product = shape_product(get_product(req.db, parse_id(req.params["id"], "Product")))
    reviews = req.db.all(
        """SELECT r.id, r.rating, r.comment, r.created_at AS createdAt, u.name AS author
           FROM reviews r JOIN users u ON u.id = r.user_id
           WHERE r.product_id = ? ORDER BY r.created_at DESC, r.id DESC LIMIT 20""", product["id"])
    return {"product": product, "reviews": reviews}


@route("POST", "/api/products", access="admin")
def create_product(req):
    d = validate(req.body, PRODUCT_RULES)
    with req.db.transaction() as db:
        check_category(db, d.get("categoryId"))
        product_id = db.insert(
            """INSERT INTO products (name, slug, description, price_cents, stock, category_id, image_url, active)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            d["name"], unique_slug(db, d["name"]), d["description"], d["priceCents"], d["stock"],
            d.get("categoryId"), d.get("imageUrl"), int(d.get("active", True)))
        product = get_product(db, product_id, include_inactive=True)
    return 201, {"product": shape_product(product)}


@route("PATCH", "/api/products/{id}", access="admin")
def update_product(req):
    product_id = parse_id(req.params["id"], "Product")
    with req.db.transaction() as db:
        get_product(db, product_id, include_inactive=True)
        d = validate(req.body, PRODUCT_RULES, partial=True)
        if not d:
            raise bad_request("Nothing to update")
        check_category(db, d.get("categoryId"))
        changes = {PRODUCT_COLUMNS[field]: value for field, value in d.items()}
        if "name" in changes:
            changes["slug"] = unique_slug(db, changes["name"], product_id)
        sets = ", ".join(f"{column} = ?" for column in changes)
        db.run(f"UPDATE products SET {sets}, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
               *changes.values(), product_id)
        product = get_product(db, product_id, include_inactive=True)
    return {"product": shape_product(product)}


@route("DELETE", "/api/products/{id}", access="admin")
def delete_product(req):
    """Soft delete: past orders still point at the product."""
    product_id = parse_id(req.params["id"], "Product")
    with req.db.transaction() as db:
        get_product(db, product_id, include_inactive=True)
        db.run("UPDATE products SET active = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ?", product_id)
        db.run("DELETE FROM cart_items WHERE product_id = ?", product_id)
    return 204, None


# ----------------------------------------------------------------- reviews --


@route("POST", "/api/products/{id}/reviews", access="user")
def create_review(req):
    product_id = parse_id(req.params["id"], "Product")
    user_id = req.user["id"]
    with req.db.transaction() as db:
        get_product(db, product_id)
        d = validate(req.body, {
            "rating": {"type": "int", "required": True, "min": 1, "max": 5},
            "comment": {"type": "string", "max": 2000, "default": ""},
        })
        bought = db.one(
            """SELECT 1 FROM orders o JOIN order_items i ON i.order_id = o.id
               WHERE o.user_id = ? AND i.product_id = ? AND o.status IN ('paid', 'shipped', 'delivered')""",
            user_id, product_id)
        if not bought:
            raise HttpError(403, "You can only review products you have bought")
        if db.one("SELECT 1 FROM reviews WHERE product_id = ? AND user_id = ?", product_id, user_id):
            raise HttpError(409, "You already reviewed this product")
        review_id = db.insert("INSERT INTO reviews (product_id, user_id, rating, comment) VALUES (?, ?, ?, ?)",
                              product_id, user_id, d["rating"], d["comment"])
    return 201, {"review": {"id": review_id, "productId": product_id, **d}}


# -------------------------------------------------------------------- cart --

QUANTITY_RULE = {"type": "int", "required": True, "min": 1, "max": MAX_CART_QUANTITY}


def cart_for(db, user_id):
    items = db.all(
        """SELECT ci.product_id AS productId, ci.quantity, p.name, p.price_cents AS unitPriceCents,
                  p.stock, p.image_url AS imageUrl
           FROM cart_items ci JOIN products p ON p.id = ci.product_id
           WHERE ci.user_id = ? AND p.active = 1 ORDER BY p.name""", user_id)
    for item in items:
        item["lineTotalCents"] = item["unitPriceCents"] * item["quantity"]
        item["available"] = item["stock"] >= item["quantity"]
    return {
        "items": items,
        "itemCount": sum(i["quantity"] for i in items),
        "subtotalCents": sum(i["lineTotalCents"] for i in items),
    }


def check_stock(product, quantity):
    if quantity > product["stock"]:
        raise HttpError(409, f'Only {product["stock"]} of "{product["name"]}" in stock')


@route("GET", "/api/cart", access="user")
def show_cart(req):
    return {"cart": cart_for(req.db, req.user["id"])}


@route("POST", "/api/cart/items", access="user")
def add_to_cart(req):
    d = validate(req.body, {
        "productId": {"type": "int", "required": True, "min": 1},
        "quantity": {**QUANTITY_RULE, "default": 1},
    })
    user_id, product_id = req.user["id"], d["productId"]
    with req.db.transaction() as db:
        product = get_product(db, product_id)
        existing = db.one("SELECT quantity FROM cart_items WHERE user_id = ? AND product_id = ?",
                          user_id, product_id)
        quantity = min((existing["quantity"] if existing else 0) + d["quantity"], MAX_CART_QUANTITY)
        check_stock(product, quantity)
        db.run("""INSERT INTO cart_items (user_id, product_id, quantity) VALUES (?, ?, ?)
                  ON CONFLICT (user_id, product_id) DO UPDATE SET quantity = excluded.quantity""",
               user_id, product_id, quantity)
        return 201, {"cart": cart_for(db, user_id)}


@route("PATCH", "/api/cart/items/{product_id}", access="user")
def update_cart_item(req):
    product_id = parse_id(req.params["product_id"], "Cart item")
    quantity = validate(req.body, {"quantity": QUANTITY_RULE})["quantity"]
    user_id = req.user["id"]
    with req.db.transaction() as db:
        if not db.one("SELECT 1 FROM cart_items WHERE user_id = ? AND product_id = ?", user_id, product_id):
            raise not_found("Cart item")
        check_stock(get_product(db, product_id), quantity)
        db.run("UPDATE cart_items SET quantity = ? WHERE user_id = ? AND product_id = ?",
               quantity, user_id, product_id)
        return {"cart": cart_for(db, user_id)}


@route("DELETE", "/api/cart/items/{product_id}", access="user")
def remove_cart_item(req):
    product_id = parse_id(req.params["product_id"], "Cart item")
    if not req.db.run("DELETE FROM cart_items WHERE user_id = ? AND product_id = ?", req.user["id"], product_id):
        raise not_found("Cart item")
    return {"cart": cart_for(req.db, req.user["id"])}


@route("DELETE", "/api/cart", access="user")
def empty_cart(req):
    req.db.run("DELETE FROM cart_items WHERE user_id = ?", req.user["id"])
    return 204, None


# ------------------------------------------------------------------ orders --

ADDRESS_RULES = {
    "fullName": {"type": "string", "required": True, "min": 1, "max": 100},
    "line1": {"type": "string", "required": True, "min": 1, "max": 200},
    "line2": {"type": "string", "max": 200},
    "city": {"type": "string", "required": True, "min": 1, "max": 100},
    "postalCode": {"type": "string", "required": True, "min": 2, "max": 20},
    "country": {"type": "string", "required": True, "min": 2, "max": 2},
}


def shape_order(db, o):
    return {
        "id": o["id"], "userId": o["user_id"], "status": o["status"],
        "items": db.all(
            """SELECT product_id AS productId, name, unit_price_cents AS unitPriceCents, quantity,
                      unit_price_cents * quantity AS lineTotalCents
               FROM order_items WHERE order_id = ? ORDER BY name""", o["id"]),
        "subtotalCents": o["subtotal_cents"], "discountCents": o["discount_cents"],
        "totalCents": o["total_cents"], "couponCode": o["coupon_code"],
        "shippingAddress": json.loads(o["shipping_address"]),
        "createdAt": o["created_at"], "updatedAt": o["updated_at"],
    }


def find_order(db, raw_id, user):
    order = db.one("SELECT * FROM orders WHERE id = ?", parse_id(raw_id, "Order"))
    # Customers get a 404, not a 403, for other people's orders, so ids can't be probed.
    if not order or (user["role"] != "admin" and order["user_id"] != user["id"]):
        raise not_found("Order")
    return order


@route("POST", "/api/orders", access="user")
def checkout(req):
    """Turn the cart into an order. Stock is reserved atomically, so two shoppers can't
    both buy the last unit."""
    code = validate(req.body, {"couponCode": {"type": "string", "max": 40}}).get("couponCode")
    if not isinstance(req.body.get("shippingAddress"), dict):
        raise bad_request("Validation failed", {"shippingAddress": "is required"})
    address = validate(req.body["shippingAddress"], ADDRESS_RULES)
    address["country"] = address["country"].upper()
    user_id = req.user["id"]

    with req.db.transaction() as db:
        cart = cart_for(db, user_id)
        if not cart["items"]:
            raise bad_request("Your cart is empty")

        percent_off = 0
        if code:
            coupon = db.one("""SELECT * FROM coupons WHERE code = ? AND active = 1
                               AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)""", code)
            if not coupon:
                raise bad_request("Coupon code is invalid or expired")
            code, percent_off = coupon["code"], coupon["percent_off"]

        for item in cart["items"]:
            reserved = db.run("UPDATE products SET stock = stock - ? WHERE id = ? AND active = 1 AND stock >= ?",
                              item["quantity"], item["productId"], item["quantity"])
            if not reserved:
                raise HttpError(409, f'Not enough stock for "{item["name"]}"')

        subtotal = cart["subtotalCents"]
        discount = round_div(subtotal * percent_off, 100)
        order_id = db.insert(
            """INSERT INTO orders (user_id, subtotal_cents, discount_cents, total_cents, coupon_code, shipping_address)
               VALUES (?, ?, ?, ?, ?, ?)""",
            user_id, subtotal, discount, subtotal - discount, code, json.dumps(address, ensure_ascii=False))
        for item in cart["items"]:
            db.run("""INSERT INTO order_items (order_id, product_id, name, unit_price_cents, quantity)
                      VALUES (?, ?, ?, ?, ?)""",
                   order_id, item["productId"], item["name"], item["unitPriceCents"], item["quantity"])
        db.run("DELETE FROM cart_items WHERE user_id = ?", user_id)
        order = shape_order(db, db.one("SELECT * FROM orders WHERE id = ?", order_id))
    return 201, {"order": order}


@route("GET", "/api/orders", access="user")
def list_orders(req):
    f = validate(req.query, {
        "status": {"type": "string", "enum": ORDER_STATUSES},
        "all": {"type": "string", "enum": ["true"]},
        **PAGE_RULES,
    })
    where, params = ["1 = 1"], []
    if not ("all" in f and req.user["role"] == "admin"):
        where.append("user_id = ?")
        params.append(req.user["id"])
    if "status" in f:
        where.append("status = ?")
        params.append(f["status"])
    where_sql = "WHERE " + " AND ".join(where)
    total = req.db.one(f"SELECT COUNT(*) AS n FROM orders {where_sql}", *params)["n"]
    rows = req.db.all(f"SELECT * FROM orders {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
                      *params, f["limit"], (f["page"] - 1) * f["limit"])
    return {"orders": [shape_order(req.db, o) for o in rows], "pagination": pagination(f, total)}


@route("GET", "/api/orders/{id}", access="user")
def show_order(req):
    return {"order": shape_order(req.db, find_order(req.db, req.params["id"], req.user))}


def change_status(db, order, status):
    """Move an order along its lifecycle. Call inside a transaction."""
    if status not in TRANSITIONS[order["status"]]:
        raise HttpError(409, f'Cannot move an order from "{order["status"]}" to "{status}"')
    if status == "cancelled":
        for item in db.all("SELECT product_id, quantity FROM order_items WHERE order_id = ?", order["id"]):
            db.run("UPDATE products SET stock = stock + ? WHERE id = ?", item["quantity"], item["product_id"])
    db.run("UPDATE orders SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", status, order["id"])
    return {"order": shape_order(db, db.one("SELECT * FROM orders WHERE id = ?", order["id"]))}


@route("POST", "/api/orders/{id}/pay", access="user")
def pay_order(req):
    """Simulated payment: a real store would confirm this from a payment provider's webhook."""
    with req.db.transaction() as db:
        return change_status(db, find_order(db, req.params["id"], req.user), "paid")


@route("POST", "/api/orders/{id}/cancel", access="user")
def cancel_order(req):
    with req.db.transaction() as db:
        order = find_order(db, req.params["id"], req.user)
        if req.user["role"] != "admin" and order["status"] != "pending":
            raise HttpError(409, "Only pending orders can be cancelled; contact support for paid orders")
        return change_status(db, order, "cancelled")


@route("PATCH", "/api/orders/{id}/status", access="admin")
def set_order_status(req):
    status = validate(req.body, {"status": {"type": "string", "required": True, "enum": ORDER_STATUSES}})["status"]
    with req.db.transaction() as db:
        return change_status(db, find_order(db, req.params["id"], req.user), status)


# ------------------------------------------------------------------- admin --


def parse_expiry(raw):
    """An ISO date or datetime as 'YYYY-MM-DD HH:MM:SS' in UTC, the format SQLite compares."""
    try:
        moment = datetime.fromisoformat(raw)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OverflowError):
        raise bad_request("Validation failed", {"expiresAt": "must be a date"}) from None


@route("POST", "/api/coupons", access="admin")
def create_coupon(req):
    d = validate(req.body, {
        "code": {"type": "string", "required": True, "min": 3, "max": 40},
        "percentOff": {"type": "int", "required": True, "min": 1, "max": 100},
        "expiresAt": {"type": "string", "max": 40},
    })
    if not re.fullmatch(r"[A-Za-z0-9_-]+", d["code"]):
        raise bad_request("Validation failed", {"code": "use letters, digits, - and _ only"})
    code = d["code"].upper()
    expires = parse_expiry(d["expiresAt"]) if "expiresAt" in d else None
    with req.db.transaction() as db:
        if db.one("SELECT 1 FROM coupons WHERE code = ?", code):
            raise HttpError(409, "Coupon already exists")
        db.run("INSERT INTO coupons (code, percent_off, expires_at) VALUES (?, ?, ?)", code, d["percentOff"], expires)
    return 201, {"coupon": {"code": code, "percentOff": d["percentOff"], "expiresAt": expires}}


@route("GET", "/api/admin/stats", access="admin")
def stats(req):
    db = req.db
    sold = "status IN ('paid', 'shipped', 'delivered')"
    totals = db.one(f"SELECT COUNT(*) AS n, COALESCE(SUM(total_cents), 0) AS revenue FROM orders WHERE {sold}")
    by_status = dict.fromkeys(ORDER_STATUSES, 0)
    for row in db.all("SELECT status, COUNT(*) AS n FROM orders GROUP BY status"):
        by_status[row["status"]] = row["n"]
    return {
        "revenueCents": totals["revenue"],
        "paidOrders": totals["n"],
        "averageOrderCents": round_div(totals["revenue"], totals["n"]) if totals["n"] else 0,
        "ordersByStatus": by_status,
        "customers": db.one("SELECT COUNT(*) AS n FROM users WHERE role = 'customer'")["n"],
        "topProducts": db.all(
            f"""SELECT i.product_id AS productId, i.name, SUM(i.quantity) AS unitsSold,
                       SUM(i.quantity * i.unit_price_cents) AS revenueCents
                FROM order_items i JOIN orders o ON o.id = i.order_id
                WHERE o.{sold} GROUP BY i.product_id ORDER BY unitsSold DESC LIMIT 5"""),
        "lowStock": db.all(
            "SELECT id, name, stock FROM products WHERE active = 1 AND stock < 5 ORDER BY stock, name"),
    }
