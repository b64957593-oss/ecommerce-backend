"""End-to-end tests: a real server on a free port, an in-memory database, real HTTP calls.

    python -m unittest discover -s tests -v
"""

import http.client
import json
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from store.app import App, parse_expiry, round_div  # noqa: E402
from store.auth import TokenService, _b64url, hash_password, verify_password  # noqa: E402
from store.db import Database  # noqa: E402
from store.seed import seed  # noqa: E402
from store.web import HttpError, Server, slugify, validate  # noqa: E402

ADDRESS = {"fullName": "Ada Lovelace", "line1": "12 St James Sq", "city": "London",
           "postalCode": "SW1Y 4JH", "country": "gb"}


class ApiTest(unittest.TestCase):
    """Each test gets a fresh store with an admin, two customers and two products."""

    def setUp(self):
        self.db = Database(":memory:")
        self.db.insert("INSERT INTO users (email, name, password_hash, role) VALUES (?, 'Admin', ?, 'admin')",
                       "admin@test.local", hash_password("admin-pass-123"))
        self.server = Server(("127.0.0.1", 0), App(self.db, "test-secret", login_limit=5))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(self.stop)

        tokens = self.server.app.tokens
        self.admin = tokens.issue({"id": 1, "role": "admin"})
        self.ada = self.register("ada@test.local", "Ada")
        self.bob = self.register("bob@test.local", "Bob")
        self.category = self.ok("POST", "/api/categories", self.admin, {"name": "Audio Gear"})["category"]
        self.headphones = self.new_product(name="Studio Headphones", priceCents=12900, stock=3,
                                           categoryId=self.category["id"])
        self.lamp = self.new_product(name="Desk Lamp", description="Warm 100% dimmable light",
                                     priceCents=3500, stock=10)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.db.close()

    # helpers

    def call(self, method, path, token=None, body=None, raw=None, headers=None):
        """(status, parsed body) for one request."""
        headers = dict(headers or {})
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if body is not None:
            raw = json.dumps(body)
        if raw is not None:
            headers.setdefault("Content-Type", "application/json")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, raw, headers)
            response = conn.getresponse()
            text = response.read()
            self.last_headers = response.headers
            return response.status, json.loads(text) if text else None
        finally:
            conn.close()

    def ok(self, *args, **kwargs):
        status, body = self.call(*args, **kwargs)
        self.assertLess(status, 300, body)
        return body

    def fails(self, status, *args, **kwargs):
        actual, body = self.call(*args, **kwargs)
        self.assertEqual(actual, status, body)
        return body

    def register(self, email, name):
        return self.ok("POST", "/api/auth/register",
                       body={"email": email, "name": name, "password": "correct-horse"})["token"]

    def new_product(self, **fields):
        return self.ok("POST", "/api/products", self.admin, fields)["product"]

    def stock(self, product):
        return self.ok("GET", f"/api/products/{product['id']}")["product"]["stock"]

    def add(self, token, product, quantity=1):
        return self.ok("POST", "/api/cart/items", token,
                       {"productId": product["id"], "quantity": quantity})["cart"]

    def order(self, token, **extra):
        return self.ok("POST", "/api/orders", token, {"shippingAddress": ADDRESS, **extra})["order"]


class AuthTests(ApiTest):
    def test_login_works_and_wrong_password_does_not(self):
        body = self.ok("POST", "/api/auth/login", body={"email": "Ada@test.local", "password": "correct-horse"})
        self.assertEqual(self.ok("GET", "/api/me", body["token"])["user"]["name"], "Ada")
        for email in ("ada@test.local", "nobody@test.local"):
            body = self.fails(401, "POST", "/api/auth/login", body={"email": email, "password": "nope-nope"})
            self.assertEqual(body["error"], "Wrong email or password")

    def test_duplicate_email_is_rejected_regardless_of_case(self):
        self.fails(409, "POST", "/api/auth/register",
                   body={"email": "ADA@test.local", "name": "A", "password": "whatever123"})

    def test_validation_lists_every_bad_field(self):
        body = self.fails(400, "POST", "/api/auth/register", body={"email": "nope", "password": "short"})
        self.assertEqual(sorted(body["details"]), ["email", "name", "password"])

    def test_me_hides_the_hash_and_forged_tokens_fail(self):
        self.assertNotIn("password_hash", self.ok("GET", "/api/me", self.ada)["user"])
        header, payload, signature = self.ada.split(".")
        forged = _b64url(json.dumps({"sub": 1, "role": "admin", "exp": 9e9}).encode())
        for token in (f"{header}.{forged}.{signature}", f"{header}.{payload}.bad", "junk", "a.b.c.d", "é.é.é"):
            headers = {"Authorization": f"Bearer {token}".encode("latin-1")}
            self.fails(401, "GET", "/api/me", headers=headers)

    def test_expired_tokens_fail(self):
        self.fails(401, "GET", "/api/me", TokenService("test-secret", ttl_seconds=-1).issue({"id": 2, "role": "customer"}))

    def test_customers_cannot_use_admin_routes(self):
        self.fails(403, "POST", "/api/products", self.ada, {"name": "X", "priceCents": 1})
        self.fails(403, "GET", "/api/admin/stats", self.ada)

    def test_login_attempts_are_rate_limited(self):
        attempt = {"email": "ada@test.local", "password": "wrong-password"}
        statuses = [self.call("POST", "/api/auth/login", body=attempt)[0] for _ in range(6)]
        self.assertEqual(statuses, [401] * 5 + [429])


class CatalogTests(ApiTest):
    def test_create_product_with_category_and_unique_slugs(self):
        self.assertEqual(self.category["slug"], "audio-gear")
        self.assertEqual(self.headphones["slug"], "studio-headphones")
        self.assertEqual(self.headphones["category"]["name"], "Audio Gear")
        self.assertEqual(self.new_product(name="Desk Lamp", priceCents=1)["slug"], "desk-lamp-2")
        self.fails(409, "POST", "/api/categories", self.admin, {"name": "Audio Gear"})

    def test_bad_product_data(self):
        body = self.fails(400, "POST", "/api/products", self.admin, {"name": "Bad", "priceCents": -5})
        self.assertIn("priceCents", body["details"])
        body = self.fails(400, "POST", "/api/products", self.admin, {"name": "B", "priceCents": 5, "categoryId": 999})
        self.assertIn("categoryId", body["details"])

    def test_search_filter_sort_and_paginate(self):
        def names(query):
            return [p["name"] for p in self.ok("GET", f"/api/products?{query}")["products"]]

        self.assertEqual(names("sort=price_asc"), ["Desk Lamp", "Studio Headphones"])
        self.assertEqual(names("sort=price_desc"), ["Studio Headphones", "Desk Lamp"])
        self.assertEqual(names("q=dimmable"), ["Desk Lamp"])
        self.assertEqual(names("q=100%25"), ["Desk Lamp"])
        self.assertEqual(names("q=%25"), ["Desk Lamp"], "LIKE wildcards are escaped")
        self.assertEqual(names("category=audio-gear"), ["Studio Headphones"])
        self.assertEqual(names("minPrice=5000"), ["Studio Headphones"])
        self.assertEqual(names("maxPrice=5000&inStock=true"), ["Desk Lamp"])
        page = self.ok("GET", "/api/products?sort=name&limit=1&page=2")
        self.assertEqual(page["products"][0]["name"], "Studio Headphones")
        self.assertEqual(page["pagination"], {"page": 2, "limit": 1, "total": 2, "totalPages": 2})
        self.fails(400, "GET", "/api/products?sort=bogus")

    def test_unknown_products_are_404(self):
        for bad in ("999", "abc", "9" * 40):
            self.fails(404, "GET", f"/api/products/{bad}")

    def test_partial_update(self):
        path = f"/api/products/{self.lamp['id']}"
        product = self.ok("PATCH", path, self.admin, {"priceCents": 3900})["product"]
        self.assertEqual((product["name"], product["priceCents"]), ("Desk Lamp", 3900))
        product = self.ok("PATCH", path, self.admin, {"name": "Tall Lamp"})["product"]
        self.assertEqual(product["slug"], "tall-lamp")
        self.fails(400, "PATCH", path, self.admin, {})

    def test_deleted_products_leave_the_catalog_and_carts(self):
        self.add(self.ada, self.lamp)
        self.assertEqual(self.call("DELETE", f"/api/products/{self.lamp['id']}", self.admin), (204, None))
        self.fails(404, "GET", f"/api/products/{self.lamp['id']}")
        self.assertEqual(self.ok("GET", "/api/cart", self.ada)["cart"]["items"], [])


class CartAndCheckoutTests(ApiTest):
    def test_cart_needs_a_signed_in_user(self):
        self.fails(401, "GET", "/api/cart")

    def test_add_merge_update_and_remove(self):
        self.add(self.ada, self.headphones)
        self.assertEqual(self.add(self.ada, self.headphones)["items"][0]["quantity"], 2)
        cart = self.add(self.ada, self.lamp, 2)
        self.assertEqual((cart["itemCount"], cart["subtotalCents"]), (4, 2 * 12900 + 2 * 3500))
        path = f"/api/cart/items/{self.lamp['id']}"
        self.assertEqual(self.ok("PATCH", path, self.ada, {"quantity": 1})["cart"]["subtotalCents"], 29300)
        self.assertEqual(len(self.ok("DELETE", path, self.ada)["cart"]["items"]), 1)
        self.fails(404, "DELETE", path, self.ada)

    def test_cannot_add_more_than_is_in_stock(self):
        self.fails(409, "POST", "/api/cart/items", self.ada, {"productId": self.headphones["id"], "quantity": 5})

    def test_unknown_coupon_changes_nothing(self):
        self.add(self.ada, self.headphones)
        self.fails(400, "POST", "/api/orders", self.ada, {"shippingAddress": ADDRESS, "couponCode": "FAKE"})
        self.assertEqual(self.stock(self.headphones), 3)
        self.assertEqual(len(self.ok("GET", "/api/cart", self.ada)["cart"]["items"]), 1)

    def test_expired_coupon_is_rejected(self):
        self.ok("POST", "/api/coupons", self.admin, {"code": "OLD", "percentOff": 5, "expiresAt": "2020-01-01"})
        self.add(self.ada, self.lamp)
        self.fails(400, "POST", "/api/orders", self.ada, {"shippingAddress": ADDRESS, "couponCode": "OLD"})

    def test_checkout_applies_coupon_reserves_stock_and_empties_cart(self):
        self.ok("POST", "/api/coupons", self.admin, {"code": "save20", "percentOff": 20})
        self.add(self.ada, self.headphones, 2)
        self.add(self.ada, self.lamp)
        order = self.order(self.ada, couponCode="Save20")
        self.assertEqual([order[k] for k in ("status", "subtotalCents", "discountCents", "totalCents", "couponCode")],
                         ["pending", 29300, 5860, 23440, "SAVE20"])
        self.assertEqual(order["shippingAddress"]["country"], "GB")
        self.assertEqual(len(order["items"]), 2)
        self.assertEqual(self.stock(self.headphones), 1)
        self.assertEqual(self.ok("GET", "/api/cart", self.ada)["cart"]["items"], [])
        self.fails(400, "POST", "/api/orders", self.ada, {"shippingAddress": ADDRESS})

    def test_a_short_item_rolls_the_whole_checkout_back(self):
        self.add(self.bob, self.lamp, 2)
        self.add(self.bob, self.headphones)
        self.ok("PATCH", f"/api/products/{self.headphones['id']}", self.admin, {"stock": 0})
        self.fails(409, "POST", "/api/orders", self.bob, {"shippingAddress": ADDRESS})
        self.assertEqual(self.stock(self.lamp), 10, "the lamp reserved first was put back")
        self.assertEqual(self.ok("GET", "/api/orders", self.bob)["orders"], [])

    def test_simultaneous_checkouts_never_oversell(self):
        rare = self.new_product(name="Rare Record", priceCents=9900, stock=3)
        shoppers = [self.register(f"shopper{i}@test.local", f"Shopper {i}") for i in range(10)]
        for token in shoppers:
            self.add(token, rare)
        with ThreadPoolExecutor(10) as pool:
            statuses = list(pool.map(
                lambda token: self.call("POST", "/api/orders", token, {"shippingAddress": ADDRESS})[0], shoppers))
        self.assertEqual((statuses.count(201), statuses.count(409)), (3, 7))
        self.assertEqual(self.stock(rare), 0)


class OrderTests(ApiTest):
    def setUp(self):
        super().setUp()
        self.add(self.ada, self.headphones, 2)
        self.placed = self.order(self.ada)
        self.path = f"/api/orders/{self.placed['id']}"

    def test_orders_are_private(self):
        self.fails(404, "GET", self.path, self.bob)
        self.fails(404, "POST", f"{self.path}/cancel", self.bob)
        self.assertEqual(self.ok("GET", "/api/orders", self.bob)["orders"], [])
        self.assertEqual(self.ok("GET", "/api/orders?all=true", self.bob)["orders"], [])
        self.ok("GET", self.path, self.admin)
        self.assertEqual(len(self.ok("GET", "/api/orders?all=true", self.admin)["orders"]), 1)

    def test_lifecycle_only_moves_forward(self):
        self.assertEqual(self.ok("POST", f"{self.path}/pay", self.ada)["order"]["status"], "paid")
        self.fails(409, "POST", f"{self.path}/pay", self.ada)
        self.fails(409, "POST", f"{self.path}/cancel", self.ada)
        self.fails(409, "PATCH", f"{self.path}/status", self.admin, {"status": "delivered"})
        for status in ("shipped", "delivered"):
            order = self.ok("PATCH", f"{self.path}/status", self.admin, {"status": status})["order"]
            self.assertEqual(order["status"], status)

    def test_simultaneous_cancels_restock_once(self):
        with ThreadPoolExecutor(8) as pool:
            statuses = list(pool.map(lambda _: self.call("POST", f"{self.path}/cancel", self.ada)[0], range(8)))
        self.assertEqual((statuses.count(200), statuses.count(409)), (1, 7))
        self.assertEqual(self.stock(self.headphones), 3)

    def test_reviews_are_for_buyers_once_each(self):
        path = f"/api/products/{self.headphones['id']}/reviews"
        self.fails(403, "POST", path, self.ada, {"rating": 5})  # a pending order doesn't count
        self.ok("POST", f"{self.path}/pay", self.ada)
        self.fails(403, "POST", path, self.bob, {"rating": 1})
        self.ok("POST", path, self.ada, {"rating": 4, "comment": "Great"})
        self.fails(409, "POST", path, self.ada, {"rating": 1})
        page = self.ok("GET", f"/api/products/{self.headphones['id']}")
        self.assertEqual(page["product"]["rating"], {"average": 4, "count": 1})
        self.assertEqual(page["reviews"][0]["author"], "Ada")

    def test_admin_stats(self):
        self.ok("POST", f"{self.path}/pay", self.ada)
        self.add(self.bob, self.lamp)
        self.ok("POST", f"/api/orders/{self.order(self.bob)['id']}/cancel", self.bob)
        stats = self.ok("GET", "/api/admin/stats", self.admin)
        self.assertEqual((stats["revenueCents"], stats["paidOrders"], stats["averageOrderCents"]), (25800, 1, 25800))
        self.assertEqual((stats["ordersByStatus"]["paid"], stats["ordersByStatus"]["cancelled"]), (1, 1))
        self.assertEqual(stats["topProducts"][0]["name"], "Studio Headphones")
        self.assertEqual(stats["customers"], 2)
        self.assertEqual([p["name"] for p in stats["lowStock"]], ["Studio Headphones"])


class HttpEdgeTests(ApiTest):
    def test_unknown_routes_and_methods(self):
        self.fails(404, "GET", "/api/nope")
        self.fails(405, "PUT", "/api/products")
        self.assertEqual(self.last_headers["Allow"], "GET, POST")

    def test_bad_bodies(self):
        path = "/api/auth/login"
        for raw in ("{not json", "[1]", "null", '{"email": NaN}', "[" * 100_000, b"\xff\xfe"):
            self.fails(400, "POST", path, raw=raw)
        self.fails(415, "POST", path, raw="email=a", headers={"Content-Type": "text/plain"})
        self.fails(400, "POST", "/api/auth/register",
                   raw='{"email": "x@test.local", "name": "\\ud800", "password": "long-enough"}')

    def test_oversized_body_is_refused_unread(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.putrequest("POST", "/api/auth/login")
        conn.putheader("Content-Length", str(50 * 1024 * 1024))
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 413)
        conn.close()

    def test_one_connection_serves_many_requests(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        for path, expected in (("/health", 200), ("/api/nope", 404), ("/api/cart", 401), ("/health", 200)):
            conn.request("GET", path)
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, expected)
        conn.request("DELETE", "/api/cart", headers={"Authorization": f"Bearer {self.ada}"})
        self.assertEqual(conn.getresponse().read(), b"")
        conn.request("GET", "/health")
        self.assertEqual(conn.getresponse().status, 200)
        conn.close()


class UnitTests(unittest.TestCase):
    def test_password_hashes(self):
        stored = hash_password("s3cret-pass")
        self.assertNotEqual(stored, hash_password("s3cret-pass"), "salted")
        self.assertTrue(verify_password("s3cret-pass", stored))
        self.assertFalse(verify_password("other", stored))
        self.assertFalse(verify_password("other", "garbage"))

    def test_round_div_rounds_half_up(self):
        self.assertEqual([round_div(n, 100) for n in (149, 150, 250, 249)], [1, 2, 3, 2])

    def test_validate_ints(self):
        rule = {"n": {"type": "int"}}
        self.assertEqual(validate({"n": "42"}, rule), {"n": 42})
        self.assertEqual(validate({"n": 4.0}, rule), {"n": 4})
        for bad in (True, 1.5, "4x", 2**60, [1]):
            with self.assertRaises(HttpError):
                validate({"n": bad}, rule)

    def test_slugs_and_expiry(self):
        self.assertEqual(slugify("  Café & Crème_Brûlée! "), "cafe-creme-brulee")
        self.assertEqual(slugify("!!!"), "item")
        self.assertEqual(parse_expiry("2027-01-01T05:30:00+05:30"), "2027-01-01 00:00:00")

    def test_seed_can_run_twice(self):
        db = Database(":memory:")
        self.addCleanup(db.close)
        self.assertEqual(seed(db, "a@b.co", "password1"), (True, 10))
        self.assertEqual(seed(db, "a@b.co", "password1"), (False, 0))


if __name__ == "__main__":
    unittest.main()
