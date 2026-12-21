"""Fill the database with demo data: an admin account, categories, products and a coupon.

    python -m store.seed        (uses DB_PATH or store.db)

Set ADMIN_EMAIL / ADMIN_PASSWORD to choose the admin login. Otherwise a password is
generated and printed once.
"""

import os
import secrets

from .auth import hash_password
from .db import Database
from .web import slugify

CATALOG = {
    "Audio": [
        ("Studio Headphones", "Closed-back headphones with a flat response for mixing.", 12900, 25),
        ("Pocket Speaker", "Waterproof Bluetooth speaker with 12-hour battery.", 4900, 60),
        ("USB Microphone", "Cardioid condenser mic for podcasts and calls.", 8900, 3),
    ],
    "Home Office": [
        ("Standing Desk Frame", "Dual-motor frame, 71-121 cm height range.", 34900, 8),
        ("Ergonomic Chair", "Mesh back, adjustable lumbar support and armrests.", 27900, 12),
        ("Desk Lamp", "Dimmable LED lamp with adjustable colour temperature.", 3900, 40),
    ],
    "Books": [
        ("Designing Data Systems", "A practical guide to storage engines, replication and streams.", 4500, 30),
        ("The Pragmatic Coder", "Habits for writing software that lasts.", 3200, 0),
    ],
    "Kitchen": [
        ("Pour-Over Coffee Set", "Glass dripper, kettle and 100 filters.", 5900, 18),
        ("Cast Iron Skillet", "Pre-seasoned 26 cm skillet.", 3400, 22),
    ],
}


def seed(db, email, password):
    """Add the demo data and return (created_admin, products_added). Safe to run twice."""
    with db.transaction():
        create_admin = not db.one("SELECT 1 FROM users WHERE email = ?", email)
        if create_admin:
            db.insert("INSERT INTO users (email, name, password_hash, role) VALUES (?, 'Store Admin', ?, 'admin')",
                      email, hash_password(password))
        added = 0
        for category, products in CATALOG.items():
            db.run("INSERT OR IGNORE INTO categories (name, slug) VALUES (?, ?)", category, slugify(category))
            category_id = db.one("SELECT id FROM categories WHERE slug = ?", slugify(category))["id"]
            for name, description, price, stock in products:
                added += db.run(
                    """INSERT OR IGNORE INTO products (name, slug, description, price_cents, stock, category_id)
                       VALUES (?, ?, ?, ?, ?, ?)""", name, slugify(name), description, price, stock, category_id)
        db.run("INSERT OR IGNORE INTO coupons (code, percent_off) VALUES ('WELCOME10', 10)")
    return create_admin, added


def main():
    db = Database(os.environ.get("DB_PATH", "store.db"))
    email = os.environ.get("ADMIN_EMAIL", "admin@example.com")
    password = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(9)
    created, added = seed(db, email, password)
    if created:
        print(f"Created admin {email} with password: {password}")
    else:
        print(f"Admin {email} already exists; leaving its password unchanged.")
    print(f"Added {added} products and the WELCOME10 coupon.")
    db.close()


if __name__ == "__main__":
    main()
