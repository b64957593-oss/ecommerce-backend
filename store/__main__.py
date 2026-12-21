"""Entry point: python -m store"""

import os
import secrets
import signal
import sys

from .app import App
from .db import Database
from .web import Server


def main():
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "3000"))
    db_path = os.environ.get("DB_PATH", "store.db")
    secret = os.environ.get("TOKEN_SECRET")
    if not secret:
        secret = secrets.token_hex(32)
        print("TOKEN_SECRET is not set: using a random one, so sign-ins reset when the server restarts.",
              file=sys.stderr)

    db = Database(db_path)
    server = Server((host, port), App(db, secret))
    # Stop on SIGTERM the same way as on Ctrl+C.
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    print(f"Store API on http://{host}:{port} (database: {db_path})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Shutting down.")
    finally:
        server.server_close()
        db.close()


if __name__ == "__main__":
    main()
