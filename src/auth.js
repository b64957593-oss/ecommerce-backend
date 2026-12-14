import { createHmac, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';

const SCRYPT_KEYLEN = 64;

export function hashPassword(password) {
  const salt = randomBytes(16);
  const hash = scryptSync(password, salt, SCRYPT_KEYLEN);
  return `scrypt$${salt.toString('base64')}$${hash.toString('base64')}`;
}

export function verifyPassword(password, stored) {
  const [scheme, saltB64, hashB64] = String(stored).split('$');
  if (scheme !== 'scrypt' || !saltB64 || !hashB64) return false;
  const expected = Buffer.from(hashB64, 'base64');
  const actual = scryptSync(password, Buffer.from(saltB64, 'base64'), expected.length);
  return timingSafeEqual(expected, actual);
}

const b64url = (buf) => Buffer.from(buf).toString('base64url');

/**
 * Compact signed tokens (JWT-shaped, HS256). Stateless: the server only needs
 * the secret to check them.
 */
export function createTokenService(secret, ttlSeconds = 60 * 60 * 24 * 7) {
  const sign = (data) => createHmac('sha256', secret).update(data).digest('base64url');
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));

  return {
    issue(user) {
      const now = Math.floor(Date.now() / 1000);
      const payload = b64url(JSON.stringify({ sub: user.id, role: user.role, iat: now, exp: now + ttlSeconds }));
      return `${header}.${payload}.${sign(`${header}.${payload}`)}`;
    },

    /** Returns the payload, or null if the token is malformed, forged or expired. */
    verify(token) {
      const parts = String(token).split('.');
      if (parts.length !== 3) return null;
      const [h, p, sig] = parts;
      const expected = Buffer.from(sign(`${h}.${p}`));
      const given = Buffer.from(sig);
      if (expected.length !== given.length || !timingSafeEqual(expected, given)) return null;
      try {
        const payload = JSON.parse(Buffer.from(p, 'base64url').toString());
        if (typeof payload.exp !== 'number' || payload.exp < Date.now() / 1000) return null;
        return payload;
      } catch {
        return null;
      }
    },
  };
}

/** Fixed-window rate limiter, kept in memory, keyed by e.g. IP address. */
export function createRateLimiter({ limit, windowMs }) {
  const hits = new Map();
  return function allow(key) {
    const now = Date.now();
    const entry = hits.get(key);
    if (!entry || now - entry.start >= windowMs) {
      hits.set(key, { start: now, count: 1 });
      if (hits.size > 10_000) {
        for (const [k, v] of hits) if (now - v.start >= windowMs) hits.delete(k);
      }
      return true;
    }
    entry.count += 1;
    return entry.count <= limit;
  };
}
