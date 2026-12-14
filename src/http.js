/** Tiny HTTP toolkit: errors, a path router, JSON body parsing and validation. */

export class HttpError extends Error {
  constructor(status, message, details) {
    super(message);
    this.status = status;
    this.details = details;
  }
}

export const badRequest = (msg, details) => new HttpError(400, msg, details);
export const notFound = (what = 'Resource') => new HttpError(404, `${what} not found`);

export class Router {
  routes = [];

  add(method, pattern, ...handlers) {
    const keys = [];
    const regex = new RegExp(
      '^' + pattern.replace(/:(\w+)/g, (_, key) => { keys.push(key); return '([^/]+)'; }) + '/?$',
    );
    this.routes.push({ method, regex, keys, handlers });
    return this;
  }

  get(p, ...h) { return this.add('GET', p, ...h); }
  post(p, ...h) { return this.add('POST', p, ...h); }
  patch(p, ...h) { return this.add('PATCH', p, ...h); }
  delete(p, ...h) { return this.add('DELETE', p, ...h); }

  /** Returns { handlers, params }, or { allowed } if the path exists under other methods. */
  match(method, path) {
    const allowed = [];
    for (const route of this.routes) {
      const m = route.regex.exec(path);
      if (!m) continue;
      if (route.method !== method) { allowed.push(route.method); continue; }
      const params = {};
      route.keys.forEach((key, i) => { params[key] = decodeURIComponent(m[i + 1]); });
      return { handlers: route.handlers, params };
    }
    return { allowed };
  }
}

export async function readJson(req, limitBytes = 1024 * 1024) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limitBytes) throw new HttpError(413, 'Request body too large');
    chunks.push(chunk);
  }
  if (size === 0) return {};
  const type = req.headers['content-type'] ?? '';
  if (!type.includes('application/json')) throw new HttpError(415, 'Send JSON with Content-Type: application/json');
  try {
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (body === null || typeof body !== 'object' || Array.isArray(body)) throw new Error();
    return body;
  } catch {
    throw badRequest('Request body is not a valid JSON object');
  }
}

/**
 * Validate an object against a small schema. Each field rule:
 *   { type: 'string'|'int'|'email'|'bool', required, min, max, enum, default }
 * String min/max are lengths; int min/max are values. Unknown fields are dropped.
 */
export function validate(input, schema, { partial = false } = {}) {
  const out = {};
  const errors = {};
  for (const [field, rule] of Object.entries(schema)) {
    let value = input[field];
    if (value === undefined || value === null || value === '') {
      if (rule.default !== undefined && !partial) out[field] = rule.default;
      else if (rule.required && !partial) errors[field] = 'is required';
      continue;
    }
    switch (rule.type) {
      case 'string':
      case 'email':
        if (typeof value !== 'string') { errors[field] = 'must be a string'; continue; }
        value = value.trim();
        if (rule.min !== undefined && value.length < rule.min) { errors[field] = `must be at least ${rule.min} characters`; continue; }
        if (rule.max !== undefined && value.length > rule.max) { errors[field] = `must be at most ${rule.max} characters`; continue; }
        if (rule.type === 'email' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) { errors[field] = 'must be a valid email'; continue; }
        break;
      case 'int':
        if (typeof value === 'string' && /^-?\d+$/.test(value)) value = Number(value);
        if (!Number.isSafeInteger(value)) { errors[field] = 'must be an integer'; continue; }
        if (rule.min !== undefined && value < rule.min) { errors[field] = `must be at least ${rule.min}`; continue; }
        if (rule.max !== undefined && value > rule.max) { errors[field] = `must be at most ${rule.max}`; continue; }
        break;
      case 'bool':
        if (typeof value !== 'boolean') { errors[field] = 'must be true or false'; continue; }
        break;
      default:
        throw new Error(`unknown rule type ${rule.type}`);
    }
    if (rule.enum && !rule.enum.includes(value)) { errors[field] = `must be one of: ${rule.enum.join(', ')}`; continue; }
    out[field] = value;
  }
  if (Object.keys(errors).length) throw badRequest('Validation failed', errors);
  return out;
}

export function sendJson(res, status, body) {
  const payload = body === undefined ? '' : JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(payload);
}

export function slugify(text) {
  return text.toLowerCase().normalize('NFKD').replace(/[^\w\s-]/g, '').trim()
    .replace(/[\s_-]+/g, '-').slice(0, 80) || 'item';
}
