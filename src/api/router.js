import fs from 'node:fs';
import path from 'node:path';
import { authenticateRequest, hasRequiredRole } from '../auth/authService.js';
import { handleHealth } from './routes/healthRoutes.js';
import { handleLogin, handleMe } from './routes/authRoutes.js';
import { handleListAuditLogs } from './routes/auditRoutes.js';
import { handleIngestEvent, handleListEvents } from './routes/eventRoutes.js';
import {
  handleGetIncident,
  handleListIncidents,
  handleUpdateIncident
} from './routes/incidentRoutes.js';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Content-Security-Policy': "default-src 'self'"
};

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    'Cache-Control': 'no-store',
    'Content-Type': 'application/json; charset=utf-8'
  });
  res.end(JSON.stringify(payload));
}

function readJsonBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let totalBytes = 0;
    let tooLarge = false;
    const chunks = [];
    req.on('data', (chunk) => {
      if (tooLarge) return;
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) {
        const err = new Error('Request payload exceeds maximum allowed size');
        err.statusCode = 413;
        reject(err);
        return;
      }
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        const err = new Error('Malformed JSON request body');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(reqPath, res, publicDir) {
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(reqPath);
  } catch {
    sendJson(res, 400, { error: 'Malformed request path' });
    return;
  }
  const safePath = decodedPath === '/' ? '/index.html' : decodedPath;
  const resolvedPublic = path.resolve(publicDir);
  const resolved = path.resolve(resolvedPublic, `.${safePath}`);
  if (resolved !== resolvedPublic && !resolved.startsWith(`${resolvedPublic}${path.sep}`)) {
    sendJson(res, 403, { error: 'Forbidden' });
    return;
  }
  if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    sendJson(res, 404, { error: 'Not found' });
    return;
  }
  const ext = path.extname(resolved);
  res.writeHead(200, {
    ...SECURITY_HEADERS,
    'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream'
  });
  fs.createReadStream(resolved).pipe(res);
}

export function createRouter({ store, config, publicDir }) {
  return async function handleRequest(req, res) {
    try {
      const url = new URL(req.url, `http://${req.headers.host ?? 'localhost'}`);
      const pathname = url.pathname;
      const query = Object.fromEntries(url.searchParams.entries());

      if (!pathname.startsWith('/api/')) {
        if (req.method !== 'GET') {
          sendJson(res, 405, { error: 'Method not allowed' });
          return;
        }
        serveStatic(pathname, res, publicDir);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/health') {
        const result = handleHealth(req, res, store);
        sendJson(res, result.statusCode, result.body);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/auth/login') {
        const body = await readJsonBody(req, config.maxBodyBytes);
        const clientKey = req.socket?.remoteAddress ?? 'local';
        const result = handleLogin(body, store, config, clientKey);
        sendJson(res, result.statusCode, result.body);
        return;
      }

      const user = authenticateRequest(req, config);
      if (!user) {
        sendJson(res, 401, { error: 'Authentication required' });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/auth/me') {
        const result = handleMe(user);
        sendJson(res, result.statusCode, result.body);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/audit-logs') {
        if (!hasRequiredRole(user, ['admin'])) {
          sendJson(res, 403, { error: 'Insufficient permissions' });
          return;
        }
        const result = handleListAuditLogs(store);
        sendJson(res, result.statusCode, result.body);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/events/ingest') {
        if (!hasRequiredRole(user, ['admin', 'analyst', 'ingestor'])) {
          sendJson(res, 403, { error: 'Insufficient permissions' });
          return;
        }
        const body = await readJsonBody(req, config.maxBodyBytes);
        const result = handleIngestEvent(body, store, config, user);
        sendJson(res, result.statusCode, result.body);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/events') {
        if (!hasRequiredRole(user, ['admin', 'analyst'])) {
          sendJson(res, 403, { error: 'Insufficient permissions' });
          return;
        }
        const result = handleListEvents(query, store);
        sendJson(res, result.statusCode, result.body);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/incidents') {
        if (!hasRequiredRole(user, ['admin', 'analyst'])) {
          sendJson(res, 403, { error: 'Insufficient permissions' });
          return;
        }
        const result = handleListIncidents(query, store);
        sendJson(res, result.statusCode, result.body);
        return;
      }

      const incidentMatch = pathname.match(/^\/api\/incidents\/([^/]+)$/);
      if (incidentMatch) {
        const incidentId = decodeURIComponent(incidentMatch[1]);
        if (!hasRequiredRole(user, ['admin', 'analyst'])) {
          sendJson(res, 403, { error: 'Insufficient permissions' });
          return;
        }
        if (req.method === 'GET') {
          const result = handleGetIncident(incidentId, store);
          sendJson(res, result.statusCode, result.body);
          return;
        }
        if (req.method === 'PATCH') {
          const body = await readJsonBody(req, config.maxBodyBytes);
          const result = handleUpdateIncident(incidentId, body, store, user);
          sendJson(res, result.statusCode, result.body);
          return;
        }
      }

      sendJson(res, 404, { error: 'API route not found' });
    } catch (err) {
      const statusCode = err.statusCode ?? 500;
      const safeMessage =
        statusCode >= 500 ? 'Internal server error' : err.message || 'Request failed';
      sendJson(res, statusCode, {
        error: safeMessage,
        details: statusCode < 500 ? err.details ?? undefined : undefined
      });
    }
  };
}

