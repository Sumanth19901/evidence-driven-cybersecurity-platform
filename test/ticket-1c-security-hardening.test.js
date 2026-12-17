import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { loadConfig } from '../src/config/env.js';
import { createStore } from '../src/persistence/store.js';
import { validateAndNormalizeEvent } from '../src/ingestion/eventValidator.js';
import { createApp } from '../src/server.js';

test('TICKET-1C: loadConfig enforces non-default AUTH_SECRET in production and store skips default user seeding', () => {
  assert.throws(
    () => loadConfig({ nodeEnv: 'production', authSecret: '' }),
    /AUTH_SECRET/
  );
  assert.throws(() => loadConfig({ nodeEnv: 'production', authSecret: 'short' }), /AUTH_SECRET/);

  const prodConfig = loadConfig({ nodeEnv: 'production', authSecret: 'a-strong-32-char-production-secret!!', dataFile: null });
  assert.equal(prodConfig.nodeEnv, 'production');

  const prodStore = createStore({ filePath: null });
  assert.equal(prodStore.getUserByUsername('admin'), null);
  assert.equal(prodStore.getUserByUsername('analyst'), null);
});

test('bootstrap accounts require strong configured passwords and are stored as password hashes', () => {
  const password = crypto.randomBytes(24).toString('base64url');
  const store = createStore({
    filePath: null,
    bootstrapUsers: [{ username: 'reviewer', role: 'analyst', password }]
  });
  const user = store.getUserByUsername('reviewer');
  assert.ok(user.passwordHash);
  assert.notEqual(user.passwordHash, password);
  assert.equal(store.getUserByUsername('admin'), null);
});

test('TICKET-1C: event fingerprint distinguishes events with different action, outcome, or bytesOut when externalId is omitted', () => {
  const base = {
    eventType: 'network_egress',
    source: 'proxy',
    timestamp: '2026-05-01T10:00:00Z',
    actor: 'alice',
    sourceIp: '10.0.0.5',
    host: 'app-01',
    targetResource: 's3://bucket'
  };

  const allowedSmall = validateAndNormalizeEvent({ ...base, outcome: 'success', bytesOut: 1024 });
  const deniedLarge = validateAndNormalizeEvent({ ...base, outcome: 'denied', bytesOut: 20480000 });
  assert.notEqual(allowedSmall.fingerprint, deniedLarge.fingerprint);
});

test('TICKET-1C: API adds security headers, blocks sibling prefix traversal in serveStatic, rate-limits login failures, and returns 413 cleanly', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cyber-sec-'));
  const pubDir = path.join(tmpDir, 'public');
  const siblingDir = path.join(tmpDir, 'public_secret');
  fs.mkdirSync(pubDir, { recursive: true });
  fs.mkdirSync(siblingDir, { recursive: true });
  fs.writeFileSync(path.join(pubDir, 'index.html'), '<h1>ok</h1>');
  fs.writeFileSync(path.join(siblingDir, 'leak.txt'), 'SECRET');

  const analystPassword = crypto.randomBytes(24).toString('base64url');
  const store = createStore({
    filePath: null,
    bootstrapUsers: [{ username: 'analyst', role: 'analyst', password: analystPassword }]
  });
  const { server } = createApp({
    configOverrides: { port: 0, host: '127.0.0.1', dataFile: null, maxBodyBytes: 128 },
    store,
    publicDir: pubDir
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // 1. Security headers on API and static responses
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(healthRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(healthRes.headers.get('cache-control'), 'no-store');
    assert.ok(healthRes.headers.get('content-security-policy'));

    // 2. Sibling directory prefix traversal (URL-encoded slash after ..) blocked with 403
    const traversalStatus = await new Promise((resolve, reject) => {
      const req = http.request(
        { host: '127.0.0.1', port: server.address().port, path: '/..%2fpublic_secret/leak.txt', method: 'GET' },
        (res) => {
          res.resume();
          resolve(res.statusCode);
        }
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(traversalStatus, 403);

    // 3. Oversized payload cleanly returns 413 JSON
    const bigRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'analyst', password: 'x'.repeat(512) })
    });
    assert.equal(bigRes.status, 413);
    const bigJson = await bigRes.json();
    assert.match(bigJson.error, /maximum allowed size/i);

    // 4. Login brute-force rate limit triggers 429 after 5 failed attempts
    for (let i = 0; i < 5; i += 1) {
      const failRes = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'analyst', password: 'wrong-password' })
      });
      assert.equal(failRes.status, 401);
    }
    const throttledRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'analyst', password: analystPassword })
    });
    assert.equal(throttledRes.status, 429);
  } finally {
    await new Promise((r) => server.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

