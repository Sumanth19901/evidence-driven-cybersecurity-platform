import crypto from 'node:crypto';
import path from 'node:path';

function readBootstrapUsers(env) {
  const users = [];
  for (const role of ['admin', 'analyst', 'ingestor']) {
    const prefix = `BOOTSTRAP_${role.toUpperCase()}`;
    const username = env[`${prefix}_USERNAME`];
    const password = env[`${prefix}_PASSWORD`];
    if (!username && !password) continue;
    if (!username || !password) {
      throw new Error(`${prefix}_USERNAME and ${prefix}_PASSWORD must be set together`);
    }
    if (String(username).trim().length > 80) {
      throw new Error(`${prefix}_USERNAME must not exceed 80 characters`);
    }
    if (String(password).length < 16) {
      throw new Error(`${prefix}_PASSWORD must be at least 16 characters`);
    }
    users.push({ username: String(username).trim(), password: String(password), role });
  }
  return users;
}

export function loadConfig(overrides = {}) {
  const nodeEnv = overrides.nodeEnv ?? process.env.NODE_ENV ?? 'development';
  const port = Number(overrides.port ?? process.env.PORT ?? 3000);
  const host = overrides.host ?? process.env.HOST ?? '127.0.0.1';
  const legacyJsonFile =
    overrides.legacyJsonFile !== undefined
      ? overrides.legacyJsonFile
      : overrides.dataFile !== undefined
        ? overrides.dataFile
        : process.env.LEGACY_DATA_FILE ??
          process.env.DATA_FILE ??
          path.resolve(process.cwd(), 'data', 'platform-store.json');
  const databaseFile =
    overrides.databaseFile !== undefined
      ? overrides.databaseFile
      : overrides.dataFile === null
        ? null
        : process.env.DATABASE_FILE ?? path.resolve(process.cwd(), 'data', 'platform-store.sqlite');
  const rawAuthSecret = overrides.authSecret ?? process.env.AUTH_SECRET;
  const hasAuthSecret = rawAuthSecret !== undefined && rawAuthSecret !== null && String(rawAuthSecret).trim() !== '';
  if (nodeEnv === 'production' && (!hasAuthSecret || String(rawAuthSecret).length < 32)) {
    throw new Error('AUTH_SECRET must be set to a strong secret (>=32 chars) in production');
  }
  const authSecret = hasAuthSecret ? String(rawAuthSecret) : crypto.randomBytes(32).toString('base64url');
  const bootstrapUsers = overrides.bootstrapUsers ?? readBootstrapUsers(process.env);

  const maxBodyBytes = Number(overrides.maxBodyBytes ?? process.env.MAX_BODY_BYTES ?? 1024 * 1024);
  const correlationWindowMs = Number(
    overrides.correlationWindowMs ?? process.env.CORRELATION_WINDOW_MS ?? 30 * 60 * 1000
  );

  return {
    nodeEnv,
    port,
    host,
    dataFile: legacyJsonFile,
    databaseFile,
    legacyJsonFile,
    authSecret,
    bootstrapUsers,
    maxBodyBytes,
    correlationWindowMs
  };
}

