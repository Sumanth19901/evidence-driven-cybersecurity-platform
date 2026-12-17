import { createToken, verifyPassword } from '../../auth/authService.js';

const LOGIN_WINDOW_MS = 60 * 1000;
const MAX_LOGIN_FAILURES = 5;
const storeAttempts = new WeakMap();

function getAttemptsMap(store) {
  let map = storeAttempts.get(store);
  if (!map) {
    map = new Map();
    storeAttempts.set(store, map);
  }
  return map;
}

function getRecentFailures(attemptsMap, key, now) {
  const timestamps = (attemptsMap.get(key) ?? []).filter((ts) => now - ts < LOGIN_WINDOW_MS);
  if (timestamps.length === 0) {
    attemptsMap.delete(key);
  } else {
    attemptsMap.set(key, timestamps);
  }
  return timestamps;
}

export function handleLogin(body, store, config, clientKey = 'local') {
  const { username, password } = body ?? {};
  if (!username || !password) {
    return { statusCode: 400, body: { error: 'username and password are required' } };
  }

  const normalizedUsername = String(username).trim();
  const rateKey = `${clientKey}:${normalizedUsername}`;
  const attemptsMap = getAttemptsMap(store);
  const now = Date.now();
  const failures = getRecentFailures(attemptsMap, rateKey, now);

  if (failures.length >= MAX_LOGIN_FAILURES) {
    return {
      statusCode: 429,
      body: { error: 'Too many failed login attempts. Try again later.' }
    };
  }

  const user = store.getUserByUsername(normalizedUsername);
  if (!user || !verifyPassword(String(password), user.passwordHash)) {
    failures.push(now);
    attemptsMap.set(rateKey, failures);
    return { statusCode: 401, body: { error: 'Invalid credentials' } };
  }

  attemptsMap.delete(rateKey);
  const token = createToken(user, config.authSecret, 3600);
  return {
    statusCode: 200,
    body: {
      token,
      user: {
        id: user.id,
        username: user.username,
        role: user.role
      }
    }
  };
}

export function handleMe(user) {
  return {
    statusCode: 200,
    body: {
      user: {
        id: user.sub,
        username: user.username,
        role: user.role
      }
    }
  };
}

