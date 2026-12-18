import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from './config/env.js';
import { createStore } from './persistence/store.js';
import { createRouter } from './api/router.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

export function createApp({ configOverrides = {}, store = null, publicDir = DEFAULT_PUBLIC_DIR } = {}) {
  const config = loadConfig(configOverrides);
  const activeStore =
    store ??
    createStore({
      databasePath: config.databaseFile,
      legacyJsonPath: config.legacyJsonFile,
      bootstrapUsers: config.bootstrapUsers
    });
  const router = createRouter({ store: activeStore, config, publicDir });
  const server = http.createServer(router);
  return { server, store: activeStore, config };
}

export function startServer(configOverrides = {}) {
  const { server, config } = createApp({ configOverrides });
  return new Promise((resolve) => {
    server.listen(config.port, config.host, () => {
      console.log(`Cyber Intelligence Platform listening at http://${config.host}:${config.port}`);
      resolve(server);
    });
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  startServer();
}

