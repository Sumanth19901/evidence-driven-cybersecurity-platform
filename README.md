# Evidence-Driven Cybersecurity Investigation Platform

A Node.js application with no npm runtime dependencies that accepts security events, applies deterministic detection rules, groups related events into incidents, and presents evidence, timelines, risk scores, and response recommendations in a browser dashboard.

## Requirements

- Node.js 22.13.0 or newer (`node:sqlite` is required)
- No third-party npm packages are required. The optional 3D graph uses locally vendored Three.js files under `public/vendor/`.

Node's built-in SQLite module is still experimental and may emit an `ExperimentalWarning`; see the [Node.js SQLite documentation](https://nodejs.org/api/sqlite.html).

## Run locally

1. Clone the repository and change into its directory.
2. Configure a bootstrap account before the first run. In PowerShell:

   ```powershell
   $env:BOOTSTRAP_ADMIN_USERNAME = "admin"
   $env:BOOTSTRAP_ADMIN_PASSWORD = Read-Host "Choose a password (16+ characters)"
   ```

   `Read-Host` avoids putting the password in shell command history. The app also supports `BOOTSTRAP_ANALYST_USERNAME` / `BOOTSTRAP_ANALYST_PASSWORD` and `BOOTSTRAP_INGESTOR_USERNAME` / `BOOTSTRAP_INGESTOR_PASSWORD`. A username and password must be supplied together. Bootstrap accounts are created only when the user store is empty; password hashes, not clear-text passwords, are persisted.
3. Start the app with `npm start` (or `node src/server.js`).
4. Open `http://127.0.0.1:3000` and sign in with the configured username and password. The default port is 3000; set `PORT` to change it.

The SQLite database defaults to `data/platform-store.sqlite`; set `DATABASE_FILE` to choose another path. On first start, the app imports the previous JSON store at `data/platform-store.json` if it exists. Set `LEGACY_DATA_FILE` (or the older `DATA_FILE` variable) to select a different JSON migration source. Migration runs transactionally, verifies stored event hashes, and leaves the original JSON file in place. The app does not create built-in demo users. Without bootstrap account variables, an empty installation has no login account.

The analyst dashboard includes an optional 3D incident graph. It loads the locally vendored Three.js r187 modules only when selected; the accessible 2D incident/entity list remains available without WebGL. No browser request to a third-party CDN is made. The upstream MIT license and pinned source tag are recorded in `public/vendor/`.

## Checks

```sh
node --test
node scripts/build.js
```

The build syntax-checks source and browser JavaScript and writes generated assets to the ignored `dist/` directory. No dependency installation is needed.

## Configuration

| Variable | Purpose |
| --- | --- |
| `NODE_ENV` | Runtime mode; production requires `AUTH_SECRET` with at least 32 characters. |
| `AUTH_SECRET` | Token signing secret. Development generates an in-memory random secret at each start; existing sessions expire when the app restarts. |
| `BOOTSTRAP_ADMIN_USERNAME` / `BOOTSTRAP_ADMIN_PASSWORD` | Optional first-run administrator. Password must be at least 16 characters. |
| `BOOTSTRAP_ANALYST_USERNAME` / `BOOTSTRAP_ANALYST_PASSWORD` | Optional first-run analyst. |
| `BOOTSTRAP_INGESTOR_USERNAME` / `BOOTSTRAP_INGESTOR_PASSWORD` | Optional first-run event ingestor. |
| `HOST`, `PORT` | Bind address and port. |
| `DATABASE_FILE` | SQLite database path; defaults to `data/platform-store.sqlite`. |
| `LEGACY_DATA_FILE` | Existing JSON store to import once; defaults to `data/platform-store.json`. The older `DATA_FILE` variable is accepted as this migration source. |
| `MAX_BODY_BYTES` | Maximum API request body size. |
| `CORRELATION_WINDOW_MS` | Event-correlation time window. |

For a hosted deployment, use a supported secret manager, set a stable strong `AUTH_SECRET`, provision accounts securely, use HTTPS and a durable private data store, and review security before exposing the service publicly. This repository ships a single-process SQLite-backed application and should be treated as a local/demo platform pending production hardening.

## Architecture

The backend is native `node:http` ESM. API routes authenticate and authorize requests, validate events, detect threats, correlate events, and build incident evidence. `src/persistence/store.js` stores application records in SQLite using Node's built-in `node:sqlite` module; the JSON store is retained as a one-time migration source. `public/` contains the vanilla HTML/CSS/JavaScript analyst interface. See [AGENTS.md](AGENTS.md) and [architecture diagram](docs/architecture.svg).

## API notes

- `GET /api/events` and `GET /api/incidents` retain their existing full-list response when pagination parameters are omitted. Add `page` and/or `pageSize` to request a page; paginated responses include `pagination` metadata. `pageSize` ranges from 1 to 100 and defaults to 50 when pagination is requested.
- Event pagination supports the existing `eventType` and `severity` filters. Incident pagination supports the existing `status` and `severity` filters.
- `GET /api/audit-logs` is restricted to the admin role.

## Project evidence

See [Codex evidence pack](docs/CODEX_EVIDENCE.md) for the documented development lifecycle, verified capabilities, tools and model disclosure, and verification record.

