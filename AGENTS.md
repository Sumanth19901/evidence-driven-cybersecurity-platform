# AGENTS.md

### Stack
Node.js `>=22.13.0` (ESM, zero npm dependencies), `node:http`, `node:crypto`, `node:fs`, `node:sqlite`, `node:test`, SQLite persistence with a one-time JSON migration, Vanilla HTML/CSS/ES module dashboard, optional locally vendored Three.js graph.

### Module map
- `src/server.js`: `createApp`, `startServer` HTTP server bootstrap.
- `src/config/env.js`: `loadConfig` runtime and security configuration loader.
- `src/persistence/store.js`: `createStore` SQLite persistence, transactional JSON migration and event hash verification.
- `src/persistence/schema.sql`: SQLite tables and query indexes.
- `src/auth/authService.js`: `hashPassword`, `verifyPassword`, `createToken`, `verifyToken`, `authenticateRequest`, `hasRequiredRole`.
- `src/api/router.js`: `createRouter` API routing, JSON body parser, error handling, static asset serving.
- `src/api/pagination.js`: validation and metadata for optional `page` / `pageSize` query parameters.
- `src/api/routes/healthRoutes.js`: `handleHealth` service health and entity count endpoint.
- `src/api/routes/authRoutes.js`: `handleLogin`, `handleMe` authentication endpoints.
- `src/api/routes/auditRoutes.js`: admin-only audit log listing endpoint.
- `src/api/routes/eventRoutes.js`: `handleIngestEvent`, `handleListEvents` security event endpoints.
- `src/api/routes/incidentRoutes.js`: `handleListIncidents`, `handleGetIncident`, `handleUpdateIncident` analyst incident endpoints.
- `src/ingestion/eventValidator.js`: `ValidationError`, `validateAndNormalizeEvent` schema normalization and hashing.
- `src/ingestion/ingestionService.js`: `ingestEvent` deduplicated event persistence and audit logging.
- `src/detection/threatEngine.js`: `analyzeEvent` deterministic rules (`RULE-001` to `RULE-005`).
- `src/correlation/correlationEngine.js`: `correlateEvent` entity-window incident matching and creation.
- `src/investigation/evidenceService.js`: `collectEvidence` immutable hash-linked incident evidence records.
- `src/investigation/timelineService.js`: `buildTimeline` chronological incident event reconstruction.
- `src/investigation/riskService.js`: `assessIncidentRisk` numeric 0-100 risk scoring and severity mapping.
- `src/investigation/explanationService.js`: `generateExplanation` separated verified evidence and summary narrative.
- `src/investigation/responseService.js`: `generateRecommendations` category-mapped response playbooks.
- `src/investigation/investigationPipeline.js`: `processSecurityEvent` end-to-end event-to-incident orchestrator.
- `scripts/build.js`: syntax-checks JS sources (`node --check`) and copies runtime assets to `dist/`.
- `public/index.html`: SOC dashboard markup for login, ingestion, incident queue, and investigation view.
- `public/styles.css`: dark-theme layout and severity badge styling for the dashboard.
- `public/app.js`: browser client logic for auth, event submission, incident inspection, and analyst review.
- `public/graph-model.js`: `buildGraphModel` maps incident correlation keys and timeline entities into risk-ranked graph nodes and links.
- `public/graph3d.js`: `mountIncidentGraph`, `layoutGraphNodes`, and `resolveIncidentSelection` optional WebGL graph renderer with cleanup and pointer selection.
- `public/vendor/`: pinned Three.js r187 ESM build and MIT license; imported only when the user selects the 3D view.

### Commands
- Install dependencies: `npm install` (no-op; zero third-party dependencies).
- Start application: `npm start` (runs `node src/server.js`).
- Run tests: `node --test` (or `npm test`).
- Build application: `npm run build` (runs `node scripts/build.js`, syntax-checks local browser modules, and copies vendored assets into `dist/`).

### Engineering rules
1. Write characterization tests before changing existing behaviour.
2. Change only the module or modules covered by the current ticket.
3. Tests must use isolated in-memory or dedicated test data.
4. Never use production data during tests.
5. Add no dependencies without explicit approval.
6. Make the smallest fix that works.
7. Do not silently change API contracts.
8. Do not expose secrets, credentials, or sensitive security evidence in logs.
9. Preserve existing working functionality.
10. Verify changes with tests before considering a ticket complete.

### Current project objective
Build an evidence-driven cybersecurity investigation platform that detects suspicious activity, correlates security events, reconstructs incident timelines, explains findings using traceable evidence, and assists analysts with risk-based response recommendations.

