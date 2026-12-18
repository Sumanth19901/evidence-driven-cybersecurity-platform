# Codex Evidence Pack

## Project and lifecycle

- **Repository:** the working checkout provided for this project.
- **Project:** Evidence-Driven Cybersecurity Intelligence & Investigation Platform.
- **Lifecycle stages recorded in this work:** repository identification and source review; architecture/UI exploration; hard-coded development credential review; bootstrap-account hardening; release/setup documentation. This pack records only stages visible in the current project history and working session.
- **Public repository:** [Sumanth19901/evidence-driven-cybersecurity-platform](https://github.com/Sumanth19901/evidence-driven-cybersecurity-platform), created for this project. This clean publication intentionally starts with a sanitized public history because earlier local commits contain fixed demo credentials. The original local checkout history is left untouched.
- **Local Git history:** the source checkout has existing commits, but they are not safe to publish as-is. The public history will contain clean commits only.
- **Confidentiality:** this is a standalone demo platform. Before public release, review every Git revision and author metadata for confidential content and verify license/provenance of all included assets. The existing data directory is ignored; do not add customer data.

## Capability evidence

Verified from source modules:

- `src/ingestion/eventValidator.js`: validates, normalizes and hashes event input.
- `src/ingestion/ingestionService.js`: persists unique events and records audit activity.
- `src/detection/threatEngine.js`: applies deterministic rules `RULE-001` through `RULE-005`.
- `src/correlation/correlationEngine.js`: correlates entities within a time window and creates or updates incidents.
- `src/investigation/evidenceService.js`, `timelineService.js`, and `riskService.js`: construct linked evidence, chronological timelines and risk assessments.
- `src/investigation/explanationService.js` and `responseService.js`: generate deterministic explanations and category-based response recommendations.
- `src/api/` and `src/auth/authService.js`: expose HTTP endpoints with token authentication and role checks.
- `public/`: browser dashboard for login, event submission and incident investigation.
- `src/persistence/store.js`: in-memory collections with optional JSON persistence.

These are source-level capability claims, not claims that a hosted environment or external integration was exercised.

## Models and tools disclosure

- **Model used for this Codex-assisted work:** GPT-6, as identified by the active Codex runtime.
- **Models called by the application:** none found in the application source; event analysis and explanations are deterministic rules/templates. There is no model API integration configured.
- **3D/UI tools:** the dashboard UI is implemented in local browser assets; no external 3D rendering engine or hosted design service is part of the runtime dependencies. Do not claim a plugin generated runtime assets unless independently documented.
- **Runtime stack:** Node.js ESM and built-in Node modules; package manifest declares no third-party dependencies.

## Verification record

- A previous run in this project session reported `node --test`: **23 tests passed** before the latest credential-hardening changes. This does not verify the current working tree.
- Current credential-hardening, documentation and UI changes were verified with `node --test` (24 passed, 0 failed).
- `node scripts/build.js` succeeded in an isolated temporary copy: 20 JavaScript files checked and 24 generated output files. The repository's existing `dist/` was left untouched.
- No live deployment URL has been established. The documented runnable release is local Node.js 22+ with `npm start` or `node src/server.js`.
- No dependencies were installed as part of release preparation.

## Remaining release evidence

Before presenting this as a public competition entry, review every published file and asset license, verify the resulting GitHub commit, and optionally deploy a live instance. Never place secrets, personal data, or production data in this evidence pack.

## Phase 1 — Backend bug fixes (2026-12-18)

- **Model:** GPT-6 (Codex runtime).
- **Reasoning effort:** The runtime did not expose a reasoning-effort label; no value is inferred.
- **Branch:** `codex/phase1-backend-bugs`, based on the sanitized public `main` history. No local credential-bearing history was pushed.
- **Changes:** `RULE-001` counts `auth_failure` events whose normalized outcome is `unknown`; `RULE-004` recognizes `powershell` and `powershell.exe` with `-e`, `-enc`, or `-EncodedCommand`; the netcat signature now requires a word boundary, avoiding the `rsync -e` false positive; ingestor ingestion responses contain only `status` and `eventId` while analyst/admin responses retain their existing shape; JSON-store startup verifies event payload hashes and fingerprints and rejects modified event records.
- **Test-first evidence:** Each regression scenario was run before its behavior change and failed on the reported bug: missing RULE-001 finding; missed `powershell -e`; `rsync -e` incorrectly matched; ingestor response contained `event`, `findings`, and `incident`; tampered event payload loaded without error; tampered event fingerprint loaded without error.
- **Verification after each fix:** `node --test` passed at 25, 26, 27, 27, 28, then 28 tests respectively. `node scripts/build.js` succeeded after each fix in an isolated temporary copy, checking 20 JavaScript files and producing 24 files; the checkout's existing `dist/` was preserved.
- **Fix commits:**
  - Brute-force failures without outcomes: `c78bd0a165845e2ccdf92043cb1737d2860b3183`
  - Encoded PowerShell variants: `ff4c84ae7786030b2d897872c5a87d9f4e21e938`
  - `rsync -e` false-positive correction: `2dcd4e7dd149ed71699f6834ff8e49dc59e785b0`
  - Ingestor response minimization: `2efc89596ead935db6d96ab8a9d437105d120aa4`
  - Stored event hash verification: `ba3ce33c645b79a9b747fe3e444be681d6dcb20e`
  - Stored event fingerprint verification: `53fb6a081e03225e0afc6cc94d3a01f142f1df6e`
- **Scope at Phase 1 completion:** Phase 2 database work, Phase 3 UI work, Phase 4 3D visualization and Phase 5 automation/release work had not started.

## Phase 2 — SQLite persistence and API capabilities (2026-12-18)

- **Model:** GPT-6 (Codex runtime).
- **Reasoning effort:** The runtime did not expose a reasoning-effort label; no value is inferred.
- **Branch:** `codex/phase2-sqlite`, based on the completed Phase 1 branch. The public `main` branch remains unchanged except for its prior evidence-path redaction.
- **Changes:** Replaced JSON runtime persistence with built-in `node:sqlite`; added a strict schema and query indexes; added a versioned, transactional import of the legacy JSON collections that leaves the source file intact and verifies event hashes, including handling blank legacy files as empty stores; added rollback-safe transactions for ingestion/correlation and incident review; added optional `page`/`pageSize` SQL pagination for events and incidents while preserving the original no-parameter response shape; added admin-only `GET /api/audit-logs`; updated configuration and setup documentation. The minimum Node engine is now `>=22.13.0` because `node:sqlite` is available without a flag from that version. This module remains experimental in the installed Node 24.14.0 runtime and emits an `ExperimentalWarning`.
- **Test-first evidence:** The migration test first failed because the JSON-backed store returned no migrated events; both transaction rollback tests first showed partial writes; pagination tests first showed missing metadata/unpaged results; the audit endpoint test first received 404; and the blank-store migration test first failed parsing an empty file.
- **Verification after each fix:** `node --test` passed at 29, 31, 33, 34, then 35 tests. `node scripts/build.js` succeeded in a temporary copy after each fix, checking 20, 20, 21, 22, then 22 JavaScript files and producing 25, 25, 26, 27, then 27 output files. No dependencies were installed. Tests used in-memory or temporary databases and JSON fixtures; no existing application data was migrated or modified.
- **Fix commits:**
  - SQLite schema and JSON migration: `ed0869c28c69c08a25bd29638557e72204e0c852`
  - Transactional event and incident workflows: `324df530b9bdbe9118bf6808b5fd82f35d056e18`
  - Event and incident pagination: `f3bd69c54fc7ff46783ed3d59e572172cc8b5374`
  - Admin-only audit endpoint: `5c018238e498f22031a7e653d2c852c882b38c1c`
  - Blank legacy JSON compatibility: `d422beed45e45ee31151d5a7dbc6b569f2a5a03d`
- **Scope:** Phase 3 frontend work, Phase 4 optional 3D visualization, and Phase 5 automation/release work have not been started.

## Phase 3 — Analyst dashboard UX (2026-12-18)

- **Model:** GPT-6 (Codex runtime).
- **Reasoning effort:** The runtime did not expose a reasoning-effort label; no value is inferred.
- **Branch:** `codex/phase2-sqlite`.
- **Inspected existing UI:** The vanilla dashboard already had incident search/severity/status filters, a risk-ranked queue, evidence and timeline details, risk factors, empty and error messages, responsive breakpoints, visible keyboard focus styles, a reduced-motion control, and DOM construction using `textContent`/`replaceChildren` rather than `innerHTML`.
- **Changes:** Added an announced “Loading incidents…” queue state, marked the queue `aria-busy` during the request, disabled refresh while loading, and restored the queue/refresh state after either success or failure. Changed the primary accent and critical-badge text colors to meet WCAG AA normal-text contrast. No API contract changed.
- **Test-first evidence:** The in-memory DOM tests in `test/dashboard-ui.test.js` first failed because the queue lacked loading/busy feedback and the existing primary-action contrast was below 4.5:1. After the fixes, tests verify loading/error/empty states, literal-text rendering of untrusted incident titles, absence of `innerHTML`/`insertAdjacentHTML`, and 4.5:1 contrast for the primary button and all severity badges.
- **Verification:** `node --test` passed: 40 tests, 0 failures. `node scripts/build.js` succeeded in an isolated temporary copy: 22 JavaScript files checked and 27 output files. The existing `dist/` was not touched. No dependencies were installed and no service or database migration was run.
- **Commits:**
  - Incident queue loading/busy state: `c4e941cd22adfeaa0b92ae387554e4caf4bffa6d`
  - Dashboard state and safe-rendering coverage: `8bda959a8b98911397f6a1e017e8ae5e054ea1e4`
  - WCAG AA contrast corrections and regression check: `352e38025a51c9d088a15c57675a909d07150649`
- **Scope:** This dashboard UX fix is complete. Further changes in Phase 3 are not started; Phase 4 3D visualization and Phase 5 automation/release are not started.

## Phase 4 — Optional Three.js incident graph (2026-12-18)

- **Model:** GPT-6 (Codex runtime).
- **Reasoning effort:** The runtime did not expose a reasoning-effort label; no value is inferred.
- **Branch:** `codex/phase2-sqlite`.
- **Changes:** Replaced the decorative globe with an optional incident graph and a fully populated, keyboard-accessible 2D incident/entity list. `public/graph-model.js` maps `correlationKeys.sourceIps`, `.actors`, `.hosts`, and timeline `sourceIp`, `actor`, `host` into linked nodes; incident nodes use severity colors and risk-ranked selection. The 3D scene caps at the 40 riskiest incidents; the 2D fallback retains all incidents. Selecting an incident or one of its entities opens the existing investigation view. The 3D scene is loaded only after the user selects it, obeys reduced-motion/pause state, supports pointer drag and node tooltips, and falls back to the 2D list if WebGL initialization or its context fails. No API or package manifest contract changed.
- **Vendored source:** Official Three.js r187 / 0.187.0 ESM modules are stored in `public/vendor/`, with the upstream MIT license and source blob IDs recorded there. Their local Git blob IDs match the fetched upstream blobs. The modules total 2,133,701 bytes and are lazy-loaded; no npm package or remote runtime CDN request was added. The existing same-origin `default-src 'self'` policy is preserved.
- **Test-first evidence:** Tests first failed when graph modules/view controls were absent, and the fallback completeness test exposed a 40-versus-42 incident omission before its correction. Tests now cover entity mapping/deduplication, timeline recovery, severity colors, 3D scene cap/ranking, selection mapping, node descriptions, local library revision, semantic view controls, WebGL failure fallback, full 2D-list coverage, and opening investigations from the list.
- **Verification:** `node --test` passed: 53 tests, 0 failures. `node scripts/build.js` succeeded in an isolated temporary copy: 26 JavaScript files checked and 33 output files. `git diff --check` reported no whitespace errors (only the checkout's existing LF-to-CRLF conversion warnings). No dependencies were installed, no service was started, no database was migrated, and no application data changed.
- **Limit:** WebGL rendering was not visually exercised in a real browser or on a GPU; the no-WebGL fallback was exercised through the DOM harness. Browser/GPU appearance and context-loss behavior still need manual confirmation.
- **Feature commit:** `ebea55876a4ce74e96ab5d736dca41f64fd1d458`.
- **Scope:** Phase 5 automation and release work has not started.

