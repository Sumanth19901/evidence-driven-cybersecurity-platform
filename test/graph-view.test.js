import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

test('dashboard provides explicit 3D and accessible 2D incident graph views', async () => {
  const html = await readFile(new URL('../public/index.html', import.meta.url), 'utf8');

  assert.match(html, /id="graph-list-toggle"[^>]*aria-pressed="true"/);
  assert.match(html, /id="graph-3d-toggle"[^>]*aria-pressed="false"/);
  assert.match(html, /id="graph-2d-list"[^>]*aria-label="[^"]*2D list/i);
  assert.match(html, /id="graph-3d-viewport"[^>]*hidden[^>]*aria-label="[^"]*3D/i);
  assert.match(html, /id="graph-status"[^>]*role="status"[^>]*aria-live="polite"/);
});

test('3D graph modules and Three.js are loaded only from same-origin local paths', async () => {
  const app = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');

  assert.match(app, /import\(['"]\.\/vendor\/three\.module\.js['"]\)/);
  assert.doesNotMatch(app, /import\(['"]https?:\/\//);
});

