import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const rootDir = process.cwd();
const srcDir = path.join(rootDir, 'src');
const publicDir = path.join(rootDir, 'public');
const distDir = path.join(rootDir, 'dist');

function collectFiles(dir) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectFiles(fullPath));
    } else {
      files.push(fullPath);
    }
  }
  return files;
}

const jsFiles = [...collectFiles(srcDir), ...collectFiles(publicDir)].filter((f) => f.endsWith('.js'));
for (const file of jsFiles) {
  execFileSync(process.execPath, ['--check', file], { stdio: 'inherit' });
}

fs.rmSync(distDir, { recursive: true, force: true });
fs.cpSync(srcDir, path.join(distDir, 'src'), { recursive: true });
fs.cpSync(publicDir, path.join(distDir, 'public'), { recursive: true });
fs.copyFileSync(path.join(rootDir, 'package.json'), path.join(distDir, 'package.json'));

const manifest = {
  builtAt: new Date().toISOString(),
  nodeVersion: process.version,
  checkedFiles: jsFiles.length
};
fs.writeFileSync(path.join(distDir, 'build-manifest.json'), JSON.stringify(manifest, null, 2));

console.log(`Build succeeded: verified ${jsFiles.length} JS files into dist/`);

