#!/usr/bin/env node
// Builds the ProofGate MV3 extension into packages/extension/dist (Load Unpacked-ready).
import { build } from 'esbuild';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderShieldPng, SHIELD_SVG } from './icons.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dist = path.join(root, 'dist');
const pkg = JSON.parse(await fs.readFile(path.join(root, 'package.json'), 'utf8'));

export const manifest = {
  manifest_version: 3,
  name: 'ProofGate — Solana Pre-Sign Firewall',
  short_name: 'ProofGate',
  version: pkg.version,
  description:
    'Intercepts Solana wallet signing requests before the wallet popup opens. Offline deterministic verdicts, live LiteSVM state diffs, RFC 6962 receipts.',
  minimum_chrome_version: '111',
  permissions: ['storage', 'windows'],
  host_permissions: ['https://proofgate-busan.vercel.app/*', 'http://127.0.0.1/*', 'http://localhost/*'],
  background: { service_worker: 'background.js', type: 'module' },
  content_scripts: [
    {
      matches: ['<all_urls>'],
      js: ['inject.js'],
      run_at: 'document_start',
      world: 'MAIN',
      all_frames: true,
      match_about_blank: true,
    },
    {
      matches: ['<all_urls>'],
      js: ['content.js'],
      run_at: 'document_start',
      world: 'ISOLATED',
      all_frames: true,
      match_about_blank: true,
    },
  ],
  action: {
    default_popup: 'popup.html',
    default_title: 'ProofGate Firewall',
    default_icon: { 16: 'icons/icon16.png', 48: 'icons/icon48.png', 128: 'icons/icon128.png' },
  },
  icons: { 16: 'icons/icon16.png', 48: 'icons/icon48.png', 128: 'icons/icon128.png' },
  content_security_policy: {
    extension_pages: "script-src 'self'; object-src 'self'",
  },
};

const common = {
  bundle: true,
  minify: !process.argv.includes('--no-minify'),
  sourcemap: false,
  legalComments: 'none',
  target: ['chrome111'],
  platform: 'browser',
  define: { 'process.env.NODE_ENV': '"production"', global: 'globalThis' },
  logLevel: 'warning',
  absWorkingDir: root,
  conditions: ['browser', 'import', 'default'],
  mainFields: ['browser', 'module', 'main'],
};

const entries = [
  // Page-world scripts must be classic IIFEs (no module syntax, no globals leaked).
  { in: 'src/inject.ts', out: 'inject.js', format: 'iife' },
  { in: 'src/content.ts', out: 'content.js', format: 'iife' },
  { in: 'src/background.ts', out: 'background.js', format: 'esm' },
  { in: 'src/review.ts', out: 'review.js', format: 'iife' },
  { in: 'src/popup.ts', out: 'popup.js', format: 'iife' },
];

const t0 = performance.now();
await fs.rm(dist, { recursive: true, force: true });
await fs.mkdir(path.join(dist, 'icons'), { recursive: true });

await Promise.all(
  entries.map((e) =>
    build({
      ...common,
      entryPoints: [path.join(root, e.in)],
      outfile: path.join(dist, e.out),
      format: e.format,
      // The worker resolves @proofgate/core straight from TypeScript source so the bundle never depends on
      // a stale packages/core/dist build.
      alias: { '@proofgate/core': path.join(root, '../core/src/index.ts') },
    })
  )
);

for (const f of ['review.html', 'popup.html', 'styles.css']) {
  await fs.copyFile(path.join(root, 'static', f), path.join(dist, f));
}
for (const size of [16, 32, 48, 128]) {
  await fs.writeFile(path.join(dist, 'icons', `icon${size}.png`), renderShieldPng(size));
}
await fs.writeFile(path.join(dist, 'icons', 'shield.svg'), SHIELD_SVG);
await fs.writeFile(path.join(dist, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');

const files = await fs.readdir(dist);
const sizes = await Promise.all(
  files.filter((f) => f.endsWith('.js')).map(async (f) => `${f} ${((await fs.stat(path.join(dist, f))).size / 1024).toFixed(1)} KB`)
);
console.log(`✔ ProofGate extension v${pkg.version} built → ${path.relative(process.cwd(), dist) || dist} in ${(performance.now() - t0).toFixed(0)} ms`);
console.log('  ' + sizes.join(' · '));
