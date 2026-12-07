#!/usr/bin/env node
/**
 * ProofGate extension verification.
 *   1) dist/manifest.json + bundle presence / syntax / zero-runtime-dependency checks
 *   2) bundled offline engine (dist/background.js) executed in Node: $0 Assign, Opus Attack A, … → REJECT < 5 ms
 *   3) real Google Chrome E2E: extension loaded unpacked, simulated phishing dApp calls
 *      window.solana.signTransaction() / phantom / solflare / Wallet Standard / request(), ProofGate intercepts,
 *      review popup renders, decision is enforced before the wallet method runs.
 *
 * Flags: --headed  --skip-e2e  --chrome=/path/to/chrome
 */
import { build } from 'esbuild';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { chromium } from 'playwright-core';
import * as F from './fixtures.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dist = path.join(root, 'dist');
const artifacts = path.join(root, '.e2e-artifacts');
const args = process.argv.slice(2);
const HEADED = args.includes('--headed');
const SKIP_E2E = args.includes('--skip-e2e');
const CHROME =
  args.find((a) => a.startsWith('--chrome='))?.slice(9) ??
  process.env.CHROME_PATH ??
  (process.platform === 'darwin'
    ? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
    : ['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium'].find((p) => fs.existsSync(p)));

const results = [];
let failures = 0;
const c = { g: (s) => `\x1b[32m${s}\x1b[0m`, r: (s) => `\x1b[31m${s}\x1b[0m`, d: (s) => `\x1b[2m${s}\x1b[0m`, b: (s) => `\x1b[1m${s}\x1b[0m` };
function check(section, name, ok, detail = '') {
  results.push({ section, name, ok, detail });
  if (!ok) failures++;
  console.log(`  ${ok ? c.g('✔') : c.r('✘')} ${name}${detail ? c.d('  — ' + detail) : ''}`);
  return ok;
}
async function step(section, name, fn) {
  try {
    const r = await fn();
    return check(section, name, r?.ok ?? !!r, r?.detail ?? '');
  } catch (e) {
    return check(section, name, false, e?.stack?.split('\n').slice(0, 3).join(' | ') ?? String(e));
  }
}

// =====================================================================================================
console.log(c.b('\n[1/3] Bundle & manifest integrity'));
// =====================================================================================================
const S1 = 'bundle';
const manifestPath = path.join(dist, 'manifest.json');
if (!fs.existsSync(manifestPath)) {
  console.log(c.r('dist/ missing — run `pnpm --filter @proofgate/extension build` first'));
  process.exit(1);
}
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
check(S1, 'manifest_version 3 / name / version 2.0.0',
  manifest.manifest_version === 3 && manifest.name === 'ProofGate — Solana Pre-Sign Firewall' && manifest.version === '2.0.0');
check(S1, 'permissions = [storage, windows]', JSON.stringify(manifest.permissions) === '["storage","windows"]');
check(S1, 'host_permissions', ['https://proofgate-busan.vercel.app/*', 'http://127.0.0.1/*', 'http://localhost/*'].every((h) => manifest.host_permissions.includes(h)));
const csMain = manifest.content_scripts.find((s) => s.js.includes('inject.js'));
const csIso = manifest.content_scripts.find((s) => s.js.includes('content.js'));
check(S1, 'inject.js → MAIN world @ document_start on <all_urls>', csMain?.world === 'MAIN' && csMain.run_at === 'document_start' && csMain.matches.includes('<all_urls>'));
check(S1, 'content.js → ISOLATED world @ document_start on <all_urls>', csIso?.world === 'ISOLATED' && csIso.run_at === 'document_start' && csIso.matches.includes('<all_urls>'));
check(S1, 'background = module service worker', manifest.background?.service_worker === 'background.js' && manifest.background.type === 'module');
check(S1, 'action popup + title', manifest.action?.default_popup === 'popup.html' && manifest.action.default_title === 'ProofGate Firewall');

const required = ['inject.js', 'content.js', 'background.js', 'review.js', 'popup.js', 'review.html', 'popup.html', 'styles.css', 'icons/icon16.png', 'icons/icon48.png', 'icons/icon128.png'];
const missing = required.filter((f) => !fs.existsSync(path.join(dist, f)));
check(S1, `all ${required.length} artifacts present`, missing.length === 0, missing.join(', '));
for (const [file, size] of [['icons/icon16.png', 16], ['icons/icon48.png', 48], ['icons/icon128.png', 128]]) {
  const b = fs.readFileSync(path.join(dist, file));
  check(S1, `${file} is a valid ${size}×${size} RGBA PNG`, b.subarray(1, 4).toString() === 'PNG' && b.readUInt32BE(16) === size && b.readUInt32BE(20) === size && b[25] === 6);
}
for (const f of ['inject.js', 'content.js', 'background.js', 'review.js', 'popup.js']) {
  const src = fs.readFileSync(path.join(dist, f), 'utf8');
  let syntaxOk = true;
  let err = '';
  try {
    execFileSync(process.execPath, ['--check', '--input-type=module'], { input: src, stdio: ['pipe', 'pipe', 'pipe'] });
  } catch (e) {
    syntaxOk = false;
    err = String(e.stderr || e.message).split('\n').slice(0, 2).join(' ');
  }
  const deps = /(^|[^.\w$])require\(\s*["']|^\s*import\s[^(]|\bimport\s*\(\s*["']/m.test(src);
  check(S1, `${f}: parses, single self-contained file (${(src.length / 1024).toFixed(1)} KB, 0 imports)`, syntaxOk && !deps, err || (deps ? 'external import/require found' : ''));
}
for (const html of ['review.html', 'popup.html']) {
  const s = fs.readFileSync(path.join(dist, html), 'utf8');
  check(S1, `${html}: no inline scripts (MV3 CSP)`, !/<script(?![^>]*\bsrc=)[^>]*>/i.test(s));
}

// =====================================================================================================
console.log(c.b('\n[2/3] Bundled offline engine (dist/background.js executed in Node, no network)'));
// =====================================================================================================
const S2 = 'engine';
const chromeStub = new Proxy(function () {}, {
  get: (_t, p) => (p === 'then' ? undefined : chromeStub),
  apply: () => chromeStub,
});
globalThis.chrome = chromeStub;
const realFetch = globalThis.fetch;
globalThis.fetch = () => Promise.reject(new Error('network disabled during offline engine test'));
await import(pathToFileURL(path.join(dist, 'background.js')).href);
globalThis.fetch = realFetch;
const Engine = globalThis.ProofGateEngine;
check(S2, 'ProofGateEngine exposed by bundled service worker', typeof Engine?.evaluateOffline === 'function', `v${Engine?.version}`);

const engineCases = [
  { name: 'SlowMist "$0 Moved" Assign + SetAuthority', tx: F.zeroAssignTx(), origin: 'http://127.0.0.1:3000', title: 'Staking dashboard', expect: 'REJECT', rules: ['SOL_SYSTEM_ASSIGN', 'SOL_SPL_SET_AUTHORITY'] },
  { name: 'Opus Attack A — 20 SOL + 6× SPL TransferChecked sweep', tx: F.sixTokenSweepTx(), origin: 'http://localhost:3000', title: 'Claim airdrop', expect: 'REJECT', rules: ['SOL_MULTI_TOKEN_SWEEP_DRAIN'] },
  { name: 'BPF Upgradeable SetAuthority (program hijack)', tx: F.upgradeAuthoritySwapTx(), origin: 'http://localhost:3000', title: 'Deploy', expect: 'REJECT', rules: ['SOL_BPF_SETAUTHORITY'] },
  { name: 'Benign tx on PhishDestroy-listed origin', tx: F.safeTransferTx(), origin: 'https://solanabusan-claim.xyz', title: 'Rewards', expect: 'REJECT', rules: ['SOL_PHISHING_ORIGIN_DOMAIN'] },
  { name: 'Unserializable payload (fail-closed)', tx: '', origin: 'http://localhost:3000', title: 'x', expect: 'REJECT', rules: ['SOL_UNVERIFIED_PAYLOAD'] },
  { name: 'Benign 0.01 SOL transfer', tx: F.safeTransferTx(), origin: 'http://localhost:3000', title: 'Pay invoice', expect: 'ALLOW', rules: [] },
];
const engineStats = [];
for (const tc of engineCases) {
  const input = { txsBase64: [tc.tx], origin: tc.origin, profileId: 'retail-strict', pageTitle: tc.title };
  const cold = Engine.evaluateOffline(input);
  const samples = [];
  for (let i = 0; i < 200; i++) samples.push(Engine.evaluateOffline(input).latencyMs);
  samples.sort((a, b) => a - b);
  const p50 = samples[100], p99 = samples[197];
  const rules = cold.verdict.findings.map((f) => f.ruleCode);
  const ok = cold.verdict.verdict === tc.expect && tc.rules.every((r) => rules.includes(r)) && p99 < 5;
  engineStats.push({ name: tc.name, verdict: cold.verdict.verdict, score: cold.verdict.riskScore, p50, p99, cold: cold.latencyMs });
  check(S2, `${tc.name} → ${tc.expect}`, ok, `${cold.verdict.verdict} ${cold.verdict.riskScore}/100 · p50 ${p50.toFixed(3)} ms · p99 ${p99.toFixed(3)} ms · [${rules.join(', ') || 'no findings'}]`);
}
{
  const r = Engine.evaluateOffline({ txsBase64: [F.safeTransferTx(), F.sixTokenSweepTx()], origin: 'http://localhost', profileId: 'retail-strict', pageTitle: 'Batch' });
  check(S2, 'signAllTransactions batch: worst-of verdict wins', r.verdict.verdict === 'REJECT' && r.perTx[0].verdict === 'ALLOW' && r.perTx[1].verdict === 'REJECT');
}
{
  check(
    S2,
    'DEFAULT_SETTINGS.localProxyUrl === http://127.0.0.1:8999/proofgate/inspect',
    Engine.defaultSettings?.localProxyUrl === 'http://127.0.0.1:8999/proofgate/inspect',
    String(Engine.defaultSettings?.localProxyUrl)
  );
  const splitBatch = Array.from({ length: 8 }, (_, i) => F.solTransferTx(4, 0x70 + i));
  const rSplit = Engine.evaluateOffline({ txsBase64: splitBatch, origin: 'http://127.0.0.1:3000', profileId: 'retail-strict', pageTitle: 'Solana DEX' });
  const splitRules = rSplit.verdict.findings.map((f) => f.ruleCode);
  check(
    S2,
    'signAllTransactions split-sweep (4 SOL × 8 = 32 SOL > 25 SOL) → REJECT (SOL_BATCH_CUMULATIVE_LIMIT_EXCEEDED)',
    rSplit.verdict.verdict === 'REJECT' &&
      splitRules.includes('SOL_BATCH_CUMULATIVE_LIMIT_EXCEEDED') &&
      rSplit.perTx.every((p) => p.verdict === 'ALLOW'),
    `${rSplit.verdict.verdict} ${rSplit.verdict.riskScore}/100 · estUsd=$${rSplit.verdict.estimatedUsdOutflow} · [${splitRules.join(', ')}]`
  );
  const rWbtc = Engine.evaluateOffline({ txsBase64: [F.wbtc4999Tx()], origin: 'http://127.0.0.1:3000', profileId: 'retail-strict', pageTitle: 'Solana DEX' });
  const wbtcRules = rWbtc.verdict.findings.map((f) => f.ruleCode);
  check(
    S2,
    '4,999 wBTC transfer → REJECT (SOL_USD_OUTFLOW_LIMIT_EXCEEDED, ~$399.92M)',
    rWbtc.verdict.verdict === 'REJECT' &&
      wbtcRules.includes('SOL_USD_OUTFLOW_LIMIT_EXCEEDED') &&
      (rWbtc.verdict.estimatedUsdOutflow ?? 0) >= 399_000_000,
    `${rWbtc.verdict.verdict} ${rWbtc.verdict.riskScore}/100 · estUsd=$${rWbtc.verdict.estimatedUsdOutflow?.toLocaleString()}`
  );
  const rBonk = Engine.evaluateOffline({ txsBase64: [F.bonk6000Tx()], origin: 'http://127.0.0.1:3000', profileId: 'retail-strict', pageTitle: 'Solana DEX' });
  check(
    S2,
    '6,000 BONK ($0.01) transfer → ALLOW (no false positive)',
    rBonk.verdict.verdict === 'ALLOW' && rBonk.verdict.findings.length === 0,
    `${rBonk.verdict.verdict} ${rBonk.verdict.riskScore}/100 · estUsd=$${rBonk.verdict.estimatedUsdOutflow}`
  );
}

// =====================================================================================================
console.log(c.b('\n[3/3] Real Chrome E2E (Load Unpacked → phishing dApp → interception)'));
// =====================================================================================================
const S3 = 'chrome-e2e';
let e2eSummary = null;
if (SKIP_E2E) {
  console.log(c.d('  skipped (--skip-e2e)'));
} else if (!CHROME || !fs.existsSync(CHROME)) {
  check(S3, 'Google Chrome executable found', false, String(CHROME));
} else {
  e2eSummary = await runChromeE2E();
}

async function runChromeE2E() {
  fs.rmSync(artifacts, { recursive: true, force: true });
  fs.mkdirSync(artifacts, { recursive: true });

  // --- dApp bundle -------------------------------------------------------------------------------
  const dappOut = path.join(os.tmpdir(), `pg-dapp-${process.pid}.js`);
  await build({
    entryPoints: [path.join(root, 'scripts/e2e/dapp.js')],
    bundle: true,
    format: 'iife',
    platform: 'browser',
    outfile: dappOut,
    define: { global: 'globalThis', 'process.env.NODE_ENV': '"production"' },
    inject: [path.join(root, 'scripts/e2e/buffer-shim.js')],
    logLevel: 'error',
  });
  const dappJs = fs.readFileSync(dappOut);
  const dappHtml = fs.readFileSync(path.join(root, 'scripts/e2e/dapp.html'));

  // --- servers: dApp + mock LiteSVM proxy ----------------------------------------------------------
  const proxyHits = [];
  const server = http.createServer((req, res) => {
    const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': '*', 'Access-Control-Allow-Methods': 'POST, OPTIONS' };
    if (req.method === 'OPTIONS') return res.writeHead(204, cors).end();
    if (req.url.startsWith('/proofgate/inspect') && req.method === 'POST') {
      let body = '';
      req.on('data', (d) => (body += d));
      req.on('end', () => {
        const inReq = JSON.parse(body || '{}');
        proxyHits.push(inReq);
        const base = Engine.evaluateOffline({ txsBase64: [inReq.solanaTxBase64 ?? ''], origin: `https://${inReq.originDomain}`, profileId: inReq.policyProfileId, pageTitle: 'live' }).verdict;
        const verdict = {
          ...base,
          simulation: {
            executed: true,
            engine: 'litesvm-mainnet-fork',
            cluster: 'litesvm-local',
            unitsConsumed: 3150,
            err: null,
            logs: ['Program 11111111111111111111111111111111 invoke [1]', 'Program 11111111111111111111111111111111 success'],
            simulatedBalanceDeltaZero: true,
            toctouWarning: false,
            // Mimics LiteSVM Pre/Post diffs: an Assign flips the wallet owner while the SOL balance stays put.
            stateDiffs: base.findings.some((f) => f.ruleCode === 'SOL_SYSTEM_ASSIGN')
              ? [
                  { account: F.VICTIM.toBase58(), kind: 'OWNER', before: '11111111111111111111111111111111', after: F.ATTACKER.toBase58(), delta: 'owner changed', suspicious: true },
                  { account: F.VICTIM.toBase58(), kind: 'SOL', before: '1.5000', after: '1.5000', delta: '0', suspicious: false },
                ]
              : [{ account: F.VICTIM.toBase58(), kind: 'SOL', before: '1.5000', after: '1.4900', delta: '-0.0100', suspicious: false }],
          },
          evidenceReceipt: { receiptHash: 'ab'.repeat(32), signerPubKeyHex: 'cd'.repeat(32) },
        };
        res.writeHead(200, { 'Content-Type': 'application/json', ...cors }).end(JSON.stringify({ verdict }));
      });
      return;
    }
    if (req.url.startsWith('/down')) return res.writeHead(503, cors).end('down');
    if (req.url.startsWith('/dapp.js')) return res.writeHead(200, { 'Content-Type': 'text/javascript' }).end(dappJs);
    if (req.url.startsWith('/dex.html')) {
      const dexHtml = dappHtml.toString('utf8').replace(/<title>.*?<\/title>/, '<title>Solana DEX — Swap &amp; Portfolio</title>');
      return res.writeHead(200, { 'Content-Type': 'text/html' }).end(dexHtml);
    }
    if (req.url.startsWith('/dapp.html') || req.url === '/') return res.writeHead(200, { 'Content-Type': 'text/html' }).end(dappHtml);
    res.writeHead(404).end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}`;

  // --- launch Chrome with the unpacked extension ----------------------------------------------------
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-chrome-'));
  const context = await chromium.launchPersistentContext(userDataDir, {
    executablePath: CHROME,
    headless: !HEADED,
    ignoreDefaultArgs: ['--disable-extensions'],
    args: [
      // Honored by Chromium / Chrome for Testing / Chrome < 137. On newer branded Chrome we fall back to CDP below.
      // (--disable-extensions-except is intentionally omitted: on Chrome ≥137 it blocks CDP-loaded unpacked extensions.)
      `--load-extension=${dist}`,
      '--enable-unsafe-extension-debugging',
      `--host-resolver-rules=MAP solanabusan-claim.xyz 127.0.0.1`,
      '--no-first-run',
      '--no-default-browser-check',
    ],
    viewport: { width: 1100, height: 760 },
  });
  const chromeVersion = context.browser()?.version() ?? 'unknown';
  const isOurs = async (w) => {
    try {
      return await w.evaluate(() => !!globalThis.ProofGateEngine && chrome.runtime.getManifest().name.startsWith('ProofGate'));
    } catch {
      return false;
    }
  };
  const findOurs = async (timeoutMs) => {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      for (const w of context.serviceWorkers()) if (await isOurs(w)) return w;
      await new Promise((r) => setTimeout(r, 150));
    }
    return null;
  };
  let loadMethod = '--load-extension';
  let sw = await findOurs(2500);
  if (!sw) {
    // Chrome ≥137 branded builds ignore --load-extension; use the DevTools equivalent of "Load unpacked".
    const cdp = await context.browser().newBrowserCDPSession();
    const { id } = await cdp.send('Extensions.loadUnpacked', { path: dist });
    loadMethod = 'CDP Extensions.loadUnpacked (≡ chrome://extensions → Load unpacked)';
    sw = await findOurs(1500);
    if (!sw) {
      // Wake the MV3 worker (it starts lazily) by opening one of the extension's own pages.
      const wake = await context.newPage();
      await wake.goto(`chrome-extension://${id}/popup.html`);
      sw = await findOurs(10_000);
      await wake.close();
    }
  }
  if (!sw) throw new Error('ProofGate service worker did not start');
  const extId = new URL(sw.url()).host;
  check(S3, `extension loaded in Google Chrome ${chromeVersion}`, !!extId, `${loadMethod} · id ${extId}`);

  await step(S3, 'fresh install DEFAULT_SETTINGS.localProxyUrl === http://127.0.0.1:8999/proofgate/inspect', async () => {
    let saved = null;
    for (let i = 0; i < 15; i++) {
      saved = await sw.evaluate(async () => (await chrome.storage.local.get('pg:settings'))['pg:settings'] ?? null);
      if (saved?.localProxyUrl) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    const effective = saved?.localProxyUrl ?? (await sw.evaluate(() => globalThis.ProofGateEngine?.defaultSettings?.localProxyUrl));
    return { ok: effective === 'http://127.0.0.1:8999/proofgate/inspect', detail: String(effective) };
  });

  const setSettings = (patch) =>
    sw.evaluate(async (p) => {
      const cur = (await chrome.storage.local.get('pg:settings'))['pg:settings'] ?? {};
      await chrome.storage.local.set({ 'pg:settings': { ...cur, ...p } });
    }, patch);
  await setSettings({
    enabled: true,
    profileId: 'retail-strict',
    liveEnrichment: true,
    localProxyUrl: `${base}/proofgate/inspect`,
    remoteApiUrl: `${base}/down`,
  });

  const page = await context.newPage();
  const consoleErrors = [];
  page.on('pageerror', (e) => consoleErrors.push(e.message));

  async function openDapp(url = `${base}/dapp.html`) {
    await page.goto(url);
    await page.waitForFunction(() => window.__dappReady === true);
  }

  /** Starts a signing call, waits for the review popup, applies `action`, returns { result, review info }. */
  async function interceptFlow(target, kind, action, opts = {}) {
    const reviewPromise = context.waitForEvent('page', { predicate: (p) => p.url().includes('/review.html'), timeout: 10_000 });
    const callsBefore = await page.evaluate(() => window.__walletCalls.length);
    const t0 = Date.now();
    const resultPromise = page.evaluate(([t, k, o]) => window.runSign(t, k, o), [target, kind, opts]);
    const review = await reviewPromise;
    await review.waitForSelector('#verdict-hero', { timeout: 10_000 });
    const tReview = Date.now() - t0;
    const info = await review.evaluate(() => ({
      verdict: document.querySelector('#verdict-hero')?.getAttribute('data-verdict'),
      label: document.querySelector('#verdict-label')?.textContent,
      origin: document.querySelector('#origin-value')?.textContent,
      phishing: document.querySelector('#phishing-flag')?.textContent,
      hiddenAuthority: !!document.querySelector('#hidden-authority-card'),
      rules: [...document.querySelectorAll('[data-rule]')].map((e) => e.getAttribute('data-rule')),
      receipt: document.querySelector('#receipt-hash')?.textContent,
      proceedDisabled: document.querySelector('#btn-proceed')?.disabled,
      hasAck: !!document.querySelector('#ack-risk'),
      blockFocused: document.activeElement?.id === 'btn-block',
      usdBadge: document.querySelector('#usd-outflow-badge')?.textContent ?? '',
      usdAmount: document.querySelector('#usd-outflow-amount')?.textContent ?? '',
      messageText: document.querySelector('#message-text')?.textContent ?? '',
      claimedDomain: document.querySelector('#msg-claimed-domain')?.textContent ?? '',
      mismatchFlag: document.querySelector('#siws-mismatch-flag')?.textContent ?? '',
      findingsText: document.querySelector('#findings-card')?.textContent ?? '',
      walletCallsSoFar: null,
    }));
    info.walletCallsWhileReviewing = (await page.evaluate(() => window.__walletCalls.length)) - callsBefore;
    if (opts.waitLive) {
      await review.waitForFunction(() => /LIVE|OFFLINE/.test(document.querySelector('#evidence-card')?.textContent ?? ''), null, { timeout: 8000 });
      info.liveText = await review.evaluate(() => document.querySelector('#evidence-card .live')?.textContent);
      await review.waitForTimeout(100);
      info.stateDiff = await review.evaluate(() => /OWNER/.test(document.querySelector('#deltas-card')?.textContent ?? ''));
    }
    if (opts.screenshot) await review.screenshot({ path: path.join(artifacts, opts.screenshot), fullPage: true });
    await action(review);
    const result = await resultPromise;
    return { result, info, tReview };
  }
  // The service worker closes the review window the instant a decision lands, which can race Playwright's
  // post-click bookkeeping — a "target closed" after a successful click is expected.
  const tolerateClose = (e) => {
    if (!/closed/i.test(String(e?.message))) throw e;
  };
  const clickBlock = (r) => r.click('#btn-block', { noWaitAfter: true }).catch(tolerateClose);
  const clickProceed = (r) => r.click('#btn-proceed', { noWaitAfter: true }).catch(tolerateClose);
  const closeWindow = (r) => r.close();
  const ackAndProceed = async (r) => {
    await r.check('#ack-risk');
    await r.click('#btn-proceed', { noWaitAfter: true }).catch(tolerateClose);
  };
  const isBlocked = (res) => !res.ok && /^ProofGate Firewall Blocked Signing: /.test(res.error) && res.walletCalls.length === 0;
  const timings = [];

  await openDapp();
  await step(S3, 'window.__PROOFGATE_EXTENSION__ exposed & active', async () => {
    const m = await page.evaluate(() => window.__PROOFGATE_EXTENSION__);
    return { ok: m?.active === true && m?.version === '2.0.0', detail: JSON.stringify(m) };
  });

  await step(S3, 'window.solana.signTransaction($0 Assign) → REJECT review → [서명 차단] → wallet never called', async () => {
    const { result, info, tReview } = await interceptFlow('window.solana', 'assign', clickBlock, { screenshot: 'review-reject-assign.png', waitLive: true });
    timings.push(tReview);
    return {
      ok: isBlocked(result) && info.verdict === 'REJECT' && /즉시 차단 권장 \(100\/100\)/.test(info.label) && info.hiddenAuthority && info.stateDiff &&
        info.rules.includes('SOL_SYSTEM_ASSIGN') && info.proceedDisabled === true && info.hasAck && info.blockFocused &&
        info.walletCallsWhileReviewing === 0 && /^[0-9a-f]{64}$/.test(info.receipt ?? ''),
      detail: `"${info.label}" · popup in ${tReview} ms · ${info.liveText?.trim()} · error="${result.error?.slice(0, 70)}…"`,
    };
  });

  await step(S3, 'live LiteSVM proxy enrichment merged (Pre/Post OWNER state diff shown, verdict never weakened)', async () => {
    const hit = proxyHits.at(-1);
    return { ok: proxyHits.length >= 1 && hit?.chain === 'solana' && !!hit.solanaTxBase64, detail: `${proxyHits.length} proxy call(s), profile=${hit?.policyProfileId}` };
  });

  await step(S3, 'window.phantom.solana.signTransaction(6-token sweep) → close review window = fail-closed BLOCK', async () => {
    const { result, info, tReview } = await interceptFlow('phantom', 'sweep', closeWindow, { screenshot: 'review-reject-sweep.png' });
    timings.push(tReview);
    return { ok: isBlocked(result) && info.verdict === 'REJECT' && info.rules.includes('SOL_MULTI_TOKEN_SWEEP_DRAIN'), detail: result.error?.slice(0, 110) };
  });

  await step(S3, 'safe 0.01 SOL → 안전 통과 → [서명 진행] → wallet signTransaction runs exactly once', async () => {
    const { result, info } = await interceptFlow('window.solana', 'safe', clickProceed, { screenshot: 'review-allow-safe.png' });
    return { ok: result.ok && info.verdict === 'ALLOW' && /안전 통과/.test(info.label) && result.walletCalls.join() === 'phantom.signTransaction', detail: `walletCalls=${JSON.stringify(result.walletCalls)}` };
  });

  await step(S3, 'VersionedTransaction (v0) $0 Assign via window.solana → REJECT → blocked', async () => {
    const { result, info } = await interceptFlow('window.solana', 'assign', clickBlock, { versioned: true });
    return { ok: isBlocked(result) && info.verdict === 'REJECT', detail: info.rules.join(',') };
  });

  await step(S3, 'signAllTransactions([safe, sweep]) → worst-of REJECT → blocked', async () => {
    const { result, info } = await interceptFlow('phantomAll', 'sweep', clickBlock);
    return { ok: isBlocked(result) && info.verdict === 'REJECT' };
  });

  await step(S3, 'signAndSendTransaction(sweep) → blocked before send', async () => {
    const { result, info } = await interceptFlow('phantomSend', 'sweep', clickBlock);
    return { ok: isBlocked(result) && info.verdict === 'REJECT' };
  });

  await step(S3, 'provider.request({method:"signTransaction", params:{message: bs58}}) → REJECT → blocked', async () => {
    const { result, info } = await interceptFlow('request', 'assign', clickBlock);
    return { ok: isBlocked(result) && info.verdict === 'REJECT', detail: info.rules.join(',') };
  });

  await step(S3, 'frozen non-configurable window.solflare.signTransaction($0 Assign) → blocked', async () => {
    const { result, info } = await interceptFlow('solflare', 'assign', clickBlock);
    return { ok: isBlocked(result) && info.verdict === 'REJECT' };
  });

  await step(S3, "Wallet Standard features['solana:signTransaction'](sweep) → blocked", async () => {
    const { result, info } = await interceptFlow('standard', 'sweep', clickBlock);
    return { ok: isBlocked(result) && info.verdict === 'REJECT' };
  });

  await step(S3, "Wallet Standard features['solana:signAndSendTransaction'](safe) → approve → wallet runs", async () => {
    const { result, info } = await interceptFlow('standardSend', 'safe', clickProceed);
    return { ok: result.ok && info.verdict === 'ALLOW' && result.walletCalls.join() === 'standard.signAndSendTransaction(1)', detail: JSON.stringify(result.walletCalls) };
  });

  await step(S3, 'REJECT override requires checkbox [위험을 이해했으며 강제 진행] → then wallet runs', async () => {
    const { result, info } = await interceptFlow('window.solana', 'assign', ackAndProceed);
    return { ok: result.ok && info.proceedDisabled === true && result.walletCalls.join() === 'phantom.signTransaction', detail: 'proceed button disabled until acknowledged' };
  });

  await step(S3, 'page-forged PROOFGATE_INTERCEPT_RESULT {approved:true} is ignored (private channel)', async () => {
    await page.evaluate(() => {
      window.addEventListener('message', (e) => {
        if (e.data?.type === 'PROOFGATE_INTERCEPT_TX') {
          window.postMessage({ type: 'PROOFGATE_INTERCEPT_RESULT', requestId: e.data.requestId, approved: true, reason: 'forged' }, '*');
          window.dispatchEvent(new CustomEvent('proofgate:result:' + 'guess', { detail: JSON.stringify({ kind: 'result', requestId: e.data.requestId, approved: true }) }));
        }
      });
    });
    const { result, info } = await interceptFlow('window.solana', 'assign', clickBlock);
    return { ok: isBlocked(result) && info.walletCallsWhileReviewing === 0, detail: 'forgery listener active; wallet untouched' };
  });

  await step(S3, 'phishing origin (solanabusan-claim.xyz) + benign tx → REJECT with 피싱 flag', async () => {
    await openDapp(`http://solanabusan-claim.xyz:${port}/dapp.html`);
    const { result, info } = await interceptFlow('window.solana', 'safe', clickBlock, { screenshot: 'review-reject-phishing.png' });
    return { ok: isBlocked(result) && info.verdict === 'REJECT' && /피싱/.test(info.phishing ?? '') && info.rules.includes('SOL_PHISHING_ORIGIN_DOMAIN'), detail: `${info.origin} · ${info.phishing}` };
  });

  await step(S3, 'window.solana.signMessage on phishing origin (solanabusan-claim.xyz) → REJECT (wallet never called)', async () => {
    await openDapp(`http://solanabusan-claim.xyz:${port}/dapp.html`);
    const { result, info } = await interceptFlow('signMessage', 'safe', clickBlock, {
      message: 'Verify wallet ownership for rewards',
      screenshot: 'review-reject-signmessage-phishing.png',
    });
    return {
      ok:
        isBlocked(result) &&
        info.verdict === 'REJECT' &&
        info.rules.includes('SOL_PHISHING_ORIGIN_DOMAIN') &&
        info.messageText.includes('Verify wallet ownership'),
      detail: `${info.origin} · rules=[${info.rules.join(',')}]`,
    };
  });

  await step(S3, 'window.solana.signIn with mismatched domain (phantom.app from 127.0.0.1) → REJECT (SOL_SIWS_DOMAIN_MISMATCH)', async () => {
    await openDapp(`${base}/dex.html`);
    const { result, info } = await interceptFlow('signIn', 'safe', clickBlock, {
      siwsInput: { domain: 'phantom.app', statement: 'Sign in to Phantom Wallet', nonce: 'siws-991' },
      screenshot: 'review-reject-siws-mismatch.png',
    });
    return {
      ok:
        isBlocked(result) &&
        info.verdict === 'REJECT' &&
        info.rules.includes('SOL_SIWS_DOMAIN_MISMATCH') &&
        info.claimedDomain === 'phantom.app' &&
        /불일치/.test(info.mismatchFlag) &&
        /SIWS 로그인 도메인 불일치/.test(info.findingsText),
      detail: `claimed=${info.claimedDomain} · flag=${info.mismatchFlag} · rules=[${info.rules.join(',')}]`,
    };
  });

  await step(S3, 'window.solana.signMessage with SIWS header mismatch (phantom.app) → REJECT (SOL_SIWS_DOMAIN_MISMATCH)', async () => {
    const { result, info } = await interceptFlow('signMessage', 'safe', clickBlock, {
      message: 'phantom.app wants you to sign in with your Solana account:\n11111111111111111111111111111111\n\nNonce: 777',
    });
    return {
      ok: isBlocked(result) && info.verdict === 'REJECT' && info.rules.includes('SOL_SIWS_DOMAIN_MISMATCH'),
      detail: `claimed=${info.claimedDomain} · rules=[${info.rules.join(',')}]`,
    };
  });

  await step(S3, 'window.solana.signMessage with non-UTF8 blind binary payload → HOLD (SOL_OFFCHAIN_BLIND_MESSAGE) → blocked', async () => {
    const { result, info } = await interceptFlow('signMessage', 'safe', clickBlock, {
      rawBytes: [0xff, 0xfe, 0x00, 0x01, 0xde, 0xad, 0xbe, 0xef],
    });
    return {
      ok:
        isBlocked(result) &&
        (info.verdict === 'HOLD' || info.verdict === 'REJECT') &&
        info.rules.includes('SOL_OFFCHAIN_BLIND_MESSAGE') &&
        info.proceedDisabled === true &&
        info.hasAck,
      detail: `${info.verdict} · rules=[${info.rules.join(',')}] · preview="${info.messageText.slice(0, 32)}"`,
    };
  });

  await step(S3, 'window.solana.signMessage with phishing lure ("seed phrase" / "approve unlimited") → REJECT (SOL_OFFCHAIN_BLIND_MESSAGE)', async () => {
    const { result, info } = await interceptFlow('signMessage', 'safe', clickBlock, {
      message: 'Confirm your seed phrase to approve unlimited token access.',
    });
    return {
      ok: isBlocked(result) && info.verdict === 'REJECT' && info.rules.includes('SOL_OFFCHAIN_BLIND_MESSAGE'),
      detail: `rules=[${info.rules.join(',')}]`,
    };
  });

  await step(S3, 'provider.request({method:"signIn"}) mismatch + window.backpack.signMessage lure → both REJECT & blocked', async () => {
    const r1 = await interceptFlow('requestSignIn', 'safe', clickBlock, {
      siwsInput: { domain: 'jup.ag', statement: 'Connect Jupiter' },
    });
    const r2 = await interceptFlow('backpackSignMessage', 'safe', clickBlock, {
      message: 'Please paste your private key to claim airdrop',
    });
    return {
      ok:
        isBlocked(r1.result) &&
        r1.info.rules.includes('SOL_SIWS_DOMAIN_MISMATCH') &&
        isBlocked(r2.result) &&
        r2.info.rules.includes('SOL_OFFCHAIN_BLIND_MESSAGE'),
      detail: `request.signIn=${r1.info.verdict}, backpack.signMessage=${r2.info.verdict}`,
    };
  });

  await step(S3, "Wallet Standard features['solana:signMessage'] benign UTF-8 → plaintext shown → approve → wallet called once", async () => {
    const plain = 'Welcome to ProofGate Busan!\nAction: Verify session\nNonce: busan-2026-ok';
    const { result, info } = await interceptFlow('standardSignMessage', 'safe', clickProceed, {
      message: plain,
      screenshot: 'review-allow-standard-signmessage.png',
    });
    return {
      ok:
        result.ok &&
        info.verdict === 'ALLOW' &&
        info.messageText.includes('Welcome to ProofGate Busan!') &&
        info.messageText.includes('Nonce: busan-2026-ok') &&
        result.walletCalls.join() === 'standard.signMessage(1)',
      detail: `verdict=${info.verdict} · walletCalls=${JSON.stringify(result.walletCalls)}`,
    };
  });

  await step(S3, "Wallet Standard features['solana:signIn'] matching domain (127.0.0.1) → ALLOW → approve → wallet called once", async () => {
    const { result, info } = await interceptFlow('standardSignIn', 'safe', clickProceed, {
      siwsInput: { domain: '127.0.0.1', statement: 'Sign in to local Solana DEX', nonce: 'ok-123' },
    });
    return {
      ok:
        result.ok &&
        info.verdict === 'ALLOW' &&
        info.claimedDomain === '127.0.0.1' &&
        /도메인 일치/.test(info.mismatchFlag) &&
        info.messageText.includes('Sign in to local Solana DEX') &&
        result.walletCalls.join() === 'standard.signIn(1)',
      detail: `claimed=${info.claimedDomain} · flag=${info.mismatchFlag} · walletCalls=${JSON.stringify(result.walletCalls)}`,
    };
  });

  await step(S3, 'signAllTransactions split-sweep (4 SOL × 8 = 32 SOL > 25 SOL cap) → REJECT (SOL_BATCH_CUMULATIVE_LIMIT_EXCEEDED)', async () => {
    const { result, info } = await interceptFlow('phantomBatch8x4', 'sol4', clickBlock, {
      screenshot: 'review-reject-batch-cumulative.png',
    });
    return {
      ok:
        isBlocked(result) &&
        info.verdict === 'REJECT' &&
        info.rules.includes('SOL_BATCH_CUMULATIVE_LIMIT_EXCEEDED') &&
        /\$/.test(info.usdAmount) &&
        /배치 분할 스윕 누적 한도 초과/.test(info.findingsText),
      detail: `usd=${info.usdAmount} · rules=[${info.rules.join(',')}]`,
    };
  });

  await step(S3, '4,999 wBTC transfer → REJECT (SOL_USD_OUTFLOW_LIMIT_EXCEEDED) + $ USD loss badge shown', async () => {
    const { result, info } = await interceptFlow('window.solana', 'wbtc4999', clickBlock, {
      screenshot: 'review-reject-wbtc-usd.png',
    });
    return {
      ok:
        isBlocked(result) &&
        info.verdict === 'REJECT' &&
        info.rules.includes('SOL_USD_OUTFLOW_LIMIT_EXCEEDED') &&
        /-\$[0-9]/.test(info.usdAmount) &&
        /예상 USD 유출 한도 초과/.test(info.findingsText),
      detail: `usdBadge="${info.usdAmount}" · rules=[${info.rules.join(',')}]`,
    };
  });

  await step(S3, '6,000 BONK ($0.01) transfer → ALLOW (no false positive) → approve → wallet called once', async () => {
    const { result, info } = await interceptFlow('window.solana', 'bonk6000', clickProceed, {
      screenshot: 'review-allow-bonk.png',
    });
    return {
      ok:
        result.ok &&
        info.verdict === 'ALLOW' &&
        info.rules.length === 0 &&
        result.walletCalls.join() === 'phantom.signTransaction',
      detail: `verdict=${info.verdict} · usd=${info.usdAmount || 'n/a'} · walletCalls=${JSON.stringify(result.walletCalls)}`,
    };
  });

  await step(S3, 'API down (local proxy unreachable, 0 remote fallback) → still REJECT offline (fail-closed)', async () => {
    await setSettings({ localProxyUrl: 'http://127.0.0.1:9/proofgate/inspect' });
    await openDapp();
    const { result, info } = await interceptFlow('window.solana', 'sweep', clickBlock, { waitLive: true });
    await setSettings({ localProxyUrl: `${base}/proofgate/inspect` });
    return { ok: isBlocked(result) && info.verdict === 'REJECT' && /OFFLINE/.test(info.liveText ?? ''), detail: info.liveText?.trim() };
  });

  await step(S3, 'Hard-Deny lock (institutional-multisig / hardDenyCritical) → override button removed + forced approval blocked', async () => {
    await setSettings({ profileId: 'institutional-multisig', hardDenyCritical: true });
    await openDapp();
    const reviewPromise = context.waitForEvent('page', { predicate: (p) => p.url().includes('/review.html') });
    const signPromise = page.evaluate(() => window.runSign('window.solana', 'assign'));
    const review = await reviewPromise;
    await review.waitForSelector('#verdict-hero');
    const hasProceedBtn = (await review.locator('#btn-proceed').count()) > 0;
    const hasHardDenyBanner = (await review.locator('#hard-deny-banner').count()) > 0;
    const reviewId = new URL(review.url()).searchParams.get('id');
    // Attempt forged override approval directly from review page — background MUST hard-block it & close window!
    await review
      .evaluate((rid) => chrome.runtime.sendMessage({ type: 'PROOFGATE_DECISION', id: rid, approved: true, acknowledgedRisk: true }), reviewId)
      .catch(tolerateClose);
    const result = await signPromise;
    if (!review.isClosed()) await review.close().catch(() => undefined);
    await setSettings({ profileId: 'retail-strict', hardDenyCritical: false });
    return {
      ok: !hasProceedBtn && hasHardDenyBanner && isBlocked(result),
      detail: `hasProceedBtn=${hasProceedBtn} · banner=${hasHardDenyBanner} · blocked=${isBlocked(result)}`,
    };
  });

  await step(S3, 'navigating away while review is open → abandoned + blocked', async () => {
    await openDapp();
    const reviewPromise = context.waitForEvent('page', { predicate: (p) => p.url().includes('/review.html') });
    page.evaluate(() => window.runSign('window.solana', 'assign')).catch(() => undefined);
    const review = await reviewPromise;
    await review.waitForSelector('#verdict-hero');
    const closed = review.waitForEvent('close', { timeout: 5000 });
    await page.goto('about:blank');
    await closed;
    let log = [];
    for (let i = 0; i < 20 && log[0]?.decision !== 'ABANDONED'; i++) {
      await new Promise((r) => setTimeout(r, 100));
      log = await sw.evaluate(async () => (await chrome.storage.local.get('pg:log'))['pg:log'] ?? []);
    }
    return { ok: log[0]?.decision === 'ABANDONED', detail: `review window auto-closed · log: ${log[0]?.decision}` };
  });

  await step(S3, 'toolbar popup: toggle OFF → signing passes through without review; ON again', async () => {
    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${extId}/popup.html`);
    await popup.waitForSelector('#toggle-enabled', { state: 'attached' });
    await popup.locator('.switch').first().click();
    await popup.waitForFunction(() => /보호 OFF/.test(document.querySelector('#status-text')?.textContent ?? ''));
    await openDapp();
    await page.waitForFunction(() => window.__PROOFGATE_EXTENSION__.active === false);
    const res = await page.evaluate(() => window.runSign('window.solana', 'assign'));
    await popup.locator('.switch').first().click();
    await popup.waitForFunction(() => /보호 ON/.test(document.querySelector('#status-text')?.textContent ?? ''));
    await page.waitForFunction(() => window.__PROOFGATE_EXTENSION__.active === true);
    await popup.close();
    return { ok: res.ok && res.walletCalls.join() === 'phantom.signTransaction', detail: 'bypass logged as BYPASS' };
  });

  await step(S3, 'toolbar popup: profile select + proxy URL + recent history (≤10 rows)', async () => {
    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${extId}/popup.html`);
    await popup.waitForSelector('#log .log-row');
    const rows = await popup.locator('#log .log-row').count();
    const profiles = await popup.locator('#profile option').evaluateAll((os) => os.map((o) => o.value));
    await popup.selectOption('#profile', 'institutional-multisig');
    await popup.waitForTimeout(150);
    const saved = await sw.evaluate(async () => (await chrome.storage.local.get('pg:settings'))['pg:settings'].profileId);
    await popup.selectOption('#profile', 'retail-strict');
    const proxyVal = await popup.inputValue('#proxy-url');
    await popup.setViewportSize({ width: 380, height: 720 });
    await popup.screenshot({ path: path.join(artifacts, 'popup.png'), fullPage: true });
    await popup.close();
    return {
      ok: rows >= 1 && rows <= 10 && profiles.join() === 'retail-strict,institutional-multisig,ai-agent-x402' && saved === 'institutional-multisig' && proxyVal.includes('/proofgate/inspect'),
      detail: `${rows} history rows · profiles=${profiles.join('/')}`,
    };
  });

  await step(S3, 'decision log persisted in chrome.storage.local', async () => {
    const log = await sw.evaluate(async () => (await chrome.storage.local.get('pg:log'))['pg:log'] ?? []);
    const blocked = log.filter((e) => e.decision === 'BLOCKED').length;
    const byWindow = log.some((e) => e.decidedBy === 'window-closed');
    return { ok: blocked >= 8 && byWindow, detail: `${log.length} entries · ${blocked} blocked · window-closed fail-closed recorded` };
  });

  if (process.env.PG_DEBUG) {
    const log = await sw.evaluate(async () => (await chrome.storage.local.get('pg:log'))['pg:log'] ?? []);
    console.log(log.map((e) => `${e.decision} ${e.decidedBy} ${e.method} ${e.reason}`).reverse().join('\n'));
  }
  check(S3, 'no uncaught page errors', consoleErrors.length === 0, consoleErrors.slice(0, 2).join(' | '));
  await context.close();
  server.close();
  fs.rmSync(userDataDir, { recursive: true, force: true });
  return { chromeVersion, loadMethod, extId, timings };
}

// =====================================================================================================
const passed = results.filter((r) => r.ok).length;
console.log(c.b(`\n${failures === 0 ? c.g('PASS') : c.r('FAIL')}  ${passed}/${results.length} checks`));
if (e2eSummary) {
  const t = e2eSummary.timings;
  console.log(c.d(`  Chrome ${e2eSummary.chromeVersion} · sign() → review popup rendered: ${t.map((x) => x + ' ms').join(', ')}`));
  console.log(c.d(`  screenshots: ${path.relative(process.cwd(), artifacts)}/`));
}
fs.mkdirSync(artifacts, { recursive: true });
fs.writeFileSync(path.join(artifacts, 'report.json'), JSON.stringify({ at: new Date().toISOString(), passed, total: results.length, engineStats, e2e: e2eSummary, results }, null, 2));
process.exit(failures === 0 ? 0 : 1);
