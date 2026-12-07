# @proofgate/extension — ProofGate Solana Pre-Sign Firewall (Chrome MV3)

Intercepts Solana signing requests **before the wallet popup opens**, judges them with the bundled
deterministic `@proofgate/core` engine (offline, sub-millisecond, fail-closed), shows a pre-sign review
window, and only forwards the call to the wallet if the user approves.

```
page (MAIN)  inject.js  ── private CustomEvent channel ──▶ content.js (ISOLATED)
                                                              │ chrome.runtime Port
                                                              ▼
                                   background.js (service worker): offline verdict → Ed25519/RFC 6962 receipt
                                                              │ chrome.windows.create
                                                              ▼
                                   review.html  [서명 차단하기 (권장)] / [위험 감수하고 서명 진행]
```

## Install (Load unpacked)

```bash
pnpm --filter @proofgate/extension build     # → packages/extension/dist
```
`chrome://extensions` → Developer mode → **Load unpacked** → select `packages/extension/dist`.
Then open `/phishing-demo` on the web console and press a sign button.

## What gets intercepted
- Legacy providers: `window.solana`, `window.phantom.solana`, `window.solflare`, `window.backpack`
  — `signTransaction`, `signAllTransactions`, `signAndSendTransaction`, `signAndSendAllTransactions`,
  `request({ method: 'sign…', params: { message } })`. Works for frozen / non-configurable providers too.
- Wallet Standard: `wallet-standard:register-wallet` / `app-ready` events and the legacy `navigator.wallets`
  queue — `features['solana:signTransaction' | 'solana:signAndSendTransaction' | …]`.
- `window.__PROOFGATE_EXTENSION__ = { version: '2.0.0', active }` lets dApps detect the extension.

## Fail-closed rules
Blocked when: the user clicks block, presses Esc, or closes the review window; the dApp tab navigates away;
the transaction can't be serialized; the bridge/worker doesn't respond; the review window can't be opened.
A `REJECT` verdict can only be signed after ticking **위험을 이해했으며 강제 진행**. Live enrichment
(local LiteSVM proxy, 1.5 s timeout → hosted ProofGate API) can only make a verdict stricter, never looser.
Page scripts can't fake an approval: the MAIN⇄ISOLATED channel uses a per-document secret, and the public
`PROOFGATE_INTERCEPT_*` `postMessage`s are only notifications that nothing trusts.

## Verify
```bash
pnpm --filter @proofgate/extension verify            # build + bundle checks + offline engine + real Chrome E2E
pnpm --filter @proofgate/extension verify:headed     # same, visible browser
node scripts/verify-extension.mjs --skip-e2e         # no browser
```
The E2E launches the system Google Chrome. Chrome ≥ 137 ignores `--load-extension`, so the script falls back to
the DevTools `Extensions.loadUnpacked` command (same as the *Load unpacked* button). Screenshots and
`report.json` go to `.e2e-artifacts/`.
