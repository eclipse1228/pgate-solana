# ProofGate (`pgate-solana`) — Verifiable Solana Pre-Execution Policy Firewall & RFC 9162 Flight Recorder

> **Busan Blockchain Hackathon 2026 — Track 03: Secure the Chain**
> Non-Custodial · Deterministic (`0 LLM` in verdict path) · Fail-Closed · `100% MIT / Apache-2.0 / ISC` (Zero AGPL/GPL)
>
> **Core Thesis:** Existing 2026 Solana security tools (`Blowfish/Phantom`, `SignLens`, `Squads multisig-verifier`, `Sudont`, `x402-spendguard`) warn, decode, or block — then vanish into an unverifiable local process or vendor database. **ProofGate (`pgate-solana`)** combines a **non-custodial `Fordefi / Fireblocks`-style pre-execution policy firewall** (rolling-window velocity budgets, automatic circuit breakers, `LiteSVM v1.6.3` fork diffs, declarative Policy-as-Code) with a **Linux Foundation `Sigstore / C2SP`-grade tamper-evident Flight Recorder** (dual-key `Policy Admin` + `Gate Signer`, RFC 9162 $O(\log N)$ Merkle Consistency Proofs, C2SP `tlog-checkpoint` Signed Notes, VisualSign-style verifiable WYSIWYS hashes, and Solana Devnet SPL Memo anchoring) — so any third party can prove offline *which signed policy blocked what and why* without trusting the operator's server.

- **Public Repository:** https://github.com/eclipse1228/pgate-solana
- **Live Web Portal (KO / EN · Arkham Intel Design System):** https://proofgate-busan.vercel.app (Design Master: [`DESIGN.md`](./DESIGN.md))
- **Interactive Chrome Extension Phishing Sandbox:** https://proofgate-busan.vercel.app/phishing-demo
- **Live Mainnet `$285M` Drift Squads v4 PDA (MIT Pure Borsh):** [`2QmMUBZYv2Ssm6ED73Gapt8cgn9u1HQbPaJtfYdDDAwc`](https://solscan.io/account/2QmMUBZYv2Ssm6ED73Gapt8cgn9u1HQbPaJtfYdDDAwc)
- **Live Devnet Token-2022 Renouncement-Theatre Mint:** [`8V5XsgrAJQpQbeMc36DPtEYwvXZVWZYrYRNkcMVjNuiJ`](https://solscan.io/token/8V5XsgrAJQpQbeMc36DPtEYwvXZVWZYrYRNkcMVjNuiJ?cluster=devnet) (`MintAuth=null ✓`, `FreezeAuth=null ✓`, `PermanentDelegate=ACTIVE → DO_NOT_LIST`)
- **Live Devnet RFC 6962 SPL Memo Anchor (Slot `530,472,976`, Compile-Time Pinned Key `7f69799a3486efa2`):** [`61LEbQMEAdw4RaoJdvsLUchQtt6kkgzAf7DZ5KTHV346yWUViUs7P43J8VnCqpDKAsEfQyHdk4FgLEmweo467LdU`](https://solscan.io/tx/61LEbQMEAdw4RaoJdvsLUchQtt6kkgzAf7DZ5KTHV346yWUViUs7P43J8VnCqpDKAsEfQyHdk4FgLEmweo467LdU?cluster=devnet)
- **Judge-Simulation Full-Stack E2E Log (`35 / 35 PASSED`):** [`docs/JUDGE_E2E_VERIFICATION_LOG.md`](./docs/JUDGE_E2E_VERIFICATION_LOG.md)
- **Korean Pitch Deck PDF & Interactive Swiss Deck (IKB, 12 Slides · Presenter Mode):** [`docs/ProofGate_Busan_2026_Pitch_Deck.pdf`](./docs/ProofGate_Busan_2026_Pitch_Deck.pdf) · [`docs/pitch-deck.html`](./docs/pitch-deck.html)
- **3-Min Live Demo Video (YouTube):** https://youtu.be/hdlWqPD2Mr8
- **3-Min Pitch Deck Video (YouTube):** https://youtu.be/A4E8G2cjn7I

---

## Honest 2026 Ecosystem Positioning (Where ProofGate Fits)

We credit live 2025–2026 Solana security projects openly rather than claiming "first":

| Existing 2025–2026 Tool | Strength | Gap Filled by `pgate-solana` |
|---|---|---|
| **Phantom (Blowfish) · Solflare · Lighthouse** | Retail balance preview, phishing warnings, on-chain assertions | `$0`-delta admin takeovers (`Drift::update_admin`), no hard-deny lock for institutional signing rooms, closed server logs |
| **SignLens** (`signlens.dev`) | Open-source Chrome pre-sign warnings | Depends on `api.signlens.dev`; does not persist or prove rejection logs |
| **Squads `multisig-verifier` / `cli` / `monitor`** | Zero-backend Borsh decode for System/SPL/T22/ATA + Helius alerts | Custom protocol calls (`Drift::update_admin`) render as raw hex; no posture-vs-payload separation or signed compliance proof |
| **Sudont** (`sudont.xyz`) · **x402-spendguard** | Local `LiteSVM` AI agent RPC firewall & x402 per-tx caps | No rolling-window velocity guard, automatic circuit breaker (`-32003`), dual-key Policy Admin binding, or RFC 9162 Flight Recorder |
| **Fordefi · Fireblocks TAP · Hypernative** | Enterprise policy engines, velocity caps, circuit breakers | Closed commercial SaaS; MPC custody lock-in or vendor-trusted audit DBs |
| **Anchorage VisualSign · Sigstore / Rekor v2** | Clear-signing specs (`SignablePayload`) & RFC 6962/C2SP transparency logs | Separate domains; not unified into a Solana pre-execution blocking firewall + verifiable WYSIWYS rejection black box |

---

## Architecture — One Deterministic Core (`@proofgate/core`), Four Surfaces

1. **Verifiable Cryptographic Flight Recorder (`packages/core/src/evidence.ts` + `c2sp.ts`):**
   - **Dual-Key Separation:** Compile-time pinned Gate Ed25519 key (`7f69799a3486efa2…`) + separate Policy Admin Ed25519 key so operators cannot quietly loosen policy limits or rewrite receipts.
   - **Real RFC 6962/9162 $O(\log N)$ Merkle Consistency Proofs (`SUBPROOF`):** Verified across all 136 `(m, n)` pairs (`1 ≤ m ≤ n ≤ 16`). Catches **8/8 operator DB attacks**, including **Split-View Equivocation** where a dishonest operator uses the real signing key to forge a valid forked branch.
   - **Standard C2SP `tlog-checkpoint` Signed Note & `vkey`:** Interoperable with Go `sumdb/note` & Sigstore Rekor v2 conventions.
   - **Self-Contained Single-Receipt Bundle (`.proofgate.bundle.json`, `application/vnd.proofgate.bundle.v1+json`):** Offline `cosign verify`-style CLI verification (`npx proofgate verify-evidence <bundle|pack> --vkey ... --policy-admin ... --prev-checkpoint ...`).
   - **Verifiable WYSIWYS & Blockaid 3-Axis Exposure (`clear-sign.ts` + `policy.ts`):** Every verdict emits a deterministic VisualSign-style `ClearSignManifest` (`Condensed / Expanded`, mandatory `fallbackText`) whose SHA-256 `manifestHash` is cryptographically bound into the Ed25519 receipt, plus orthogonal `balanceChanges / authorityMutations / approvalExposures` with `zeroDeltaAuthorityTrap`.
2. **In-Process `LiteSVM v1.6.3` Mainnet-Fork RPC Firewall (`packages/cli` — `proofgate rpc-guard`):**
   - Zero-SDK-change integration (`SOLANA_RPC_URL=http://127.0.0.1:8999`).
   - **Rolling-Window Velocity Budget** (`TIMEFRAME` USD/SOL/TX caps with dry-run non-consumption on `simulateTransaction` and `--state-file` restart persistence) stops salami-slicing drains (`$180 × 6` under `$250`/tx cap → `-32002`).
   - **Automatic Circuit Breaker** trips to `OPEN` on 3 consecutive `REJECT`s, blocking all outbound `sendTransaction` calls pre-simulation with JSON-RPC **`-32003`** and sealing `SOL_CIRCUIT_BREAKER_TRIPPED` in the Merkle ledger.
   - **Declarative Policy-as-Code (`--policy custom.json` & `proofgate policy-diff`):** Strict fail-closed validation, `allowedPrograms` / `deniedPrograms` enforcement, `TIGHTENED`/`RELAXED` governance diffs, and **SIEM NDJSON** (`GET /evidence?format=ndjson`).
3. **Chrome Extension (MV3) Local Hard-Deny Pre-Sign Blocker (`packages/extension`):**
   - Intercepts `window.solana` (Phantom/Solflare/Backpack) + **Wallet Standard** (`signTransaction`, `signAllTransactions`, `signAndSendTransaction`, `signMessage`, `signIn` SIWS) BEFORE wallet popups open — **100% local zero-server-trust** (optional local `127.0.0.1:8999` LiteSVM only; zero remote fallback).
   - **`hardDenyCritical` Lock:** Mandatory ON for `institutional-multisig` & `ai-agent-x402` (toggleable for `retail-strict`) — removes the override button on `CRITICAL REJECT` and hard-blocks forged approval messages in the service worker (`65/65 PASS` in real Google Chrome 158).
4. **Squads v4 Watchdog, Wallet Delegate Revoke & Token-2022 Checklist (`packages/web` + `packages/cli`):**
   - Clean-room MIT Squads v4 Borsh decoder separating **Governance Posture** (`time_lock=0s`) from **Payload Attacks** (`Drift::update_admin`), with webhook testing, Vercel Private Blob snapshot subscriptions, and ~1s WebSocket CLI daemon (`npx proofgate watch-squads`).
   - Full SPL + Token-2022 Wallet Delegate Inventory with live USD exposure + non-custodial one-click `opcode 5` Revoke TX builder (fail-closed `SOL_WALLET_SCAN_RPC_INCOMPLETE` on RPC failure).
   - Token-2022 Permission & Extension Checklist distinguishing regulated issuers (Mainnet Paxos `PYUSD` → `HOLD`) from Renouncement-Theatre traps (Devnet `8V5X…NuiJ` → `DO_NOT_LIST`) + 9-rule Anchor IDL auditor.

---

## Quick Start & Reproducible Verification

```bash
pnpm install
pnpm -r typecheck
pnpm --filter @proofgate/core build && pnpm --filter @proofgate/core test   # 20 / 20 PASS
pnpm --filter @proofgate/cli build

# 1. Decode LIVE Mainnet $285M Drift Squads v4 PDA (MIT-clean Borsh, ZERO AGPL @sqds/multisig)
pnpm --filter @proofgate/cli start -- inspect-squads 2QmMUBZYv2Ssm6ED73Gapt8cgn9u1HQbPaJtfYdDDAwc --cluster mainnet

# 2. Live Squads v4 Watchdog (one-shot or ~1s WebSocket CLI daemon)
pnpm --filter @proofgate/cli start -- watch-squads 2QmMUBZYv2Ssm6ED73Gapt8cgn9u1HQbPaJtfYdDDAwc --once

# 3. Audit LIVE Devnet Renouncement-Theatre Mint vs Mainnet Paxos PYUSD
pnpm --filter @proofgate/cli start -- inspect-mint 8V5XsgrAJQpQbeMc36DPtEYwvXZVWZYrYRNkcMVjNuiJ --cluster devnet
pnpm --filter @proofgate/cli start -- inspect-mint 2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo --cluster mainnet

# 4. Drop-In LiteSVM v1.6.3 Local RPC Firewall (with Velocity, Circuit Breaker, Policy-as-Code & SIEM NDJSON)
pnpm --filter @proofgate/cli start -- rpc-guard --port 8999 --profile ai-agent-x402 --state-file ./velocity.jsonl
# SOLANA_RPC_URL=http://127.0.0.1:8999 <your-solana-agent-or-cli>

# 5. Offline cosign-style Evidence / Single-Receipt Bundle Verification & 8-Mode Tamper Demo
pnpm --filter @proofgate/cli start -- verify-evidence proofgate-receipt-0.proofgate.bundle.json --vkey "<C2SP_VKEY>" --policy-admin "<ADMIN_PUBKEY>"
pnpm --filter @proofgate/cli start -- tamper-demo

# 6. Full Verification Suites
pnpm benchmark                                # 53 / 53 Adversarial Holdout (100% TPR, 0% FPR, 0 LLM)
npx tsx scripts/test-litesvm-guard.ts         # 53 / 53 LiteSVM + Velocity + Circuit Breaker + Bundle + Policy
pnpm --filter @proofgate/extension verify     # 65 / 65 Real Google Chrome 158 MV3 + Hard-Deny E2E
npx tsx scripts/judge-e2e-verification.ts     # 35 / 35 Live Production Full-Stack E2E
```

---

## Verified Metrics & Honest Scope Boundary

| Suite | Verified Result | Command |
|---|---|---|
| Full-Stack Live Production E2E (`proofgate-busan.vercel.app`) | **35 / 35 PASSED (100%)** | `npx tsx scripts/judge-e2e-verification.ts` |
| Real Google Chrome 158 MV3 Extension + Hard-Deny E2E | **65 / 65 PASSED (100%)** | `pnpm --filter @proofgate/extension verify` |
| LiteSVM v1.6.3 Fork + Velocity + Circuit Breaker + Policy E2E | **53 / 53 PASSED (100%)** | `npx tsx scripts/test-litesvm-guard.ts` |
| `@proofgate/core` Unit & Cryptographic Suite (incl. 136 RFC 9162 pairs) | **20 / 20 PASSED (100%)** | `pnpm --filter @proofgate/core test` |
| Author Adversarial Holdout (Zero Demo Preset Overlap) | **53 / 53 (100% TPR · 0% FPR · 0 LLM)** | `pnpm benchmark` |
| Operator DB & Split-View Tamper Suite | **8 / 8 Detected Offline (100%)** | `pnpm --filter @proofgate/cli start -- tamper-demo` |
| Production Client JS Bundle Secret Scan | **0 Private Keys / Seeds Exposed** | `P4-C` in `judge-e2e-verification.ts` |
| License Purity | **100% MIT / Apache-2.0 / ISC** | Zero AGPL/GPL (`@sqds/multisig`, `elkjs` excluded) |

### What ProofGate Explicitly Cannot Stop (Honest Disclosure)
1. **Compromised Endpoints / Colluding Signers:** ProofGate is 100% non-custodial and operates at the pre-execution boundary. It cannot replace HSM/MPC key custody if a signer's machine or private key is stolen, nor stop colluding multisig signers from approving a transaction directly outside ProofGate.
2. **Non-Revocable Mint Extensions:** Token-2022 `PermanentDelegate` is a mint-level issuer privilege that holders cannot revoke via `opcode 5` (ProofGate flags it for avoidance/exit; account-level SPL/Token-2022 `Delegate` approvals are revocable in one click).
3. **Static vs VM Depth & Watchdog Cadence:** Legacy SPL `Transfer (opcode 3)` omits mint/decimals on the wire and fails closed to `HOLD` statically; full USD valuation on opaque CPIs requires `rpc-guard --vm litesvm`. Hosted Vercel Cron provides daily snapshots + on-demand webhook tests; ~1s real-time Squads monitoring runs via the open-source CLI WebSocket daemon (`watch-squads`).
4. **Statutory Electronic Securities Ledger Boundary:** Public Solana is **not** a statutory electronic securities registry ledger under Korea's Electronic Securities Act (Act No. 21318, effective Feb 2027). ProofGate's Token-2022 module is strictly a **permission/extension security checklist and tamper-evident off-chain audit reference**.
5. **Hosted Demo Sandbox vs Production Enforcement:** The public web demo's `/api/rpc-guard` isolates Velocity & Circuit Breaker state per `X-ProofGate-Session` (with interactive Reset/Pause buttons) so concurrent reviewers never lock each other out. Production AI agents enforce a single-process local `npx proofgate rpc-guard --state-file` firewall bound to localhost (`127.0.0.1:8999`). Similarly, the Chrome Extension defaults to `retail-strict` (`hardDenyCritical` toggleable) while `institutional-multisig` and `ai-agent-x402` enforce non-overridable Hard-Deny on `CRITICAL REJECT`. Note that the `53/53` holdout suite is an author-authored adversarial corpus (zero overlap with the 9 UI presets).
