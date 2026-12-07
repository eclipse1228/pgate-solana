# ProofGate — Multi-Chain Pre-Sign Control & Zero-Trust Evidence Gate

> **Busan Blockchain Hackathon 2026 — Track 03: Secure the Chain**  
> **Live Demo Console:** https://proofgate-busan.vercel.app  
> **Non-custodial, offline-deterministic, fail-closed pre-sign security gate + Ed25519 hash-chained Evidence Pack verifier for Solana, Token-2022, EVM, Sui/Move, and AI Agents.**

---

## 1. The $1.8B+ Blind Spot: "$0 Moved" Silent Control Transfers

The most devastating Web3 exploits of 2025–2026 did **not** rely on classic smart-contract overflow bugs. They exploited the gap between **what the wallet/UI displayed (`$0 balance delta` or all-green badges)** and **what the chain actually executed**:

| Incident | Chain | Loss | Mechanism Caught by ProofGate |
| --- | --- | --- | --- |
| **Bybit / Safe{Wallet}** (Feb 2025) | EVM | **$1.46B** | Compromised Safe UI showed routine transfer while hashed payload ran `Safe::execTransaction(operation=1 DELEGATECALL)` proxy swap |
| **Drift Protocol** (Apr 2026) | Solana | **$285M** | Pre-signed **Durable Nonce** transactions bypassed ~150-slot expiry and transferred protocol admin authority days later |
| **Cetus Protocol** (May 2025) | Sui / Move | **$223M** | Oversized mask in `checked_shlw` bypassed Move arithmetic overflow checks via silent left bit-shift truncation |
| **SwissBorg via Kiln** (Sep 2025) | Solana | **$41.5M** | Compromised API injected hidden `Stake::Authorize(Withdrawer)` alongside routine `DeactivateStake` |
| **EIP-7702 & Permit2 Phishing** (2025–2026) | EVM | **$83.8M+** | Type-4 authorization (`chainId=0` replayable) & Permit2 signatures show `$0` initial move while delegating full EOA control |
| **SlowMist `Assign` Phishing** (Dec 2025) | Solana | **$3M+** | `SystemProgram::Assign` & `SPL::SetAuthority` show `$0` balance change while irreversibly transferring account ownership |
| **Token-2022 "Renouncement Theatre"** (2026) | Solana | **RWA Vault Drain** | Mint & Freeze revoked (all green in legacy checkers) while `PermanentDelegate`, upgradeable `TransferHook`, or mutable `TransferFee` remain active |
| **OpenClaw / `gadgethumans-mcp`** (2026) | AI Agent | **Key Boundary** | Malicious `SKILL.md` / MCP servers read `~/.config/solana/id.json` or leak raw private keys into outbound HTTP headers |

---

## 2. Formal 4-Line Threat Model

1. **Protected Asset:** Busan RWA/STO issuance & vault authorities (Solana Token-2022), institutional multisig treasuries (Squads v4 / Safe), and AI Agent x402 payment budgets — strictly **non-custodial** (ProofGate never holds private keys).
2. **Attacker Capabilities:** Compromises frontend UIs or staking APIs (Bybit/Kiln), injects hidden authority transfers (`Assign`, `SetAuthority`, `Stake::Authorize*`, `Safe::DELEGATECALL`, `Safe::multiSend`, `EIP-7702`), ships Renouncement-Theatre Token-2022 mints, wraps attacks in v0 ALTs or CPIs, or compromises the operator's server DB post-incident to delete/alter rejection logs.
3. **Attacker Non-Capabilities:** Cannot forge the gate's out-of-band pinned HSM/KMS Ed25519 signing key, cannot break SHA-256 preimage resistance, and cannot bypass hardware/MPC signers when ProofGate enforces pre-sign gating.
4. **Failure Condition & Validation Method:** Failure occurs if any unauthorized control transfer is marked `ALLOW`, or if an operator deletes/modifies any `REJECT` record undetected. Validated via **offline deterministic unit/adversarial holdout benchmarks (0 LLM calls)**, **real in-process Solana VM (`LiteSVM v1.6.3`) exploit & defense proofs**, **live Solana Mainnet-Beta Token-2022 RPC inspection**, and a **7-attack pinned-key tamper detection suite**.

---

## 3. Reproducible Offline Benchmark Results (Air-Gapped · 0 LLM Calls)

Run offline with `pnpm benchmark` (full JSON output in [docs/benchmark-report.json](file:///Users/qts/solana-busna/docs/benchmark-report.json)):

| Suite | Vectors | TPR | FPR | p50 Latency | p95 Latency | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| **Historical Incident Replay** | 9 (8 mal / 1 benign) | **100%** | **0%** | **0.444 ms** | 2.488 ms | Busan STO, Drift, Kiln, SlowMist, Bybit, EIP-7702, Cetus, Agent/MCP, Clean Control |
| **Independent Adversarial Holdout** | **53** (41 mal / 12 benign) | **100%** | **0%** | **< 0.2 ms** | **< 0.5 ms** | **Zero overlap with demo presets.** Includes v0 ALT, Safe CALL→enableModule, MultiSend packed DELEGATECALL, EIP-712 SafeTx, ERC2612 permit, Stake disc=11 & Withdraw, Token-2022 0bps mutable fee / dormant hook / opcodes 26 & 36, Move underscore-mask evasion, x402 wire-vs-JSON mismatch & smuggled Assign, `ATokenGPv` benign control |
| **Pinned-Key Evidence Tamper Suite** | **7 attacks** | **100%** (7/7) | — | — | — | `delete-rejection`, `flip-verdict`, `modify-reason`, `truncate-tail`, `rogue-key-rewrite`, `spoof-counts`, `rollback-timestamp` |

---

## 4. Real In-Process Solana VM (`LiteSVM`) & Live Mainnet Proofs

### A. Real `LiteSVM v1.6.3` Exploit & Defense Replay
```bash
pnpm litesvm
```
1. **SlowMist `SystemProgram::Assign` Proof:** Executes real `Assign` on LiteSVM → victim balance stays `9.999995 SOL` (`0 SOL` transferred), then victim tries to transfer `1 SOL` → **`PERMANENTLY LOCKED OUT = true`**. ProofGate rejects the exact same wire bytes pre-sign in **~1ms**.
2. **Busan STO Token-2022 "Renouncement Theatre" Proof:** Creates a real Token-2022 mint with `PermanentDelegate`, mints `1,000,000 STO` to a vault, **revokes BOTH MintAuthority & FreezeAuthority**, then proves `PermanentDelegate` burns `1,000,000 STO → 0 STO` **without the vault owner ever signing**. ProofGate rejects onboarding pre-sign in **<1ms** (`renouncementTheatreDetected: true`).

### B. Live Solana Mainnet-Beta Token-2022 Inspection (PYUSD)
```bash
pnpm cli inspect-mint 2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo --rpc https://api.mainnet-beta.solana.com
```
Decodes real on-chain PYUSD TLV extensions (`PermanentDelegate TLV #12` + `MintCloseAuthority TLV #3`) live in **<1ms** parsing time.

---

## 5. Honest Out-of-Scope Boundary

ProofGate explicitly does **NOT** claim to stop:
- **Stolen endpoint private keys** bypassing the pre-sign gate entirely (e.g., Step Finance ~$40M, Phemex ~$69M, Upbit hot wallet ~$30M) — requires HSM/MPC key custody.
- **Off-chain cross-chain bridge 1-of-1 DVN RPC poisoning** (e.g., Kelp rsETH / LayerZero ~$292M) — outside user signing surface.
- **Live mainnet offensive probing** — ProofGate strictly uses offline deterministic analysis, Devnet, or local LiteSVM/Surfpool forks.

---

## 6. Quickstart (Works 100% Offline for Core & CLI)

```bash
# Install dependencies (Node 22+, pnpm 10+)
pnpm install

# Build all workspace packages
pnpm build

# Run hardened Vitest suite (0 network / 0 LLM calls)
pnpm test

# Run separated Incident Replay + 53-vector Independent Holdout + 7-attack Tamper Benchmark
pnpm benchmark

# Run real in-process LiteSVM exploit & pre-sign defense proofs
pnpm litesvm

# Start interactive Web Security Console locally
pnpm dev
```

---

## 7. Open-Source License Audit (100% Permissive)

ProofGate contains **zero AGPL, GPL, LGPL, or unlicensed source code**:
- `@solana/web3.js` (MIT), `@solana/spl-token` (Apache-2.0), `litesvm` (MIT), `surfpool` CLI (Apache-2.0)
- `viem` (MIT), `@noble/curves` (MIT), `@noble/hashes` (MIT), `bs58` (MIT)
- `next` / `react` / `tailwindcss` (MIT), `lucide-react` (ISC)
- Phishing heuristics informed by `phishdestroy/destroylist` (MIT / CC0); Squads v4 read-only detection implemented natively without importing AGPL `@sqds/multisig`.

---

## 8. AI Tool & Red-Team Verification Disclosure

Per hackathon transparency best practices:
- **Runtime Verdict Path:** **0% AI / 0 LLM calls.** Every `ALLOW` / `HOLD` / `REJECT` decision and every Ed25519 Evidence Pack verification is 100% deterministic, offline TypeScript code.
- **Development Workflow:** AI coding & research agents (Antigravity + Grok Build `grok-4.7`) were used for multi-chain threat research, scaffolding, UI generation, and adversarial red-team code audits (which uncovered and helped patch 17 concrete P0/P1 Solana/EVM/Move/Evidence bypasses before release).
