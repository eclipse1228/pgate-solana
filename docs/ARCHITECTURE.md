# ProofGate Architecture & Security Invariants

## 1. Unified Multi-Chain Normalization Pipeline

Every chain adapter (`solana`, `evm`, `sui`, `agent`) emits the exact same `NormalizedVerdict` schema:

```text
Raw Unsigned Input (Solana v0/Legacy Tx | Token-2022 Mint | EVM Safe/7702/Calldata | Sui PTB/Move | Agent SKILL/x402)
   │
   ▼
[Stage 1: Deterministic Offline Wire & AST Decode] (0 LLM, <1ms p50)
   ├── Solana: SystemProgram(0,1,2,3,4,5,6,7,10,11) · SPL/T22(3,4,6[0..16],7,8,9,10,12,13,14,15,25,26,28,32,33,35,36,38,43,44)
   │           Stake(1,4,5,6,8,10,11,12,17) · BPFLoader v3/v4 · Squads v4 read-only · Lighthouse(2..17) · v0 ALT fail-closed
   ├── Token-2022: TLV Allowlist (PermanentDelegate, TransferHook + 2nd-hop BPF ProgramData, Mutable Fee incl. 0bps, CloseAuth, Frozen, Pausable)
   ├── EVM: Recursive walk(depth<=4) for Safe::execTransaction(CALL & DELEGATECALL), Safe::multiSend packed sub-txs,
   │        EIP-712 SafeTx/Permit/Permit2/Seaport, EIP-7702 Type-4 (chainId=0), Proxy upgrades, URL-normalized PhishDestroy host check
   ├── Sui/Move: Comment/underscore-normalized Cetus left-shift mask check + PTB UpgradeCap/TreasuryCap/public_transfer/untyped fail-closed
   └── AI Agent / x402: Key-boundary static rules + x402 wire-tx cross-verification against JSON summary + Lighthouse guard enforcement
   │
   ▼
[Stage 2: Optional Live Simulation Enrichment (Solana Devnet / Surfpool Mainnet Fork)]
   ├── Resolves v0 ALTs via RPC getAddressLookupTable
   ├── Captures pre/post account snapshots (up to 100 accounts): AccountInfo.owner + SPL layout bytes (32..64, 72..108) + Stake bytes (44..76)
   ├── Decodes EVERY CPI innerInstruction (bs58) through the EXACT SAME Stage 1 instruction classifier!
   └── MONOTONIC FAIL-CLOSED INVARIANT: Simulation can escalate ALLOW → HOLD/REJECT, NEVER downgrade static REJECT.
   │
   ▼
[Stage 3: Zero-Trust Cryptographic Evidence Pack]
   ├── Canonical JSON payloadHash (binding wire bytes + displayedIntent + expectedActions + originDomain)
   ├── Deterministic verdictDigest = sha256(canonicalJson(verdict without latencyMs))
   ├── Monotonic seq + prevHash SHA-256 chain + monotonic timestampIso + pinned signerPubKeyHex in ReceiptBody
   └── Domain-separated Ed25519 signature over "proofgate-evidence-v1:" + receiptHash
```

## 2. Independent Zero-Trust Verification Model

A third party (auditor, regulator, DB증권 compliance officer, or US custody risk team) verifies an exported `EvidencePack` **completely offline without trusting the operator's server or database**:

1. **Out-of-Band Key Pinning:** Verifier checks `pack.signerPubKeyHex === expectedSignerPubKeyHex` and `receipt.signerPubKeyHex === expectedSignerPubKeyHex` on every receipt — defeating rogue-key chain rewrites.
2. **Completeness & Omission Detection:** Verifier asserts `seq === i`, `receipt.prevHash === prev.receiptHash`, `pack.totalCount === receipts.length`, `receipts.length === expectedAnchorCount`, and `chainHeadHash === expectedAnchorHash` — defeating silent deletion of `REJECT` records or tail truncation.
3. **Header & Temporal Integrity:** Recomputes `rejectedCount`, `heldCount`, `allowedCount` from receipts and enforces monotonic timestamps (`ts[i] >= ts[i-1]`) — defeating summary dashboard spoofing and backdating.
4. **Deterministic Replay Binding:** Because `verdictDigest` hashes the full deterministic verdict inside each signed receipt, anyone holding the original payload can re-run `proofgate inspect-tx` offline and prove the gate applied the exact committed policy (`policyHash`).

## 3. Busan Blockchain Hub & Global Deployment Roadmap

- **Phase 1 (Immediate — BIFC 시험검증실 / TTA):** Deploy ProofGate as an on-prem pre-sign verification gateway in front of Busan RWA/STO Token-2022 issuance & maritime carbon MRV settlement vaults (DB증권 / 마리나체인 workflow fit).
- **Phase 2 (Q1–Q2 2027 — Global Custody & Agent Platforms):** HSM/KMS Ed25519 key integration + periodic Solana Memo/checkpoint root anchoring + wallet-standard / Squads / Safe browser & API plugins targeting US qualified custodians and x402 AI agent platforms (Draper X Ventures buyer profile).
