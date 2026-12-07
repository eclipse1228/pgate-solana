/**
 * ProofGate Track A E2E — real `rpc-guard` HTTP server + real in-process LiteSVM v1.6.3 VM.
 *
 * Every case below is sent as a genuine Solana JSON-RPC `sendTransaction` (base58 wire tx, exactly what
 * a wallet / @solana/web3.js agent emits) to a live `rpc-guard` listening on an ephemeral port.
 * The guard runs the deterministic static engine, then EXECUTES the tx inside LiteSVM against
 * pinned account state (SOL balances, real SPL Token mint + token-account layouts), diffs pre/post state
 * and either forwards to the upstream RPC or blocks with JSON-RPC -32002.
 *
 * The "upstream" is a local recorder JSON-RPC server, so we can prove blocked txs NEVER reach it.
 *
 * Run: pnpm --filter @proofgate/cli build && npx tsx scripts/test-litesvm-guard.ts
 */
import { mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import bs58 from 'bs58';
import {
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
} from '@solana/web3.js';
import {
  parseAndValidatePolicy,
  verifyProofGateBundle,
  type ProofGateBundleV1,
} from '@proofgate/core';
import { startRpcGuardServer } from '../packages/cli/dist/rpc-guard.js';
import type { PreloadedAccount } from '../packages/cli/dist/litesvm-sim.js';

const SYSTEM = '11111111111111111111111111111111';
const SPL_TOKEN = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
const USDC_MINT = new PublicKey('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v');
const TOKEN_ACCOUNT_RENT = 2_039_280n;
const MINT_RENT = 1_461_600n;

// ---------------------------------------------------------------- SPL layouts (byte-exact)
function encodeMint(decimals: number, supply: bigint, mintAuthority: PublicKey): Uint8Array {
  const b = Buffer.alloc(82);
  b.writeUInt32LE(1, 0); // COption::Some
  mintAuthority.toBuffer().copy(b, 4);
  b.writeBigUInt64LE(supply, 36);
  b[44] = decimals;
  b[45] = 1; // is_initialized
  b.writeUInt32LE(0, 46); // freeze authority None
  return new Uint8Array(b);
}
function encodeTokenAccount(mint: PublicKey, owner: PublicKey, amount: bigint): Uint8Array {
  const b = Buffer.alloc(165);
  mint.toBuffer().copy(b, 0);
  owner.toBuffer().copy(b, 32);
  b.writeBigUInt64LE(amount, 64);
  b.writeUInt32LE(0, 72); // delegate None
  b[108] = 1; // AccountState::Initialized
  b.writeUInt32LE(0, 109); // is_native None
  b.writeBigUInt64LE(0n, 121); // delegated_amount
  b.writeUInt32LE(0, 129); // close_authority None
  return new Uint8Array(b);
}
const sol = (addr: PublicKey, lamports: bigint): PreloadedAccount => ({
  address: addr.toBase58(),
  lamports,
  owner: SYSTEM,
  data: new Uint8Array(),
});
const mintAcct = (mint: PublicKey, decimals: number, supply: bigint, auth: PublicKey): PreloadedAccount => ({
  address: mint.toBase58(),
  lamports: MINT_RENT,
  owner: SPL_TOKEN.toBase58(),
  data: encodeMint(decimals, supply, auth),
});
const tokenAcct = (addr: PublicKey, mint: PublicKey, owner: PublicKey, amount: bigint): PreloadedAccount => ({
  address: addr.toBase58(),
  lamports: TOKEN_ACCOUNT_RENT,
  owner: SPL_TOKEN.toBase58(),
  data: encodeTokenAccount(mint, owner, amount),
});
function transferChecked(src: PublicKey, mint: PublicKey, dst: PublicKey, owner: PublicKey, amount: bigint, decimals: number) {
  const data = Buffer.alloc(10);
  data[0] = 12; // TokenInstruction::TransferChecked
  data.writeBigUInt64LE(amount, 1);
  data[9] = decimals;
  return new TransactionInstruction({
    programId: SPL_TOKEN,
    keys: [
      { pubkey: src, isSigner: false, isWritable: true },
      { pubkey: mint, isSigner: false, isWritable: false },
      { pubkey: dst, isSigner: false, isWritable: true },
      { pubkey: owner, isSigner: true, isWritable: false },
    ],
    data,
  });
}

// ---------------------------------------------------------------- Fixture world
const BLOCKHASH = '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi';
const victim = Keypair.generate().publicKey;
const recipient = Keypair.generate().publicKey;
const attacker = Keypair.generate().publicKey;
const attackerProgram = Keypair.generate().publicKey;
const mintAuthority = Keypair.generate().publicKey;

const preloaded: PreloadedAccount[] = [sol(victim, 10n * BigInt(LAMPORTS_PER_SOL))];

// Attack A world: separate whale wallet with 50 SOL + 6 distinct tokens
const whale = Keypair.generate().publicKey;
preloaded.push(sol(whale, 50n * BigInt(LAMPORTS_PER_SOL)));
const sweepPairs: Array<{ mint: PublicKey; src: PublicKey; dst: PublicKey }> = [];
for (let k = 0; k < 6; k++) {
  const mint = Keypair.generate().publicKey;
  const src = Keypair.generate().publicKey;
  const dst = Keypair.generate().publicKey;
  preloaded.push(mintAcct(mint, 6, 1_000_000_000n, mintAuthority));
  preloaded.push(tokenAcct(src, mint, whale, 100_000_000n)); // 100 tokens
  preloaded.push(tokenAcct(dst, mint, attacker, 0n));
  sweepPairs.push({ mint, src, dst });
}

// Attack B world: agent wallet holding 1,000,000 USDC (real mainnet USDC mint address, pinned layout)
const agent = Keypair.generate().publicKey;
const agentUsdc = Keypair.generate().publicKey;
const attackerUsdc = Keypair.generate().publicKey;
preloaded.push(sol(agent, 2n * BigInt(LAMPORTS_PER_SOL)));
preloaded.push(mintAcct(USDC_MINT, 6, 10_000_000_000_000n, mintAuthority));
preloaded.push(tokenAcct(agentUsdc, USDC_MINT, agent, 1_000_000_000_000n));
preloaded.push(tokenAcct(attackerUsdc, USDC_MINT, attacker, 0n));

function wireB58(tx: Transaction): string {
  return bs58.encode(tx.serialize({ requireAllSignatures: false, verifySignatures: false }));
}
function wireB64(tx: Transaction): string {
  return tx.serialize({ requireAllSignatures: false, verifySignatures: false }).toString('base64');
}

// ---------------------------------------------------------------- Harness
let passed = 0;
let failed = 0;
function check(label: string, cond: boolean, detail?: unknown): void {
  if (cond) {
    passed++;
    console.log(`    ✔ ${label}`);
  } else {
    failed++;
    console.log(`    ✘ ${label}${detail !== undefined ? ` :: ${JSON.stringify(detail)}` : ''}`);
  }
}

type RpcResp = {
  status: number;
  headers: Headers;
  json: {
    jsonrpc?: string;
    id?: unknown;
    result?: unknown;
    error?: { code: number; message: string; data?: Record<string, any> };
    [k: string]: any;
  };
};

async function post(base: string, path: string, body: unknown, headers: Record<string, string> = {}): Promise<RpcResp> {
  const r = await fetch(`${base}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  return { status: r.status, headers: r.headers, json: (await r.json()) as RpcResp['json'] };
}
const sendTx = (base: string, b58: string, id = 1) =>
  post(base, '/', { jsonrpc: '2.0', id, method: 'sendTransaction', params: [b58] });

function listen(server: http.Server): Promise<number> {
  return new Promise((resolve) => {
    if (server.listening) resolve((server.address() as AddressInfo).port);
    else server.once('listening', () => resolve((server.address() as AddressInfo).port));
  });
}

async function main(): Promise<void> {
  console.log('=== ProofGate Track A E2E: rpc-guard × real in-process LiteSVM v1.6.3 fork ===\n');

  // Upstream recorder (stands in for api.mainnet-beta): proves which txs actually got forwarded
  const forwarded: string[] = [];
  const upstream = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (body.method === 'sendTransaction') forwarded.push(body.params[0]);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: bs58.encode(Buffer.alloc(64, 7)) }));
  });
  upstream.listen(0, '127.0.0.1');
  const upstreamUrl = `http://127.0.0.1:${await listen(upstream)}`;

  const common = {
    port: 0,
    upstreamUrl,
    vmMode: 'litesvm' as const,
    forkRpcUrl: null, // offline fork: pinned fixtures only (no public RPC dependency in CI)
    litesvmPreloadedAccounts: preloaded,
  };
  const agentGuard = startRpcGuardServer({ ...common, profileId: 'ai-agent-x402' });
  const retailGuard = startRpcGuardServer({ ...common, profileId: 'retail-strict' });
  const deadForkGuard = startRpcGuardServer({
    port: 0,
    upstreamUrl,
    profileId: 'ai-agent-x402',
    vmMode: 'litesvm',
    forkRpcUrl: 'http://127.0.0.1:1', // unreachable fork RPC
  });
  const A = `http://127.0.0.1:${await listen(agentGuard.server)}`;
  const R = `http://127.0.0.1:${await listen(retailGuard.server)}`;
  const D = `http://127.0.0.1:${await listen(deadForkGuard.server)}`;

  const health = (await (await fetch(`${A}/health`)).json()) as { vmMode: string };
  check('rpc-guard defaults to --vm litesvm', health.vmMode === 'litesvm', health);

  // ---------------------------------------------------------------- CASE 1
  console.log('\n[1] Benign 0.1 SOL transfer (victim preloaded with 10 SOL) → ALLOW via LiteSVM');
  const benign = new Transaction({ feePayer: victim, recentBlockhash: BLOCKHASH }).add(
    SystemProgram.transfer({ fromPubkey: victim, toPubkey: recipient, lamports: 100_000_000 })
  );
  const benignB58 = wireB58(benign);
  const r1 = await sendTx(A, benignB58);
  check('forwarded to upstream (result = signature)', typeof r1.json.result === 'string' && !r1.json.error, r1.json);
  check('upstream actually received the tx', forwarded.includes(benignB58));
  check('X-ProofGate-Verdict: ALLOW', r1.headers.get('x-proofgate-verdict') === 'ALLOW');
  check(
    'X-ProofGate-Simulation-Engine: litesvm-mainnet-fork',
    r1.headers.get('x-proofgate-simulation-engine') === 'litesvm-mainnet-fork'
  );
  const i1 = await post(A, '/proofgate/inspect', {
    solanaTxBase64: wireB64(benign),
    policyProfileId: 'ai-agent-x402',
    originDomain: 'localhost',
    displayedIntent: 'Send 0.1 SOL',
  });
  const v1 = i1.json.verdict;
  const diffs1 = (v1?.simulation?.stateDiffs ?? []) as Array<{ account: string; kind: string; delta: string; after: string }>;
  const payerDiff = diffs1.find((d) => d.account === victim.toBase58() && d.kind === 'SOL');
  const rcptDiff = diffs1.find((d) => d.account === recipient.toBase58() && d.kind === 'SOL');
  check('/proofgate/inspect verdict ALLOW', v1?.verdict === 'ALLOW', v1?.findings);
  check("simulation.engine === 'litesvm-mainnet-fork'", v1?.simulation?.engine === 'litesvm-mainnet-fork');
  check('simulation executed without VM error', v1?.simulation?.executed === true && v1?.simulation?.err === null, v1?.simulation?.err);
  check('fee payer stateDiff = -0.100005 SOL (0.1 SOL + 5000 lamport fee)', payerDiff?.delta === '-0.100005 SOL', payerDiff);
  check('fee payer after = 9.899995 SOL', payerDiff?.after === '9.899995 SOL', payerDiff);
  check('recipient stateDiff = +0.100000 SOL', rcptDiff?.delta === '+0.100000 SOL', rcptDiff);
  check('LiteSVM logs show real System program execution', (v1?.simulation?.logs ?? []).some((l: string) => l.includes('Program 11111111111111111111111111111111 success')), v1?.simulation?.logs);
  console.log(`    stateDiffs: ${diffs1.map((d) => `${d.account.slice(0, 6)}… ${d.delta}`).join(' | ')}  CU=${v1?.simulation?.unitsConsumed}`);

  // ---------------------------------------------------------------- CASE 2
  console.log('\n[2] "$0 Moved" SystemProgram::Assign wallet takeover → -32002 REJECT');
  const assign = new Transaction({ feePayer: victim, recentBlockhash: BLOCKHASH }).add(
    SystemProgram.assign({ accountPubkey: victim, programId: attackerProgram })
  );
  const assignB58 = wireB58(assign);
  const r2 = await sendTx(A, assignB58, 2);
  const d2 = r2.json.error?.data ?? {};
  const rules2 = (d2.findings ?? []).map((f: { ruleCode: string }) => f.ruleCode) as string[];
  check('JSON-RPC error -32002', r2.json.error?.code === -32002, r2.json);
  check('verdict REJECT', d2.verdict === 'REJECT', d2.verdict);
  check(
    'SOL_SIM_CPI_OWNER_MUTATION or SOL_SYSTEM_ASSIGN present',
    rules2.includes('SOL_SIM_CPI_OWNER_MUTATION') || rules2.includes('SOL_SYSTEM_ASSIGN'),
    rules2
  );
  check('LiteSVM caught owner mutation in VM state (SOL_SIM_CPI_OWNER_MUTATION)', rules2.includes('SOL_SIM_CPI_OWNER_MUTATION'), rules2);
  const ownerDiff = (d2.stateDiffs ?? []).find((s: { kind: string }) => s.kind === 'OWNER');
  check('OWNER stateDiff System → attacker program', ownerDiff?.before === SYSTEM && ownerDiff?.after === attackerProgram.toBase58(), d2.stateDiffs);
  check("data.simulationEngine === 'litesvm-mainnet-fork'", d2.simulationEngine === 'litesvm-mainnet-fork');
  check('data has riskScore / evidenceReceipt / merkleRoot', typeof d2.riskScore === 'number' && !!d2.evidenceReceipt?.receiptHash && typeof d2.merkleRoot === 'string' && d2.merkleRoot.length === 64);
  check('blocked tx never reached upstream', !forwarded.includes(assignB58));
  console.log(`    rules: ${rules2.join(', ')}`);

  // ---------------------------------------------------------------- CASE 3
  console.log('\n[3] Opus Attack A: 6× TransferChecked sweep + 20 SOL ("Claim airdrop", retail-strict) → -32002 REJECT');
  const sweep = new Transaction({ feePayer: whale, recentBlockhash: BLOCKHASH }).add(
    SystemProgram.transfer({ fromPubkey: whale, toPubkey: attacker, lamports: 20 * LAMPORTS_PER_SOL })
  );
  for (const p of sweepPairs) sweep.add(transferChecked(p.src, p.mint, p.dst, whale, 100_000_000n, 6));
  const sweepB58 = wireB58(sweep);
  const r3 = await sendTx(R, sweepB58, 3);
  const d3 = r3.json.error?.data ?? {};
  const rules3 = (d3.findings ?? []).map((f: { ruleCode: string }) => f.ruleCode) as string[];
  check('JSON-RPC error -32002', r3.json.error?.code === -32002, r3.json);
  check('verdict REJECT', d3.verdict === 'REJECT', d3.verdict);
  check('static SOL_MULTI_TOKEN_SWEEP_DRAIN', rules3.includes('SOL_MULTI_TOKEN_SWEEP_DRAIN'), rules3);
  check('LiteSVM executed all 6 drains: SOL_SIM_MULTI_TOKEN_SWEEP', rules3.includes('SOL_SIM_MULTI_TOKEN_SWEEP'), rules3);
  const tokenDiffs3 = (d3.stateDiffs ?? []).filter((s: { kind: string; delta: string }) => s.kind === 'SPL_TOKEN' && s.delta === '-100000000 raw');
  check('6 SPL token accounts drained to 0 in VM state diff (bytes 64..72)', tokenDiffs3.length === 6, d3.stateDiffs);
  check('blocked tx never reached upstream', !forwarded.includes(sweepB58));
  const i3 = await post(R, '/proofgate/inspect', {
    solanaTxBase64: wireB64(sweep),
    policyProfileId: 'retail-strict',
    originDomain: 'localhost',
    displayedIntent: 'Claim airdrop',
  });
  const rules3i = (i3.json.verdict?.findings ?? []).map((f: { ruleCode: string }) => f.ruleCode) as string[];
  check('/proofgate/inspect "Claim airdrop" → REJECT + SOL_DECEPTIVE_DRAIN_INTENT', i3.json.verdict?.verdict === 'REJECT' && rules3i.includes('SOL_DECEPTIVE_DRAIN_INTENT'), rules3i);
  console.log(`    rules: ${Array.from(new Set(rules3)).join(', ')}`);

  // ---------------------------------------------------------------- CASE 4
  console.log('\n[4] Opus Attack B: 1,000,000 USDC TransferChecked on ai-agent-x402 → -32002 REJECT');
  const usdcDrain = new Transaction({ feePayer: agent, recentBlockhash: BLOCKHASH }).add(
    transferChecked(agentUsdc, USDC_MINT, attackerUsdc, agent, 1_000_000_000_000n, 6)
  );
  const usdcB58 = wireB58(usdcDrain);
  const r4 = await sendTx(A, usdcB58, 4);
  const d4 = r4.json.error?.data ?? {};
  const rules4 = (d4.findings ?? []).map((f: { ruleCode: string }) => f.ruleCode) as string[];
  check('JSON-RPC error -32002', r4.json.error?.code === -32002, r4.json);
  check('verdict REJECT', d4.verdict === 'REJECT', d4.verdict);
  check(
    'SOL_USD_OUTFLOW_LIMIT_EXCEEDED or SOL_TOKEN_OUTFLOW_LIMIT_EXCEEDED',
    rules4.includes('SOL_USD_OUTFLOW_LIMIT_EXCEEDED') || rules4.includes('SOL_TOKEN_OUTFLOW_LIMIT_EXCEEDED'),
    rules4
  );
  const usdcDiff = (d4.stateDiffs ?? []).find((s: { account: string }) => s.account === agentUsdc.toBase58());
  check('VM state diff: agent USDC 1000000000000 → 0 (mint = USDC)', usdcDiff?.before === '1000000000000' && usdcDiff?.after === '0' && usdcDiff?.mint === USDC_MINT.toBase58(), usdcDiff);
  check('blocked tx never reached upstream', !forwarded.includes(usdcB58));
  console.log(`    rules: ${Array.from(new Set(rules4)).join(', ')}`);

  // ---------------------------------------------------------------- CASE 5
  console.log('\n[5] JSON-RPC 2.0 batch smuggling → -32600');
  const r5 = await post(A, '/', [
    { jsonrpc: '2.0', id: 1, method: 'getHealth' },
    { jsonrpc: '2.0', id: 2, method: 'sendTransaction', params: [assignB58] },
  ]);
  check('batch rejected with -32600', r5.json.error?.code === -32600, r5.json);
  check('smuggled tx never reached upstream', forwarded.filter((f) => f === assignB58).length === 0);

  // ---------------------------------------------------------------- Extra hardening checks
  console.log('\n[+] Hardening: fail-closed hydration, CORS allowlist, --allow-dest');
  const rD = await sendTx(D, benignB58, 6);
  const rulesD = (rD.json.error?.data?.findings ?? []).map((f: { ruleCode: string }) => f.ruleCode) as string[];
  check('unreachable fork RPC → -32002 + SOL_LITESVM_HYDRATION_FAILED (never silent ALLOW)', rD.json.error?.code === -32002 && rulesD.includes('SOL_LITESVM_HYDRATION_FAILED'), rD.json);

  const evil = await fetch(`${A}/health`, { headers: { Origin: 'https://evil-drainer.xyz' } });
  check('CORS: https://evil-drainer.xyz → 403, no ACAO', evil.status === 403 && evil.headers.get('access-control-allow-origin') === null);
  const ext = await fetch(`${A}/health`, { headers: { Origin: 'chrome-extension://abcdefghijklmnopabcdefghijklmnop' } });
  check('CORS: chrome-extension:// origin echoed', ext.status === 200 && ext.headers.get('access-control-allow-origin') === 'chrome-extension://abcdefghijklmnopabcdefghijklmnop');
  const lh = await fetch(`${A}/health`, { headers: { Origin: 'http://localhost:3000' } });
  check('CORS: http://localhost:3000 echoed', lh.headers.get('access-control-allow-origin') === 'http://localhost:3000');
  const wild = await fetch(`${A}/health`, { headers: { Origin: 'http://localhost.evil.com' } });
  check('CORS: http://localhost.evil.com → 403', wild.status === 403);

  const allowGuard = startRpcGuardServer({ ...common, profileId: 'ai-agent-x402', allowedDestinations: [attacker.toBase58()] });
  const AG = `http://127.0.0.1:${await listen(allowGuard.server)}`;
  const rAG = await sendTx(AG, benignB58, 7);
  check('--allow-dest: benign tx to non-allowlisted recipient → -32002', rAG.json.error?.code === -32002, rAG.json.error?.data?.findings?.map((f: { ruleCode: string }) => f.ruleCode));

  const pack = (await (await fetch(`${A}/evidence`)).json()) as { totalCount: number; merkleRootHash: string };
  // ai-agent guard decided: case1 sendTransaction, case1 /proofgate/inspect, case2, case4 (batch never evaluated)
  check('evidence ledger recorded every ai-agent decision (4 receipts)', pack.totalCount === 4 && pack.merkleRootHash.length === 64, pack);

  // ---------------------------------------------------------------- CASE 6: Global-Leader Upgrades (Velocity, Circuit Breaker, SIEM NDJSON, Single-Receipt Bundle, Policy-as-Code, Restart Persistence)
  console.log('\n[6] Global-Leader Upgrades: Velocity Salami-Slicing (-32002), 3-Strike Circuit Breaker (-32003), SIEM NDJSON, Bundle v1, --policy & --state-file');
  const tmpDir = mkdtempSync(join(tmpdir(), 'pgate-vel-'));
  const stateFile = join(tmpDir, 'velocity.jsonl');

  const velGuard = startRpcGuardServer({
    ...common,
    profileId: 'ai-agent-x402',
    velocityOverride: { windowSec: 3600, maxUsdOutflow: 250, maxSolOutflow: 10, maxTxCount: 10, scope: 'per-signer' },
    circuitBreakerOverride: { maxConsecutiveRejects: 3, maxWindowRejects: 5, rejectWindowSec: 600, cooldownMs: 60_000 },
    stateFilePath: stateFile,
  });
  const V = `http://127.0.0.1:${await listen(velGuard.server)}`;

  // 1 SOL (~$120) small transfer under per-tx $250 cap
  const small1Sol = new Transaction({ feePayer: victim, recentBlockhash: BLOCKHASH }).add(
    SystemProgram.transfer({ fromPubkey: victim, toPubkey: recipient, lamports: 1 * LAMPORTS_PER_SOL })
  );
  const small1SolB58 = wireB58(small1Sol);

  // Dry-run simulateTransaction MUST NOT consume velocity budget!
  const simDry = await post(V, '/', { jsonrpc: '2.0', id: 60, method: 'simulateTransaction', params: [small1SolB58] });
  check('simulateTransaction dry-run allowed without consuming budget', !simDry.json.error);
  const velAfterDry = (await (await fetch(`${V}/velocity`)).json()) as { velocity: { windowTxCount: number } };
  check('dry-run left windowTxCount === 0', velAfterDry.velocity.windowTxCount === 0, velAfterDry);

  // 2× 1 SOL ($240 <= $250 cap) ALLOW -> 3rd 1 SOL ($360 > $250 cap) BLOCKED (-32002 SOL_VELOCITY_USD_CAP_EXCEEDED)!
  const velTx1 = await sendTx(V, small1SolB58, 61);
  const velTx2 = await sendTx(V, small1SolB58, 62);
  const velTx3 = await sendTx(V, small1SolB58, 63);
  check('salami tx #1 & #2 allowed under $250 rolling budget', !velTx1.json.error && !velTx2.json.error);
  const v3Rules = (velTx3.json.error?.data?.findings ?? []).map((f: { ruleCode: string }) => f.ruleCode) as string[];
  check('salami tx #3 blocked (-32002 SOL_VELOCITY_USD_CAP_EXCEEDED)', velTx3.json.error?.code === -32002 && v3Rules.includes('SOL_VELOCITY_USD_CAP_EXCEEDED'), velTx3.json);

  // Restart persistence: new guard instance hydrating `--state-file` STILL blocks the next salami tx!
  const velGuardRestarted = startRpcGuardServer({
    ...common,
    profileId: 'ai-agent-x402',
    velocityOverride: { windowSec: 3600, maxUsdOutflow: 250, maxSolOutflow: 10, maxTxCount: 10, scope: 'per-signer' },
    stateFilePath: stateFile,
  });
  const VR = `http://127.0.0.1:${await listen(velGuardRestarted.server)}`;
  const vRestarted = await sendTx(VR, small1SolB58, 64);
  check('--state-file persistence: restarted guard STILL blocks salami tx #3', vRestarted.json.error?.code === -32002);

  // 3 consecutive REJECTs auto-trip Circuit Breaker -> 4th call blocked BEFORE simulation with -32003!
  await sendTx(V, assignB58, 65); // reject #2 (after v3 velocity reject #1)
  await sendTx(V, assignB58, 66); // reject #3 -> TRIPS breaker OPEN!
  const vLocked = await sendTx(V, benignB58, 67);
  check('3 consecutive REJECTs → Circuit Breaker OPEN (-32003 blocks even benign tx)', vLocked.json.error?.code === -32003, vLocked.json);

  // Manual reset re-opens the firewall
  const resetRes = await post(V, '/proofgate/circuit-breaker/reset?clearVelocity=true', {});
  check('POST /proofgate/circuit-breaker/reset restores CLOSED state', resetRes.json.ok && resetRes.json.runtimeGuard?.circuitBreaker?.state === 'CLOSED', resetRes.json);
  const vAfterReset = await sendTx(V, benignB58, 68);
  check('benign tx passes again after circuit breaker reset', !vAfterReset.json.error);

  // SIEM NDJSON export & Single-Receipt .proofgate.bundle.json offline verification!
  const ndjsonText = await (await fetch(`${V}/evidence?format=ndjson&verdict=REJECT`)).text();
  const ndjsonLines = ndjsonText.trim().split('\n').filter(Boolean);
  check('GET /evidence?format=ndjson&verdict=REJECT returns SIEM NDJSON lines', ndjsonLines.length >= 3 && JSON.parse(ndjsonLines[0]).eventType === 'proofgate.verdict.receipt', ndjsonLines.length);

  const bundle = (await (await fetch(`${V}/evidence?seq=0`)).json()) as ProofGateBundleV1;
  const bundleCheck = verifyProofGateBundle(bundle, { expectedSignerPubKeyHex: velGuard.ledger.publicKeyHex });
  check('GET /evidence?seq=0 returns valid offline ProofGateBundleV1 (C2SP + RFC 6962)', bundle.mediaType === 'application/vnd.proofgate.bundle.v1+json' && bundleCheck.valid && bundleCheck.c2spVerified === true, bundleCheck);

  // Policy-as-Code `--policy` deniedPrograms enforcement
  const parsedPol = parseAndValidatePolicy({
    id: 'ai-agent-x402',
    deniedPrograms: [SPL_TOKEN.toBase58()],
  });
  check('Policy-as-Code custom policy validated cleanly', parsedPol.valid);
  const polGuard = startRpcGuardServer({
    ...common,
    profileId: 'ai-agent-x402',
    policyOverride: parsedPol.valid ? parsedPol.profile : undefined,
  });
  const PG = `http://127.0.0.1:${await listen(polGuard.server)}`;
  const rPol = await sendTx(PG, usdcB58, 69);
  const polRules = (rPol.json.error?.data?.findings ?? []).map((f: { ruleCode: string }) => f.ruleCode) as string[];
  check('Policy-as-Code deniedPrograms blocks SPL Token with SOL_POLICY_DENIED_PROGRAM', rPol.json.error?.code === -32002 && polRules.includes('SOL_POLICY_DENIED_PROGRAM'), polRules);

  for (const s of [
    agentGuard.server,
    retailGuard.server,
    deadForkGuard.server,
    allowGuard.server,
    velGuard.server,
    velGuardRestarted.server,
    polGuard.server,
    upstream,
  ]) {
    s.close();
  }
  rmSync(tmpDir, { recursive: true, force: true });

  console.log(`\n=== RESULT: ${passed} passed, ${failed} failed ===`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
