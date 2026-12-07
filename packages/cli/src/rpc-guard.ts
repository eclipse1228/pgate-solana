import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import http from 'node:http';
import { dirname } from 'node:path';
import bs58 from 'bs58';
import {
  attachClearSignAndExposure,
  canonicalJson,
  computePolicyHash,
  decodeSolanaWireTransaction,
  enrichWithSolanaSimulation,
  evaluateVerdict,
  EvidenceLedger,
  fetchSolanaTokenUsdPrices,
  getPolicyProfile,
  inspectRequest,
  POLICY_PROFILES,
  resolveIncidents,
  RuntimeFirewallGuard,
  SCOPE_BOUNDARY,
  sha256Hex,
  type AuditContext,
  type CircuitBreakerConfig,
  type NormalizedVerdict,
  type PolicyProfile,
  type PolicyProfileId,
  type RuntimeGuardPersistedEvent,
  type Severity,
  type VelocityLimitConfig,
  type Verdict,
} from '@proofgate/core';
import { enrichWithLiteSvmSimulation, type PreloadedAccount } from './litesvm-sim.js';

export type VmMode = 'litesvm' | 'rpc' | 'off';

export interface RpcGuardOptions {
  port: number;
  upstreamUrl: string;
  profileId: PolicyProfileId;
  /** Declarative Policy-as-Code override loaded from `--policy <file.json>`. Immutable to callers. */
  policyOverride?: PolicyProfile;
  /** Pre-execution VM: in-process LiteSVM fork (default), upstream RPC simulateTransaction, or static only. */
  vmMode?: VmMode;
  /** Recipient allowlist enforced by the deterministic engine (`--allow-dest`). */
  allowedDestinations?: string[];
  /** Optional rolling velocity overrides (`--velocity-window-sec`, `--velocity-max-usd`, `--velocity-max-txs`). */
  velocityOverride?: Partial<VelocityLimitConfig>;
  /** Optional circuit breaker overrides. */
  circuitBreakerOverride?: Partial<CircuitBreakerConfig>;
  /** Optional append-only JSONL state file so process restarts preserve rolling velocity & breaker state. */
  stateFilePath?: string;
  /**
   * RPC used to fork live state into LiteSVM. Defaults to `upstreamUrl`.
   * `null` = offline fork (only `litesvmPreloadedAccounts` + LiteSVM builtins).
   */
  forkRpcUrl?: string | null;
  /** Pinned account fixtures loaded into every LiteSVM fork (offline tests / replays). */
  litesvmPreloadedAccounts?: PreloadedAccount[];
  /** Bind host (default 127.0.0.1 — never exposed to the LAN). */
  host?: string;
  privateKeyHex?: string;
  /** @deprecated use `vmMode: 'rpc'` */
  simulateUpstream?: boolean;
}

const MAX_BODY_BYTES = 2 * 1024 * 1024;

/** Only local dev pages and browser extensions may call the firewall from a browser context. */
const ALLOWED_ORIGIN_PATTERNS: RegExp[] = [
  /^http:\/\/localhost(:\d{1,5})?$/,
  /^http:\/\/127\.0\.0\.1(:\d{1,5})?$/,
  /^chrome-extension:\/\/[a-z0-9]{1,64}$/,
];

export function isAllowedOrigin(origin: string): boolean {
  return ALLOWED_ORIGIN_PATTERNS.some((re) => re.test(origin));
}

function normalizeWireTxToBase64(rawParam: string, encodingHint?: string): string {
  const enc = (encodingHint ?? '').toLowerCase();
  if (enc === 'base64') return rawParam.trim();
  try {
    const decoded = bs58.decode(rawParam.trim());
    return Buffer.from(decoded).toString('base64');
  } catch {
    return rawParam.trim();
  }
}

function clusterLabelFor(url: string | null): string {
  if (!url) return 'offline-local';
  if (url.includes('mainnet')) return 'mainnet-beta';
  if (url.includes('127.0.0.1') || url.includes('localhost')) return 'local-rpc';
  return 'devnet';
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  body: unknown,
  extraHeaders: Record<string, string> = {}
): void {
  res.writeHead(status, { 'Content-Type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(body, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)));
}

function highestSeverityOf(verdict: NormalizedVerdict): Severity {
  const rank: Record<Severity, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
  let best: Severity = 'INFO';
  for (const f of verdict.findings) {
    if (rank[f.severity] > rank[best]) best = f.severity;
  }
  return best;
}

function extractSolOutflow(verdict: NormalizedVerdict): number {
  let sol = 0;
  for (const d of verdict.assetDeltas) {
    if (d.direction === 'OUT' && d.symbol === 'SOL') {
      const m = d.delta.match(/-([0-9][0-9,]*(?:\.[0-9]+)?)\s*SOL/i);
      if (m) {
        const n = Number(m[1].replace(/,/g, ''));
        if (Number.isFinite(n) && n > 0) sol += n;
      }
    }
  }
  return Number(sol.toFixed(4));
}

/**
 * Drop-In Local JSON-RPC Pre-Execution Firewall for Solana Wallets, CLIs, and AI Agents.
 * Usage: SOLANA_RPC_URL=http://127.0.0.1:8999
 * - Intercepts `sendTransaction` and `simulateTransaction`
 * - Enforces declarative Policy-as-Code + Rolling-Window Velocity Budget + Automatic Circuit Breaker (-32003)
 * - Runs deterministic static wire audit + in-process LiteSVM v1.6.3 mainnet/devnet fork state diff
 * - Issues C2SP / RFC 6962 Ed25519 receipt with SIEM AuditContext & ClearSign WYSIWYS hash
 * - Blocks REJECT/HOLD with JSON-RPC -32002 (or -32003 on Circuit Breaker OPEN) BEFORE upstream RPC!
 */
export function startRpcGuardServer(opts: RpcGuardOptions): {
  server: http.Server;
  ledger: EvidenceLedger;
  runtimeGuard: RuntimeFirewallGuard;
} {
  const vmMode: VmMode = opts.vmMode ?? (opts.simulateUpstream ? 'rpc' : 'litesvm');
  const forkRpcUrl = opts.forkRpcUrl === undefined ? opts.upstreamUrl : opts.forkRpcUrl;
  const serverPolicy: PolicyProfile = opts.policyOverride ?? getPolicyProfile(opts.profileId);
  const serverAllowDest = (
    opts.allowedDestinations && opts.allowedDestinations.length > 0
      ? opts.allowedDestinations
      : (serverPolicy.allowedDestinations ?? [])
  ).filter((a) => a.length > 0);

  const ledger = new EvidenceLedger(
    opts.privateKeyHex,
    `ProofGate Local RPC Firewall (${serverPolicy.id})`,
    `proofgate.rpc-guard/${serverPolicy.id}`
  );

  const runtimeGuard = new RuntimeFirewallGuard({
    velocity: { ...(serverPolicy.velocityLimits ?? {}), ...(opts.velocityOverride ?? {}) },
    circuitBreaker: { ...(serverPolicy.circuitBreaker ?? {}), ...(opts.circuitBreakerOverride ?? {}) },
  });

  if (opts.stateFilePath && existsSync(opts.stateFilePath)) {
    try {
      runtimeGuard.hydrateFromJsonl(readFileSync(opts.stateFilePath, 'utf8'));
    } catch {
      // Ignore corrupt/unreadable state file on boot without crashing
    }
  }

  function persistGuardEvent(ev?: RuntimeGuardPersistedEvent): void {
    if (!ev || !opts.stateFilePath) return;
    try {
      mkdirSync(dirname(opts.stateFilePath), { recursive: true });
      appendFileSync(opts.stateFilePath, JSON.stringify(ev) + '\n', 'utf8');
    } catch {
      // Best-effort local append
    }
  }

  async function evaluate(
    txBase64: string,
    profileId: PolicyProfileId,
    displayedIntent: string,
    evalOpts: {
      originDomain?: string;
      requestAllowDest?: string[];
      commit: boolean;
      agentId?: string;
    }
  ): Promise<{ verdict: NormalizedVerdict; rpcErrorCode?: -32002 | -32003 }> {
    // Out-of-band immutability: server policyOverride cannot be relaxed by request callers
    const profile: PolicyProfile = opts.policyOverride ?? getPolicyProfile(profileId);
    const allowedDestinations =
      serverAllowDest.length > 0
        ? serverAllowDest
        : evalOpts.requestAllowDest?.filter((a) => typeof a === 'string');

    let feePayer = 'unknown-signer';
    let mints: string[] = [];
    try {
      const dec = decodeSolanaWireTransaction(txBase64);
      feePayer = dec.feePayer || 'unknown-signer';
      mints = Array.from(
        new Set(dec.instructions.filter((ix) => ix.accounts.length >= 2).map((ix) => ix.accounts[1]))
      );
    } catch {
      // Unparseable tx handled fail-closed by inspectRequest
    }
    const signerKey = evalOpts.agentId || feePayer;

    // 0) Pre-execution Hypernative-style Circuit Breaker Gate (runs BEFORE simulation on live sendTransaction!)
    if (evalOpts.commit) {
      const cb = runtimeGuard.checkCircuitBreaker();
      if (cb.open && cb.finding) {
        const policyHash = computePolicyHash(profile);
        const payloadHash = sha256Hex(canonicalJson({ solanaTxBase64: txBase64, displayedIntent }));
        const baseCbVerdict: NormalizedVerdict = attachClearSignAndExposure({
          verdict: 'REJECT',
          chain: 'solana',
          policyProfileId: profile.id,
          policyHash,
          payloadHash,
          headline: `CIRCUIT BREAKER OPEN (-32003): ${cb.finding.title}`,
          oneLineReason: cb.reason ?? cb.finding.summary,
          riskScore: 100,
          offlineDeterministic: true,
          llmUsedInVerdict: false,
          failClosed: true,
          latencyMs: 0.05,
          originDomain: evalOpts.originDomain,
          intentDiff: {
            displayedUiIntent: displayedIntent,
            actualExecutedSummary: 'Blocked by Emergency Circuit Breaker prior to VM execution',
            mismatchDetected: true,
            expectedActions: [],
            actualActions: ['RuntimeGuard::CircuitBreakerOpen'],
            hiddenActions: ['SOL_CIRCUIT_BREAKER_TRIPPED'],
          },
          assetDeltas: [],
          authorityChanges: [],
          findings: [cb.finding],
          trace: [
            {
              depth: 0,
              program: 'ProofGate RuntimeGuard',
              action: 'CircuitBreakerOpen',
              risk: 'CRITICAL',
              detail: cb.reason ?? 'Circuit breaker locked.',
            },
          ],
          programIds: [],
          incidentMatches: [],
          scopeBoundary: SCOPE_BOUNDARY,
        });
        const auditCtx: AuditContext = {
          policyVersion: profile.policyVersion ?? '2026.12.2',
          policyName: profile.name,
          actor: {
            type: evalOpts.agentId ? 'ai-agent' : 'rpc-client',
            id: signerKey,
            feePayer,
            originDomain: evalOpts.originDomain,
          },
          financials: {},
          simulationEngine: 'static-only',
          highestSeverity: 'CRITICAL',
          velocitySnapshot: runtimeGuard.getVelocitySnapshot(signerKey),
        };
        const receipt = ledger.issueReceipt(baseCbVerdict, undefined, auditCtx);
        return { verdict: { ...baseCbVerdict, evidenceReceipt: receipt }, rpcErrorCode: -32003 };
      }
    }

    // 1) Fetch live Jupiter v3 / Raydium v3 USD prices when online
    let tokenUsdPrices: Record<string, { usdPrice: number; decimals?: number; symbol?: string }> | undefined;
    if (forkRpcUrl !== null && mints.length > 0) {
      try {
        tokenUsdPrices = await fetchSolanaTokenUsdPrices(mints, { timeoutMs: 1200 });
      } catch {
        tokenUsdPrices = undefined;
      }
    }

    // 2) Deterministic static wire audit (with declarative Policy-as-Code override!)
    let verdict = inspectRequest({
      chain: 'solana',
      policyProfileId: profile.id,
      policyOverride: profile,
      displayedIntent,
      originDomain: evalOpts.originDomain,
      solanaTxBase64: txBase64,
      allowedDestinations:
        allowedDestinations && allowedDestinations.length > 0 ? allowedDestinations : undefined,
      tokenUsdPrices,
    });

    // 3) Pre-execution VM (monotonic fail-closed: can only escalate)
    if (vmMode === 'litesvm') {
      try {
        verdict = await enrichWithLiteSvmSimulation(verdict, txBase64, forkRpcUrl, profile, {
          clusterLabel: clusterLabelFor(forkRpcUrl),
          preloadedAccounts: opts.litesvmPreloadedAccounts,
        });
      } catch (simErr) {
        verdict = failClosedSim(
          verdict,
          profile,
          'SOL_LITESVM_SIMULATION_FAILED',
          'LiteSVM Fork Simulation Crashed (Fail-Closed)',
          simErr
        );
      }
    } else if (vmMode === 'rpc' && verdict.verdict !== 'REJECT') {
      try {
        verdict = await enrichWithSolanaSimulation(
          verdict,
          txBase64,
          opts.upstreamUrl,
          profile,
          clusterLabelFor(opts.upstreamUrl)
        );
      } catch (simErr) {
        verdict = failClosedSim(
          verdict,
          profile,
          'SOL_SIMULATION_UNREACHABLE_FAIL_CLOSED',
          'Upstream RPC Simulation Unreachable (Fail-Closed)',
          simErr
        );
      }
    }

    // 4) Fordefi / Fireblocks Rolling-Window Velocity Check (dry-run safe on commit=false!)
    const usdOutflow = verdict.estimatedUsdOutflow ?? 0;
    const solOutflow = extractSolOutflow(verdict);
    const velCheck = runtimeGuard.checkVelocity({ signerKey, usdOutflow, solOutflow });
    if (velCheck.exceeded) {
      const mergedFindings = [...velCheck.findings, ...verdict.findings];
      const { verdict: nextVerdict, riskScore: nextScore } = evaluateVerdict(
        mergedFindings,
        profile,
        verdict.verdict
      );
      verdict = attachClearSignAndExposure({
        ...verdict,
        verdict: nextVerdict,
        riskScore: nextScore,
        headline: `REJECTED (Velocity Guard): ${velCheck.findings[0].title}`,
        oneLineReason: velCheck.findings[0].summary,
        findings: mergedFindings,
        incidentMatches: resolveIncidents(mergedFindings),
      });
    }

    // 5) Commit budget reservation or consecutive REJECT count ONLY on real sendTransaction (`commit: true`)
    let velSnapshot = velCheck.projected;
    if (evalOpts.commit) {
      const outcome = runtimeGuard.commitOutcome({
        signerKey,
        usdOutflow,
        solOutflow,
        verdict: verdict.verdict,
      });
      persistGuardEvent(outcome.event);
      velSnapshot = outcome.snapshot;
    } else {
      velSnapshot = runtimeGuard.getVelocitySnapshot(signerKey);
    }

    const auditCtx: AuditContext = {
      policyVersion: profile.policyVersion ?? '2026.12.2',
      policyName: profile.name,
      actor: {
        type: evalOpts.agentId ? 'ai-agent' : 'rpc-client',
        id: signerKey,
        feePayer,
        originDomain: evalOpts.originDomain,
      },
      financials: {
        estimatedUsdOutflow: usdOutflow > 0 ? usdOutflow : undefined,
        solOutflow: solOutflow > 0 ? solOutflow : undefined,
      },
      simulationEngine: verdict.simulation?.engine ?? 'static-only',
      highestSeverity: highestSeverityOf(verdict),
      velocitySnapshot: velSnapshot,
    };

    const receipt = ledger.issueReceipt(verdict, undefined, auditCtx);
    return {
      verdict: { ...verdict, evidenceReceipt: receipt },
      rpcErrorCode: verdict.verdict !== 'ALLOW' ? -32002 : undefined,
    };
  }

  function blockedPayload(verdict: NormalizedVerdict) {
    const receipt = verdict.evidenceReceipt!;
    return {
      verdict: verdict.verdict,
      riskScore: verdict.riskScore,
      headline: verdict.headline,
      oneLineReason: verdict.oneLineReason,
      ruleCodes: receipt.ruleCodes,
      findings: verdict.findings,
      exposure: verdict.exposure,
      clearSign: verdict.clearSign,
      stateDiffs: verdict.simulation?.stateDiffs ?? [],
      simulationEngine: verdict.simulation?.engine ?? 'static-deterministic',
      simulation: verdict.simulation ?? null,
      runtimeGuard: runtimeGuard.getStatus(),
      evidenceReceipt: receipt,
      merkleRoot: ledger.getMerkleRootHash(),
      receiptSeq: receipt.seq,
      receiptHash: receipt.receiptHash,
      signerPubKeyHex: ledger.publicKeyHex,
      c2spVerifierKey: ledger.getC2spVerifierKey(),
    };
  }

  const server = http.createServer(async (req, res) => {
    const origin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
    if (origin !== undefined) {
      if (!isAllowedOrigin(origin)) {
        sendJson(res, 403, {
          error: `Origin ${origin} is not allowed (localhost, 127.0.0.1, chrome-extension only)`,
        });
        return;
      }
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-ProofGate-Agent-Id');
      res.setHeader('Access-Control-Max-Age', '600');
    }

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const parsedUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
    const path = parsedUrl.pathname;

    if (req.method === 'GET' && path === '/health') {
      sendJson(res, 200, {
        ok: true,
        profile: serverPolicy.id,
        policyVersion: serverPolicy.policyVersion ?? '2026.12.2',
        policyHash: computePolicyHash(serverPolicy),
        upstream: opts.upstreamUrl,
        vmMode,
        forkRpc: vmMode === 'litesvm' ? (forkRpcUrl ?? 'offline') : null,
        allowedDestinations: serverAllowDest,
        signerPubKeyHex: ledger.publicKeyHex,
        c2spVerifierKey: ledger.getC2spVerifierKey(),
        merkleRootHash: ledger.getMerkleRootHash(),
        headHash: ledger.getHeadHash(),
        runtimeGuard: runtimeGuard.getStatus(),
      });
      return;
    }

    if (req.method === 'GET' && path === '/velocity') {
      sendJson(res, 200, runtimeGuard.getStatus());
      return;
    }

    if (req.method === 'GET' && path === '/evidence') {
      const format = parsedUrl.searchParams.get('format');
      const seqParam = parsedUrl.searchParams.get('seq');
      if (format === 'ndjson') {
        const verdictFilter = parsedUrl.searchParams.get('verdict') as Verdict | null;
        const agentId = parsedUrl.searchParams.get('agentId') ?? undefined;
        const sinceIso = parsedUrl.searchParams.get('since') ?? undefined;
        const ndjson = ledger.exportNdjson({
          verdict:
            verdictFilter === 'ALLOW' || verdictFilter === 'HOLD' || verdictFilter === 'REJECT'
              ? verdictFilter
              : undefined,
          agentId,
          sinceIso,
        });
        res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8' });
        res.end(ndjson);
        return;
      }
      if (seqParam !== null) {
        const seqNum = Number(seqParam);
        try {
          sendJson(res, 200, ledger.exportReceiptBundle(seqNum), {
            'Content-Type': 'application/vnd.proofgate.bundle.v1+json',
          });
        } catch (err) {
          sendJson(res, 404, { error: err instanceof Error ? err.message : String(err) });
        }
        return;
      }
      sendJson(res, 200, ledger.exportPack());
      return;
    }

    if (req.method === 'POST' && path === '/proofgate/circuit-breaker/pause') {
      const ev = runtimeGuard.pause('Manual operator emergency pause via /proofgate/circuit-breaker/pause');
      persistGuardEvent(ev);
      sendJson(res, 200, { ok: true, runtimeGuard: runtimeGuard.getStatus() });
      return;
    }

    if (req.method === 'POST' && path === '/proofgate/circuit-breaker/reset') {
      const clearVelocity = parsedUrl.searchParams.get('clearVelocity') === 'true';
      const ev = runtimeGuard.reset(Date.now(), clearVelocity);
      persistGuardEvent(ev);
      sendJson(res, 200, { ok: true, runtimeGuard: runtimeGuard.getStatus() });
      return;
    }

    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'Method Not Allowed' });
      return;
    }

    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of req) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > MAX_BODY_BYTES) {
        sendJson(res, 413, {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Request body too large' },
        });
        req.destroy();
        return;
      }
      chunks.push(buf);
    }
    const rawBody = Buffer.concat(chunks).toString('utf8');

    let parsedBody: unknown;
    try {
      parsedBody = JSON.parse(rawBody);
    } catch {
      sendJson(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      return;
    }

    const agentIdHeader =
      typeof req.headers['x-proofgate-agent-id'] === 'string'
        ? req.headers['x-proofgate-agent-id'].trim().slice(0, 64)
        : undefined;

    // ---- Chrome-extension convenience endpoint (DRY-RUN: never consumes velocity budget!) ----
    if (path === '/proofgate/inspect') {
      if (!parsedBody || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
        sendJson(res, 400, {
          error: 'Expected JSON object { solanaTxBase64, policyProfileId?, originDomain?, displayedIntent? }',
        });
        return;
      }
      const body = parsedBody as {
        solanaTxBase64?: unknown;
        policyProfileId?: unknown;
        originDomain?: unknown;
        displayedIntent?: unknown;
        allowedDestinations?: unknown;
      };
      if (typeof body.solanaTxBase64 !== 'string' || body.solanaTxBase64.trim().length === 0) {
        sendJson(res, 400, { error: 'Missing solanaTxBase64' });
        return;
      }
      const profileId =
        typeof body.policyProfileId === 'string' && body.policyProfileId in POLICY_PROFILES
          ? (body.policyProfileId as PolicyProfileId)
          : opts.profileId;
      const { verdict } = await evaluate(
        body.solanaTxBase64.trim(),
        profileId,
        typeof body.displayedIntent === 'string'
          ? body.displayedIntent
          : 'ProofGate Extension Pre-Sign Inspection',
        {
          originDomain: typeof body.originDomain === 'string' ? body.originDomain : undefined,
          requestAllowDest: Array.isArray(body.allowedDestinations)
            ? (body.allowedDestinations as string[])
            : undefined,
          commit: false,
          agentId: agentIdHeader,
        }
      );
      console.error(
        `[ProofGate RPC-Guard] /proofgate/inspect -> ${verdict.verdict} (risk=${verdict.riskScore}, engine=${verdict.simulation?.engine ?? 'static'}, receipt=#${verdict.evidenceReceipt?.seq})`
      );
      sendJson(res, 200, {
        verdict,
        simulationEngine: verdict.simulation?.engine ?? 'static-deterministic',
        stateDiffs: verdict.simulation?.stateDiffs ?? [],
        runtimeGuard: runtimeGuard.getStatus(),
        merkleRoot: ledger.getMerkleRootHash(),
        signerPubKeyHex: ledger.publicKeyHex,
        c2spVerifierKey: ledger.getC2spVerifierKey(),
      });
      return;
    }

    // Fail-closed against JSON-RPC 2.0 batch arrays
    if (Array.isArray(parsedBody) || !parsedBody || typeof parsedBody !== 'object') {
      sendJson(res, 200, {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32600,
          message:
            'ProofGate Firewall BLOCKED: JSON-RPC batch arrays are disabled fail-closed to prevent sendTransaction smuggling.',
        },
      });
      return;
    }

    const rpcReq = parsedBody as { jsonrpc?: string; id?: unknown; method?: unknown; params?: unknown };
    const method = typeof rpcReq.method === 'string' ? rpcReq.method : '';
    let verdictHeaders: Record<string, string> = {};

    if (method === 'sendTransaction' || method === 'simulateTransaction') {
      const params = Array.isArray(rpcReq.params) ? rpcReq.params : [];
      const rawTx = typeof params[0] === 'string' ? params[0] : '';
      if (!rawTx) {
        sendJson(res, 200, {
          jsonrpc: '2.0',
          id: rpcReq.id ?? null,
          error: { code: -32602, message: 'Missing serialized transaction in params[0]' },
        });
        return;
      }
      const cfg = (params[1] && typeof params[1] === 'object' ? params[1] : {}) as { encoding?: string };
      const txBase64 = normalizeWireTxToBase64(rawTx, cfg.encoding);

      // Dry-run invariant: ONLY sendTransaction commits velocity spend & breaker counters!
      const isBroadcast = method === 'sendTransaction';
      const { verdict, rpcErrorCode } = await evaluate(
        txBase64,
        opts.profileId,
        `JSON-RPC ${method} via ProofGate Local Firewall`,
        { commit: isBroadcast, agentId: agentIdHeader }
      );
      const receipt = verdict.evidenceReceipt!;
      console.error(
        `[ProofGate RPC-Guard] ${method} -> ${verdict.verdict} (risk=${verdict.riskScore}, engine=${verdict.simulation?.engine ?? 'static'}, rules=${receipt.ruleCodes.join(',') || 'NONE'}, receipt=#${receipt.seq})`
      );

      if (verdict.verdict !== 'ALLOW') {
        const code = rpcErrorCode ?? -32002;
        sendJson(res, 200, {
          jsonrpc: '2.0',
          id: rpcReq.id ?? null,
          error: {
            code,
            message:
              code === -32003
                ? `ProofGate Circuit Breaker OPEN (-32003): ${verdict.oneLineReason}`
                : `ProofGate Pre-Execution Firewall BLOCKED (${verdict.verdict}): ${verdict.headline}`,
            data: blockedPayload(verdict),
          },
        });
        return;
      }
      verdictHeaders = {
        'X-ProofGate-Verdict': verdict.verdict,
        'X-ProofGate-Simulation-Engine': verdict.simulation?.engine ?? 'static-deterministic',
        'X-ProofGate-Receipt-Hash': receipt.receiptHash,
        'X-ProofGate-Merkle-Root': ledger.getMerkleRootHash(),
      };
    }

    // Forward allowed or read-only JSON-RPC calls to upstream Solana RPC
    try {
      const upstreamResp = await fetch(opts.upstreamUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: rawBody,
      });
      const respText = await upstreamResp.text();
      res.writeHead(upstreamResp.status, { 'Content-Type': 'application/json', ...verdictHeaders });
      res.end(respText);
    } catch (e) {
      sendJson(res, 502, {
        jsonrpc: '2.0',
        id: rpcReq.id ?? null,
        error: {
          code: -32603,
          message: `Upstream RPC error: ${e instanceof Error ? e.message : String(e)}`,
        },
      });
    }
  });

  server.listen(opts.port, opts.host ?? '127.0.0.1');
  return { server, ledger, runtimeGuard };
}

function failClosedSim(
  verdict: NormalizedVerdict,
  profile: ReturnType<typeof getPolicyProfile>,
  ruleCode: string,
  title: string,
  err: unknown
): NormalizedVerdict {
  const detail = err instanceof Error ? err.message : String(err);
  const escalated =
    verdict.verdict === 'ALLOW'
      ? profile.highSeverityAction === 'REJECT'
        ? 'REJECT'
        : 'HOLD'
      : verdict.verdict;
  return attachClearSignAndExposure({
    ...verdict,
    verdict: escalated,
    riskScore: Math.max(verdict.riskScore, escalated === 'REJECT' ? 90 : 65),
    headline: verdict.verdict === 'ALLOW' ? `${escalated} (Fail-Closed): ${title}` : verdict.headline,
    oneLineReason:
      verdict.verdict === 'ALLOW'
        ? `Simulation failed (${detail}); refusing fail-open broadcast.`
        : verdict.oneLineReason,
    findings: [
      ...verdict.findings,
      {
        id: `rpc-guard-${ruleCode.toLowerCase()}`,
        ruleCode,
        severity: 'HIGH',
        title,
        summary: 'Refused to broadcast without verified pre-execution simulation.',
        technicalDetail: detail,
      },
    ],
  });
}
