import { NextRequest, NextResponse } from 'next/server';
import bs58 from 'bs58';
import {
  attachClearSignAndExposure,
  canonicalJson,
  computePolicyHash,
  decodeSolanaWireTransaction,
  enrichWithSolanaSimulation,
  evaluateVerdict,
  fetchSolanaTokenUsdPrices,
  getPolicyProfile,
  inspectRequest,
  resolveIncidents,
  SCOPE_BOUNDARY,
  sha256Hex,
  type AuditContext,
  type NormalizedVerdict,
  type PolicyProfileId,
  type Severity,
} from '@proofgate/core';
import {
  exportServerEvidencePack,
  getServerPublicKeys,
  getServerState,
  getSessionRuntimeGuard,
} from '@/lib/server-ledger';

const SIM_RPC =
  process.env.SOLANA_MAINNET_RPC ??
  process.env.SOLANA_DEVNET_RPC ??
  'https://api.mainnet-beta.solana.com';

function toBase64(raw: string, encoding?: string): string {
  if ((encoding ?? '').toLowerCase() === 'base64') return raw.trim();
  try {
    return Buffer.from(bs58.decode(raw.trim())).toString('base64');
  } catch {
    return raw.trim();
  }
}

function highestSeverity(v: NormalizedVerdict): Severity {
  const r: Record<Severity, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
  let best: Severity = 'INFO';
  for (const f of v.findings) if (r[f.severity] > r[best]) best = f.severity;
  return best;
}

function extractSolOut(v: NormalizedVerdict): number {
  let sol = 0;
  for (const d of v.assetDeltas) {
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
 * Web-accessible JSON-RPC Pre-Execution Firewall endpoint (mirrors `proofgate rpc-guard`).
 * Enforces deterministic static audit + RPC simulation + session-scoped Rolling Velocity Budget
 * + Hypernative-style Automatic Circuit Breaker (-32003) + RFC 6962 / C2SP receipt logging.
 */
export async function POST(req: NextRequest) {
  try {
    const rawBody = (await req.json()) as unknown;
    if (Array.isArray(rawBody) || !rawBody || typeof rawBody !== 'object') {
      return NextResponse.json(
        {
          intercepted: true,
          blocked: true,
          rpcResponse: {
            jsonrpc: '2.0',
            id: null,
            error: {
              code: -32600,
              message: 'ProofGate RPC-Guard blocked JSON-RPC batch/non-object request fail-closed.',
            },
          },
        },
        { status: 400 }
      );
    }

    const body = rawBody as {
      action?: 'pause' | 'reset' | 'status';
      clearVelocity?: boolean;
      jsonrpc?: string;
      id?: unknown;
      method?: string;
      params?: unknown[];
      policyProfileId?: PolicyProfileId;
      allowedDestinations?: string[];
      simulate?: boolean;
      cluster?: 'mainnet-beta' | 'devnet';
    };

    const profileId: PolicyProfileId = body.policyProfileId ?? 'ai-agent-x402';
    const sessionId =
      req.headers.get('x-proofgate-session')?.trim() ||
      req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
      'web-demo';
    const agentId = req.headers.get('x-proofgate-agent-id')?.trim().slice(0, 64) || undefined;
    const runtimeGuard = getSessionRuntimeGuard(sessionId, profileId);

    // Operator Circuit Breaker control actions (scoped strictly to caller's session)
    if (body.action === 'status') {
      return NextResponse.json({ ok: true, runtimeGuard: runtimeGuard.getStatus() });
    }
    if (body.action === 'pause') {
      runtimeGuard.pause('Manual emergency pause triggered from ProofGate Console');
      return NextResponse.json({ ok: true, runtimeGuard: runtimeGuard.getStatus() });
    }
    if (body.action === 'reset') {
      runtimeGuard.reset(Date.now(), body.clearVelocity !== false);
      return NextResponse.json({ ok: true, runtimeGuard: runtimeGuard.getStatus() });
    }

    const method = body.method ?? 'sendTransaction';
    const params = Array.isArray(body.params) ? body.params : [];
    const rawTx = typeof params[0] === 'string' ? params[0] : '';
    const cfg = (params[1] && typeof params[1] === 'object' ? params[1] : {}) as {
      encoding?: string;
    };

    if (!rawTx) {
      return NextResponse.json(
        {
          jsonrpc: '2.0',
          id: body.id ?? 1,
          error: { code: -32602, message: 'Missing serialized transaction in params[0]' },
        },
        { status: 400 }
      );
    }

    const txBase64 = toBase64(rawTx, cfg.encoding);
    const { ledger } = getServerState();
    const profile = getPolicyProfile(profileId);
    const isBroadcast = method === 'sendTransaction';

    let feePayer = 'web-demo-agent';
    let mints: string[] = [];
    try {
      const dec = decodeSolanaWireTransaction(txBase64);
      feePayer = dec.feePayer || 'web-demo-agent';
      mints = Array.from(
        new Set(dec.instructions.filter((ix) => ix.accounts.length >= 2).map((ix) => ix.accounts[1]))
      );
    } catch {
      // handled fail-closed below
    }
    const signerKey = agentId || feePayer;

    // 0. Pre-Execution Circuit Breaker Gate (-32003)
    if (isBroadcast) {
      const cb = runtimeGuard.checkCircuitBreaker();
      if (cb.open && cb.finding) {
        const cbVerdict = attachClearSignAndExposure({
          verdict: 'REJECT',
          chain: 'solana',
          policyProfileId: profile.id,
          policyHash: computePolicyHash(profile),
          payloadHash: sha256Hex(canonicalJson({ solanaTxBase64: txBase64, method })),
          headline: `CIRCUIT BREAKER OPEN (-32003): ${cb.finding.title}`,
          oneLineReason: cb.reason ?? cb.finding.summary,
          riskScore: 100,
          offlineDeterministic: true,
          llmUsedInVerdict: false,
          failClosed: true,
          latencyMs: 0.05,
          intentDiff: {
            displayedUiIntent: `AI Agent JSON-RPC ${method} intercepted by ProofGate RPC-Guard`,
            actualExecutedSummary: 'Emergency Circuit Breaker OPEN — outbound execution locked',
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
        const receipt = ledger.issueReceipt(cbVerdict, undefined, {
          policyVersion: profile.policyVersion ?? '2026.12.2',
          policyName: profile.name,
          actor: { type: 'ai-agent', id: signerKey, feePayer },
          financials: {},
          simulationEngine: 'static-only',
          highestSeverity: 'CRITICAL',
          velocitySnapshot: runtimeGuard.getVelocitySnapshot(signerKey),
        });
        const evidencePack = exportServerEvidencePack(profileId);
        return NextResponse.json({
          intercepted: true,
          blocked: true,
          rpcResponse: {
            jsonrpc: '2.0',
            id: body.id ?? 1,
            error: {
              code: -32003,
              message: `ProofGate Circuit Breaker OPEN (-32003): ${cbVerdict.oneLineReason}`,
              data: {
                verdict: 'REJECT',
                riskScore: 100,
                ruleCodes: receipt.ruleCodes,
                receiptSeq: receipt.seq,
                receiptHash: receipt.receiptHash,
                merkleRootHash: evidencePack.merkleRootHash,
                signerPubKeyHex: ledger.publicKeyHex,
              },
            },
          },
          verdict: { ...cbVerdict, evidenceReceipt: receipt },
          runtimeGuard: runtimeGuard.getStatus(signerKey),
          evidencePack,
          serverPubKeys: getServerPublicKeys(),
        });
      }
    }

    let tokenUsdPrices: Record<string, { usdPrice: number; decimals?: number; symbol?: string }> | undefined;
    try {
      tokenUsdPrices = await fetchSolanaTokenUsdPrices(mints, { timeoutMs: 1200 });
    } catch {
      tokenUsdPrices = undefined;
    }

    let baseVerdict = inspectRequest({
      chain: 'solana',
      policyProfileId: profileId,
      displayedIntent: `AI Agent JSON-RPC ${method} intercepted by ProofGate RPC-Guard`,
      allowedDestinations: body.allowedDestinations,
      tokenUsdPrices,
      solanaTxBase64: txBase64,
    });

    if (body.simulate !== false) {
      const rpcUrl =
        body.cluster === 'devnet'
          ? (process.env.SOLANA_DEVNET_RPC ?? 'https://api.devnet.solana.com')
          : SIM_RPC;
      try {
        baseVerdict = await enrichWithSolanaSimulation(
          baseVerdict,
          txBase64,
          rpcUrl,
          profile,
          body.cluster ?? 'mainnet-beta'
        );
      } catch {
        // Monotonic fail-closed
      }
    }

    // Rolling-Window Velocity Check (blocks salami-slicing under per-tx $250 cap!)
    const usdOutflow = baseVerdict.estimatedUsdOutflow ?? 0;
    const solOutflow = extractSolOut(baseVerdict);
    const velCheck = runtimeGuard.checkVelocity({ signerKey, usdOutflow, solOutflow });
    if (velCheck.exceeded) {
      const mergedFindings = [...velCheck.findings, ...baseVerdict.findings];
      const { verdict: nextVerdict, riskScore: nextScore } = evaluateVerdict(
        mergedFindings,
        profile,
        baseVerdict.verdict
      );
      baseVerdict = attachClearSignAndExposure({
        ...baseVerdict,
        verdict: nextVerdict,
        riskScore: nextScore,
        headline: `REJECTED (Velocity Guard): ${velCheck.findings[0].title}`,
        oneLineReason: velCheck.findings[0].summary,
        findings: mergedFindings,
        incidentMatches: resolveIncidents(mergedFindings),
      });
    }

    let velSnapshot = velCheck.projected;
    if (isBroadcast) {
      velSnapshot = runtimeGuard.commitOutcome({
        signerKey,
        usdOutflow,
        solOutflow,
        verdict: baseVerdict.verdict,
      }).snapshot;
    } else {
      velSnapshot = runtimeGuard.getVelocitySnapshot(signerKey);
    }

    const auditCtx: AuditContext = {
      policyVersion: profile.policyVersion ?? '2026.12.2',
      policyName: profile.name,
      actor: { type: 'ai-agent', id: signerKey, feePayer },
      financials: {
        estimatedUsdOutflow: usdOutflow > 0 ? usdOutflow : undefined,
        solOutflow: solOutflow > 0 ? solOutflow : undefined,
      },
      simulationEngine: baseVerdict.simulation?.engine ?? 'static-only',
      highestSeverity: highestSeverity(baseVerdict),
      velocitySnapshot: velSnapshot,
    };

    const receipt = ledger.issueReceipt(baseVerdict, undefined, auditCtx);
    const verdict = { ...baseVerdict, evidenceReceipt: receipt };
    const evidencePack = exportServerEvidencePack(profileId);
    const guardStatus = runtimeGuard.getStatus(signerKey);

    if (verdict.verdict !== 'ALLOW') {
      return NextResponse.json({
        intercepted: true,
        blocked: true,
        rpcResponse: {
          jsonrpc: '2.0',
          id: body.id ?? 1,
          error: {
            code: -32002,
            message: `ProofGate Pre-Broadcast Firewall BLOCKED (${verdict.verdict}): ${verdict.headline}`,
            data: {
              verdict: verdict.verdict,
              riskScore: verdict.riskScore,
              ruleCodes: receipt.ruleCodes,
              simulationEngine: verdict.simulation?.engine ?? 'static-deterministic',
              stateDiffs: verdict.simulation?.stateDiffs ?? [],
              receiptSeq: receipt.seq,
              receiptHash: receipt.receiptHash,
              merkleRootHash: evidencePack.merkleRootHash,
              signerPubKeyHex: ledger.publicKeyHex,
            },
          },
        },
        verdict,
        runtimeGuard: guardStatus,
        evidencePack,
        serverPubKeys: getServerPublicKeys(),
      });
    }

    return NextResponse.json({
      intercepted: true,
      blocked: false,
      rpcResponse: {
        jsonrpc: '2.0',
        id: body.id ?? 1,
        result: {
          status: 'FORWARD_PERMITTED_DRY_RUN',
          verdict: 'ALLOW',
          receiptHash: receipt.receiptHash,
          merkleRootHash: evidencePack.merkleRootHash,
        },
      },
      verdict,
      runtimeGuard: guardStatus,
      evidencePack,
      serverPubKeys: getServerPublicKeys(),
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : String(err) },
      { status: 500 }
    );
  }
}
