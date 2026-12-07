import { NextResponse } from 'next/server';
import {
  enrichWithSolanaSimulation,
  EvidenceLedger,
  getPolicyProfile,
  inspectRequest,
  type PolicyProfileId,
} from '@proofgate/core';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

function getRpcCandidates(cluster: string): string[] {
  if (cluster === 'mainnet-beta') {
    const urls = [
      process.env.SOLANA_MAINNET_RPC_URL,
      'https://api.mainnet-beta.solana.com',
      'https://solana-rpc.publicnode.com',
    ].filter((u): u is string => Boolean(u && u.trim()));
    return Array.from(new Set(urls));
  }
  if (cluster === 'surfpool-local') {
    return ['http://127.0.0.1:8899'];
  }
  const urls = [
    process.env.SOLANA_DEVNET_RPC_URL,
    'https://api.devnet.solana.com',
  ].filter((u): u is string => Boolean(u && u.trim()));
  return Array.from(new Set(urls));
}

export async function POST(request: Request) {
  try {
    const body = (await request.json()) as {
      solanaTxBase64?: string;
      cluster?: 'devnet' | 'mainnet-beta' | 'surfpool-local';
      policyProfileId?: PolicyProfileId;
      displayedIntent?: string;
      expectedActions?: string[];
    };

    if (!body.solanaTxBase64?.trim()) {
      return NextResponse.json(
        { error: 'solanaTxBase64 is required for live simulation.' },
        { status: 400 }
      );
    }

    const cluster = body.cluster ?? 'devnet';
    const profile = getPolicyProfile(body.policyProfileId ?? 'busan-sto-custody');

    const staticVerdict = inspectRequest({
      chain: 'solana',
      policyProfileId: profile.id,
      displayedIntent: body.displayedIntent ?? 'Live Solana RPC Simulation',
      expectedActions: body.expectedActions,
      solanaTxBase64: body.solanaTxBase64.trim(),
    });

    const candidates = getRpcCandidates(cluster);
    let lastError: unknown = null;
    for (const rpcUrl of candidates) {
      try {
        const enriched = await enrichWithSolanaSimulation(
          staticVerdict,
          body.solanaTxBase64.trim(),
          rpcUrl,
          profile,
          `solana-${cluster}`
        );
        const ledger = new EvidenceLedger();
        const receipt = ledger.issueReceipt(enriched);
        return NextResponse.json({
          verdict: { ...enriched, evidenceReceipt: receipt },
        });
      } catch (err) {
        lastError = err;
      }
    }

    const errMsg = lastError instanceof Error ? lastError.message : 'Solana RPC simulation failed';
    return NextResponse.json(
      {
        error:
          cluster === 'surfpool-local'
            ? 'Surfpool local fork (127.0.0.1:8899) is only reachable when running ProofGate locally.'
            : `${errMsg}.`,
      },
      { status: 502 }
    );
  } catch (err) {
    return NextResponse.json(
      {
        error: err instanceof Error ? err.message : 'Solana RPC simulation failed',
      },
      { status: 502 }
    );
  }
}
