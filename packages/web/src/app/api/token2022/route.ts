import { NextResponse } from 'next/server';
import {
  getPolicyProfile,
  inspectLiveToken2022Mint,
  isValidSolanaAddress,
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
      mintAddress?: string;
      cluster?: 'mainnet-beta' | 'devnet' | 'surfpool-local';
      policyProfileId?: PolicyProfileId;
    };

    const mintAddress = (body.mintAddress ?? '').trim();
    if (!mintAddress || !isValidSolanaAddress(mintAddress)) {
      return NextResponse.json(
        { error: 'Invalid Solana mint address (must be a valid base58 public key).' },
        { status: 400 }
      );
    }

    const cluster = body.cluster ?? 'mainnet-beta';
    const profile = getPolicyProfile(body.policyProfileId ?? 'busan-sto-custody');
    const candidates = getRpcCandidates(cluster);

    let lastError: unknown = null;
    for (const rpcUrl of candidates) {
      try {
        const verdict = await inspectLiveToken2022Mint(mintAddress, rpcUrl, profile, cluster);
        return NextResponse.json({ verdict, rpcCluster: cluster });
      } catch (err) {
        lastError = err;
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.includes('not found')) {
          return NextResponse.json({ error: msg }, { status: 404 });
        }
      }
    }

    const errMsg = lastError instanceof Error ? lastError.message : 'Live RPC inspection failed';
    return NextResponse.json(
      {
        error:
          cluster === 'surfpool-local'
            ? 'Surfpool local fork (127.0.0.1:8899) is only reachable when running ProofGate locally.'
            : `${errMsg}. (Public RPC may be rate-limited; configure SOLANA_MAINNET_RPC_URL for dedicated throughput.)`,
      },
      { status: 502 }
    );
  } catch (err) {
    return NextResponse.json(
      {
        error:
          err instanceof Error
            ? err.message
            : 'Live RPC Token-2022 mint inspection failed',
      },
      { status: 502 }
    );
  }
}
