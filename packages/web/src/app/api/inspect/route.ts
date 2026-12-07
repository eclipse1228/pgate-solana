import { NextRequest, NextResponse } from 'next/server';
import { inspectRequest, type InspectRequest } from '@proofgate/core';
import { exportServerEvidencePack, getServerPublicKeys, getServerState } from '@/lib/server-ledger';

export async function POST(req: NextRequest) {
  try {
    const body = (await req.json()) as InspectRequest;
    if (!body || !body.chain) {
      return NextResponse.json(
        { error: 'Missing required field `chain` (solana | evm | sui | agent)' },
        { status: 400 }
      );
    }
    const { ledger } = getServerState();
    const verdict = inspectRequest(body, ledger);
    return NextResponse.json({
      verdict,
      evidencePack: exportServerEvidencePack(body.policyProfileId),
      serverPubKeys: getServerPublicKeys(),
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : String(err) },
      { status: 500 }
    );
  }
}
