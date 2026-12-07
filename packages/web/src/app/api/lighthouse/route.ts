import { NextRequest, NextResponse } from 'next/server';
import { appendLighthouseGuardsToLegacyTx } from '@proofgate/core';

export async function POST(req: NextRequest) {
  try {
    const body = (await req.json()) as {
      solanaTxBase64?: string;
      targetAccount?: string;
      expectedOwner?: string;
      minLamports?: string | number;
    };

    if (!body.solanaTxBase64 || !body.targetAccount) {
      return NextResponse.json(
        { error: 'solanaTxBase64 and targetAccount are required' },
        { status: 400 }
      );
    }

    const expectedOwner = body.expectedOwner ?? '11111111111111111111111111111111';
    const minLamports =
      body.minLamports !== undefined ? BigInt(body.minLamports) : undefined;

    const result = appendLighthouseGuardsToLegacyTx(
      body.solanaTxBase64,
      body.targetAccount,
      expectedOwner,
      minLamports
    );

    return NextResponse.json(result);
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : String(err) },
      { status: 500 }
    );
  }
}
