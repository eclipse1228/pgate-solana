import { NextResponse } from 'next/server';
import {
  EvidenceLedger,
  inspectRequest,
  type InspectRequest,
} from '@proofgate/core';

export async function POST(request: Request) {
  try {
    const body = (await request.json()) as InspectRequest;
    const ledger = new EvidenceLedger();
    const verdict = inspectRequest(body, ledger);
    return NextResponse.json({
      verdict,
      evidencePack: ledger.exportPack(),
    });
  } catch (err) {
    return NextResponse.json(
      {
        error: err instanceof Error ? err.message : 'Failed to evaluate payload',
      },
      { status: 400 }
    );
  }
}
