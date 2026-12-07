import { NextRequest, NextResponse } from 'next/server';
import {
  Connection,
  Keypair,
  PublicKey,
  sendAndConfirmTransaction,
  Transaction,
  TransactionInstruction,
} from '@solana/web3.js';
import bs58 from 'bs58';
import {
  formatAnchorMemo,
  parseAnchorMemo,
  type PolicyProfileId,
} from '@proofgate/core';
import {
  exportServerEvidencePack,
  exportServerNdjson,
  exportServerReceiptBundle,
  getServerPublicKeys,
  getServerState,
} from '@/lib/server-ledger';
import { PINNED_GATE_SIGNER_PUBKEY_HEX } from '@/lib/pinned-key';

const MEMO_PROGRAM_ID = new PublicKey('MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr');
const DEVNET_RPC = process.env.SOLANA_DEVNET_RPC ?? 'https://api.devnet.solana.com';

function extractMemoFromRpcTx(txResult: Record<string, unknown>): string | null {
  // Verify actual SPL Memo Program instruction data directly (NEVER trust spoofable meta.logMessages!)
  const txObj = txResult.transaction as
    | { message?: { instructions?: Array<{ programId?: string; parsed?: unknown; data?: string }> } }
    | undefined;
  const instructions = txObj?.message?.instructions ?? [];
  const memoIds = new Set([
    'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr',
    'Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo',
  ]);
  for (const ix of instructions) {
    if (!ix.programId || !memoIds.has(ix.programId)) continue;
    if (typeof ix.parsed === 'string' && ix.parsed.trim().startsWith('proofgate-v2|')) {
      return ix.parsed.trim();
    }
    if (typeof ix.data === 'string' && ix.data.length > 0) {
      try {
        const decoded = Buffer.from(bs58.decode(ix.data)).toString('utf8').trim();
        if (decoded.startsWith('proofgate-v2|')) return decoded;
      } catch {
        // ignore non-base58
      }
    }
  }
  return null;
}

/**
 * GET /api/anchor
 * - Without ?tx: returns server public keys + live signed EvidencePack (with RFC 6962 Merkle proofs)
 * - With ?tx=<devnet_sig>: fetches tx live from Solana Devnet RPC and parses SPL Memo anchor bytes
 */
export async function GET(req: NextRequest) {
  try {
    const txSig = req.nextUrl.searchParams.get('tx')?.trim();
    if (txSig) {
      const resp = await fetch(DEVNET_RPC, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'getTransaction',
          params: [txSig, { encoding: 'jsonParsed', maxSupportedTransactionVersion: 0, commitment: 'confirmed' }],
        }),
      });
      const json = (await resp.json()) as { result?: Record<string, unknown> | null };
      if (!json.result) {
        return NextResponse.json(
          { error: `Devnet transaction ${txSig} not found.` },
          { status: 404 }
        );
      }
      const memoText = extractMemoFromRpcTx(json.result);
      const parsed = memoText ? parseAnchorMemo(memoText) : null;
      // Strict anti-TOFU check: ONLY matches compile-time pinned production public key prefix (no livePubKey fallback!)
      const signerPinMatched = Boolean(
        parsed &&
          parsed.signerPubKeyPrefix.toLowerCase() === PINNED_GATE_SIGNER_PUBKEY_HEX.slice(0, 16)
      );
      return NextResponse.json({
        verifiedOnChain: Boolean(parsed),
        signerPinMatched,
        pinnedGateSignerPrefix: PINNED_GATE_SIGNER_PUBKEY_HEX.slice(0, 16),
        signature: txSig,
        slot: json.result.slot ?? null,
        memoText,
        parsedAnchor: parsed,
        explorerUrl: `https://solscan.io/tx/${txSig}?cluster=devnet`,
      });
    }

    const format = req.nextUrl.searchParams.get('format');
    if (format === 'ndjson') {
      const verdictParam = req.nextUrl.searchParams.get('verdict');
      const ndjson = exportServerNdjson({
        verdict:
          verdictParam === 'ALLOW' || verdictParam === 'HOLD' || verdictParam === 'REJECT'
            ? verdictParam
            : undefined,
      });
      return new NextResponse(ndjson, {
        status: 200,
        headers: { 'Content-Type': 'application/x-ndjson; charset=utf-8' },
      });
    }

    const bundleSeqParam = req.nextUrl.searchParams.get('bundleSeq');
    if (bundleSeqParam !== null) {
      const seqNum = Number(bundleSeqParam);
      try {
        const bundle = exportServerReceiptBundle(seqNum);
        return NextResponse.json(bundle, {
          headers: { 'Content-Type': 'application/vnd.proofgate.bundle.v1+json' },
        });
      } catch (e) {
        return NextResponse.json(
          { error: e instanceof Error ? e.message : String(e) },
          { status: 404 }
        );
      }
    }

    const pack = exportServerEvidencePack();
    const checkpoint = pack.checkpoint;
    const memoText = checkpoint ? formatAnchorMemo(checkpoint) : null;
    return NextResponse.json({
      serverPubKeys: getServerPublicKeys(),
      evidencePack: pack,
      anchorMemoText: memoText,
      devnetAnchorConfigured: Boolean(process.env.PROOFGATE_DEVNET_PAYER_SECRET),
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : String(err) },
      { status: 500 }
    );
  }
}

/**
 * POST /api/anchor
 * Creates a fresh Signed Checkpoint & SPL Memo payload (`proofgate-v2|<pub16>|<treeSize>|<rejected>|<merkleRoot>`).
 * - If server has `PROOFGATE_DEVNET_PAYER_SECRET`, broadcasts live to Solana Devnet and attaches the Solscan link!
 * - Otherwise returns the exact unsigned SPL Memo `anchorTxBase64` so any Devnet wallet can broadcast it.
 */
export async function POST(req: NextRequest) {
  try {
    const body = (await req.json().catch(() => ({}))) as {
      policyProfileId?: PolicyProfileId;
      payerPubkey?: string;
    };
    const { ledger } = getServerState();
    const checkpoint = ledger.createSignedCheckpoint();
    const memoText = formatAnchorMemo(checkpoint);

    const memoIx = (signerPubkey: PublicKey) =>
      new TransactionInstruction({
        programId: MEMO_PROGRAM_ID,
        keys: [{ pubkey: signerPubkey, isSigner: true, isWritable: false }],
        data: Buffer.from(memoText, 'utf8'),
      });

    const payerSecret = process.env.PROOFGATE_DEVNET_PAYER_SECRET?.trim();
    if (payerSecret) {
      const conn = new Connection(DEVNET_RPC, 'confirmed');
      const secretBytes = payerSecret.startsWith('[')
        ? Uint8Array.from(JSON.parse(payerSecret) as number[])
        : bs58.decode(payerSecret);
      const payer = Keypair.fromSecretKey(secretBytes);
      const tx = new Transaction().add(memoIx(payer.publicKey));
      const signature = await sendAndConfirmTransaction(conn, tx, [payer], {
        commitment: 'confirmed',
      });
      const slot = await conn.getSlot('confirmed');
      const explorerUrl = `https://solscan.io/tx/${signature}?cluster=devnet`;
      ledger.setOnChainAnchor({
        network: 'solana-devnet',
        signature,
        slot,
        memoText,
        explorerUrl,
        anchoredAtIso: new Date().toISOString(),
      });
      return NextResponse.json({
        broadcasted: true,
        signature,
        slot,
        memoText,
        explorerUrl,
        evidencePack: exportServerEvidencePack(body.policyProfileId),
        serverPubKeys: getServerPublicKeys(),
      });
    }

    // Build unsigned ready-to-sign Devnet SPL Memo tx
    const conn = new Connection(DEVNET_RPC, 'confirmed');
    const payerPk = body.payerPubkey
      ? new PublicKey(body.payerPubkey)
      : Keypair.generate().publicKey;
    const latest = await conn.getLatestBlockhash('confirmed').catch(() => ({
      blockhash: '11111111111111111111111111111111',
    }));
    const unsignedTx = new Transaction({
      feePayer: payerPk,
      recentBlockhash: latest.blockhash,
    }).add(memoIx(payerPk));

    return NextResponse.json({
      broadcasted: false,
      memoText,
      checkpoint,
      anchorTxBase64: unsignedTx
        .serialize({ requireAllSignatures: false, verifySignatures: false })
        .toString('base64'),
      evidencePack: exportServerEvidencePack(body.policyProfileId),
      serverPubKeys: getServerPublicKeys(),
      note: 'Signed checkpoint & RFC 6962 Merkle root ready. Configure PROOFGATE_DEVNET_PAYER_SECRET for one-click server broadcast or sign anchorTxBase64 in any Solana Devnet wallet.',
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : String(err) },
      { status: 500 }
    );
  }
}
