import { NextRequest, NextResponse } from 'next/server';
import {
  Connection,
  PublicKey,
  Transaction,
  TransactionInstruction,
} from '@solana/web3.js';
import {
  inspectRequest,
  isValidSolanaAddress,
  type EvidencePack,
  type EvidenceReceipt,
  type NormalizedVerdict,
  type PolicyProfileId,
} from '@proofgate/core';
import { exportServerEvidencePack, getServerPublicKeys, getServerState } from '@/lib/server-ledger';

const TOKEN_PROGRAM_ID_STR = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const TOKEN_2022_PROGRAM_ID_STR = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';
const ALLOWED_TOKEN_PROGRAMS = new Set<string>([
  TOKEN_PROGRAM_ID_STR,
  TOKEN_2022_PROGRAM_ID_STR,
]);

// Official SPL Token & Token-2022 TokenInstruction::Revoke opcode (1 byte: 0x05)
const SPL_TOKEN_REVOKE_OPCODE = 5;
const MAX_REVOKE_ACCOUNTS = 15;
const OFFLINE_FALLBACK_BLOCKHASH = '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi';

const MAINNET_RPCS = [
  process.env.SOLANA_MAINNET_RPC,
  'https://api.mainnet-beta.solana.com',
  'https://solana-rpc.publicnode.com',
].filter(Boolean) as string[];

const DEVNET_RPCS = [
  process.env.SOLANA_DEVNET_RPC,
  'https://api.devnet.solana.com',
].filter(Boolean) as string[];

async function fetchLatestBlockhashWithFallback(
  cluster: 'mainnet-beta' | 'devnet'
): Promise<{
  blockhash: string;
  lastValidBlockHeight: number | null;
  blockhashSource: 'live-rpc' | 'offline-fallback';
  blockhashNotice?: string;
}> {
  const urls = cluster === 'devnet' ? DEVNET_RPCS : MAINNET_RPCS;
  let lastErr: unknown = null;
  for (const url of urls) {
    try {
      const conn = new Connection(url, 'confirmed');
      const latest = await conn.getLatestBlockhash('confirmed');
      return {
        blockhash: latest.blockhash,
        lastValidBlockHeight: latest.lastValidBlockHeight,
        blockhashSource: 'live-rpc',
      };
    } catch (err) {
      lastErr = err;
    }
  }
  const errMsg = lastErr instanceof Error ? lastErr.message : String(lastErr ?? 'RPC unreachable');
  return {
    blockhash: OFFLINE_FALLBACK_BLOCKHASH,
    lastValidBlockHeight: null,
    blockhashSource: 'offline-fallback',
    blockhashNotice: `Live ${cluster} RPC blockhash unavailable (${errMsg}). Built with deterministic preview blockhash; refresh before on-chain broadcast.`,
  };
}

export interface RevokeTxAccountInput {
  tokenAccount: string;
  programId?: string;
}

export interface RevokeTxNormalizedAccount {
  tokenAccount: string;
  programId: string;
  isToken2022: boolean;
}

export interface RevokeTxResponse {
  ok: true;
  walletAddress: string;
  cluster: 'mainnet-beta' | 'devnet';
  txBase64: string;
  opcode: 5;
  instructionCount: number;
  recentBlockhash: string;
  lastValidBlockHeight: number | null;
  blockhashSource: 'live-rpc' | 'offline-fallback';
  blockhashNotice?: string;
  accounts: RevokeTxNormalizedAccount[];
  selfVerification: {
    verdict: 'ALLOW';
    riskScore: number;
    headline: string;
    oneLineReason: string;
    payloadHash: string;
    policyHash: string;
    latencyMs: number;
    receipt?: EvidenceReceipt;
  };
  verdict: NormalizedVerdict;
  evidencePack: EvidencePack;
  serverPubKeys: {
    gateSignerPubKeyHex: string;
    policyAdminPubKeyHex: string;
  };
}

/**
 * 100% Non-Custodial One-Click SPL Token / Token-2022 Delegate Revoke Transaction Builder.
 *
 * Security invariants:
 * - Strict allowlist: ONLY official SPL Token (`Tokenkeg...`) and Token-2022 (`TokenzQd...`) programs allowed.
 * - Strict opcode: ONLY `TokenInstruction::Revoke` (`opcode = 5`, 1-byte `[0x05]`), accounts `[source(w), owner(s)]`.
 * - Bounded batch size: 1..15 accounts per transaction.
 * - Fail-closed self-verification: runs the serialized unsigned wire transaction through `@proofgate/core`
 *   `inspectRequest(...)`, verifies `verdict === 'ALLOW'`, and attaches an Ed25519 + RFC 6962 receipt.
 */
export async function POST(req: NextRequest) {
  try {
    const body = (await req.json()) as {
      walletAddress?: string;
      cluster?: 'mainnet-beta' | 'devnet';
      accounts?: RevokeTxAccountInput[];
      policyProfileId?: PolicyProfileId;
    };

    const walletAddress = (body.walletAddress ?? '').trim();
    if (!walletAddress || !isValidSolanaAddress(walletAddress)) {
      return NextResponse.json(
        { error: 'Valid Solana base58 walletAddress is required.' },
        { status: 400 }
      );
    }

    if (!Array.isArray(body.accounts) || body.accounts.length === 0) {
      return NextResponse.json(
        { error: 'At least 1 token account is required in accounts[].' },
        { status: 400 }
      );
    }

    if (body.accounts.length > MAX_REVOKE_ACCOUNTS) {
      return NextResponse.json(
        { error: `Maximum ${MAX_REVOKE_ACCOUNTS} token accounts allowed per revoke transaction.` },
        { status: 400 }
      );
    }

    const normalizedAccounts: RevokeTxNormalizedAccount[] = [];
    const dedupe = new Set<string>();

    for (let i = 0; i < body.accounts.length; i++) {
      const raw = body.accounts[i];
      const tokenAccount = (raw?.tokenAccount ?? '').trim();
      if (!tokenAccount || !isValidSolanaAddress(tokenAccount)) {
        return NextResponse.json(
          { error: `Invalid Solana base58 tokenAccount at accounts[${i}].` },
          { status: 400 }
        );
      }

      const programId = (raw?.programId ?? '').trim() || TOKEN_PROGRAM_ID_STR;
      if (!ALLOWED_TOKEN_PROGRAMS.has(programId)) {
        return NextResponse.json(
          {
            error: `Unsupported programId at accounts[${i}]. Only SPL Token (${TOKEN_PROGRAM_ID_STR}) and Token-2022 (${TOKEN_2022_PROGRAM_ID_STR}) are permitted.`,
          },
          { status: 400 }
        );
      }

      const key = `${tokenAccount}:${programId}`;
      if (!dedupe.has(key)) {
        dedupe.add(key);
        normalizedAccounts.push({
          tokenAccount,
          programId,
          isToken2022: programId === TOKEN_2022_PROGRAM_ID_STR,
        });
      }
    }

    const cluster: 'mainnet-beta' | 'devnet' =
      body.cluster === 'devnet' ? 'devnet' : 'mainnet-beta';
    const profileId: PolicyProfileId = body.policyProfileId ?? 'retail-strict';

    const { blockhash, lastValidBlockHeight, blockhashSource, blockhashNotice } =
      await fetchLatestBlockhashWithFallback(cluster);

    const ownerPubkey = new PublicKey(walletAddress);
    const tx = new Transaction();
    tx.feePayer = ownerPubkey;
    tx.recentBlockhash = blockhash;

    for (const acct of normalizedAccounts) {
      tx.add(
        new TransactionInstruction({
          programId: new PublicKey(acct.programId),
          keys: [
            { pubkey: new PublicKey(acct.tokenAccount), isSigner: false, isWritable: true },
            { pubkey: ownerPubkey, isSigner: true, isWritable: false },
          ],
          data: Buffer.from([SPL_TOKEN_REVOKE_OPCODE]),
        })
      );
    }

    const serialized = tx.serialize({
      requireAllSignatures: false,
      verifySignatures: false,
    });
    const txBase64 = Buffer.from(serialized).toString('base64');

    // Deterministic self-verification via @proofgate/core + RFC 6962 signed receipt
    const { ledger } = getServerState();
    const selfVerdict = inspectRequest(
      {
        chain: 'solana',
        policyProfileId: profileId,
        displayedIntent: `Non-Custodial SPL/Token-2022 Delegate Revoke (${normalizedAccounts.length} account${normalizedAccounts.length > 1 ? 's' : ''})`,
        solanaTxBase64: txBase64,
      },
      ledger
    );

    if (selfVerdict.verdict !== 'ALLOW') {
      return NextResponse.json(
        {
          error: `Fail-closed self-verification refused revoke transaction (${selfVerdict.verdict}: ${selfVerdict.oneLineReason}).`,
          verdict: selfVerdict,
        },
        { status: 422 }
      );
    }

    const responsePayload: RevokeTxResponse = {
      ok: true,
      walletAddress,
      cluster,
      txBase64,
      opcode: SPL_TOKEN_REVOKE_OPCODE,
      instructionCount: normalizedAccounts.length,
      recentBlockhash: blockhash,
      lastValidBlockHeight,
      blockhashSource,
      blockhashNotice,
      accounts: normalizedAccounts,
      selfVerification: {
        verdict: 'ALLOW',
        riskScore: selfVerdict.riskScore,
        headline: selfVerdict.headline,
        oneLineReason: selfVerdict.oneLineReason,
        payloadHash: selfVerdict.payloadHash,
        policyHash: selfVerdict.policyHash,
        latencyMs: selfVerdict.latencyMs,
        receipt: selfVerdict.evidenceReceipt,
      },
      verdict: selfVerdict,
      evidencePack: exportServerEvidencePack(profileId),
      serverPubKeys: getServerPublicKeys(),
    };

    return NextResponse.json(responsePayload);
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : String(err) },
      { status: 500 }
    );
  }
}
