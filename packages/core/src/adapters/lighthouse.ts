import { PublicKey, Transaction, TransactionInstruction } from '@solana/web3.js';
import { LIGHTHOUSE_PROGRAM_ID } from './solana.js';

/**
 * 100% MIT-clean binary encoder for Solana Lighthouse Program (L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95).
 * Verified exact Borsh enum layout from Lighthouse `instruction.rs` & `account_info.rs`:
 *   [disc=5 AssertAccountInfo][log_level=0 Silent][AccountInfoAssertion variant...]
 *     - Variant 0 (Lamports): [0x00][u64 LE value][IntegerOperator: 4='>=']
 *     - Variant 2 (Owner):    [0x02][expectedOwner 32B][EquatableOperator: 0='==']
 */

const LIGHTHOUSE_PUBKEY = new PublicKey(LIGHTHOUSE_PROGRAM_ID);

export const LIGHTHOUSE_LOG_SILENT = 0;
export const LIGHTHOUSE_DISC_ASSERT_ACCOUNT_INFO = 5;

export function encodeLighthouseAssertOwnerData(expectedOwner: PublicKey): Uint8Array {
  const out = new Uint8Array(1 + 1 + 1 + 32 + 1);
  out[0] = LIGHTHOUSE_DISC_ASSERT_ACCOUNT_INFO; // 5 = AssertAccountInfo
  out[1] = LIGHTHOUSE_LOG_SILENT; // 0 = Silent
  out[2] = 2; // AccountInfoAssertion::Owner
  out.set(expectedOwner.toBytes(), 3);
  out[35] = 0; // EquatableOperator::Equal
  return out;
}

export function encodeLighthouseAssertMinLamportsData(minLamports: bigint): Uint8Array {
  const out = new Uint8Array(1 + 1 + 1 + 8 + 1);
  out[0] = LIGHTHOUSE_DISC_ASSERT_ACCOUNT_INFO; // 5 = AssertAccountInfo
  out[1] = LIGHTHOUSE_LOG_SILENT; // 0 = Silent
  out[2] = 0; // AccountInfoAssertion::Lamports
  let v = minLamports < 0n ? 0n : minLamports;
  for (let i = 0; i < 8; i++) {
    out[3 + i] = Number(v & 0xffn);
    v >>= 8n;
  }
  out[11] = 4; // IntegerOperator::GreaterThanOrEqual (>=)
  return out;
}

export function buildLighthouseAssertOwnerIx(
  targetAccount: PublicKey,
  expectedOwner: PublicKey
): TransactionInstruction {
  return new TransactionInstruction({
    programId: LIGHTHOUSE_PUBKEY,
    keys: [{ pubkey: targetAccount, isSigner: false, isWritable: false }],
    data: Buffer.from(encodeLighthouseAssertOwnerData(expectedOwner)),
  });
}

export function buildLighthouseAssertMinLamportsIx(
  targetAccount: PublicKey,
  minLamports: bigint
): TransactionInstruction {
  return new TransactionInstruction({
    programId: LIGHTHOUSE_PUBKEY,
    keys: [{ pubkey: targetAccount, isSigner: false, isWritable: false }],
    data: Buffer.from(encodeLighthouseAssertMinLamportsData(minLamports)),
  });
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Appends real binary Lighthouse AssertAccountInfo::Owner & MinLamports guard instructions
 * to an unsigned Legacy Solana transaction and returns the guarded Base64 wire tx!
 */
export function appendLighthouseGuardsToLegacyTx(
  txBase64: string,
  targetAccountStr: string,
  expectedOwnerStr: string,
  minLamports?: bigint
): {
  guardedTxBase64: string;
  ownerAssertionHex: string;
  lamportsAssertionHex?: string;
} {
  const raw = Buffer.from(txBase64.trim(), 'base64');
  const tx = Transaction.from(raw);
  const target = new PublicKey(targetAccountStr);
  const owner = new PublicKey(expectedOwnerStr);

  const ownerIx = buildLighthouseAssertOwnerIx(target, owner);
  tx.add(ownerIx);
  const ownerAssertionHex = bytesToHex(new Uint8Array(ownerIx.data));

  let lamportsAssertionHex: string | undefined;
  if (minLamports !== undefined) {
    const lampIx = buildLighthouseAssertMinLamportsIx(target, minLamports);
    tx.add(lampIx);
    lamportsAssertionHex = bytesToHex(new Uint8Array(lampIx.data));
  }

  const guardedTxBase64 = tx
    .serialize({ requireAllSignatures: false, verifySignatures: false })
    .toString('base64');

  return {
    guardedTxBase64,
    ownerAssertionHex,
    lamportsAssertionHex,
  };
}
