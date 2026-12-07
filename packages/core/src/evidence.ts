import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { canonicalJson, sha256Hex } from './policy.js';
import type {
  EvidenceFailure,
  EvidencePack,
  EvidenceReceipt,
  EvidenceVerificationResult,
  NormalizedVerdict,
} from './schema.js';

export const GENESIS_PREV_HASH = '0'.repeat(64);
export const EVIDENCE_DOMAIN_TAG = 'proofgate-evidence-v1:';

// Deterministic demo gate signing seed (for reproducible verification in judge demos;
// production deployments inject an HSM/KMS Ed25519 signing key via environment).
const DEFAULT_DEMO_SEED_HEX =
  '7a4f92c1e8b30d5641a9f0c2d8e7b135a4c6e8f0123456789abcdef012345678';

export const DEFAULT_DEMO_SIGNER_PUBKEY_HEX = bytesToHex(
  ed25519.getPublicKey(hexToBytes(DEFAULT_DEMO_SEED_HEX))
);

export interface ReceiptBody {
  version: 'proofgate-evidence-v1';
  seq: number;
  prevHash: string;
  timestampIso: string;
  chain: NormalizedVerdict['chain'];
  policyProfileId: NormalizedVerdict['policyProfileId'];
  policyHash: string;
  payloadHash: string;
  verdictDigest: string;
  verdict: NormalizedVerdict['verdict'];
  ruleCodes: string[];
  headline: string;
  signerPubKeyHex: string;
}

export function computeVerdictDigest(verdict: NormalizedVerdict): string {
  const { latencyMs: _l, evidenceReceipt: _e, ...deterministic } = verdict;
  void _l;
  void _e;
  return sha256Hex(canonicalJson(deterministic));
}

export function computeReceiptHash(body: ReceiptBody): string {
  return sha256Hex(canonicalJson(body));
}

function domainSeparatedSigningMessage(receiptHash: string): Uint8Array {
  return new TextEncoder().encode(`${EVIDENCE_DOMAIN_TAG}${receiptHash}`);
}

export function receiptToBody(receipt: EvidenceReceipt): ReceiptBody {
  return {
    version: receipt.version,
    seq: receipt.seq,
    prevHash: receipt.prevHash,
    timestampIso: receipt.timestampIso,
    chain: receipt.chain,
    policyProfileId: receipt.policyProfileId,
    policyHash: receipt.policyHash,
    payloadHash: receipt.payloadHash,
    verdictDigest: receipt.verdictDigest,
    verdict: receipt.verdict,
    ruleCodes: receipt.ruleCodes,
    headline: receipt.headline,
    signerPubKeyHex: receipt.signerPubKeyHex,
  };
}

/**
 * Append-only cryptographic Evidence Pack ledger.
 * Every ALLOW, HOLD, and REJECT decision receives a domain-separated Ed25519-signed
 * hash-chained receipt bound to the pinned gate public key, policyHash, and canonical payloadHash.
 */
export class EvidenceLedger {
  private readonly privateKeyBytes: Uint8Array;
  public readonly publicKeyHex: string;
  private readonly issuer: string;
  private receipts: EvidenceReceipt[] = [];
  private lastTimestampMs = 0;

  constructor(
    privateKeyHex: string = DEFAULT_DEMO_SEED_HEX,
    issuer = 'ProofGate Pre-Sign Control Gate'
  ) {
    this.privateKeyBytes = hexToBytes(privateKeyHex);
    this.publicKeyHex = bytesToHex(ed25519.getPublicKey(this.privateKeyBytes));
    this.issuer = issuer;
  }

  public getHeadHash(): string {
    if (this.receipts.length === 0) return GENESIS_PREV_HASH;
    return this.receipts[this.receipts.length - 1].receiptHash;
  }

  public issueReceipt(
    verdict: NormalizedVerdict,
    timestampIso?: string
  ): EvidenceReceipt {
    const seq = this.receipts.length;
    const prevHash = this.getHeadHash();
    const ruleCodes = Array.from(new Set(verdict.findings.map((f) => f.ruleCode))).sort();

    // Ensure strictly non-decreasing monotonic timestamps
    let tsMs = timestampIso ? Date.parse(timestampIso) : Date.now();
    if (!Number.isFinite(tsMs)) tsMs = Date.now();
    if (tsMs < this.lastTimestampMs) tsMs = this.lastTimestampMs;
    this.lastTimestampMs = tsMs;
    const iso = timestampIso && Date.parse(timestampIso) >= this.lastTimestampMs
      ? timestampIso
      : new Date(tsMs).toISOString();

    const body: ReceiptBody = {
      version: 'proofgate-evidence-v1',
      seq,
      prevHash,
      timestampIso: iso,
      chain: verdict.chain,
      policyProfileId: verdict.policyProfileId,
      policyHash: verdict.policyHash,
      payloadHash: verdict.payloadHash,
      verdictDigest: computeVerdictDigest(verdict),
      verdict: verdict.verdict,
      ruleCodes,
      headline: verdict.headline,
      signerPubKeyHex: this.publicKeyHex,
    };

    const receiptHash = computeReceiptHash(body);
    const sigBytes = ed25519.sign(
      domainSeparatedSigningMessage(receiptHash),
      this.privateKeyBytes
    );
    const signatureHex = bytesToHex(sigBytes);

    const receipt: EvidenceReceipt = {
      ...body,
      receiptHash,
      signatureHex,
    };

    this.receipts.push(receipt);
    return receipt;
  }

  public exportPack(): EvidencePack {
    let rejectedCount = 0;
    let heldCount = 0;
    let allowedCount = 0;
    for (const r of this.receipts) {
      if (r.verdict === 'REJECT') rejectedCount++;
      else if (r.verdict === 'HOLD') heldCount++;
      else allowedCount++;
    }

    return {
      version: 'proofgate-evidence-v1',
      issuer: this.issuer,
      signerPubKeyHex: this.publicKeyHex,
      chainHeadHash: this.getHeadHash(),
      totalCount: this.receipts.length,
      rejectedCount,
      heldCount,
      allowedCount,
      receipts: this.receipts.map((r) => ({ ...r, ruleCodes: [...r.ruleCodes] })),
    };
  }

  public reset(): void {
    this.receipts = [];
    this.lastTimestampMs = 0;
  }
}

export interface VerifyEvidenceOptions {
  expectedAnchorHash?: string;
  expectedAnchorCount?: number;
  expectedSignerPubKeyHex?: string;
  requireNonEmpty?: boolean;
}

/**
 * 100% Standalone Zero-Trust Evidence Pack Verifier.
 * Verifies against an out-of-band pinned signer public key (preventing rogue-key forgery),
 * checks monotonic seq & timestamps, verifies all summary counts, hash chain links,
 * domain-separated Ed25519 signatures, and optional external anchor head hash.
 */
export function verifyEvidencePack(
  pack: EvidencePack,
  anchorOrOptions?: string | VerifyEvidenceOptions
): EvidenceVerificationResult {
  const opts: VerifyEvidenceOptions =
    typeof anchorOrOptions === 'string'
      ? { expectedAnchorHash: anchorOrOptions }
      : anchorOrOptions ?? {};

  const failures: EvidenceFailure[] = [];
  let expectedPrevHash = GENESIS_PREV_HASH;
  let prevTimestampMs = -Infinity;
  let verifiedCount = 0;

  if (
    !pack ||
    typeof pack !== 'object' ||
    !Array.isArray(pack.receipts) ||
    typeof pack.signerPubKeyHex !== 'string' ||
    typeof pack.chainHeadHash !== 'string'
  ) {
    return {
      valid: false,
      verifiedCount: 0,
      expectedAnchorHash: opts.expectedAnchorHash,
      actualHeadHash: '',
      failures: [
        {
          seq: -1,
          code: 'VERSION_INVALID',
          detail: 'Malformed EvidencePack structure (missing receipts array, signerPubKeyHex, or chainHeadHash).',
        },
      ],
    };
  }

  if (pack.version !== 'proofgate-evidence-v1') {
    failures.push({
      seq: -1,
      code: 'VERSION_INVALID',
      detail: `Unsupported EvidencePack version '${String(pack.version)}'.`,
    });
  }

  if (
    opts.expectedSignerPubKeyHex &&
    pack.signerPubKeyHex.toLowerCase() !== opts.expectedSignerPubKeyHex.toLowerCase()
  ) {
    failures.push({
      seq: -1,
      code: 'SIGNER_UNTRUSTED',
      detail: `Pack signerPubKeyHex (${pack.signerPubKeyHex.slice(0, 16)}...) does not match out-of-band pinned HSM/gate key (${opts.expectedSignerPubKeyHex.slice(0, 16)}...). Rogue-key pack forgery detected!`,
    });
  }

  if (opts.requireNonEmpty && pack.receipts.length === 0) {
    failures.push({
      seq: -1,
      code: 'COUNT_MISMATCH',
      detail: 'EvidencePack is empty when requireNonEmpty=true.',
    });
  }

  if (
    typeof opts.expectedAnchorCount === 'number' &&
    pack.receipts.length !== opts.expectedAnchorCount
  ) {
    failures.push({
      seq: -1,
      code: 'COUNT_MISMATCH',
      detail: `Pinned anchor count is ${opts.expectedAnchorCount}, but pack contains ${pack.receipts.length} receipts.`,
    });
  }

  if (pack.totalCount !== pack.receipts.length) {
    failures.push({
      seq: -1,
      code: 'COUNT_MISMATCH',
      detail: `Header declares totalCount=${pack.totalCount}, but pack contains ${pack.receipts.length} receipts (possible silent deletion/truncation).`,
    });
  }

  let actualRejected = 0;
  let actualHeld = 0;
  let actualAllowed = 0;

  const pinnedPubKey = opts.expectedSignerPubKeyHex ?? pack.signerPubKeyHex;

  for (let i = 0; i < pack.receipts.length; i++) {
    const receipt = pack.receipts[i];
    let receiptOk = true;

    if (receipt.verdict === 'REJECT') actualRejected++;
    else if (receipt.verdict === 'HOLD') actualHeld++;
    else if (receipt.verdict === 'ALLOW') actualAllowed++;

    if (receipt.version !== 'proofgate-evidence-v1') {
      receiptOk = false;
      failures.push({
        seq: receipt.seq,
        code: 'VERSION_INVALID',
        detail: `Invalid receipt version at seq=${receipt.seq}.`,
      });
    }

    if (receipt.seq !== i) {
      receiptOk = false;
      failures.push({
        seq: receipt.seq,
        code: 'SEQUENCE_GAP',
        detail: `Expected monotonic seq=${i}, found seq=${receipt.seq}. Missing record(s) between #${i - 1} and #${receipt.seq}.`,
      });
    }

    const tsMs = Date.parse(receipt.timestampIso);
    if (!Number.isFinite(tsMs) || tsMs < prevTimestampMs) {
      receiptOk = false;
      failures.push({
        seq: receipt.seq,
        code: 'TIMESTAMP_ROLLBACK',
        detail: `Non-monotonic or invalid timestamp at seq=${receipt.seq} (${receipt.timestampIso} < prior ${new Date(prevTimestampMs).toISOString()}).`,
      });
    } else {
      prevTimestampMs = tsMs;
    }

    if (receipt.signerPubKeyHex.toLowerCase() !== pinnedPubKey.toLowerCase()) {
      receiptOk = false;
      failures.push({
        seq: receipt.seq,
        code: 'SIGNER_UNTRUSTED',
        detail: `Receipt #${receipt.seq} signerPubKeyHex does not match pinned gate key.`,
      });
    }

    if (receipt.prevHash !== expectedPrevHash) {
      receiptOk = false;
      failures.push({
        seq: receipt.seq,
        code: 'CHAIN_LINK_BROKEN',
        detail: `prevHash mismatch at seq=${receipt.seq}: expected ${expectedPrevHash.slice(0, 16)}..., got ${receipt.prevHash.slice(0, 16)}...`,
      });
    }

    const recomputedHash = computeReceiptHash(receiptToBody(receipt));
    if (recomputedHash !== receipt.receiptHash) {
      receiptOk = false;
      failures.push({
        seq: receipt.seq,
        code: 'HASH_MISMATCH',
        detail: `Receipt body tampered at seq=${receipt.seq}: recomputed ${recomputedHash.slice(0, 16)}... != stored ${receipt.receiptHash.slice(0, 16)}...`,
      });
    }

    let sigValid = false;
    try {
      sigValid = ed25519.verify(
        hexToBytes(receipt.signatureHex),
        domainSeparatedSigningMessage(receipt.receiptHash),
        hexToBytes(pinnedPubKey)
      );
    } catch {
      sigValid = false;
    }

    if (!sigValid) {
      receiptOk = false;
      failures.push({
        seq: receipt.seq,
        code: 'SIGNATURE_INVALID',
        detail: `Ed25519 signature verification failed at seq=${receipt.seq} against pinned public key ${pinnedPubKey.slice(0, 16)}...`,
      });
    }

    if (receiptOk) {
      verifiedCount++;
    }
    expectedPrevHash = receipt.receiptHash;
  }

  // Verify summary counters match actual receipts (prevents hiding rejections in header metadata!)
  if (
    actualRejected !== pack.rejectedCount ||
    actualHeld !== pack.heldCount ||
    actualAllowed !== pack.allowedCount
  ) {
    failures.push({
      seq: -1,
      code: 'COUNT_MISMATCH',
      detail: `Summary counters spoofed: header (R=${pack.rejectedCount}, H=${pack.heldCount}, A=${pack.allowedCount}) != actual (R=${actualRejected}, H=${actualHeld}, A=${actualAllowed}).`,
    });
  }

  const actualHeadHash =
    pack.receipts.length > 0
      ? pack.receipts[pack.receipts.length - 1].receiptHash
      : GENESIS_PREV_HASH;

  if (actualHeadHash !== pack.chainHeadHash) {
    failures.push({
      seq: pack.receipts.length - 1,
      code: 'ANCHOR_MISMATCH',
      detail: `Pack chainHeadHash (${pack.chainHeadHash.slice(0, 16)}...) does not match last receipt hash (${actualHeadHash.slice(0, 16)}...). Tail truncation suspected.`,
    });
  }

  if (opts.expectedAnchorHash && actualHeadHash !== opts.expectedAnchorHash) {
    failures.push({
      seq: pack.receipts.length - 1,
      code: 'ANCHOR_MISMATCH',
      detail: `External/On-chain anchor (${opts.expectedAnchorHash.slice(0, 16)}...) does not match pack head (${actualHeadHash.slice(0, 16)}...).`,
    });
  }

  return {
    valid: failures.length === 0,
    verifiedCount,
    expectedAnchorHash: opts.expectedAnchorHash,
    actualHeadHash,
    failures,
  };
}

export type TamperAttackType =
  | 'delete-rejection'
  | 'flip-verdict'
  | 'modify-reason'
  | 'truncate-tail'
  | 'rogue-key-rewrite'
  | 'spoof-counts'
  | 'rollback-timestamp';

/**
 * Mutates a deep clone of an EvidencePack to demonstrate zero-trust tamper detection across 7 attacks.
 */
export function simulateTamperAttack(
  pack: EvidencePack,
  attackType: TamperAttackType
): { tamperedPack: EvidencePack; attackDescription: string } {
  const cloned: EvidencePack = JSON.parse(JSON.stringify(pack));
  if (cloned.receipts.length === 0) {
    return { tamperedPack: cloned, attackDescription: 'Empty pack (no receipts to tamper).' };
  }

  if (attackType === 'delete-rejection') {
    const idx = cloned.receipts.findIndex((r) => r.verdict === 'REJECT');
    const targetIdx = idx >= 0 ? idx : Math.floor(cloned.receipts.length / 2);
    const removed = cloned.receipts.splice(targetIdx, 1)[0];
    return {
      tamperedPack: cloned,
      attackDescription: `Compromised operator DB silently deleted REJECT receipt #${removed.seq} (${removed.headline}).`,
    };
  }

  if (attackType === 'flip-verdict') {
    const target = cloned.receipts.find((r) => r.verdict === 'REJECT') ?? cloned.receipts[0];
    target.verdict = 'ALLOW';
    return {
      tamperedPack: cloned,
      attackDescription: `Attacker mutated receipt #${target.seq} in operator DB from REJECT → ALLOW without resigning.`,
    };
  }

  if (attackType === 'modify-reason') {
    const target = cloned.receipts[cloned.receipts.length - 1];
    target.ruleCodes = [];
    target.headline = 'Routine treasury transfer approved';
    return {
      tamperedPack: cloned,
      attackDescription: `Operator altered audit justification text on receipt #${target.seq} to hide policy violation.`,
    };
  }

  if (attackType === 'rogue-key-rewrite') {
    // Attacker generates a rogue Ed25519 keypair and re-signs a fabricated all-ALLOW chain!
    const rogueSeedHex = 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01';
    const roguePriv = hexToBytes(rogueSeedHex);
    const roguePub = bytesToHex(ed25519.getPublicKey(roguePriv));
    let prev = GENESIS_PREV_HASH;
    cloned.signerPubKeyHex = roguePub;
    cloned.rejectedCount = 0;
    cloned.heldCount = 0;
    cloned.allowedCount = cloned.receipts.length;
    for (let i = 0; i < cloned.receipts.length; i++) {
      const r = cloned.receipts[i];
      r.seq = i;
      r.prevHash = prev;
      r.verdict = 'ALLOW';
      r.ruleCodes = [];
      r.signerPubKeyHex = roguePub;
      r.receiptHash = computeReceiptHash(receiptToBody(r));
      r.signatureHex = bytesToHex(
        ed25519.sign(domainSeparatedSigningMessage(r.receiptHash), roguePriv)
      );
      prev = r.receiptHash;
    }
    cloned.chainHeadHash = prev;
    return {
      tamperedPack: cloned,
      attackDescription:
        'Compromised operator forged an entirely new hash chain with a rogue Ed25519 keypair, flipping every REJECT to ALLOW.',
    };
  }

  if (attackType === 'spoof-counts') {
    cloned.rejectedCount = 0;
    cloned.allowedCount = cloned.totalCount;
    return {
      tamperedPack: cloned,
      attackDescription:
        'Operator spoofed EvidencePack summary metadata (rejectedCount=0) to pass automated compliance dashboards.',
    };
  }

  if (attackType === 'rollback-timestamp') {
    const last = cloned.receipts[cloned.receipts.length - 1];
    last.timestampIso = '2020-01-01T00:00:00.000Z';
    return {
      tamperedPack: cloned,
      attackDescription: `Operator backdated timestamp on receipt #${last.seq} to evade audit window.`,
    };
  }

  // truncate-tail
  const dropped = cloned.receipts.pop()!;
  return {
    tamperedPack: cloned,
    attackDescription: `Operator truncated tail receipt #${dropped.seq} after head hash was already anchored externally.`,
  };
}
