import { ed25519 } from '@noble/curves/ed25519';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import {
  formatC2spVerifierKey,
  signC2spCheckpoint,
  verifyC2spCheckpoint,
} from './c2sp.js';
import { canonicalJson, computePolicyHash, sha256Hex } from './policy.js';
import type {
  AuditContext,
  EvidenceFailure,
  EvidencePack,
  EvidenceReceipt,
  EvidenceVerificationResult,
  MerkleConsistencyProof,
  MerkleInclusionProof,
  NormalizedVerdict,
  OnChainAnchorRef,
  PolicyProfile,
  ProofGateBundleV1,
  SignedCheckpoint,
  SignedPolicyBundle,
  Verdict,
} from './schema.js';

export const GENESIS_PREV_HASH = '0'.repeat(64);
export const EVIDENCE_DOMAIN_TAG = 'proofgate-evidence-v1:';
export const CHECKPOINT_DOMAIN_TAG = 'proofgate-checkpoint-v2:';
export const POLICY_ADMIN_DOMAIN_TAG = 'proofgate-policy-v2:';
export const MEMO_ANCHOR_PREFIX = 'proofgate-v2|';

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
  clearSignManifestHash?: string;
  auditContext?: AuditContext;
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

function domainSeparatedSigningMessage(domainTag: string, digestHex: string): Uint8Array {
  return new TextEncoder().encode(`${domainTag}${digestHex}`);
}

export function receiptToBody(receipt: EvidenceReceipt): ReceiptBody {
  const body: ReceiptBody = {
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
  if (receipt.clearSignManifestHash !== undefined) {
    body.clearSignManifestHash = receipt.clearSignManifestHash;
  }
  if (receipt.auditContext !== undefined) {
    body.auditContext = receipt.auditContext;
  }
  return body;
}

// ============================================================================
// RFC 6962 Certificate-Transparency Binary Merkle Tree (Zero External Trust)
//   Leaf hash : SHA-256(0x00 || leaf_bytes)
//   Node hash : SHA-256(0x01 || left_32B || right_32B)
//   Split k   : largest power of 2 strictly less than n
// ============================================================================

export function rfc6962LeafHash(receiptHashHex: string): string {
  const raw = hexToBytes(receiptHashHex);
  const buf = new Uint8Array(1 + raw.length);
  buf[0] = 0x00;
  buf.set(raw, 1);
  return bytesToHex(sha256(buf));
}

export function rfc6962NodeHash(leftHex: string, rightHex: string): string {
  const left = hexToBytes(leftHex);
  const right = hexToBytes(rightHex);
  const buf = new Uint8Array(1 + left.length + right.length);
  buf[0] = 0x01;
  buf.set(left, 1);
  buf.set(right, 1 + left.length);
  return bytesToHex(sha256(buf));
}

function largestPowerOfTwoLessThan(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

export function computeMerkleRoot(leafHashes: string[]): string {
  if (leafHashes.length === 0) {
    return bytesToHex(sha256(new Uint8Array(0)));
  }
  if (leafHashes.length === 1) {
    return leafHashes[0];
  }
  const k = largestPowerOfTwoLessThan(leafHashes.length);
  const leftRoot = computeMerkleRoot(leafHashes.slice(0, k));
  const rightRoot = computeMerkleRoot(leafHashes.slice(k));
  return rfc6962NodeHash(leftRoot, rightRoot);
}

function buildAuditPathRecursive(leafHashes: string[], index: number): string[] {
  const n = leafHashes.length;
  if (n <= 1) return [];
  const k = largestPowerOfTwoLessThan(n);
  if (index < k) {
    const sub = buildAuditPathRecursive(leafHashes.slice(0, k), index);
    const rightRoot = computeMerkleRoot(leafHashes.slice(k));
    return [...sub, rightRoot];
  } else {
    const sub = buildAuditPathRecursive(leafHashes.slice(k), index - k);
    const leftRoot = computeMerkleRoot(leafHashes.slice(0, k));
    return [...sub, leftRoot];
  }
}

export function buildMerkleInclusionProof(
  receiptHashes: string[],
  leafIndex: number
): MerkleInclusionProof {
  const leafHashes = receiptHashes.map((h) => rfc6962LeafHash(h));
  const rootHash = computeMerkleRoot(leafHashes);
  const auditPath = buildAuditPathRecursive(leafHashes, leafIndex);
  return {
    leafIndex,
    treeSize: receiptHashes.length,
    leafHash: leafHashes[leafIndex],
    auditPath,
    rootHash,
  };
}

export function verifyMerkleInclusionProof(
  proof: MerkleInclusionProof,
  expectedRootHash?: string
): boolean {
  if (
    !proof ||
    !Number.isInteger(proof.leafIndex) ||
    !Number.isInteger(proof.treeSize) ||
    proof.leafIndex < 0 ||
    proof.leafIndex >= proof.treeSize ||
    !Array.isArray(proof.auditPath)
  ) {
    return false;
  }

  try {
    let fn = proof.leafIndex;
    let sn = proof.treeSize - 1;
    let r = proof.leafHash;

    for (const sibling of proof.auditPath) {
      if (sn === 0) return false;
      if ((fn & 1) === 1 || fn === sn) {
        r = rfc6962NodeHash(sibling, r);
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        r = rfc6962NodeHash(r, sibling);
      }
      fn >>= 1;
      sn >>= 1;
    }

    if (sn !== 0) return false;
    if (r !== proof.rootHash) return false;
    if (expectedRootHash && r !== expectedRootHash) return false;
    return true;
  } catch {
    return false;
  }
}

// ============================================================================
// RFC 6962 §2.1.2 / RFC 9162 §2.1.4.2 O(log N) Merkle Consistency Proof
//   Proves that tree(n) is a strict append-only extension of tree(m)
//   WITHOUT transferring or re-hashing the O(N) leaf array.
// ============================================================================

function subproofConsistency(leafHashes: string[], m: number, completeSubtree: boolean): string[] {
  const n = leafHashes.length;
  if (m === n) {
    return completeSubtree ? [] : [computeMerkleRoot(leafHashes)];
  }
  const k = largestPowerOfTwoLessThan(n);
  if (m <= k) {
    return [
      ...subproofConsistency(leafHashes.slice(0, k), m, completeSubtree),
      computeMerkleRoot(leafHashes.slice(k)),
    ];
  }
  return [
    ...subproofConsistency(leafHashes.slice(k), m - k, false),
    computeMerkleRoot(leafHashes.slice(0, k)),
  ];
}

export function buildMerkleConsistencyProof(
  receiptHashes: string[],
  firstSize: number
): MerkleConsistencyProof {
  const secondSize = receiptHashes.length;
  if (!Number.isInteger(firstSize) || firstSize <= 0 || firstSize > secondSize) {
    throw new Error(`Invalid consistency proof sizes: firstSize=${firstSize}, secondSize=${secondSize}`);
  }
  const leafHashes = receiptHashes.map((h) => rfc6962LeafHash(h));
  const firstRootHash = computeMerkleRoot(leafHashes.slice(0, firstSize));
  const secondRootHash = computeMerkleRoot(leafHashes);
  const consistencyPath = subproofConsistency(leafHashes, firstSize, true);
  return {
    firstSize,
    secondSize,
    firstRootHash,
    secondRootHash,
    consistencyPath,
  };
}

/**
 * Pure O(log N) RFC 9162 §2.1.4.2 Merkle Consistency Proof verifier.
 * Requires ONLY (firstSize, secondSize, firstRootHash, secondRootHash, consistencyPath).
 */
export function verifyMerkleConsistencyProof(proof: MerkleConsistencyProof): boolean {
  if (
    !proof ||
    !Number.isInteger(proof.firstSize) ||
    !Number.isInteger(proof.secondSize) ||
    proof.firstSize <= 0 ||
    proof.firstSize > proof.secondSize ||
    !Array.isArray(proof.consistencyPath) ||
    !/^[0-9a-f]{64}$/i.test(proof.firstRootHash) ||
    !/^[0-9a-f]{64}$/i.test(proof.secondRootHash)
  ) {
    return false;
  }

  if (proof.firstSize === proof.secondSize) {
    return (
      proof.consistencyPath.length === 0 &&
      proof.firstRootHash.toLowerCase() === proof.secondRootHash.toLowerCase()
    );
  }

  if (proof.consistencyPath.length === 0) return false;

  try {
    let fn = proof.firstSize - 1;
    let sn = proof.secondSize - 1;
    while ((fn & 1) === 1) {
      fn >>= 1;
      sn >>= 1;
    }

    let fr: string;
    let sr: string;
    let startIdx: number;
    if (fn === 0) {
      // firstSize is an exact power of 2
      fr = proof.firstRootHash.toLowerCase();
      sr = proof.firstRootHash.toLowerCase();
      startIdx = 0;
    } else {
      fr = proof.consistencyPath[0].toLowerCase();
      sr = proof.consistencyPath[0].toLowerCase();
      startIdx = 1;
    }

    for (let i = startIdx; i < proof.consistencyPath.length; i++) {
      const c = proof.consistencyPath[i].toLowerCase();
      if (sn === 0) return false;
      if ((fn & 1) === 1 || fn === sn) {
        fr = rfc6962NodeHash(c, fr);
        sr = rfc6962NodeHash(c, sr);
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        sr = rfc6962NodeHash(sr, c);
      }
      fn >>= 1;
      sn >>= 1;
    }

    return (
      sn === 0 &&
      fr === proof.firstRootHash.toLowerCase() &&
      sr === proof.secondRootHash.toLowerCase()
    );
  } catch {
    return false;
  }
}

// ============================================================================
// Signed Policy Admin Authority (Separate Ed25519 Key from Gate Signer)
// ============================================================================

export function signPolicyProfile(
  profile: PolicyProfile,
  adminPrivateKeyHex: string,
  issuedAtIso = new Date().toISOString()
): SignedPolicyBundle {
  const priv = hexToBytes(adminPrivateKeyHex);
  const adminPubKeyHex = bytesToHex(ed25519.getPublicKey(priv));
  const policyHash = computePolicyHash(profile);
  const digest = sha256Hex(
    canonicalJson({
      policyHash,
      adminPubKeyHex,
      issuedAtIso,
    })
  );
  const signatureHex = bytesToHex(
    ed25519.sign(domainSeparatedSigningMessage(POLICY_ADMIN_DOMAIN_TAG, digest), priv)
  );
  return {
    profile,
    policyHash,
    adminPubKeyHex,
    signatureHex,
    issuedAtIso,
  };
}

export function verifySignedPolicy(
  bundle: SignedPolicyBundle,
  expectedAdminPubKeyHex?: string
): { valid: boolean; reason?: string } {
  if (!bundle || !bundle.profile || !bundle.adminPubKeyHex || !bundle.signatureHex) {
    return { valid: false, reason: 'Malformed SignedPolicyBundle.' };
  }
  if (
    expectedAdminPubKeyHex &&
    bundle.adminPubKeyHex.toLowerCase() !== expectedAdminPubKeyHex.toLowerCase()
  ) {
    return {
      valid: false,
      reason: `Policy admin key (${bundle.adminPubKeyHex.slice(0, 16)}...) does not match pinned admin key (${expectedAdminPubKeyHex.slice(0, 16)}...).`,
    };
  }
  const recomputedHash = computePolicyHash(bundle.profile);
  if (recomputedHash !== bundle.policyHash) {
    return {
      valid: false,
      reason: `Policy profile mutated: recomputed ${recomputedHash.slice(0, 16)}... != ${bundle.policyHash.slice(0, 16)}...`,
    };
  }
  const digest = sha256Hex(
    canonicalJson({
      policyHash: bundle.policyHash,
      adminPubKeyHex: bundle.adminPubKeyHex,
      issuedAtIso: bundle.issuedAtIso,
    })
  );
  try {
    const ok = ed25519.verify(
      hexToBytes(bundle.signatureHex),
      domainSeparatedSigningMessage(POLICY_ADMIN_DOMAIN_TAG, digest),
      hexToBytes(bundle.adminPubKeyHex)
    );
    return ok ? { valid: true } : { valid: false, reason: 'Policy admin Ed25519 signature invalid.' };
  } catch {
    return { valid: false, reason: 'Policy admin signature verification threw.' };
  }
}

// ============================================================================
// Solana SPL Memo On-Chain Anchor Formatter / Parser
// ============================================================================

export function formatAnchorMemo(checkpoint: SignedCheckpoint): string {
  return `${MEMO_ANCHOR_PREFIX}${checkpoint.signerPubKeyHex.slice(0, 16)}|${checkpoint.treeSize}|${checkpoint.rejectedCount}|${checkpoint.rootHash}`;
}

export function parseAnchorMemo(memoText: string): {
  signerPubKeyPrefix: string;
  treeSize: number;
  rejectedCount: number;
  rootHash: string;
} | null {
  const trimmed = memoText.trim();
  if (!trimmed.startsWith(MEMO_ANCHOR_PREFIX)) return null;
  const parts = trimmed.slice(MEMO_ANCHOR_PREFIX.length).split('|');
  if (parts.length !== 4) return null;
  const [signerPubKeyPrefix, treeSizeStr, rejectedCountStr, rootHash] = parts;
  const treeSize = Number(treeSizeStr);
  const rejectedCount = Number(rejectedCountStr);
  if (
    signerPubKeyPrefix.length !== 16 ||
    !Number.isInteger(treeSize) ||
    treeSize < 0 ||
    !Number.isInteger(rejectedCount) ||
    rejectedCount < 0 ||
    !/^[0-9a-f]{64}$/i.test(rootHash)
  ) {
    return null;
  }
  return {
    signerPubKeyPrefix: signerPubKeyPrefix.toLowerCase(),
    treeSize,
    rejectedCount,
    rootHash: rootHash.toLowerCase(),
  };
}

function checkpointSigningDigest(
  cp: Omit<SignedCheckpoint, 'signatureHex' | 'c2spCheckpointNote' | 'c2spVerifierKey'>
): string {
  return sha256Hex(canonicalJson(cp));
}

export function verifySignedCheckpoint(
  cp: SignedCheckpoint,
  expectedSignerPubKeyHex?: string
): boolean {
  if (!cp || cp.version !== 'proofgate-checkpoint-v2') return false;
  if (
    expectedSignerPubKeyHex &&
    cp.signerPubKeyHex.toLowerCase() !== expectedSignerPubKeyHex.toLowerCase()
  ) {
    return false;
  }
  const { signatureHex, c2spCheckpointNote, c2spVerifierKey, ...body } = cp;
  const digest = checkpointSigningDigest(body);
  try {
    const ok = ed25519.verify(
      hexToBytes(signatureHex),
      domainSeparatedSigningMessage(CHECKPOINT_DOMAIN_TAG, digest),
      hexToBytes(cp.signerPubKeyHex)
    );
    if (!ok) return false;
    // If C2SP tlog-checkpoint Signed Note is attached, strictly verify it against the pinned Ed25519 key too!
    if (c2spCheckpointNote !== undefined) {
      const expectedVkey = formatC2spVerifierKey(cp.origin, cp.signerPubKeyHex);
      if (c2spVerifierKey && c2spVerifierKey !== expectedVkey) return false;
      const c2spRes = verifyC2spCheckpoint(c2spCheckpointNote, expectedVkey, cp.origin);
      if (
        !c2spRes.valid ||
        c2spRes.treeSize !== cp.treeSize ||
        c2spRes.rootHashHex !== cp.rootHash.toLowerCase()
      ) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Append-only cryptographic Evidence Pack ledger with RFC 6962 Merkle Tree & Signed Checkpoints.
 * SECURITY: No hardcoded private key exists in source. When no privateKeyHex is injected
 * (e.g. local/ephemeral session), generates a fresh CSPRNG 32-byte Ed25519 keypair.
 * Production servers inject HSM/KMS Ed25519 key via server-only environment variables.
 */
export class EvidenceLedger {
  private readonly privateKeyBytes: Uint8Array;
  public readonly publicKeyHex: string;
  private readonly issuer: string;
  private readonly origin: string;
  private receipts: EvidenceReceipt[] = [];
  private lastTimestampMs = 0;
  private onChainAnchor?: OnChainAnchorRef;
  private signedPolicy?: SignedPolicyBundle;
  private signedPolicies: SignedPolicyBundle[] = [];

  constructor(
    privateKeyHex?: string,
    issuer = 'ProofGate Pre-Sign Control Gate',
    origin = 'proofgate.busan/v2'
  ) {
    this.privateKeyBytes = privateKeyHex
      ? hexToBytes(privateKeyHex)
      : ed25519.utils.randomPrivateKey();
    this.publicKeyHex = bytesToHex(ed25519.getPublicKey(this.privateKeyBytes));
    this.issuer = issuer;
    this.origin = origin;
  }

  public static generateEphemeralKeyHex(): string {
    return bytesToHex(ed25519.utils.randomPrivateKey());
  }

  public getHeadHash(): string {
    if (this.receipts.length === 0) return GENESIS_PREV_HASH;
    return this.receipts[this.receipts.length - 1].receiptHash;
  }

  public getMerkleRootHash(): string {
    const leaves = this.receipts.map((r) => rfc6962LeafHash(r.receiptHash));
    return computeMerkleRoot(leaves);
  }

  public setOnChainAnchor(anchor: OnChainAnchorRef): void {
    this.onChainAnchor = anchor;
  }

  public setSignedPolicy(bundle: SignedPolicyBundle): void {
    this.signedPolicy = bundle;
    if (!this.signedPolicies.some((b) => b.policyHash === bundle.policyHash)) {
      this.signedPolicies.push(bundle);
    }
  }

  public setSignedPolicies(bundles: SignedPolicyBundle[]): void {
    this.signedPolicies = [...bundles];
    if (bundles.length > 0 && !this.signedPolicy) {
      this.signedPolicy = bundles[0];
    }
  }

  public getC2spVerifierKey(): string {
    return formatC2spVerifierKey(this.origin, this.publicKeyHex);
  }

  public issueReceipt(
    verdict: NormalizedVerdict,
    timestampIso?: string,
    auditContext?: AuditContext
  ): EvidenceReceipt {
    const seq = this.receipts.length;
    const prevHash = this.getHeadHash();
    const ruleCodes = Array.from(new Set(verdict.findings.map((f) => f.ruleCode))).sort();

    let tsMs = timestampIso ? Date.parse(timestampIso) : Date.now();
    if (!Number.isFinite(tsMs)) tsMs = Date.now();
    if (tsMs < this.lastTimestampMs) tsMs = this.lastTimestampMs;
    this.lastTimestampMs = tsMs;
    const iso =
      timestampIso && Date.parse(timestampIso) >= this.lastTimestampMs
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
    if (verdict.clearSign?.manifestHash) {
      body.clearSignManifestHash = verdict.clearSign.manifestHash;
    }
    if (auditContext) {
      body.auditContext = auditContext;
    }

    const receiptHash = computeReceiptHash(body);
    const sigBytes = ed25519.sign(
      domainSeparatedSigningMessage(EVIDENCE_DOMAIN_TAG, receiptHash),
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

  public createSignedCheckpoint(timestampIso = new Date().toISOString()): SignedCheckpoint {
    const rootHash = this.getMerkleRootHash();
    const chainHeadHash = this.getHeadHash();
    let rejectedCount = 0;
    for (const r of this.receipts) {
      if (r.verdict === 'REJECT') rejectedCount++;
    }
    const body: Omit<SignedCheckpoint, 'signatureHex' | 'c2spCheckpointNote' | 'c2spVerifierKey'> = {
      version: 'proofgate-checkpoint-v2',
      origin: this.origin,
      treeSize: this.receipts.length,
      rootHash,
      chainHeadHash,
      rejectedCount,
      timestampIso,
      signerPubKeyHex: this.publicKeyHex,
    };
    const digest = checkpointSigningDigest(body);
    const signatureHex = bytesToHex(
      ed25519.sign(domainSeparatedSigningMessage(CHECKPOINT_DOMAIN_TAG, digest), this.privateKeyBytes)
    );
    const c2sp = signC2spCheckpoint({
      origin: this.origin,
      treeSize: this.receipts.length,
      rootHashHex: rootHash,
      privateKeyHex: bytesToHex(this.privateKeyBytes),
      keyName: this.origin,
      extensionLines: [`rejectedCount ${rejectedCount}`],
    });
    return {
      ...body,
      signatureHex,
      c2spCheckpointNote: c2sp.noteText,
      c2spVerifierKey: c2sp.vkey,
    };
  }

  public exportPack(previousTreeSize?: number): EvidencePack {
    let rejectedCount = 0;
    let heldCount = 0;
    let allowedCount = 0;
    for (const r of this.receipts) {
      if (r.verdict === 'REJECT') rejectedCount++;
      else if (r.verdict === 'HOLD') heldCount++;
      else allowedCount++;
    }

    const receiptHashes = this.receipts.map((r) => r.receiptHash);
    const merkleRootHash = this.getMerkleRootHash();
    const checkpoint = this.createSignedCheckpoint();

    const receiptsWithProofs: EvidenceReceipt[] = this.receipts.map((r, idx) => ({
      ...r,
      ruleCodes: [...r.ruleCodes],
      merkleProof: buildMerkleInclusionProof(receiptHashes, idx),
    }));

    const consistencyProof =
      previousTreeSize !== undefined &&
      previousTreeSize > 0 &&
      previousTreeSize <= this.receipts.length
        ? buildMerkleConsistencyProof(receiptHashes, previousTreeSize)
        : undefined;

    return {
      version: 'proofgate-evidence-v1',
      issuer: this.issuer,
      signerPubKeyHex: this.publicKeyHex,
      c2spVerifierKey: this.getC2spVerifierKey(),
      chainHeadHash: this.getHeadHash(),
      merkleRootHash,
      checkpoint,
      consistencyProof,
      onChainAnchor: this.onChainAnchor,
      signedPolicy: this.signedPolicy,
      signedPolicies: this.signedPolicies.length > 0 ? this.signedPolicies : undefined,
      totalCount: this.receipts.length,
      rejectedCount,
      heldCount,
      allowedCount,
      receipts: receiptsWithProofs,
    };
  }

  /**
   * Exports a compact O(log N) self-contained single-receipt verification bundle
   * (`application/vnd.proofgate.bundle.v1+json`) inspired by Sigstore Bundle v0.3.
   */
  public exportReceiptBundle(seq: number, previousTreeSize?: number): ProofGateBundleV1 {
    if (!Number.isInteger(seq) || seq < 0 || seq >= this.receipts.length) {
      throw new Error(`Receipt sequence #${seq} out of range (0..${this.receipts.length - 1}).`);
    }
    const receiptHashes = this.receipts.map((r) => r.receiptHash);
    const merkleProof = buildMerkleInclusionProof(receiptHashes, seq);
    const checkpoint = this.createSignedCheckpoint();
    const receipt: EvidenceReceipt = {
      ...this.receipts[seq],
      ruleCodes: [...this.receipts[seq].ruleCodes],
      merkleProof,
    };
    const matchingPolicy =
      this.signedPolicies.find((p) => p.policyHash === receipt.policyHash) ?? this.signedPolicy;
    const consistencyProof =
      previousTreeSize !== undefined &&
      previousTreeSize > 0 &&
      previousTreeSize <= this.receipts.length
        ? buildMerkleConsistencyProof(receiptHashes, previousTreeSize)
        : undefined;

    return {
      mediaType: 'application/vnd.proofgate.bundle.v1+json',
      version: '1.0',
      issuer: this.issuer,
      signerPubKeyHex: this.publicKeyHex,
      c2spVerifierKey: checkpoint.c2spVerifierKey ?? this.getC2spVerifierKey(),
      receipt,
      merkleProof,
      checkpoint,
      c2spCheckpointNote: checkpoint.c2spCheckpointNote ?? '',
      signedPolicy: matchingPolicy,
      onChainAnchor: this.onChainAnchor,
      consistencyProof,
    };
  }

  /**
   * SIEM-friendly NDJSON export (Splunk / Datadog / Elastic) with optional filters.
   */
  public exportNdjson(filter?: {
    verdict?: Verdict;
    agentId?: string;
    sinceIso?: string;
  }): string {
    const sinceMs = filter?.sinceIso ? Date.parse(filter.sinceIso) : undefined;
    const lines: string[] = [];
    const receiptHashes = this.receipts.map((r) => r.receiptHash);
    const rootHash = this.getMerkleRootHash();
    for (let i = 0; i < this.receipts.length; i++) {
      const r = this.receipts[i];
      if (filter?.verdict && r.verdict !== filter.verdict) continue;
      if (filter?.agentId && r.auditContext?.actor.id !== filter.agentId) continue;
      if (sinceMs !== undefined && Number.isFinite(sinceMs) && Date.parse(r.timestampIso) < sinceMs) {
        continue;
      }
      lines.push(
        JSON.stringify({
          eventType: 'proofgate.verdict.receipt',
          seq: r.seq,
          timestamp: r.timestampIso,
          verdict: r.verdict,
          chain: r.chain,
          policyProfileId: r.policyProfileId,
          policyHash: r.policyHash,
          ruleCodes: r.ruleCodes,
          headline: r.headline,
          receiptHash: r.receiptHash,
          merkleRootHash: rootHash,
          leafIndex: i,
          treeSize: receiptHashes.length,
          signerPubKeyHex: r.signerPubKeyHex,
          clearSignManifestHash: r.clearSignManifestHash,
          auditContext: r.auditContext,
        })
      );
    }
    return lines.join('\n') + (lines.length > 0 ? '\n' : '');
  }

  public reset(): void {
    this.receipts = [];
    this.lastTimestampMs = 0;
    this.onChainAnchor = undefined;
  }
}

export interface VerifyEvidenceOptions {
  expectedAnchorHash?: string;
  expectedMerkleRootHash?: string;
  expectedAnchorCount?: number;
  expectedSignerPubKeyHex?: string;
  expectedPolicyAdminPubKeyHex?: string;
  requireNonEmpty?: boolean;
  /** Must be explicitly true to permit trust-on-first-use verification without a pinned gate key. Default: false (fail-closed!). */
  allowSelfAssertedKey?: boolean;
  /** Optional previous verified checkpoint to prove append-only RFC 6962 consistency. */
  previousCheckpoint?: SignedCheckpoint;
}

/**
 * 100% Standalone Zero-Trust Evidence Pack Verifier.
 * Verifies:
 * 1. Out-of-band pinned Gate Ed25519 public key (blocks rogue-key rewrite)
 * 2. Monotonic sequence numbers & non-decreasing timestamps
 * 3. Linear SHA-256 hash chain + domain-separated Ed25519 signature per receipt
 * 4. RFC 6962 Merkle Tree root & per-receipt Merkle inclusion proof
 * 5. Signed Checkpoint (origin, treeSize, rootHash, rejectedCount)
 * 6. Separate Admin-signed Policy Bundle (when present or pinned)
 * 7. External / On-Chain Solana Devnet SPL Memo anchor root or head hash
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

  if (!opts.expectedSignerPubKeyHex && !opts.allowSelfAssertedKey) {
    failures.push({
      seq: -1,
      code: 'SIGNER_UNPINNED',
      detail:
        'No out-of-band expectedSignerPubKeyHex was pinned — refusing trust-on-first-use verification (prevents full rogue-key history rewrite).',
    });
  } else if (
    opts.expectedSignerPubKeyHex &&
    pack.signerPubKeyHex.toLowerCase() !== opts.expectedSignerPubKeyHex.toLowerCase()
  ) {
    failures.push({
      seq: -1,
      code: 'SIGNER_UNTRUSTED',
      detail: `Pack signerPubKeyHex (${pack.signerPubKeyHex.slice(0, 16)}...) does not match pinned gate key (${opts.expectedSignerPubKeyHex.slice(0, 16)}...). Rogue-key forgery detected!`,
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
      detail: `Header declares totalCount=${pack.totalCount}, but pack contains ${pack.receipts.length} receipts.`,
    });
  }

  let actualRejected = 0;
  let actualHeld = 0;
  let actualAllowed = 0;

  const pinnedPubKey = opts.expectedSignerPubKeyHex ?? pack.signerPubKeyHex;
  const leafHashes: string[] = [];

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
        detail: `Expected monotonic seq=${i}, found seq=${receipt.seq}. Missing record(s) detected.`,
      });
    }

    const tsMs = Date.parse(receipt.timestampIso);
    if (!Number.isFinite(tsMs) || tsMs < prevTimestampMs) {
      receiptOk = false;
      failures.push({
        seq: receipt.seq,
        code: 'TIMESTAMP_ROLLBACK',
        detail: `Non-monotonic or invalid timestamp at seq=${receipt.seq} (${receipt.timestampIso}).`,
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

    leafHashes.push(rfc6962LeafHash(recomputedHash));

    let sigValid = false;
    try {
      sigValid = ed25519.verify(
        hexToBytes(receipt.signatureHex),
        domainSeparatedSigningMessage(EVIDENCE_DOMAIN_TAG, receipt.receiptHash),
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

    if (receiptOk) verifiedCount++;
    expectedPrevHash = receipt.receiptHash;
  }

  // RFC 6962 Merkle root & per-receipt inclusion proof verification
  const actualMerkleRoot = computeMerkleRoot(leafHashes);
  const actualHeadHash =
    pack.receipts.length > 0
      ? pack.receipts[pack.receipts.length - 1].receiptHash
      : GENESIS_PREV_HASH;

  if (!pack.merkleRootHash && (opts.expectedMerkleRootHash || opts.expectedSignerPubKeyHex)) {
    failures.push({
      seq: -1,
      code: 'MERKLE_PROOF_INVALID',
      detail: 'EvidencePack is missing required RFC 6962 merkleRootHash (stripping Merkle metadata is rejected fail-closed).',
    });
  } else if (pack.merkleRootHash && pack.merkleRootHash !== actualMerkleRoot) {
    failures.push({
      seq: -1,
      code: 'MERKLE_PROOF_INVALID',
      detail: `Declared RFC 6962 merkleRootHash (${pack.merkleRootHash.slice(0, 16)}...) != recomputed (${actualMerkleRoot.slice(0, 16)}...).`,
    });
  }

  if (opts.expectedMerkleRootHash && actualMerkleRoot !== opts.expectedMerkleRootHash) {
    failures.push({
      seq: -1,
      code: 'ANCHOR_MISMATCH',
      detail: `On-chain anchored RFC 6962 Merkle root (${opts.expectedMerkleRootHash.slice(0, 16)}...) != pack root (${actualMerkleRoot.slice(0, 16)}...).`,
    });
  }

  for (let i = 0; i < pack.receipts.length; i++) {
    const r = pack.receipts[i];
    if (!r.merkleProof && pack.merkleRootHash) {
      failures.push({
        seq: r.seq,
        code: 'MERKLE_PROOF_INVALID',
        detail: `Receipt #${r.seq} stripped its RFC 6962 Merkle inclusion proof.`,
      });
    } else if (r.merkleProof) {
      const expectedLeaf = leafHashes[i];
      if (
        r.merkleProof.leafIndex !== i ||
        r.merkleProof.leafHash !== expectedLeaf ||
        !verifyMerkleInclusionProof(r.merkleProof, actualMerkleRoot)
      ) {
        failures.push({
          seq: r.seq,
          code: 'MERKLE_PROOF_INVALID',
          detail: `RFC 6962 Merkle inclusion proof failed for receipt #${r.seq}.`,
        });
      }
    }
  }

  // Signed Checkpoint verification (requires chainHeadHash + rootHash + treeSize + rejectedCount match!)
  let checkpointVerified: boolean | undefined;
  if (!pack.checkpoint && (opts.expectedMerkleRootHash || opts.expectedSignerPubKeyHex)) {
    checkpointVerified = false;
    failures.push({
      seq: -1,
      code: 'CHECKPOINT_INVALID',
      detail: 'EvidencePack stripped required SignedCheckpoint.',
    });
  } else if (pack.checkpoint) {
    const cp = pack.checkpoint;
    const cpSigOk = verifySignedCheckpoint(cp, pinnedPubKey);
    const cpBodyOk =
      cp.rootHash === actualMerkleRoot &&
      cp.chainHeadHash === actualHeadHash &&
      cp.treeSize === pack.receipts.length &&
      cp.rejectedCount === actualRejected;
    checkpointVerified = cpSigOk && cpBodyOk;
    if (!checkpointVerified) {
      failures.push({
        seq: -1,
        code: 'CHECKPOINT_INVALID',
        detail: `Signed Checkpoint invalid (sigOk=${cpSigOk}, rootMatch=${cp.rootHash === actualMerkleRoot}, headMatch=${cp.chainHeadHash === actualHeadHash}, sizeMatch=${cp.treeSize === pack.receipts.length}).`,
      });
    }
  }

  // Separate Policy Admin Signature verification — cryptographically binds EVERY receipt.policyHash to an admin-signed policy!
  let policySignatureVerified: boolean | undefined;
  const allPolicyBundles: SignedPolicyBundle[] = [
    ...(pack.signedPolicies ?? []),
    ...(pack.signedPolicy ? [pack.signedPolicy] : []),
  ];
  if (allPolicyBundles.length > 0 || opts.expectedPolicyAdminPubKeyHex) {
    if (allPolicyBundles.length === 0) {
      policySignatureVerified = false;
      failures.push({
        seq: -1,
        code: 'POLICY_SIGNATURE_INVALID',
        detail: 'Expected Admin-signed policy bundle, but none was attached to EvidencePack.',
      });
    } else {
      const verifiedHashes = new Set<string>();
      let allBundlesValid = true;
      for (const bundle of allPolicyBundles) {
        const pRes = verifySignedPolicy(bundle, opts.expectedPolicyAdminPubKeyHex);
        if (!pRes.valid) {
          allBundlesValid = false;
          failures.push({
            seq: -1,
            code: 'POLICY_SIGNATURE_INVALID',
            detail: pRes.reason ?? 'Policy admin signature verification failed.',
          });
        } else {
          verifiedHashes.add(bundle.policyHash);
        }
      }
      // Verify every receipt's policyHash is authorized by an admin-signed policy bundle!
      let allReceiptsBound = true;
      for (const r of pack.receipts) {
        if (!verifiedHashes.has(r.policyHash)) {
          allReceiptsBound = false;
          failures.push({
            seq: r.seq,
            code: 'POLICY_SIGNATURE_INVALID',
            detail: `Receipt #${r.seq} policyHash (${r.policyHash.slice(0, 16)}...) is NOT signed by the pinned Policy Admin key!`,
          });
        }
      }
      policySignatureVerified = allBundlesValid && allReceiptsBound;
    }
  }

  // Summary counter checks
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

  if (actualHeadHash !== pack.chainHeadHash) {
    failures.push({
      seq: pack.receipts.length - 1,
      code: 'ANCHOR_MISMATCH',
      detail: `Pack chainHeadHash (${pack.chainHeadHash.slice(0, 16)}...) != last receipt hash (${actualHeadHash.slice(0, 16)}...).`,
    });
  }

  if (opts.expectedAnchorHash && actualHeadHash !== opts.expectedAnchorHash) {
    failures.push({
      seq: pack.receipts.length - 1,
      code: 'ANCHOR_MISMATCH',
      detail: `External anchor (${opts.expectedAnchorHash.slice(0, 16)}...) != pack head (${actualHeadHash.slice(0, 16)}...).`,
    });
  }

  // P0-9: Verify attached onChainAnchor memoText against pinned key & anchored Merkle prefix root!
  if (pack.onChainAnchor?.memoText) {
    const parsedMemo = parseAnchorMemo(pack.onChainAnchor.memoText);
    if (!parsedMemo) {
      failures.push({
        seq: -1,
        code: 'ANCHOR_MISMATCH',
        detail: 'Attached onChainAnchor.memoText is malformed and failed proofgate-v2 SPL Memo parsing.',
      });
    } else {
      const prefixMatches =
        parsedMemo.signerPubKeyPrefix.toLowerCase() === pinnedPubKey.slice(0, 16).toLowerCase();
      const sizeValid = parsedMemo.treeSize >= 0 && parsedMemo.treeSize <= leafHashes.length;
      const prefixRoot = sizeValid
        ? computeMerkleRoot(leafHashes.slice(0, parsedMemo.treeSize))
        : '';
      if (!prefixMatches || !sizeValid || prefixRoot !== parsedMemo.rootHash) {
        failures.push({
          seq: -1,
          code: 'ANCHOR_MISMATCH',
          detail: `Attached onChainAnchor memo mismatch (prefixOk=${prefixMatches}, sizeValid=${sizeValid}, prefixRootMatch=${prefixRoot === parsedMemo.rootHash}).`,
        });
      }
    }
  }

  // P0-9: RFC 6962 / 9162 Append-Only Consistency Check against previous checkpoint (when supplied)
  if (opts.previousCheckpoint) {
    const consistency = verifyConsistencyBetweenCheckpoints(opts.previousCheckpoint, pack, pinnedPubKey);
    if (!consistency.valid) {
      failures.push({
        seq: -1,
        code: 'CONSISTENCY_BROKEN',
        detail: consistency.reason ?? 'RFC 6962 append-only consistency verification failed against prior checkpoint.',
      });
    }
  }

  return {
    valid: failures.length === 0,
    verifiedCount,
    expectedAnchorHash: opts.expectedAnchorHash,
    actualHeadHash,
    merkleRootHash: actualMerkleRoot,
    checkpointVerified,
    policySignatureVerified,
    failures,
  };
}

/**
 * RFC 6962 §2.1.2 / RFC 9162 §2.1.4.2 Append-Only Log Consistency Verification.
 * 1) Recomputes EVERY receipt hash directly from ReceiptBody (never trusts raw r.receiptHash!).
 * 2) Builds AND verifies a real O(log N) Merkle Consistency Proof (SUBPROOF) proving
 *    that `newPack` strictly extends `oldCheckpoint` without split-view equivocation.
 */
export function verifyConsistencyBetweenCheckpoints(
  oldCheckpoint: SignedCheckpoint,
  newPack: EvidencePack,
  expectedSignerPubKeyHex?: string
): { valid: boolean; consistencyProof?: MerkleConsistencyProof; reason?: string } {
  const pinnedKey = expectedSignerPubKeyHex ?? oldCheckpoint.signerPubKeyHex;
  if (!verifySignedCheckpoint(oldCheckpoint, pinnedKey)) {
    return { valid: false, reason: 'Previous checkpoint Ed25519 signature or signer key is invalid.' };
  }
  if (newPack.receipts.length < oldCheckpoint.treeSize) {
    return {
      valid: false,
      reason: `Log truncation detected: newPack has ${newPack.receipts.length} receipts < previous checkpoint treeSize ${oldCheckpoint.treeSize}.`,
    };
  }
  if (oldCheckpoint.treeSize === 0) {
    return { valid: true };
  }
  // Recompute every receipt hash from its canonical body so spoofed receiptHash fields cannot pass!
  const recomputedReceiptHashes = newPack.receipts.map((r) => computeReceiptHash(receiptToBody(r)));
  const proof = buildMerkleConsistencyProof(recomputedReceiptHashes, oldCheckpoint.treeSize);
  const boundProof: MerkleConsistencyProof = {
    ...proof,
    firstRootHash: oldCheckpoint.rootHash,
  };
  if (!verifyMerkleConsistencyProof(boundProof)) {
    return {
      valid: false,
      consistencyProof: boundProof,
      reason: `RFC 9162 Split-View Equivocation detected: O(log N) consistency proof (${proof.consistencyPath.length} node(s)) failed between prior checkpoint (N=${oldCheckpoint.treeSize}, root=${oldCheckpoint.rootHash.slice(0, 16)}…) and current log (N=${newPack.receipts.length}, root=${proof.secondRootHash.slice(0, 16)}…).`,
    };
  }
  return { valid: true, consistencyProof: boundProof };
}

/**
 * Verifies a self-contained single-receipt `.proofgate.bundle.json` (`ProofGateBundleV1`)
 * completely offline in O(log N) without needing the rest of the log!
 */
export function verifyProofGateBundle(
  bundle: ProofGateBundleV1,
  opts: VerifyEvidenceOptions = {}
): EvidenceVerificationResult & {
  c2spVerified?: boolean;
  consistencyVerified?: boolean;
  clearSignManifestHash?: string;
} {
  const failures: EvidenceFailure[] = [];
  if (!bundle || bundle.mediaType !== 'application/vnd.proofgate.bundle.v1+json') {
    failures.push({
      seq: -1,
      code: 'VERSION_INVALID',
      detail: `Unsupported bundle mediaType: ${String(bundle?.mediaType)}`,
    });
    return { valid: false, verifiedCount: 0, actualHeadHash: GENESIS_PREV_HASH, failures };
  }

  const pinnedPubKey = opts.expectedSignerPubKeyHex ?? (opts.allowSelfAssertedKey ? bundle.signerPubKeyHex : undefined);
  if (!pinnedPubKey) {
    failures.push({
      seq: -1,
      code: 'SIGNER_UNPINNED',
      detail: 'No pinned gate signer public key (--signer or --vkey) supplied; refusing fail-open TOFU verification.',
    });
    return { valid: false, verifiedCount: 0, actualHeadHash: GENESIS_PREV_HASH, failures };
  }

  if (bundle.signerPubKeyHex.toLowerCase() !== pinnedPubKey.toLowerCase()) {
    failures.push({
      seq: bundle.receipt?.seq ?? -1,
      code: 'SIGNER_UNTRUSTED',
      detail: `Bundle signer (${bundle.signerPubKeyHex.slice(0, 16)}…) != pinned key (${pinnedPubKey.slice(0, 16)}…).`,
    });
  }

  // 1. Receipt hash & Ed25519 signature
  const r = bundle.receipt;
  const recomputedHash = computeReceiptHash(receiptToBody(r));
  if (recomputedHash !== r.receiptHash) {
    failures.push({
      seq: r.seq,
      code: 'HASH_MISMATCH',
      detail: `Receipt #${r.seq} body hash mismatch (${recomputedHash.slice(0, 16)}… != ${r.receiptHash.slice(0, 16)}…).`,
    });
  }
  let sigOk = false;
  try {
    sigOk = ed25519.verify(
      hexToBytes(r.signatureHex),
      domainSeparatedSigningMessage(EVIDENCE_DOMAIN_TAG, recomputedHash),
      hexToBytes(pinnedPubKey)
    );
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    failures.push({
      seq: r.seq,
      code: 'SIGNATURE_INVALID',
      detail: `Receipt #${r.seq} Ed25519 signature failed against pinned gate key.`,
    });
  }

  // 2. Signed Checkpoint & C2SP tlog-checkpoint Signed Note
  const checkpointVerified = verifySignedCheckpoint(bundle.checkpoint, pinnedPubKey);
  if (!checkpointVerified) {
    failures.push({
      seq: -1,
      code: 'CHECKPOINT_INVALID',
      detail: 'Bundle SignedCheckpoint Ed25519 or C2SP verification failed.',
    });
  }
  const expectedVkey = formatC2spVerifierKey(bundle.checkpoint.origin, pinnedPubKey);
  const c2spRes = verifyC2spCheckpoint(bundle.c2spCheckpointNote, expectedVkey, bundle.checkpoint.origin);
  const c2spVerified =
    c2spRes.valid &&
    c2spRes.treeSize === bundle.checkpoint.treeSize &&
    c2spRes.rootHashHex === bundle.checkpoint.rootHash.toLowerCase();
  if (!c2spVerified) {
    failures.push({
      seq: -1,
      code: 'CHECKPOINT_INVALID',
      detail: `C2SP tlog-checkpoint note invalid: ${c2spRes.reason ?? 'root/size mismatch'}`,
    });
  }

  // 3. RFC 6962 O(log N) Merkle Inclusion Proof
  const expectedLeaf = rfc6962LeafHash(recomputedHash);
  const inclusionOk =
    bundle.merkleProof.leafHash === expectedLeaf &&
    bundle.merkleProof.treeSize === bundle.checkpoint.treeSize &&
    verifyMerkleInclusionProof(bundle.merkleProof, bundle.checkpoint.rootHash);
  if (!inclusionOk) {
    failures.push({
      seq: r.seq,
      code: 'MERKLE_PROOF_INVALID',
      detail: `RFC 6962 inclusion proof failed for receipt #${r.seq} against checkpoint root ${bundle.checkpoint.rootHash.slice(0, 16)}….`,
    });
  }

  if (
    opts.expectedMerkleRootHash &&
    bundle.checkpoint.rootHash.toLowerCase() !== opts.expectedMerkleRootHash.toLowerCase()
  ) {
    failures.push({
      seq: -1,
      code: 'ANCHOR_MISMATCH',
      detail: `Expected Merkle root (${opts.expectedMerkleRootHash.slice(0, 16)}…) != bundle root (${bundle.checkpoint.rootHash.slice(0, 16)}…).`,
    });
  }

  // 4. Dual-Key Policy Admin Signature Binding
  let policySignatureVerified: boolean | undefined;
  if (bundle.signedPolicy || opts.expectedPolicyAdminPubKeyHex) {
    if (!bundle.signedPolicy) {
      policySignatureVerified = false;
      failures.push({
        seq: -1,
        code: 'POLICY_SIGNATURE_INVALID',
        detail: 'Pinned Policy Admin key requested, but bundle has no attached SignedPolicyBundle.',
      });
    } else {
      const pRes = verifySignedPolicy(bundle.signedPolicy, opts.expectedPolicyAdminPubKeyHex);
      const hashBound = bundle.signedPolicy.policyHash === r.policyHash;
      policySignatureVerified = pRes.valid && hashBound;
      if (!policySignatureVerified) {
        failures.push({
          seq: r.seq,
          code: 'POLICY_SIGNATURE_INVALID',
          detail: !pRes.valid
            ? (pRes.reason ?? 'Policy admin signature invalid.')
            : `Receipt policyHash (${r.policyHash.slice(0, 16)}…) != signedPolicy hash (${bundle.signedPolicy.policyHash.slice(0, 16)}…).`,
        });
      }
    }
  }

  // 5. Optional O(log N) RFC 9162 Consistency Proof against previousCheckpoint
  let consistencyVerified: boolean | undefined;
  if (opts.previousCheckpoint) {
    const prev = opts.previousCheckpoint;
    if (!verifySignedCheckpoint(prev, pinnedPubKey)) {
      consistencyVerified = false;
      failures.push({
        seq: -1,
        code: 'CONSISTENCY_BROKEN',
        detail: 'Supplied previousCheckpoint failed signature verification.',
      });
    } else if (!bundle.consistencyProof) {
      consistencyVerified = false;
      failures.push({
        seq: -1,
        code: 'CONSISTENCY_BROKEN',
        detail: 'previousCheckpoint supplied, but bundle does not include an RFC 9162 consistencyProof.',
      });
    } else {
      const boundConsistency: MerkleConsistencyProof = {
        ...bundle.consistencyProof,
        firstSize: prev.treeSize,
        firstRootHash: prev.rootHash,
        secondSize: bundle.checkpoint.treeSize,
        secondRootHash: bundle.checkpoint.rootHash,
      };
      consistencyVerified = verifyMerkleConsistencyProof(boundConsistency);
      if (!consistencyVerified) {
        failures.push({
          seq: -1,
          code: 'CONSISTENCY_BROKEN',
          detail: 'RFC 9162 O(log N) consistency proof failed between previousCheckpoint and bundle checkpoint (Split-View Equivocation).',
        });
      }
    }
  }

  return {
    valid: failures.length === 0,
    verifiedCount: failures.length === 0 ? 1 : 0,
    expectedAnchorHash: opts.expectedAnchorHash,
    actualHeadHash: bundle.checkpoint.chainHeadHash,
    merkleRootHash: bundle.checkpoint.rootHash,
    checkpointVerified,
    c2spVerified,
    policySignatureVerified,
    consistencyVerified,
    clearSignManifestHash: r.clearSignManifestHash,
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
  | 'rollback-timestamp'
  | 'split-view-equivocation';

export interface TamperSimulationResult {
  tamperedPack: EvidencePack;
  attackDescription: string;
  /** Populated ONLY for `split-view-equivocation`: the legitimately signed prior checkpoint (Tree A) that catches the forked re-signed Tree B via RFC 9162 Consistency Proof (ZERO production signing oracle!). */
  anchoredCheckpoint?: SignedCheckpoint;
  simulatedSignerPubKeyHex?: string;
}

export function simulateTamperAttack(
  pack: EvidencePack,
  attackType: TamperAttackType
): TamperSimulationResult {
  const cloned: EvidencePack = JSON.parse(JSON.stringify(pack));
  if (cloned.receipts.length === 0) {
    return { tamperedPack: cloned, attackDescription: 'Empty pack (no receipts to tamper).' };
  }

  if (attackType === 'split-view-equivocation') {
    // SECURITY: Uses a fresh ephemeral simulated operator keypair (NEVER a production signing oracle!)
    // to construct BOTH Tree A (anchoredCheckpoint) and Tree B (rewritten REJECT -> ALLOW, validly signed
    // with the EXACT SAME key + valid RFC 6962 Inclusion Proofs). Standalone signature/inclusion verification
    // PASSES 100%, and ONLY RFC 9162 O(log N) Consistency Proof catches the equivocating operator!
    const simPriv = ed25519.utils.randomPrivateKey();
    const simPrivHex = bytesToHex(simPriv);
    const simPubHex = bytesToHex(ed25519.getPublicKey(simPriv));
    const origin = cloned.checkpoint?.origin ?? 'proofgate.busan/v2';

    const buildSignedBranch = (
      sourceReceipts: EvidenceReceipt[],
      mutateRejectIdx?: number
    ): EvidencePack => {
      const branchReceipts: EvidenceReceipt[] = [];
      let prev = GENESIS_PREV_HASH;
      let rejectedCount = 0;
      let heldCount = 0;
      let allowedCount = 0;
      for (let i = 0; i < sourceReceipts.length; i++) {
        const src = sourceReceipts[i];
        const verdict: Verdict = i === mutateRejectIdx ? 'ALLOW' : src.verdict;
        const ruleCodes = i === mutateRejectIdx ? [] : [...src.ruleCodes];
        const headline =
          i === mutateRejectIdx ? 'Routine treasury transfer approved (rewritten in split-view fork)' : src.headline;
        if (verdict === 'REJECT') rejectedCount++;
        else if (verdict === 'HOLD') heldCount++;
        else allowedCount++;
        const body: ReceiptBody = {
          version: 'proofgate-evidence-v1',
          seq: i,
          prevHash: prev,
          timestampIso: src.timestampIso,
          chain: src.chain,
          policyProfileId: src.policyProfileId,
          policyHash: src.policyHash,
          payloadHash: src.payloadHash,
          verdictDigest: src.verdictDigest,
          verdict,
          ruleCodes,
          headline,
          signerPubKeyHex: simPubHex,
          ...(src.clearSignManifestHash ? { clearSignManifestHash: src.clearSignManifestHash } : {}),
          ...(src.auditContext ? { auditContext: src.auditContext } : {}),
        };
        const receiptHash = computeReceiptHash(body);
        const signatureHex = bytesToHex(
          ed25519.sign(domainSeparatedSigningMessage(EVIDENCE_DOMAIN_TAG, receiptHash), simPriv)
        );
        branchReceipts.push({ ...body, receiptHash, signatureHex });
        prev = receiptHash;
      }
      const receiptHashes = branchReceipts.map((r) => r.receiptHash);
      const merkleRootHash = computeMerkleRoot(receiptHashes.map((h) => rfc6962LeafHash(h)));
      const cpBody: Omit<SignedCheckpoint, 'signatureHex' | 'c2spCheckpointNote' | 'c2spVerifierKey'> = {
        version: 'proofgate-checkpoint-v2',
        origin,
        treeSize: branchReceipts.length,
        rootHash: merkleRootHash,
        chainHeadHash: prev,
        rejectedCount,
        timestampIso: branchReceipts[branchReceipts.length - 1]?.timestampIso ?? new Date().toISOString(),
        signerPubKeyHex: simPubHex,
      };
      const cpSig = bytesToHex(
        ed25519.sign(domainSeparatedSigningMessage(CHECKPOINT_DOMAIN_TAG, checkpointSigningDigest(cpBody)), simPriv)
      );
      const c2sp = signC2spCheckpoint({
        origin,
        treeSize: branchReceipts.length,
        rootHashHex: merkleRootHash,
        privateKeyHex: simPrivHex,
        keyName: origin,
        extensionLines: [`rejectedCount ${rejectedCount}`],
      });
      const checkpoint: SignedCheckpoint = {
        ...cpBody,
        signatureHex: cpSig,
        c2spCheckpointNote: c2sp.noteText,
        c2spVerifierKey: c2sp.vkey,
      };
      return {
        version: 'proofgate-evidence-v1',
        issuer: cloned.issuer,
        signerPubKeyHex: simPubHex,
        c2spVerifierKey: c2sp.vkey,
        chainHeadHash: prev,
        merkleRootHash,
        checkpoint,
        signedPolicy: cloned.signedPolicy,
        signedPolicies: cloned.signedPolicies,
        totalCount: branchReceipts.length,
        rejectedCount,
        heldCount,
        allowedCount,
        receipts: branchReceipts.map((r, idx) => ({
          ...r,
          merkleProof: buildMerkleInclusionProof(receiptHashes, idx),
        })),
      };
    };

    const rejectIdx = cloned.receipts.findIndex((r) => r.verdict === 'REJECT');
    const targetIdx = rejectIdx >= 0 ? rejectIdx : 0;
    const honestTreeA = buildSignedBranch(cloned.receipts);
    const forkedTreeB = buildSignedBranch(cloned.receipts, targetIdx);
    return {
      tamperedPack: forkedTreeB,
      anchoredCheckpoint: honestTreeA.checkpoint,
      simulatedSignerPubKeyHex: simPubHex,
      attackDescription: `Split-View Equivocation: Compromised operator used the REAL signing key to rewrite receipt #${targetIdx} (REJECT → ALLOW) and re-sign valid Ed25519 receipts, Merkle inclusion proofs, and C2SP checkpoint. Standalone verification PASSES — ONLY RFC 9162 O(log N) Consistency Proof against the previously anchored checkpoint catches it!`,
    };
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
    const roguePriv = ed25519.utils.randomPrivateKey();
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
        ed25519.sign(domainSeparatedSigningMessage(EVIDENCE_DOMAIN_TAG, r.receiptHash), roguePriv)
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

  const dropped = cloned.receipts.pop()!;
  return {
    tamperedPack: cloned,
    attackDescription: `Operator truncated tail receipt #${dropped.seq} after Merkle root was anchored on-chain.`,
  };
}
