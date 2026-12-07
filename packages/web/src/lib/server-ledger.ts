import { randomBytes } from 'node:crypto';
import {
  EvidenceLedger,
  getPolicyProfile,
  RuntimeFirewallGuard,
  signPolicyProfile,
  type EvidencePack,
  type PolicyProfileId,
  type ProofGateBundleV1,
  type SignedPolicyBundle,
  type Verdict,
} from '@proofgate/core';
import {
  getStoreBackendStatus,
  saveLedgerSnapshot,
  type PersistedLedgerSnapshot,
  type StoreBackend,
} from './persistent-store';

/**
 * STRICTLY SERVER-ONLY Cryptographic Signer & Evidence Ledger Singleton.
 * - NEVER import this file from `'use client'` components!
 * - Signing keys live ONLY in server environment variables (`PROOFGATE_SIGNER_SEED_HEX`,
 *   `PROOFGATE_POLICY_ADMIN_SEED_HEX`) or CSPRNG per-process memory — ZERO private key
 *   bytes are ever bundled into browser JavaScript chunks.
 */

interface GlobalProofGateState {
  ledger: EvidenceLedger;
  gateSignerPubKeyHex: string;
  policyAdminPrivHex: string;
  policyAdminPubKeyHex: string;
  signedPolicies: Record<PolicyProfileId, SignedPolicyBundle>;
  sessionGuards: Map<string, RuntimeFirewallGuard>;
}

const g = globalThis as unknown as { __proofgateServerState?: GlobalProofGateState };

function readOrGenerateSeedHex(envName: string): string {
  const envVal = process.env[envName]?.trim();
  if (envVal && /^[0-9a-f]{64}$/i.test(envVal)) {
    return envVal.toLowerCase();
  }
  return randomBytes(32).toString('hex');
}

export function getServerState(): GlobalProofGateState {
  if (!g.__proofgateServerState) {
    const gateSeedHex = readOrGenerateSeedHex('PROOFGATE_SIGNER_SEED_HEX');
    const adminSeedHex = readOrGenerateSeedHex('PROOFGATE_POLICY_ADMIN_SEED_HEX');

    const ledger = new EvidenceLedger(
      gateSeedHex,
      'ProofGate Solana Pre-Execution Firewall',
      'proofgate.busan/v2'
    );

    const profileIds: PolicyProfileId[] = [
      'busan-sto-custody',
      'institutional-multisig',
      'ai-agent-x402',
      'retail-strict',
    ];
    const signedPolicies = {} as Record<PolicyProfileId, SignedPolicyBundle>;
    for (const id of profileIds) {
      signedPolicies[id] = signPolicyProfile(getPolicyProfile(id), adminSeedHex);
    }
    ledger.setSignedPolicies(Object.values(signedPolicies));
    ledger.setSignedPolicy(signedPolicies['busan-sto-custody']);

    g.__proofgateServerState = {
      ledger,
      gateSignerPubKeyHex: ledger.publicKeyHex,
      policyAdminPrivHex: adminSeedHex,
      policyAdminPubKeyHex: signedPolicies['busan-sto-custody'].adminPubKeyHex,
      signedPolicies,
      sessionGuards: new Map(),
    };
  }
  if (!g.__proofgateServerState.sessionGuards) {
    g.__proofgateServerState.sessionGuards = new Map();
  }
  return g.__proofgateServerState;
}

/**
 * Per-session isolated RuntimeFirewallGuard (LRU max 64 sessions) so interactive
 * demo judges never lock each other out when testing Circuit Breaker trips.
 */
export function getSessionRuntimeGuard(
  sessionId: string,
  profileId: PolicyProfileId = 'ai-agent-x402'
): RuntimeFirewallGuard {
  const s = getServerState();
  const key = `${profileId}:${(sessionId || 'default').slice(0, 48)}`;
  const existing = s.sessionGuards.get(key);
  if (existing) {
    s.sessionGuards.delete(key);
    s.sessionGuards.set(key, existing);
    return existing;
  }
  if (s.sessionGuards.size >= 64) {
    const oldest = s.sessionGuards.keys().next().value;
    if (oldest) s.sessionGuards.delete(oldest);
  }
  const profile = getPolicyProfile(profileId);
  const created = new RuntimeFirewallGuard({
    velocity: profile.velocityLimits,
    circuitBreaker: profile.circuitBreaker,
  });
  s.sessionGuards.set(key, created);
  return created;
}

export function exportServerReceiptBundle(seq: number): ProofGateBundleV1 {
  const s = getServerState();
  return s.ledger.exportReceiptBundle(seq);
}

export function exportServerNdjson(filter?: {
  verdict?: Verdict;
  agentId?: string;
  sinceIso?: string;
}): string {
  const s = getServerState();
  return s.ledger.exportNdjson(filter);
}

export function getServerPublicKeys(): {
  gateSignerPubKeyHex: string;
  policyAdminPubKeyHex: string;
} {
  const s = getServerState();
  return {
    gateSignerPubKeyHex: s.gateSignerPubKeyHex,
    policyAdminPubKeyHex: s.policyAdminPubKeyHex,
  };
}

export function exportServerEvidencePack(profileId?: PolicyProfileId): EvidencePack {
  const s = getServerState();
  if (profileId && s.signedPolicies[profileId]) {
    s.ledger.setSignedPolicy(s.signedPolicies[profileId]);
  }
  return s.ledger.exportPack();
}

export function getPersistenceStatus(): {
  configured: StoreBackend;
  vercelBlobConfigured: boolean;
  storeIdPrefix?: string;
} {
  return getStoreBackendStatus();
}

/**
 * Best-effort async persistence of the latest RFC 6962 signed Merkle checkpoint
 * and recent receipt hashes into Vercel Blob Private Store (or local fallback).
 */
export async function persistLedgerSnapshot(): Promise<{
  ok: boolean;
  backend: StoreBackend;
  treeSize: number;
  error?: string;
}> {
  const s = getServerState();
  const pack = s.ledger.exportPack();
  const cp = pack.checkpoint ?? s.ledger.createSignedCheckpoint();
  const recentReceipts = pack.receipts.slice(-100).map((r) => ({
    seq: r.seq,
    receiptHash: r.receiptHash,
    payloadHash: r.payloadHash,
    verdict: r.verdict,
    chain: r.chain,
    issuedAt: r.timestampIso,
  }));

  const snapshot: PersistedLedgerSnapshot = {
    version: 'proofgate-ledger-snapshot-v1',
    updatedAt: new Date().toISOString(),
    signerPubKeyHex: s.gateSignerPubKeyHex,
    treeSize: cp.treeSize,
    rootHash: cp.rootHash,
    checkpointSignatureHex: cp.signatureHex,
    recentReceipts,
  };

  const res = await saveLedgerSnapshot(snapshot);
  return {
    ok: res.ok,
    backend: res.backend,
    treeSize: cp.treeSize,
    error: res.error,
  };
}
