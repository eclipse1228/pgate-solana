/**
 * ProofGate Squads v4 Real-Time WebSocket Proposal Watchdog & Signed Alert Dispatcher.
 *
 * - 100% MIT-clean: ZERO `@sqds/multisig` (AGPL) dependency. Account layouts are decoded by hand
 *   and were verified against live mainnet accounts (Drift multisig 2LW6PSEj…hx88).
 * - Reads the parent Squads v4 Multisig PDA live (threshold / time_lock / config_authority /
 *   transaction_index / stale_transaction_index / members), derives the recent transaction and
 *   Proposal PDAs deterministically and fetches them in ONE `getMultipleAccountsInfo` round-trip.
 * - Every decoded VaultTransaction is audited by `@proofgate/core` (`inspectSquadsVaultTransactionBytes`)
 *   with the parent's REAL governance parameters and receives an Ed25519-signed evidence receipt.
 * - Alerts: Slack Block Kit / Discord Embed / Telegram MarkdownV2 / generic signed JSON, behind an
 *   SSRF guard (HTTPS only, no private / loopback / link-local / metadata IPs, no redirects).
 *
 * NOTE ON SEEDS: Squads v4's on-chain `SEED_PREFIX` is `b"multisig"`. The seed `"squad"` derives
 * empty addresses; with `"multisig"` index #7 of the Drift multisig derives exactly the incident
 * VaultTransaction PDA 2QmMUBZYv2Ssm6ED73Gapt8cgn9u1HQbPaJtfYdDDAwc (verified live on mainnet).
 *
 * Standalone usage (until wired into `proofgate watch-squads`):
 *   npx tsx packages/cli/src/squads-watchdog.ts <MULTISIG_OR_VAULT_TX_PDA> --once
 *   npx tsx packages/cli/src/squads-watchdog.ts <MULTISIG_PDA> --webhook https://hooks.slack.com/... --format slack
 */
import { createHmac } from 'node:crypto';
import { lookup as dnsLookupCb } from 'node:dns';
import { lookup } from 'node:dns/promises';
import { request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import { pathToFileURL } from 'node:url';
import { Connection, PublicKey, type AccountInfo } from '@solana/web3.js';
import {
  canonicalJson,
  computePolicyHash,
  EvidenceLedger,
  evaluateVerdict,
  getPolicyProfile,
  inspectSquadsVaultTransactionBytes,
  resolveIncidents,
  SCOPE_BOUNDARY,
  sha256Hex,
  type EvidenceReceipt,
  type NormalizedVerdict,
  type PolicyProfile,
  type PolicyProfileId,
  type Severity,
  type SignedCheckpoint,
  type ThreatFinding,
  type Verdict,
} from '@proofgate/core';

// ---------------------------------------------------------------------------------------------
// Constants & layouts
// ---------------------------------------------------------------------------------------------

export const SQUADS_V4_PROGRAM_ID = 'SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf';
export const SQUADS_V4_PROGRAM_KEY = new PublicKey(SQUADS_V4_PROGRAM_ID);
/** Squads v4 `SEED_PREFIX` (programs/squads_multisig_program/src/state/seeds.rs). */
export const SQUADS_SEED_PREFIX = 'multisig';

/** sha256("account:<Name>")[0..8] */
export const SQUADS_ACCOUNT_DISC = {
  multisig: 'e07479ba44a14fec',
  vaultTransaction: 'a8faa264510ea2cf',
  configTransaction: '5e080423718b8b70',
  batch: '9cc2462c1658892c',
  proposal: '1a5ebdbb74883521',
} as const;

const DEFAULT_PUBKEY = '11111111111111111111111111111111';
const DEEP_LINK_BASE = 'https://proofgate-busan.vercel.app/';
const SAFE_TIMELOCK_SECONDS = 3600;
const MAX_SCAN_LIMIT = 50;

export type SquadsCluster = 'mainnet-beta' | 'devnet';
export type AlertFormat = 'generic' | 'slack' | 'discord' | 'telegram';
export type PostureGrade = 'CRITICAL' | 'WARN' | 'HEALTHY';
export type ProposalStatusKind =
  | 'Draft'
  | 'Active'
  | 'Rejected'
  | 'Approved'
  | 'Executing'
  | 'Executed'
  | 'Cancelled'
  | 'None';

export interface SquadsMember {
  key: string;
  permissions: { initiate: boolean; vote: boolean; execute: boolean; mask: number };
}

export interface DecodedSquadsMultisig {
  createKey: string;
  configAuthority: string | null;
  threshold: number;
  timeLockSeconds: number;
  transactionIndex: bigint;
  staleTransactionIndex: bigint;
  rentCollector: string | null;
  bump: number;
  members: SquadsMember[];
}

export interface DecodedSquadsProposal {
  multisig: string;
  transactionIndex: bigint;
  status: ProposalStatusKind;
  statusTimestamp?: number;
  bump: number;
  approved: string[];
  rejected: string[];
  cancelled: string[];
}

export interface SquadsGovernancePosture {
  multisigPda: string;
  resolvedFrom?: { inputPda: string; inputAccountKind: string };
  createKey: string;
  configAuthority: string | null;
  threshold: number;
  memberCount: number;
  voterCount: number;
  members: SquadsMember[];
  timeLockSeconds: number;
  transactionIndex: string;
  staleTransactionIndex: string;
  rentCollector: string | null;
  postureGrade: PostureGrade;
  postureFindings: Array<{ severity: Severity; code: string; message: string }>;
}

export interface WatchedProposalItem {
  transactionIndex: string;
  /** Derived `[multisig, ms, "transaction", idx]` PDA (VaultTransaction / ConfigTransaction / Batch). */
  vaultTransactionPda: string;
  proposalPda: string;
  accountKind: 'vault_transaction' | 'config_transaction' | 'batch' | 'closed' | 'unknown';
  stale: boolean;
  proposal: {
    status: ProposalStatusKind;
    statusTimestampIso?: string;
    approvals: string[];
    rejections: string[];
    cancellations: string[];
  } | null;
  /** Approved + timelock already elapsed -> any member with Execute permission can fire it NOW. */
  executableNow: boolean;
  /** Not yet Executed / Cancelled / Rejected and account still alive (live threat surface). */
  open: boolean;
  verdict: Verdict | null;
  riskScore: number | null;
  headline: string;
  topFindings: Array<{ ruleCode: string; severity: Severity; title: string; summary: string }>;
  innerInstructionCount?: number;
  innerInstructions?: Array<{ programLabel: string; action: string; risk: 'SAFE' | 'WARN' | 'CRITICAL' }>;
  creator?: string;
  deepLink: string;
  explorerUrl: string;
  receipt?: EvidenceReceipt;
  fullVerdict?: NormalizedVerdict;
  error?: string;
}

export interface SquadsWatchdogReport {
  version: 'proofgate-squads-watchdog-v1';
  scannedAtIso: string;
  cluster: SquadsCluster;
  rpcHost: string;
  policyProfileId: PolicyProfileId;
  posture: SquadsGovernancePosture;
  scanWindow: { fromIndex: string; toIndex: string; limit: number };
  proposals: WatchedProposalItem[];
  summary: {
    scanned: number;
    found: number;
    reject: number;
    hold: number;
    allow: number;
    open: number;
    openRisky: number;
    executableNow: number;
  };
  evidence: {
    signerPubKeyHex: string;
    receiptsIssued: number;
    checkpoint: SignedCheckpoint;
  };
  daemonCommand: string;
  latencyMs: number;
}

// ---------------------------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------------------------

function hex(buf: Uint8Array): string {
  return Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength).toString('hex');
}

function discOf(data: Uint8Array): string {
  return data.length >= 8 ? hex(data.subarray(0, 8)) : '';
}

function pk(data: Uint8Array, offset: number): string {
  return new PublicKey(data.subarray(offset, offset + 32)).toBase58();
}

function u16(data: Uint8Array, o: number): number {
  return data[o] | (data[o + 1] << 8);
}

function u32(data: Uint8Array, o: number): number {
  return (data[o] | (data[o + 1] << 8) | (data[o + 2] << 16) | (data[o + 3] << 24)) >>> 0;
}

function u64(data: Uint8Array, o: number): bigint {
  let out = 0n;
  for (let i = 0; i < 8; i++) out |= BigInt(data[o + i]) << BigInt(8 * i);
  return out;
}

function i64(data: Uint8Array, o: number): bigint {
  return BigInt.asIntN(64, u64(data, o));
}

function need(data: Uint8Array, end: number, what: string): void {
  if (end > data.length) throw new Error(`${what}: account truncated (${data.length} < ${end} bytes)`);
}

export function u64LeBuffer(value: bigint): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt.asUintN(64, value));
  return b;
}

function sevRank(s: Severity): number {
  return { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 }[s];
}

// ---------------------------------------------------------------------------------------------
// Decoders (MIT-clean, hand-rolled Borsh)
// ---------------------------------------------------------------------------------------------

/**
 * Multisig layout: disc(8) create_key(32) config_authority(32) threshold u16 time_lock u32
 * transaction_index u64 stale_transaction_index u64 rent_collector Option<Pubkey> bump u8
 * members Vec<{ key: Pubkey, permissions: u8 }>.
 */
export function decodeSquadsMultisigAccount(data: Uint8Array): DecodedSquadsMultisig {
  need(data, 94, 'Multisig');
  if (discOf(data) !== SQUADS_ACCOUNT_DISC.multisig) {
    throw new Error(`Discriminator ${discOf(data)} is not a Squads v4 Multisig (${SQUADS_ACCOUNT_DISC.multisig})`);
  }
  const cfg = pk(data, 40);
  const out: DecodedSquadsMultisig = {
    createKey: pk(data, 8),
    configAuthority: cfg === DEFAULT_PUBKEY ? null : cfg,
    threshold: u16(data, 72),
    timeLockSeconds: u32(data, 74),
    transactionIndex: u64(data, 78),
    staleTransactionIndex: u64(data, 86),
    rentCollector: null,
    bump: 0,
    members: [],
  };
  // Tail is best-effort: the governance-critical fields above are fixed-offset.
  try {
    let o = 94;
    need(data, o + 1, 'Multisig.rent_collector');
    if (data[o] === 1) {
      need(data, o + 33, 'Multisig.rent_collector');
      out.rentCollector = pk(data, o + 1);
      o += 33;
    } else {
      o += 1;
    }
    need(data, o + 5, 'Multisig.members');
    out.bump = data[o];
    const n = u32(data, o + 1);
    o += 5;
    if (n > 65535) throw new Error('member count implausible');
    need(data, o + n * 33, 'Multisig.members');
    for (let i = 0; i < n; i++) {
      const mask = data[o + 32];
      out.members.push({
        key: pk(data, o),
        permissions: { initiate: (mask & 1) !== 0, vote: (mask & 2) !== 0, execute: (mask & 4) !== 0, mask },
      });
      o += 33;
    }
  } catch {
    out.members = [];
  }
  return out;
}

const PROPOSAL_STATUS: Array<{ kind: ProposalStatusKind; hasTs: boolean }> = [
  { kind: 'Draft', hasTs: true },
  { kind: 'Active', hasTs: true },
  { kind: 'Rejected', hasTs: true },
  { kind: 'Approved', hasTs: true },
  { kind: 'Executing', hasTs: false },
  { kind: 'Executed', hasTs: true },
  { kind: 'Cancelled', hasTs: true },
];

function readPubkeyVec(data: Uint8Array, o: number, what: string): { keys: string[]; next: number } {
  need(data, o + 4, what);
  const n = u32(data, o);
  o += 4;
  if (n > 65535) throw new Error(`${what}: implausible length ${n}`);
  need(data, o + n * 32, what);
  const keys: string[] = [];
  for (let i = 0; i < n; i++, o += 32) keys.push(pk(data, o));
  return { keys, next: o };
}

/** Proposal layout: disc(8) multisig(32) transaction_index u64 status(enum[+i64]) bump u8 approved/rejected/cancelled Vec<Pubkey>. */
export function decodeSquadsProposalAccount(data: Uint8Array): DecodedSquadsProposal {
  need(data, 49, 'Proposal');
  if (discOf(data) !== SQUADS_ACCOUNT_DISC.proposal) {
    throw new Error(`Discriminator ${discOf(data)} is not a Squads v4 Proposal`);
  }
  const st = PROPOSAL_STATUS[data[48]];
  if (!st) throw new Error(`Unknown ProposalStatus variant ${data[48]}`);
  let o = 49;
  let ts: number | undefined;
  if (st.hasTs) {
    need(data, o + 8, 'Proposal.status');
    ts = Number(i64(data, o));
    o += 8;
  }
  need(data, o + 1, 'Proposal.bump');
  const bump = data[o];
  o += 1;
  const a = readPubkeyVec(data, o, 'Proposal.approved');
  const r = readPubkeyVec(data, a.next, 'Proposal.rejected');
  const c = readPubkeyVec(data, r.next, 'Proposal.cancelled');
  return {
    multisig: pk(data, 8),
    transactionIndex: u64(data, 40),
    status: st.kind,
    statusTimestamp: ts,
    bump,
    approved: a.keys,
    rejected: r.keys,
    cancelled: c.keys,
  };
}

export type DecodedConfigAction =
  | { kind: 'AddMember'; member: string; permissionsMask: number }
  | { kind: 'RemoveMember'; member: string }
  | { kind: 'ChangeThreshold'; newThreshold: number }
  | { kind: 'SetTimeLock'; newTimeLockSeconds: number }
  | {
      kind: 'AddSpendingLimit';
      createKey: string;
      vaultIndex: number;
      mint: string;
      amount: string;
      period: number;
      members: string[];
      destinations: string[];
    }
  | { kind: 'RemoveSpendingLimit'; spendingLimit: string }
  | { kind: 'SetRentCollector'; newRentCollector: string | null };

/** ConfigTransaction layout: disc(8) multisig(32) creator(32) index u64 bump u8 actions Vec<ConfigAction>. */
export function decodeSquadsConfigTransactionAccount(data: Uint8Array): {
  multisig: string;
  creator: string;
  index: bigint;
  actions: DecodedConfigAction[];
} {
  need(data, 85, 'ConfigTransaction');
  if (discOf(data) !== SQUADS_ACCOUNT_DISC.configTransaction) {
    throw new Error(`Discriminator ${discOf(data)} is not a Squads v4 ConfigTransaction`);
  }
  const n = u32(data, 81);
  if (n > 1024) throw new Error(`ConfigTransaction: implausible action count ${n}`);
  let o = 85;
  const actions: DecodedConfigAction[] = [];
  for (let i = 0; i < n; i++) {
    need(data, o + 1, 'ConfigAction');
    const tag = data[o];
    o += 1;
    switch (tag) {
      case 0:
        need(data, o + 33, 'AddMember');
        actions.push({ kind: 'AddMember', member: pk(data, o), permissionsMask: data[o + 32] });
        o += 33;
        break;
      case 1:
        need(data, o + 32, 'RemoveMember');
        actions.push({ kind: 'RemoveMember', member: pk(data, o) });
        o += 32;
        break;
      case 2:
        need(data, o + 2, 'ChangeThreshold');
        actions.push({ kind: 'ChangeThreshold', newThreshold: u16(data, o) });
        o += 2;
        break;
      case 3:
        need(data, o + 4, 'SetTimeLock');
        actions.push({ kind: 'SetTimeLock', newTimeLockSeconds: u32(data, o) });
        o += 4;
        break;
      case 4: {
        need(data, o + 74, 'AddSpendingLimit');
        const createKey = pk(data, o);
        const vaultIndex = data[o + 32];
        const mint = pk(data, o + 33);
        const amount = u64(data, o + 65).toString();
        const period = data[o + 73];
        const m = readPubkeyVec(data, o + 74, 'AddSpendingLimit.members');
        const d = readPubkeyVec(data, m.next, 'AddSpendingLimit.destinations');
        o = d.next;
        actions.push({ kind: 'AddSpendingLimit', createKey, vaultIndex, mint, amount, period, members: m.keys, destinations: d.keys });
        break;
      }
      case 5:
        need(data, o + 32, 'RemoveSpendingLimit');
        actions.push({ kind: 'RemoveSpendingLimit', spendingLimit: pk(data, o) });
        o += 32;
        break;
      case 6:
        need(data, o + 1, 'SetRentCollector');
        if (data[o] === 1) {
          need(data, o + 33, 'SetRentCollector');
          actions.push({ kind: 'SetRentCollector', newRentCollector: pk(data, o + 1) });
          o += 33;
        } else {
          actions.push({ kind: 'SetRentCollector', newRentCollector: null });
          o += 1;
        }
        break;
      default:
        throw new Error(`Unknown ConfigAction variant ${tag}`);
    }
  }
  return { multisig: pk(data, 8), creator: pk(data, 40), index: u64(data, 72), actions };
}

// ---------------------------------------------------------------------------------------------
// PDA derivation
// ---------------------------------------------------------------------------------------------

export function deriveSquadsTransactionPda(multisig: PublicKey, txIndex: bigint): PublicKey {
  return PublicKey.findProgramAddressSync(
    [Buffer.from(SQUADS_SEED_PREFIX), multisig.toBuffer(), Buffer.from('transaction'), u64LeBuffer(txIndex)],
    SQUADS_V4_PROGRAM_KEY
  )[0];
}

export function deriveSquadsProposalPda(multisig: PublicKey, txIndex: bigint): PublicKey {
  return PublicKey.findProgramAddressSync(
    [
      Buffer.from(SQUADS_SEED_PREFIX),
      multisig.toBuffer(),
      Buffer.from('transaction'),
      u64LeBuffer(txIndex),
      Buffer.from('proposal'),
    ],
    SQUADS_V4_PROGRAM_KEY
  )[0];
}

// ---------------------------------------------------------------------------------------------
// Governance posture
// ---------------------------------------------------------------------------------------------

export function gradeGovernancePosture(ms: DecodedSquadsMultisig): {
  grade: PostureGrade;
  findings: SquadsGovernancePosture['postureFindings'];
} {
  const findings: SquadsGovernancePosture['postureFindings'] = [];
  const voters = ms.members.filter((m) => m.permissions.vote).length;
  if (ms.timeLockSeconds === 0) {
    findings.push({
      severity: 'CRITICAL',
      code: 'SOL_SQUADS_ZERO_TIMELOCK',
      message: 'time_lock = 0s: an approved proposal can execute in the same slot as the final vote (Drift Apr-2026 pattern).',
    });
  } else if (ms.timeLockSeconds < SAFE_TIMELOCK_SECONDS) {
    findings.push({
      severity: 'HIGH',
      code: 'SOL_SQUADS_SHORT_TIMELOCK',
      message: `time_lock = ${ms.timeLockSeconds}s (< ${SAFE_TIMELOCK_SECONDS}s incident-response window).`,
    });
  }
  if (ms.threshold <= 1) {
    findings.push({
      severity: 'CRITICAL',
      code: 'SOL_SQUADS_SINGLE_SIGNER_THRESHOLD',
      message: `threshold = ${ms.threshold}: a single compromised key controls the vault.`,
    });
  } else if (voters > 0 && ms.threshold * 2 <= voters) {
    findings.push({
      severity: 'MEDIUM',
      code: 'SOL_SQUADS_MINORITY_QUORUM',
      message: `threshold ${ms.threshold}-of-${voters} voters is not a majority quorum.`,
    });
  }
  if (ms.configAuthority) {
    findings.push({
      severity: 'HIGH',
      code: 'SOL_SQUADS_CONTROLLED_MULTISIG',
      message: `config_authority ${ms.configAuthority} can change members/threshold/timelock without a quorum vote.`,
    });
  }
  if (ms.members.length === 0) {
    findings.push({ severity: 'MEDIUM', code: 'SOL_SQUADS_MEMBERS_UNDECODED', message: 'Member list could not be decoded.' });
  }
  const grade: PostureGrade = findings.some((f) => f.severity === 'CRITICAL')
    ? 'CRITICAL'
    : findings.some((f) => f.severity === 'HIGH' || f.severity === 'MEDIUM')
      ? 'WARN'
      : 'HEALTHY';
  return { grade, findings };
}

function governanceThreatFindings(ms: DecodedSquadsMultisig, multisigPda: string): ThreatFinding[] {
  return gradeGovernancePosture(ms)
    .findings.filter((f) => f.code !== 'SOL_SQUADS_MEMBERS_UNDECODED')
    .map((f) => ({
      id: `sqds-gov-${f.code.toLowerCase()}`,
      ruleCode: f.code,
      severity: f.severity,
      title: `Parent Multisig governance: ${f.code}`,
      summary: f.message,
      technicalDetail: `Decoded live from Squads v4 Multisig ${multisigPda}.`,
      affectedAddress: multisigPda,
      incidentId: 'drift-2026',
    }));
}

// ---------------------------------------------------------------------------------------------
// Non-vault proposal auditors (ConfigTransaction / Batch) — deterministic, fail-closed
// ---------------------------------------------------------------------------------------------

function buildGovernanceVerdict(
  profile: PolicyProfile,
  pda: string,
  findings: ThreatFinding[],
  actions: string[],
  displayed: string,
  headlinePrefix: string,
  started: number
): NormalizedVerdict {
  const { verdict, riskScore } = evaluateVerdict(findings, profile);
  const top = [...findings].sort((a, b) => sevRank(b.severity) - sevRank(a.severity))[0];
  return {
    verdict,
    chain: 'solana',
    policyProfileId: profile.id,
    policyHash: computePolicyHash(profile),
    payloadHash: sha256Hex(canonicalJson({ pda, actions })),
    headline: `${headlinePrefix} — ${verdict}`,
    oneLineReason: top?.summary ?? 'No governance-mutating risk detected.',
    riskScore,
    offlineDeterministic: true,
    llmUsedInVerdict: false,
    failClosed: true,
    engineClassification: 'core-deterministic',
    latencyMs: Math.round((performance.now() - started) * 100) / 100,
    intentDiff: {
      displayedUiIntent: displayed,
      actualExecutedSummary: actions.join(' | ') || '(no actions)',
      mismatchDetected: verdict === 'REJECT',
      expectedActions: [],
      actualActions: actions,
      hiddenActions: findings.filter((f) => f.severity === 'CRITICAL').map((f) => f.ruleCode),
    },
    assetDeltas: [],
    authorityChanges: [],
    findings,
    trace: [
      {
        depth: 0,
        program: 'Squads v4 Multisig',
        programId: SQUADS_V4_PROGRAM_ID,
        action: headlinePrefix,
        target: pda,
        risk: verdict === 'REJECT' ? 'CRITICAL' : verdict === 'HOLD' ? 'WARN' : 'SAFE',
        detail: actions.join(', '),
      },
    ],
    programIds: [SQUADS_V4_PROGRAM_ID],
    incidentMatches: resolveIncidents(findings),
    scopeBoundary: SCOPE_BOUNDARY,
  };
}

export function inspectSquadsConfigTransactionBytes(
  pda: string,
  data: Uint8Array,
  profile: PolicyProfile,
  ms: DecodedSquadsMultisig,
  multisigPda: string
): NormalizedVerdict {
  const started = performance.now();
  const decoded = decodeSquadsConfigTransactionAccount(data);
  const findings: ThreatFinding[] = governanceThreatFindings(ms, multisigPda);
  const actions: string[] = [];
  decoded.actions.forEach((a, i) => {
    const id = `sqds-cfg-${i}`;
    switch (a.kind) {
      case 'AddMember':
        actions.push(`SquadsV4::AddMember(${a.member})`);
        findings.push({
          id,
          ruleCode: 'SOL_SQUADS_CONFIG_ADD_MEMBER',
          severity: 'HIGH',
          title: 'Config proposal adds a new multisig member',
          summary: `Adds ${a.member} (permission mask ${a.permissionsMask}) — verify identity out-of-band (key-injection takeover vector).`,
          technicalDetail: 'ConfigAction::AddMember',
          affectedAddress: a.member,
          incidentId: 'drift-2026',
        });
        break;
      case 'RemoveMember':
        actions.push(`SquadsV4::RemoveMember(${a.member})`);
        findings.push({
          id,
          ruleCode: 'SOL_SQUADS_CONFIG_REMOVE_MEMBER',
          severity: 'HIGH',
          title: 'Config proposal removes a multisig member',
          summary: `Removes ${a.member} — shrinks the honest signer set.`,
          technicalDetail: 'ConfigAction::RemoveMember',
          affectedAddress: a.member,
        });
        break;
      case 'ChangeThreshold':
        actions.push(`SquadsV4::ChangeThreshold(${a.newThreshold})`);
        findings.push({
          id,
          ruleCode: 'SOL_SQUADS_CONFIG_CHANGE_THRESHOLD',
          severity: a.newThreshold <= 1 || a.newThreshold < ms.threshold ? 'CRITICAL' : 'MEDIUM',
          title: `Config proposal changes threshold ${ms.threshold} → ${a.newThreshold}`,
          summary:
            a.newThreshold < ms.threshold
              ? 'Quorum DOWNGRADE — classic pre-drain governance weakening.'
              : 'Quorum change requires review.',
          technicalDetail: 'ConfigAction::ChangeThreshold',
        });
        break;
      case 'SetTimeLock':
        actions.push(`SquadsV4::SetTimeLock(${a.newTimeLockSeconds}s)`);
        findings.push({
          id,
          ruleCode: 'SOL_SQUADS_CONFIG_SET_TIMELOCK',
          severity:
            a.newTimeLockSeconds === 0
              ? 'CRITICAL'
              : a.newTimeLockSeconds < ms.timeLockSeconds || a.newTimeLockSeconds < SAFE_TIMELOCK_SECONDS
                ? 'HIGH'
                : 'LOW',
          title: `Config proposal sets time_lock ${ms.timeLockSeconds}s → ${a.newTimeLockSeconds}s`,
          summary:
            a.newTimeLockSeconds === 0
              ? 'Removes the timelock entirely — enables same-slot execution after approval.'
              : 'Timelock change requires review.',
          technicalDetail: 'ConfigAction::SetTimeLock',
          incidentId: a.newTimeLockSeconds === 0 ? 'drift-2026' : undefined,
        });
        break;
      case 'AddSpendingLimit':
        actions.push(`SquadsV4::AddSpendingLimit(mint=${a.mint}, amount=${a.amount})`);
        findings.push({
          id,
          ruleCode: 'SOL_SQUADS_CONFIG_ADD_SPENDING_LIMIT',
          severity: a.destinations.length === 0 ? 'CRITICAL' : 'HIGH',
          title: 'Config proposal adds a Spending Limit (quorum bypass)',
          summary: `Lets ${a.members.length} member(s) move up to ${a.amount} base units of ${a.mint} from vault #${a.vaultIndex} WITHOUT a vote${a.destinations.length === 0 ? ' to ANY destination' : ''}.`,
          technicalDetail: 'ConfigAction::AddSpendingLimit',
          affectedAddress: a.mint,
        });
        break;
      case 'RemoveSpendingLimit':
        actions.push(`SquadsV4::RemoveSpendingLimit(${a.spendingLimit})`);
        findings.push({
          id,
          ruleCode: 'SOL_SQUADS_CONFIG_REMOVE_SPENDING_LIMIT',
          severity: 'LOW',
          title: 'Config proposal removes a Spending Limit',
          summary: a.spendingLimit,
          technicalDetail: 'ConfigAction::RemoveSpendingLimit',
        });
        break;
      case 'SetRentCollector':
        actions.push(`SquadsV4::SetRentCollector(${a.newRentCollector ?? 'None'})`);
        findings.push({
          id,
          ruleCode: 'SOL_SQUADS_CONFIG_SET_RENT_COLLECTOR',
          severity: 'MEDIUM',
          title: 'Config proposal changes the rent collector',
          summary: `New rent collector: ${a.newRentCollector ?? 'None'}`,
          technicalDetail: 'ConfigAction::SetRentCollector',
        });
        break;
    }
  });
  return buildGovernanceVerdict(
    profile,
    pda,
    findings,
    actions,
    `Squads v4 ConfigTransaction #${decoded.index} on ${multisigPda}`,
    `Squads ConfigTransaction #${decoded.index} (${decoded.actions.length} action(s))`,
    started
  );
}

/** Batch layout: disc(8) multisig(32) creator(32) index u64 bump u8 vault_index u8 vault_bump u8 size u32 executed_transaction_index u32. */
function inspectSquadsBatchBytes(
  pda: string,
  data: Uint8Array,
  profile: PolicyProfile,
  ms: DecodedSquadsMultisig,
  multisigPda: string
): NormalizedVerdict {
  const started = performance.now();
  need(data, 91, 'Batch');
  const index = u64(data, 72);
  const size = u32(data, 83);
  const findings = governanceThreatFindings(ms, multisigPda);
  findings.push({
    id: 'sqds-batch-opaque',
    ruleCode: 'SOL_SQUADS_BATCH_REQUIRES_PER_TX_AUDIT',
    severity: 'MEDIUM',
    title: `Batch proposal with ${size} inner transaction(s)`,
    summary: 'Each VaultBatchTransaction inside the batch must be audited individually before approval (fail-closed HOLD).',
    technicalDetail: 'Squads v4 Batch account',
    affectedAddress: pda,
  });
  return buildGovernanceVerdict(
    profile,
    pda,
    findings,
    [`SquadsV4::Batch(size=${size}, vault=${data[81]})`],
    `Squads v4 Batch #${index}`,
    `Squads Batch #${index}`,
    started
  );
}

// ---------------------------------------------------------------------------------------------
// Scanner
// ---------------------------------------------------------------------------------------------

export function proofGateDeepLink(pda: string, cluster: SquadsCluster): string {
  return `${DEEP_LINK_BASE}?q=${pda}&cluster=${cluster === 'devnet' ? 'devnet' : 'mainnet'}`;
}

export function solanaExplorerUrl(pda: string, cluster: SquadsCluster): string {
  return `https://explorer.solana.com/address/${pda}${cluster === 'devnet' ? '?cluster=devnet' : ''}`;
}

function rpcHostOf(rpcUrl: string): string {
  try {
    return new URL(rpcUrl).host; // never echo paths/query strings (they often embed API keys)
  } catch {
    return 'invalid-url';
  }
}

function envSignerSeed(): string | undefined {
  const s = process.env.PROOFGATE_SIGNER_SEED_HEX?.trim();
  return s && /^[0-9a-f]{64}$/i.test(s) ? s.toLowerCase() : undefined;
}

/**
 * Accepts a Multisig PDA, or any Squads v4 VaultTransaction / ConfigTransaction / Batch / Proposal PDA
 * (all store their parent multisig at bytes 8..40) and resolves the parent Multisig PDA.
 */
export async function resolveSquadsMultisig(
  conn: Connection,
  inputPda: string
): Promise<{
  multisigPda: PublicKey;
  info: AccountInfo<Buffer>;
  resolvedFrom?: { inputPda: string; inputAccountKind: string };
}> {
  let key: PublicKey;
  try {
    key = new PublicKey(inputPda.trim());
  } catch {
    throw new Error(`Invalid base58 address: ${inputPda}`);
  }
  const info = await conn.getAccountInfo(key);
  if (!info) throw new Error(`Account ${key.toBase58()} not found on this cluster.`);
  if (!info.owner.equals(SQUADS_V4_PROGRAM_KEY)) {
    throw new Error(
      `Account ${key.toBase58()} is owned by ${info.owner.toBase58()}, not Squads v4 (${SQUADS_V4_PROGRAM_ID}).`
    );
  }
  const disc = discOf(info.data);
  if (disc === SQUADS_ACCOUNT_DISC.multisig) return { multisigPda: key, info };
  const kindByDisc: Record<string, string> = {
    [SQUADS_ACCOUNT_DISC.vaultTransaction]: 'VaultTransaction',
    [SQUADS_ACCOUNT_DISC.configTransaction]: 'ConfigTransaction',
    [SQUADS_ACCOUNT_DISC.batch]: 'Batch',
    [SQUADS_ACCOUNT_DISC.proposal]: 'Proposal',
  };
  const kind = kindByDisc[disc];
  if (!kind || info.data.length < 40) {
    throw new Error(`Squads v4 account ${key.toBase58()} has unsupported discriminator ${disc}.`);
  }
  const parent = new PublicKey(info.data.subarray(8, 40));
  const parentInfo = await conn.getAccountInfo(parent);
  if (
    !parentInfo ||
    !parentInfo.owner.equals(SQUADS_V4_PROGRAM_KEY) ||
    discOf(parentInfo.data) !== SQUADS_ACCOUNT_DISC.multisig
  ) {
    throw new Error(
      `Parent Multisig ${parent.toBase58()} (from ${kind} bytes 8..40) is missing or not a Squads v4 Multisig.`
    );
  }
  return { multisigPda: parent, info: parentInfo, resolvedFrom: { inputPda: key.toBase58(), inputAccountKind: kind } };
}

export interface ScanOptions {
  multisigPda: string;
  rpcUrl: string;
  cluster: SquadsCluster;
  limit?: number;
  policyProfileId?: PolicyProfileId;
  /** Re-use a long-lived ledger (daemon / web server). Defaults to an ephemeral per-scan ledger. */
  ledger?: EvidenceLedger;
  /** Set false to skip receipt issuance (daemon issues receipts only for new/changed proposals). */
  issueReceipts?: boolean;
  includeFullVerdicts?: boolean;
  connection?: Connection;
}

export async function scanSquadsMultisigProposals(opts: ScanOptions): Promise<SquadsWatchdogReport> {
  const started = performance.now();
  const conn = opts.connection ?? new Connection(opts.rpcUrl, 'confirmed');
  const profileId: PolicyProfileId = opts.policyProfileId ?? 'institutional-multisig';
  const profile = getPolicyProfile(profileId);
  const limit = Math.max(1, Math.min(MAX_SCAN_LIMIT, Math.floor(Number(opts.limit ?? 5)) || 5));
  const ledger =
    opts.ledger ??
    new EvidenceLedger(envSignerSeed(), 'ProofGate Squads v4 Watchdog', `proofgate.squads-watchdog/${profileId}`);
  const issueReceipts = opts.issueReceipts !== false;

  const resolved = await resolveSquadsMultisig(conn, opts.multisigPda);
  const msKey = resolved.multisigPda;
  const msPda = msKey.toBase58();
  const ms = decodeSquadsMultisigAccount(new Uint8Array(resolved.info.data));
  const { grade, findings: postureFindings } = gradeGovernancePosture(ms);

  const toIndex = ms.transactionIndex;
  const lowest = toIndex - BigInt(limit) + 1n;
  const fromIndex = toIndex === 0n ? 0n : lowest > 1n ? lowest : 1n;
  const indices: bigint[] = [];
  if (toIndex > 0n) for (let i = toIndex; i >= fromIndex; i--) indices.push(i);

  const txKeys = indices.map((i) => deriveSquadsTransactionPda(msKey, i));
  const propKeys = indices.map((i) => deriveSquadsProposalPda(msKey, i));
  const infos = indices.length ? await conn.getMultipleAccountsInfo([...txKeys, ...propKeys]) : [];

  const nowSec = Math.floor(Date.now() / 1000);
  let receiptsIssued = 0;
  const proposals: WatchedProposalItem[] = indices.map((idx, j) => {
    const txPda = txKeys[j].toBase58();
    const propPda = propKeys[j].toBase58();
    const txInfo = infos[j] ?? null;
    const propInfo = infos[indices.length + j] ?? null;
    const item: WatchedProposalItem = {
      transactionIndex: idx.toString(),
      vaultTransactionPda: txPda,
      proposalPda: propPda,
      accountKind: 'closed',
      stale: idx <= ms.staleTransactionIndex,
      proposal: null,
      executableNow: false,
      open: false,
      verdict: null,
      riskScore: null,
      headline: 'Transaction account closed / rent reclaimed — nothing left to execute.',
      topFindings: [],
      deepLink: proofGateDeepLink(txPda, opts.cluster),
      explorerUrl: solanaExplorerUrl(txPda, opts.cluster),
    };

    if (propInfo && propInfo.owner.equals(SQUADS_V4_PROGRAM_KEY)) {
      try {
        const p = decodeSquadsProposalAccount(new Uint8Array(propInfo.data));
        item.proposal = {
          status: p.status,
          statusTimestampIso:
            p.statusTimestamp !== undefined ? new Date(p.statusTimestamp * 1000).toISOString() : undefined,
          approvals: p.approved,
          rejections: p.rejected,
          cancellations: p.cancelled,
        };
      } catch (e) {
        item.error = `Proposal decode failed: ${e instanceof Error ? e.message : String(e)}`;
      }
    }

    if (!txInfo) return item;
    if (!txInfo.owner.equals(SQUADS_V4_PROGRAM_KEY)) {
      item.accountKind = 'unknown';
      item.headline = `Unexpected owner ${txInfo.owner.toBase58()} at derived PDA (fail-closed REJECT).`;
      item.verdict = 'REJECT';
      item.riskScore = 100;
      item.open = true;
      return item;
    }
    const data = new Uint8Array(txInfo.data);
    const disc = discOf(data);
    let verdict: NormalizedVerdict | null = null;
    try {
      if (disc === SQUADS_ACCOUNT_DISC.vaultTransaction) {
        item.accountKind = 'vault_transaction';
        verdict = inspectSquadsVaultTransactionBytes(txPda, data, profile, {
          timelockSeconds: ms.timeLockSeconds,
          multisigThreshold: ms.threshold,
          multisigConfigAuthority: ms.configAuthority,
          multisigLookupFailed: false,
          cluster: opts.cluster === 'devnet' ? 'devnet' : 'mainnet',
        });
        const inner = verdict.squadsReport?.decodedInnerInstructions ?? [];
        item.innerInstructionCount = inner.length;
        item.innerInstructions = inner.map((x) => ({ programLabel: x.programLabel, action: x.action, risk: x.risk }));
        item.creator = verdict.squadsReport?.creator;
      } else if (disc === SQUADS_ACCOUNT_DISC.configTransaction) {
        item.accountKind = 'config_transaction';
        verdict = inspectSquadsConfigTransactionBytes(txPda, data, profile, ms, msPda);
        item.creator = pk(data, 40);
      } else if (disc === SQUADS_ACCOUNT_DISC.batch) {
        item.accountKind = 'batch';
        verdict = inspectSquadsBatchBytes(txPda, data, profile, ms, msPda);
        item.creator = pk(data, 40);
      } else {
        item.accountKind = 'unknown';
        item.verdict = 'HOLD';
        item.riskScore = 50;
        item.headline = `Unknown Squads account discriminator ${disc} (fail-closed HOLD).`;
      }
    } catch (e) {
      item.verdict = 'REJECT';
      item.riskScore = 100;
      item.error = `Decode failed (fail-closed REJECT): ${e instanceof Error ? e.message : String(e)}`;
      item.headline = item.error;
    }

    if (verdict) {
      if (issueReceipts) {
        const receipt = ledger.issueReceipt(verdict);
        verdict = { ...verdict, evidenceReceipt: receipt };
        item.receipt = receipt;
        receiptsIssued++;
      }
      item.verdict = verdict.verdict;
      item.riskScore = verdict.riskScore;
      item.headline = verdict.headline;
      item.topFindings = [...verdict.findings]
        .sort((a, b) => sevRank(b.severity) - sevRank(a.severity))
        .slice(0, 5)
        .map((f) => ({ ruleCode: f.ruleCode, severity: f.severity, title: f.title, summary: f.summary }));
      if (opts.includeFullVerdicts) item.fullVerdict = verdict;
    }

    const st = item.proposal?.status ?? 'None';
    const terminal = st === 'Executed' || st === 'Cancelled' || st === 'Rejected';
    // Stale Draft/Active (or proposal-less) items can no longer gather votes; Approved vault txs stay executable.
    const deadByStale = item.stale && (st === 'Draft' || st === 'Active' || st === 'None');
    item.open = !terminal && !deadByStale;
    if ((st === 'Approved' || st === 'Executing') && item.proposal?.statusTimestampIso) {
      const approvedAt = Math.floor(Date.parse(item.proposal.statusTimestampIso) / 1000);
      const timelockElapsed = st === 'Executing' || approvedAt + ms.timeLockSeconds <= nowSec;
      const kindExecutable =
        item.accountKind === 'vault_transaction' ||
        item.accountKind === 'batch' ||
        (item.accountKind === 'config_transaction' && !item.stale);
      item.executableNow = timelockElapsed && kindExecutable;
    }
    return item;
  });

  const summary = {
    scanned: indices.length,
    found: proposals.filter((p) => p.accountKind !== 'closed').length,
    reject: proposals.filter((p) => p.verdict === 'REJECT').length,
    hold: proposals.filter((p) => p.verdict === 'HOLD').length,
    allow: proposals.filter((p) => p.verdict === 'ALLOW').length,
    open: proposals.filter((p) => p.open).length,
    openRisky: proposals.filter((p) => isAlertWorthy(p)).length,
    executableNow: proposals.filter((p) => p.executableNow).length,
  };

  return {
    version: 'proofgate-squads-watchdog-v1',
    scannedAtIso: new Date().toISOString(),
    cluster: opts.cluster,
    rpcHost: rpcHostOf(opts.rpcUrl),
    policyProfileId: profileId,
    posture: {
      multisigPda: msPda,
      resolvedFrom: resolved.resolvedFrom,
      createKey: ms.createKey,
      configAuthority: ms.configAuthority,
      threshold: ms.threshold,
      memberCount: ms.members.length,
      voterCount: ms.members.filter((m) => m.permissions.vote).length,
      members: ms.members,
      timeLockSeconds: ms.timeLockSeconds,
      transactionIndex: ms.transactionIndex.toString(),
      staleTransactionIndex: ms.staleTransactionIndex.toString(),
      rentCollector: ms.rentCollector,
      postureGrade: grade,
      postureFindings,
    },
    scanWindow: { fromIndex: fromIndex.toString(), toIndex: toIndex.toString(), limit },
    proposals,
    summary,
    evidence: {
      signerPubKeyHex: ledger.publicKeyHex,
      receiptsIssued,
      checkpoint: ledger.createSignedCheckpoint(),
    },
    daemonCommand: buildDaemonCommand(msPda, opts.cluster),
    latencyMs: Math.round(performance.now() - started),
  };
}

export function buildDaemonCommand(
  multisigPda: string,
  cluster: SquadsCluster,
  webhookUrl = '<WEBHOOK_URL>',
  format?: AlertFormat
): string {
  return `npx proofgate watch-squads ${multisigPda} --webhook ${webhookUrl}${cluster === 'devnet' ? ' --cluster devnet' : ''}${format && format !== 'generic' ? ` --format ${format}` : ''}`;
}

/** Alert-worthy = still open AND not a clean ALLOW (REJECT / HOLD / undecodable). */
export function isAlertWorthy(p: WatchedProposalItem): boolean {
  return p.open && p.accountKind !== 'closed' && p.verdict !== null && p.verdict !== 'ALLOW';
}

// ---------------------------------------------------------------------------------------------
// SSRF guard
// ---------------------------------------------------------------------------------------------

function ipv4ToInt(ip: string): number {
  return ip.split('.').reduce((acc, o) => ((acc << 8) | Number(o)) >>> 0, 0);
}

const BLOCKED_V4_CIDRS: Array<[string, number]> = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16], // link-local incl. 169.254.169.254 cloud metadata
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

function expandIpv6(ip: string): number[] | null {
  let s = ip;
  const dotted = s.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const n = ipv4ToInt(dotted[1]);
    s = s.slice(0, -dotted[1].length) + `${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const parts = s.split('::');
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  const fill = parts.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0) return null;
  const all = [...head, ...Array<string>(fill).fill('0'), ...tail];
  if (all.length !== 8) return null;
  const nums = all.map((h) => (/^[0-9a-f]{1,4}$/i.test(h) ? parseInt(h, 16) : NaN));
  return nums.some((n) => !Number.isFinite(n)) ? null : nums;
}

/** True for any address a webhook must never reach (private, loopback, link-local/metadata, CGNAT, multicast, reserved). */
export function isBlockedIpAddress(ip: string): boolean {
  const clean = ip.trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  const fam = isIP(clean);
  if (fam === 4) {
    const n = ipv4ToInt(clean);
    return BLOCKED_V4_CIDRS.some(([base, bits]) => {
      const mask = (0xffffffff << (32 - bits)) >>> 0;
      return (n & mask) === (ipv4ToInt(base) & mask);
    });
  }
  if (fam === 6) {
    const g = expandIpv6(clean);
    if (!g) return true;
    const v4At = (a: number, b: number) => `${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`;
    if (g.every((x) => x === 0)) return true; // ::
    if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true; // ::1
    if (g.slice(0, 5).every((x) => x === 0) && (g[5] === 0xffff || g[5] === 0)) return isBlockedIpAddress(v4At(g[6], g[7])); // mapped / compat
    if (g[0] === 0x64 && g[1] === 0xff9b) return isBlockedIpAddress(v4At(g[6], g[7])); // NAT64
    if (g[0] === 0x2002) return isBlockedIpAddress(v4At(g[1], g[2])); // 6to4
    if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA (incl. fd00:ec2::254 AWS IMDS)
    if ((g[0] & 0xffc0) === 0xfe80) return true; // link-local
    if ((g[0] & 0xffc0) === 0xfec0) return true; // site-local
    if ((g[0] & 0xff00) === 0xff00) return true; // multicast
    if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // documentation
    if (g[0] === 0x2001 && g[1] === 0) return true; // Teredo
    return false;
  }
  return true;
}

const BLOCKED_HOSTS = new Set([
  'localhost',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  'kubernetes.default',
]);
const BLOCKED_HOST_SUFFIXES = ['.localhost', '.local', '.internal', '.lan', '.home', '.corp', '.intranet', '.localdomain'];

/**
 * Static + DNS validation of an outbound webhook URL. Rejects: non-HTTPS, embedded credentials,
 * ports other than 443/8443, internal hostnames, numeric/obfuscated IPv4 forms, and any hostname
 * resolving to a blocked address. The actual POST additionally re-validates every address at
 * connect time (pinned lookup) so DNS rebinding cannot slip past, and never follows redirects.
 */
export async function assertSafeWebhookUrl(raw: string): Promise<URL> {
  let url: URL;
  try {
    url = new URL(String(raw).trim());
  } catch {
    throw new Error('SSRF guard: webhook URL is not a valid absolute URL.');
  }
  if (url.protocol !== 'https:') throw new Error('SSRF guard: webhook must use https://');
  if (url.username || url.password) throw new Error('SSRF guard: credentials in webhook URL are not allowed.');
  if (url.port && url.port !== '443' && url.port !== '8443') {
    throw new Error(`SSRF guard: port ${url.port} is not allowed (443/8443 only).`);
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host) throw new Error('SSRF guard: empty host.');
  if (BLOCKED_HOSTS.has(host) || BLOCKED_HOST_SUFFIXES.some((s) => host.endsWith(s))) {
    throw new Error(`SSRF guard: host "${host}" is an internal name.`);
  }
  if (isIP(host)) {
    if (isBlockedIpAddress(host)) throw new Error(`SSRF guard: ${host} is a private/loopback/metadata address.`);
    return url;
  }
  if (/^[0-9.]+$/.test(host) || /^0x[0-9a-f]+$/i.test(host) || !host.includes('.')) {
    throw new Error('SSRF guard: numeric/obfuscated or single-label hosts are not allowed.');
  }
  let answers: Array<{ address: string }>;
  try {
    answers = await lookup(host, { all: true, verbatim: true });
  } catch {
    throw new Error(`SSRF guard: DNS lookup failed for ${host}.`);
  }
  if (answers.length === 0) throw new Error(`SSRF guard: ${host} has no DNS records.`);
  const bad = answers.find((a) => isBlockedIpAddress(a.address));
  if (bad) throw new Error(`SSRF guard: ${host} resolves to blocked address ${bad.address}.`);
  return url;
}

/** Connect-time pinned DNS lookup: every address the socket may use is re-checked (anti-rebinding). */
const guardedLookup = ((hostname: string, options: unknown, callback: unknown) => {
  const cb = (typeof options === 'function' ? options : callback) as (
    err: NodeJS.ErrnoException | null,
    address: string | Array<{ address: string; family: number }>,
    family?: number
  ) => void;
  const o = (typeof options === 'object' && options !== null ? options : {}) as { all?: boolean; family?: number };
  dnsLookupCb(hostname, { all: true, verbatim: true, family: o.family }, (err, addrs) => {
    if (err) return cb(err, o.all ? [] : '', 0);
    const list = addrs as Array<{ address: string; family: number }>;
    const bad = list.find((a) => isBlockedIpAddress(a.address));
    if (bad || list.length === 0) {
      const e = new Error(`SSRF guard: ${hostname} resolved to blocked address ${bad?.address ?? '(none)'} at connect time.`) as NodeJS.ErrnoException;
      e.code = 'ESSRFBLOCKED';
      return cb(e, o.all ? [] : '', 0);
    }
    if (o.all) return cb(null, list);
    return cb(null, list[0].address, list[0].family);
  });
}) as unknown as typeof dnsLookupCb;

function postJsonGuarded(
  url: URL,
  body: string,
  headers: Record<string, string>,
  timeoutMs: number
): Promise<{ status: number }> {
  return new Promise((resolve, reject) => {
    const req = httpsRequest(
      url,
      {
        method: 'POST',
        headers: { ...headers, 'Content-Length': Buffer.byteLength(body).toString() },
        lookup: guardedLookup,
        timeout: timeoutMs,
      },
      (res) => {
        res.resume(); // drain, never buffer arbitrary remote bodies
        res.on('end', () => resolve({ status: res.statusCode ?? 0 }));
        res.on('error', reject);
      }
    );
    req.on('timeout', () => req.destroy(new Error(`Webhook timed out after ${timeoutMs}ms`)));
    req.on('error', reject);
    req.end(body);
  });
}

export function redactWebhookUrl(raw: string): string {
  try {
    const u = new URL(raw);
    const segs = u.pathname.split('/').map((s, i) => {
      if (/^bot\d+:/i.test(s)) return 'bot<redacted>';
      return i >= 2 && s.length > 10 ? `${s.slice(0, 4)}…` : s;
    });
    return `${u.protocol}//${u.host}${segs.join('/')}`;
  } catch {
    return '<invalid-url>';
  }
}

// ---------------------------------------------------------------------------------------------
// Alert payloads
// ---------------------------------------------------------------------------------------------

export function verdictLabel(v: Verdict | null): { ko: string; en: string; emoji: string; color: number } {
  if (v === 'REJECT') return { ko: '즉시 차단', en: 'BLOCK NOW', emoji: '🛑', color: 0xef4444 };
  if (v === 'HOLD') return { ko: '검토 필요', en: 'REVIEW REQUIRED', emoji: '⚠️', color: 0xf59e0b };
  if (v === 'ALLOW') return { ko: '안전', en: 'SAFE', emoji: '✅', color: 0x10b981 };
  return { ko: '해당 없음', en: 'N/A', emoji: 'ℹ️', color: 0x64748b };
}

function short(a: string): string {
  return a.length > 12 ? `${a.slice(0, 4)}…${a.slice(-4)}` : a;
}

function escapeTelegramMd(s: string): string {
  return s.replace(/[_*[\]()~`>#+\-=|{}.!\\]/g, (m) => `\\${m}`);
}

export function buildWatchdogAlertPayload(
  format: AlertFormat,
  report: SquadsWatchdogReport,
  proposal: WatchedProposalItem,
  telegramChatId?: string
): Record<string, unknown> {
  const p = report.posture;
  const lbl = verdictLabel(proposal.verdict);
  const title = `${lbl.emoji} Squads proposal #${proposal.transactionIndex} — ${lbl.en}`;
  const statusLine = `${proposal.proposal?.status ?? 'No proposal'} · ${proposal.proposal?.approvals.length ?? 0}/${p.threshold} approvals${proposal.executableNow ? ' · EXECUTABLE NOW' : ''}`;
  const gov = `threshold ${p.threshold}-of-${p.voterCount || p.memberCount || '?'} · timelock ${p.timeLockSeconds}s · config_authority ${p.configAuthority ? short(p.configAuthority) : 'none'}`;
  const findings = proposal.topFindings.slice(0, 3);
  const receiptShort = proposal.receipt ? `${proposal.receipt.receiptHash.slice(0, 16)}…` : 'n/a';

  if (format === 'slack') {
    return {
      text: `${title} on Squads multisig ${p.multisigPda}`,
      blocks: [
        { type: 'header', text: { type: 'plain_text', text: title.slice(0, 150), emoji: true } },
        {
          type: 'section',
          fields: [
            { type: 'mrkdwn', text: `*Multisig*\n\`${p.multisigPda}\`` },
            { type: 'mrkdwn', text: `*Transaction PDA*\n\`${proposal.vaultTransactionPda}\`` },
            { type: 'mrkdwn', text: `*Status*\n${statusLine}` },
            { type: 'mrkdwn', text: `*Risk*\n${proposal.riskScore ?? '-'} / 100 · posture ${p.postureGrade}` },
          ],
        },
        { type: 'section', text: { type: 'mrkdwn', text: `*Governance*: ${gov}` } },
        ...(findings.length
          ? [
              {
                type: 'section',
                text: {
                  type: 'mrkdwn',
                  text: findings.map((f) => `• *[${f.severity}]* ${f.title}`).join('\n').slice(0, 2900),
                },
              },
            ]
          : []),
        {
          type: 'actions',
          elements: [
            { type: 'button', style: 'danger', text: { type: 'plain_text', text: 'Verify independently' }, url: proposal.deepLink },
            { type: 'button', text: { type: 'plain_text', text: 'Solana Explorer' }, url: proposal.explorerUrl },
          ],
        },
        {
          type: 'context',
          elements: [
            {
              type: 'mrkdwn',
              text: `ProofGate Ed25519 receipt \`${receiptShort}\` · signer \`${report.evidence.signerPubKeyHex.slice(0, 16)}…\` · ${report.cluster}`,
            },
          ],
        },
      ],
    };
  }

  if (format === 'discord') {
    return {
      username: 'ProofGate Squads Watchdog',
      allowed_mentions: { parse: [] },
      embeds: [
        {
          title: title.slice(0, 256),
          url: proposal.deepLink,
          color: lbl.color,
          description: proposal.headline.slice(0, 2000),
          fields: [
            { name: 'Multisig', value: `\`${p.multisigPda}\``, inline: false },
            { name: 'Transaction PDA', value: `\`${proposal.vaultTransactionPda}\``, inline: false },
            { name: 'Status', value: statusLine.slice(0, 1024), inline: true },
            { name: 'Risk', value: `${proposal.riskScore ?? '-'} / 100`, inline: true },
            { name: 'Posture', value: p.postureGrade, inline: true },
            { name: 'Governance', value: gov.slice(0, 1024), inline: false },
            ...(findings.length
              ? [
                  {
                    name: 'Findings',
                    value: findings.map((f) => `**[${f.severity}]** ${f.title}`).join('\n').slice(0, 1024),
                    inline: false,
                  },
                ]
              : []),
          ],
          footer: { text: `ProofGate receipt ${receiptShort} · ${report.cluster}` },
          timestamp: report.scannedAtIso,
        },
      ],
    };
  }

  if (format === 'telegram') {
    const e = escapeTelegramMd;
    const lines = [
      `*${e(title)}*`,
      `Multisig: \`${p.multisigPda}\``,
      `Tx PDA: \`${proposal.vaultTransactionPda}\``,
      e(`Status: ${statusLine} · Risk ${proposal.riskScore ?? '-'}/100`),
      e(`Governance: ${gov}`),
      ...findings.map((f) => `• *${e(f.severity)}* ${e(f.title)}`),
      `[${e('Verify independently')}](${proposal.deepLink.replace(/[)\\]/g, (m) => `\\${m}`)})`,
    ];
    return {
      ...(telegramChatId ? { chat_id: telegramChatId } : {}),
      text: lines.join('\n').slice(0, 4000),
      parse_mode: 'MarkdownV2',
      disable_web_page_preview: true,
    };
  }

  // Generic signed JSON: carries the Ed25519 receipt + signed checkpoint so receivers verify offline.
  return {
    type: 'proofgate.squads.proposal_alert',
    version: report.version,
    alertId: sha256Hex(
      `${p.multisigPda}:${proposal.transactionIndex}:${proposal.proposal?.status ?? 'None'}:${proposal.verdict ?? 'none'}`
    ).slice(0, 32),
    emittedAtIso: report.scannedAtIso,
    cluster: report.cluster,
    multisig: {
      pda: p.multisigPda,
      threshold: p.threshold,
      memberCount: p.memberCount,
      timeLockSeconds: p.timeLockSeconds,
      configAuthority: p.configAuthority,
      transactionIndex: p.transactionIndex,
      postureGrade: p.postureGrade,
    },
    proposal: {
      transactionIndex: proposal.transactionIndex,
      vaultTransactionPda: proposal.vaultTransactionPda,
      proposalPda: proposal.proposalPda,
      accountKind: proposal.accountKind,
      status: proposal.proposal?.status ?? 'None',
      approvals: proposal.proposal?.approvals.length ?? 0,
      executableNow: proposal.executableNow,
      verdict: proposal.verdict,
      riskScore: proposal.riskScore,
      headline: proposal.headline,
      findings: proposal.topFindings,
      deepLink: proposal.deepLink,
      explorerUrl: proposal.explorerUrl,
    },
    evidence: {
      receipt: proposal.receipt ?? null,
      signerPubKeyHex: report.evidence.signerPubKeyHex,
      checkpoint: report.evidence.checkpoint,
    },
  };
}

export interface DispatchOptions {
  webhookUrl: string;
  report: SquadsWatchdogReport;
  proposal: WatchedProposalItem;
  format?: AlertFormat;
  telegramChatId?: string;
  /** HMAC-SHA256 secret for `X-ProofGate-Signature` (generic format); defaults to env PROOFGATE_WEBHOOK_SECRET. */
  hmacSecret?: string;
  timeoutMs?: number;
}

export async function dispatchWatchdogAlert(
  opts: DispatchOptions
): Promise<{ ok: boolean; status: number; error?: string }> {
  const format: AlertFormat = opts.format ?? 'generic';
  if (format === 'telegram' && !opts.telegramChatId) {
    return { ok: false, status: 0, error: 'Telegram format requires telegramChatId.' };
  }
  let url: URL;
  try {
    url = await assertSafeWebhookUrl(opts.webhookUrl);
  } catch (e) {
    return { ok: false, status: 0, error: e instanceof Error ? e.message : String(e) };
  }
  const body = JSON.stringify(buildWatchdogAlertPayload(format, opts.report, opts.proposal, opts.telegramChatId));
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'User-Agent': 'ProofGate-Squads-Watchdog/1.0',
  };
  if (format === 'generic') {
    const ts = Math.floor(Date.now() / 1000).toString();
    headers['X-ProofGate-Timestamp'] = ts;
    headers['X-ProofGate-Signer'] = opts.report.evidence.signerPubKeyHex;
    if (opts.proposal.receipt) headers['X-ProofGate-Receipt-Hash'] = opts.proposal.receipt.receiptHash;
    const secret = opts.hmacSecret ?? process.env.PROOFGATE_WEBHOOK_SECRET;
    if (secret) {
      headers['X-ProofGate-Signature'] = `sha256=${createHmac('sha256', secret).update(`${ts}.${body}`).digest('hex')}`;
    }
  }
  try {
    const { status } = await postJsonGuarded(url, body, headers, opts.timeoutMs ?? 8000);
    if (status >= 300 && status < 400) {
      return { ok: false, status, error: 'SSRF guard: webhook redirects are never followed.' };
    }
    return { ok: status >= 200 && status < 300, status };
  } catch (e) {
    return { ok: false, status: 0, error: e instanceof Error ? e.message : String(e) };
  }
}

// ---------------------------------------------------------------------------------------------
// Daemon
// ---------------------------------------------------------------------------------------------

export interface DaemonOptions {
  multisigPda: string;
  rpcUrl: string;
  cluster: SquadsCluster;
  intervalSec?: number;
  once?: boolean;
  webhookUrl?: string;
  format?: AlertFormat;
  telegramChatId?: string;
  limit?: number;
  policyProfileId?: PolicyProfileId;
  /** Alert on proposals already open at startup (default true for --once, false for daemon baseline). */
  alertOnBaseline?: boolean;
  /** Abort to stop the daemon gracefully (tests / embedding). */
  signal?: AbortSignal;
}

function emit(event: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify({ ts: new Date().toISOString(), ...event })}\n`);
}

function proposalStateKey(p: WatchedProposalItem): string {
  return [
    p.accountKind,
    p.proposal?.status ?? 'None',
    p.proposal?.approvals.length ?? 0,
    p.proposal?.rejections.length ?? 0,
    p.verdict ?? 'none',
    p.executableNow,
    p.stale,
  ].join('|');
}

export async function runSquadsWatchdogDaemon(opts: DaemonOptions): Promise<void> {
  const intervalMs = Math.max(2, Number(opts.intervalSec ?? 15) || 15) * 1000;
  const wsEndpoint = process.env.SOLANA_WS_URL?.trim() || undefined;
  const conn = new Connection(opts.rpcUrl, { commitment: 'confirmed', wsEndpoint });

  if (opts.webhookUrl) await assertSafeWebhookUrl(opts.webhookUrl); // fail fast at startup

  if (opts.once) {
    const report = await scanSquadsMultisigProposals({
      multisigPda: opts.multisigPda,
      rpcUrl: opts.rpcUrl,
      cluster: opts.cluster,
      limit: opts.limit,
      policyProfileId: opts.policyProfileId,
      connection: conn,
    });
    const alerts: Array<{ transactionIndex: string; ok: boolean; status: number; error?: string }> = [];
    if (opts.webhookUrl && opts.alertOnBaseline !== false) {
      for (const p of report.proposals.filter(isAlertWorthy).slice(0, 5)) {
        const r = await dispatchWatchdogAlert({
          webhookUrl: opts.webhookUrl,
          report,
          proposal: p,
          format: opts.format,
          telegramChatId: opts.telegramChatId,
        });
        alerts.push({ transactionIndex: p.transactionIndex, ...r });
      }
    }
    process.stdout.write(`${JSON.stringify({ ...report, alerts }, null, 2)}\n`);
    return;
  }

  // One long-lived ledger -> every receipt joins a single hash-chained, Merkle-provable log.
  const ledger = new EvidenceLedger(
    envSignerSeed(),
    'ProofGate Squads v4 Watchdog Daemon',
    `proofgate.squads-watchdog/${opts.policyProfileId ?? 'institutional-multisig'}`
  );
  const seen = new Map<string, string>();
  let lastTxIndex: bigint | null = null;
  let multisigPda = opts.multisigPda;
  let running = false;
  let rerun: 'startup' | 'poll' | 'websocket' | null = null;
  let stopped = false;
  let consecutiveErrors = 0;

  const tick = async (trigger: 'startup' | 'poll' | 'websocket'): Promise<void> => {
    if (stopped) return;
    if (running) {
      rerun = trigger;
      return;
    }
    running = true;
    const t0 = performance.now();
    try {
      const report = await scanSquadsMultisigProposals({
        multisigPda,
        rpcUrl: opts.rpcUrl,
        cluster: opts.cluster,
        limit: opts.limit ?? 10,
        policyProfileId: opts.policyProfileId,
        ledger,
        connection: conn,
        issueReceipts: false, // receipts are issued below, only for new / changed proposals
        includeFullVerdicts: true,
      });
      multisigPda = report.posture.multisigPda; // pin the resolved parent multisig
      consecutiveErrors = 0;
      const txIndex = BigInt(report.posture.transactionIndex);
      const baseline = lastTxIndex === null;
      if (baseline) {
        emit({
          event: 'watchdog.started',
          multisig: multisigPda,
          resolvedFrom: report.posture.resolvedFrom,
          cluster: opts.cluster,
          rpcHost: report.rpcHost,
          postureGrade: report.posture.postureGrade,
          threshold: report.posture.threshold,
          memberCount: report.posture.memberCount,
          timeLockSeconds: report.posture.timeLockSeconds,
          configAuthority: report.posture.configAuthority,
          transactionIndex: report.posture.transactionIndex,
          intervalSec: intervalMs / 1000,
          webhook: opts.webhookUrl ? redactWebhookUrl(opts.webhookUrl) : null,
          format: opts.format ?? 'generic',
          signerPubKeyHex: ledger.publicKeyHex,
        });
      } else if (txIndex !== lastTxIndex) {
        emit({ event: 'watchdog.transaction_index_changed', from: lastTxIndex!.toString(), to: txIndex.toString(), trigger });
      }

      for (const p of report.proposals) {
        const key = proposalStateKey(p);
        const prev = seen.get(p.transactionIndex);
        seen.set(p.transactionIndex, key);
        if (prev === key) continue;
        const kind = baseline ? 'baseline' : prev === undefined ? 'new_proposal' : 'proposal_changed';
        if (p.fullVerdict) {
          p.receipt = ledger.issueReceipt(p.fullVerdict);
          p.fullVerdict = undefined;
        }
        emit({
          event: `watchdog.${kind}`,
          trigger,
          transactionIndex: p.transactionIndex,
          pda: p.vaultTransactionPda,
          accountKind: p.accountKind,
          status: p.proposal?.status ?? 'None',
          approvals: p.proposal?.approvals.length ?? 0,
          verdict: p.verdict,
          riskScore: p.riskScore,
          executableNow: p.executableNow,
          headline: p.headline,
          deepLink: p.deepLink,
          receiptHash: p.receipt?.receiptHash,
          detectToDecodeMs: Math.round(performance.now() - t0),
        });
        const shouldAlert = isAlertWorthy(p) && (!baseline || opts.alertOnBaseline === true);
        if (opts.webhookUrl && shouldAlert) {
          const r = await dispatchWatchdogAlert({
            webhookUrl: opts.webhookUrl,
            report,
            proposal: p,
            format: opts.format,
            telegramChatId: opts.telegramChatId,
          });
          emit({
            event: 'watchdog.alert_dispatched',
            transactionIndex: p.transactionIndex,
            ok: r.ok,
            status: r.status,
            error: r.error,
            detectToAlertMs: Math.round(performance.now() - t0),
          });
        }
      }
      lastTxIndex = txIndex;
    } catch (e) {
      consecutiveErrors++;
      emit({ event: 'watchdog.error', trigger, consecutiveErrors, error: e instanceof Error ? e.message : String(e) });
    } finally {
      running = false;
      if (rerun && !stopped) {
        const t = rerun;
        rerun = null;
        void tick(t);
      }
    }
  };

  await tick('startup');

  // Push path: websocket accountSubscribe on the Multisig PDA fires within ~1 slot of a
  // transaction_index bump, so decode + alert lands well under 1s. Interval polling is the fallback.
  let subId: number | null = null;
  try {
    subId = conn.onAccountChange(new PublicKey(multisigPda), () => void tick('websocket'), { commitment: 'confirmed' });
  } catch (e) {
    emit({ event: 'watchdog.websocket_unavailable', error: e instanceof Error ? e.message : String(e) });
  }

  await new Promise<void>((resolve) => {
    let timer: ReturnType<typeof setTimeout> | null = null;
    const schedule = () => {
      if (stopped) return;
      // gentle exponential backoff on repeated RPC failures (max 8x interval)
      const backoff = Math.min(8, 2 ** Math.max(0, consecutiveErrors - 1));
      timer = setTimeout(async () => {
        await tick('poll');
        schedule();
      }, intervalMs * (consecutiveErrors > 0 ? backoff : 1));
    };
    const stop = () => {
      if (stopped) return;
      stopped = true;
      if (timer) clearTimeout(timer);
      if (subId !== null) void conn.removeAccountChangeListener(subId).catch(() => undefined);
      emit({ event: 'watchdog.stopped', receipts: ledger.exportPack().receipts.length, checkpoint: ledger.createSignedCheckpoint() });
      resolve();
    };
    schedule();
    opts.signal?.addEventListener('abort', stop, { once: true });
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
  });
}

// ---------------------------------------------------------------------------------------------
// CLI entry — `proofgate watch-squads` can delegate to runWatchSquadsCli(args)
// ---------------------------------------------------------------------------------------------

export const WATCH_SQUADS_USAGE = `proofgate watch-squads <MULTISIG_OR_VAULT_TX_PDA>
    [--cluster mainnet|devnet] [--rpc <URL>] [--interval <sec, default 15>] [--limit <n, default 5|10>]
    [--once] [--webhook <https URL>] [--format generic|slack|discord|telegram] [--telegram-chat-id <id>]
    [--alert-baseline] [--profile institutional-multisig]
  env: SOLANA_RPC_URL, SOLANA_WS_URL, PROOFGATE_SIGNER_SEED_HEX (64 hex), PROOFGATE_WEBHOOK_SECRET (generic HMAC)`;

const VALUE_FLAGS = new Set(['--cluster', '--rpc', '--interval', '--limit', '--webhook', '--format', '--telegram-chat-id', '--profile']);

function flagValue(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

export async function runWatchSquadsCli(args: string[]): Promise<number> {
  const target = args.find((a, i) => !a.startsWith('-') && !(i > 0 && VALUE_FLAGS.has(args[i - 1])));
  if (!target || args.includes('--help') || args.includes('-h')) {
    console.error(WATCH_SQUADS_USAGE);
    return 2;
  }
  const cluster: SquadsCluster = (flagValue(args, '--cluster') ?? 'mainnet').toLowerCase().startsWith('dev')
    ? 'devnet'
    : 'mainnet-beta';
  const rpcUrl =
    flagValue(args, '--rpc') ??
    process.env.SOLANA_RPC_URL ??
    (cluster === 'devnet' ? 'https://api.devnet.solana.com' : 'https://api.mainnet-beta.solana.com');
  const format = (flagValue(args, '--format') ?? 'generic') as AlertFormat;
  if (!['generic', 'slack', 'discord', 'telegram'].includes(format)) {
    console.error(`Unsupported --format ${format}`);
    return 2;
  }
  const once = args.includes('--once');
  try {
    await runSquadsWatchdogDaemon({
      multisigPda: target,
      rpcUrl,
      cluster,
      once,
      intervalSec: flagValue(args, '--interval') ? Number(flagValue(args, '--interval')) : undefined,
      limit: flagValue(args, '--limit') ? Number(flagValue(args, '--limit')) : undefined,
      webhookUrl: flagValue(args, '--webhook'),
      format,
      telegramChatId: flagValue(args, '--telegram-chat-id'),
      policyProfileId: flagValue(args, '--profile') as PolicyProfileId | undefined,
      alertOnBaseline: once ? true : args.includes('--alert-baseline'),
    });
    return 0;
  } catch (e) {
    console.error(`watch-squads failed: ${e instanceof Error ? e.message : String(e)}`);
    return 1;
  }
}

const invokedDirectly = (() => {
  try {
    return Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;
  } catch {
    return false;
  }
})();

if (invokedDirectly) {
  const argv = process.argv.slice(2);
  void runWatchSquadsCli(argv[0] === 'watch-squads' ? argv.slice(1) : argv).then((code) => {
    process.exitCode = code;
  });
}
