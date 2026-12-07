import { Connection, PublicKey } from '@solana/web3.js';
import bs58 from 'bs58';
import {
  canonicalJson,
  computePolicyHash,
  evaluateVerdict,
  resolveIncidents,
  SCOPE_BOUNDARY,
  sha256Hex,
} from '../policy.js';
import type {
  AssetDelta,
  AuthorityChange,
  NormalizedVerdict,
  PolicyProfile,
  SquadsProposalReport,
  ThreatFinding,
  TraceNode,
} from '../schema.js';
import {
  ANCHOR_ADMIN_DISCRIMINATORS,
  applySolanaCompoundRules,
  inspectSingleSolanaInstruction,
  SQUADS_V4_PROGRAM_ID,
} from './solana.js';

/**
 * 100% MIT-clean Squads v4 Anchor instruction & VaultTransaction PDA Borsh decoder.
 * ZERO AGPL @sqds/multisig dependency.
 * Binary layouts verified against Squads v4 program source & Drift 2026-04-01 mainnet record.
 */

export const SQUADS_V4_DISCRIMINATORS: Record<string, string> = {
  '30fa4ea8d0e2dad3': 'vault_transaction_create',
  'dc3c49e01e6c4f9f': 'proposal_create',
  '9025a488bcd82af8': 'proposal_approve',
  'c208a15799a419ab': 'vault_transaction_execute',
  '9bec57e4894b5127': 'config_transaction_create',
  '01dbd76cb8e5d608': 'multisig_add_member',
  '8d2a0f7ea95c3eb5': 'multisig_change_threshold',
};

export const VAULT_TRANSACTION_ACCOUNT_DISC_HEX = 'a8faa264510ea2cf';
export const MULTISIG_ACCOUNT_DISC_HEX = 'e07479ba44a14fec'; // sha256("account:Multisig")[0..8]

const DRIFT_PROGRAM_ID = 'dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH';

function bytesToHexLocal(buf: Uint8Array): string {
  return Array.from(buf)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function readU16LE(buf: Uint8Array, offset: number): number {
  return buf[offset] | (buf[offset + 1] << 8);
}

function readU32LE(buf: Uint8Array, offset: number): number {
  return (
    (buf[offset] |
      (buf[offset + 1] << 8) |
      (buf[offset + 2] << 16) |
      (buf[offset + 3] << 24)) >>>
    0
  );
}

function readU64LE(buf: Uint8Array, offset: number): bigint {
  let out = 0n;
  for (let i = 0; i < 8; i++) {
    out |= BigInt(buf[offset + i]) << BigInt(8 * i);
  }
  return out;
}

export interface DecodedVaultTransactionMessage {
  numSigners: number;
  numWritableSigners: number;
  numWritableNonSigners: number;
  accountKeys: string[];
  instructions: Array<{
    programIdIndex: number;
    programId: string;
    accountIndexes: number[];
    accounts: string[];
    data: Uint8Array;
  }>;
  addressTableLookups: Array<{
    accountKey: string;
    writableIndexes: number[];
    readonlyIndexes: number[];
  }>;
}

export interface DecodedVaultTransactionAccount {
  multisig: string;
  creator: string;
  index: bigint;
  bump: number;
  vaultIndex: number;
  vaultBump: number;
  ephemeralSignerBumps: number[];
  message: DecodedVaultTransactionMessage;
}

/**
 * Decodes Squads v4 `VaultTransactionMessage` in BOTH encodings:
 * - On-chain `VaultTransaction` PDA account (`format = 'borsh-account'`): standard Anchor Borsh `Vec` (`u32 LE` lengths)
 * - `vault_transaction_create` instruction arg (`format = 'smallvec-ix'`): Squads `SmallVec<u8, T>` & `SmallVec<u16, u8>` data len
 */
export function decodeVaultTransactionMessage(
  buf: Uint8Array,
  startOffset = 0,
  format: 'borsh-account' | 'smallvec-ix' = 'borsh-account'
): DecodedVaultTransactionMessage {
  let offset = startOffset;
  if (offset + 4 > buf.length) {
    throw new Error('Truncated VaultTransactionMessage header');
  }
  const readVecLen = (): number => {
    if (format === 'borsh-account') {
      if (offset + 4 > buf.length) throw new Error('Truncated u32 Vec length');
      const v = readU32LE(buf, offset);
      offset += 4;
      return v;
    }
    if (offset + 1 > buf.length) throw new Error('Truncated u8 SmallVec length');
    return buf[offset++];
  };
  const readDataLen = (): number => {
    if (format === 'borsh-account') {
      if (offset + 4 > buf.length) throw new Error('Truncated u32 data length');
      const v = readU32LE(buf, offset);
      offset += 4;
      return v;
    }
    if (offset + 2 > buf.length) throw new Error('Truncated u16 SmallVec data length');
    const v = readU16LE(buf, offset);
    offset += 2;
    return v;
  };

  const numSigners = buf[offset++];
  const numWritableSigners = buf[offset++];
  const numWritableNonSigners = buf[offset++];

  const keyCount = readVecLen();
  if (offset + keyCount * 32 > buf.length) {
    throw new Error('Truncated VaultTransactionMessage account_keys');
  }
  const accountKeys: string[] = [];
  for (let i = 0; i < keyCount; i++) {
    accountKeys.push(bs58.encode(buf.slice(offset, offset + 32)));
    offset += 32;
  }

  if (
    numWritableSigners > numSigners ||
    numSigners > accountKeys.length ||
    numWritableNonSigners > accountKeys.length - numSigners
  ) {
    throw new Error('Invalid VaultTransactionMessage header bounds');
  }

  const ixCount = readVecLen();
  const instructions: DecodedVaultTransactionMessage['instructions'] = [];
  for (let i = 0; i < ixCount; i++) {
    if (offset + 1 > buf.length) throw new Error(`Truncated instruction #${i}`);
    const programIdIndex = buf[offset++];
    const accLen = readVecLen();
    if (offset + accLen > buf.length) throw new Error(`Truncated ix #${i} accounts`);
    const accountIndexes = Array.from(buf.slice(offset, offset + accLen));
    offset += accLen;

    const dataLen = readDataLen();
    if (offset + dataLen > buf.length) throw new Error(`Truncated ix #${i} data (${dataLen}B)`);
    const data = buf.slice(offset, offset + dataLen);
    offset += dataLen;

    const programId = accountKeys[programIdIndex] ?? `ALT_OR_UNKNOWN_PROG_${programIdIndex}`;
    const accounts = accountIndexes.map((idx) => accountKeys[idx] ?? `ALT_ACCT_${idx}`);
    instructions.push({ programIdIndex, programId, accountIndexes, accounts, data });
  }

  const addressTableLookups: DecodedVaultTransactionMessage['addressTableLookups'] = [];
  if (offset < buf.length) {
    const lookupCount = readVecLen();
    for (let i = 0; i < lookupCount; i++) {
      if (offset + 32 > buf.length) throw new Error(`Truncated ALT lookup #${i}`);
      const accountKey = bs58.encode(buf.slice(offset, offset + 32));
      offset += 32;
      const wLen = readVecLen();
      if (offset + wLen > buf.length) throw new Error(`Truncated ALT writable #${i}`);
      const writableIndexes = Array.from(buf.slice(offset, offset + wLen));
      offset += wLen;
      const rLen = readVecLen();
      if (offset + rLen > buf.length) throw new Error(`Truncated ALT readonly #${i}`);
      const readonlyIndexes = Array.from(buf.slice(offset, offset + rLen));
      offset += rLen;
      addressTableLookups.push({ accountKey, writableIndexes, readonlyIndexes });
    }
  }

  return {
    numSigners,
    numWritableSigners,
    numWritableNonSigners,
    accountKeys,
    instructions,
    addressTableLookups,
  };
}

/**
 * Decodes an on-chain Squads v4 `VaultTransaction` PDA account buffer.
 */
export function decodeSquadsVaultTransactionAccount(
  rawAccountBytes: Uint8Array
): DecodedVaultTransactionAccount {
  if (rawAccountBytes.length < 87) {
    throw new Error(`VaultTransaction account too short (${rawAccountBytes.length} bytes)`);
  }
  const discHex = bytesToHexLocal(rawAccountBytes.slice(0, 8));
  if (discHex !== VAULT_TRANSACTION_ACCOUNT_DISC_HEX) {
    throw new Error(
      `Account discriminator ${discHex} != Squads v4 VaultTransaction (${VAULT_TRANSACTION_ACCOUNT_DISC_HEX})`
    );
  }
  const multisig = bs58.encode(rawAccountBytes.slice(8, 40));
  const creator = bs58.encode(rawAccountBytes.slice(40, 72));
  const index = readU64LE(rawAccountBytes, 72);
  const bump = rawAccountBytes[80];
  const vaultIndex = rawAccountBytes[81];
  const vaultBump = rawAccountBytes[82];

  const ephLen = readU32LE(rawAccountBytes, 83);
  const ephStart = 87;
  const ephEnd = ephStart + ephLen;
  if (ephEnd > rawAccountBytes.length) {
    throw new Error(`Invalid ephemeral_signer_bumps length (${ephLen})`);
  }
  const ephemeralSignerBumps = Array.from(rawAccountBytes.slice(ephStart, ephEnd));
  const message = decodeVaultTransactionMessage(rawAccountBytes, ephEnd, 'borsh-account');

  return {
    multisig,
    creator,
    index,
    bump,
    vaultIndex,
    vaultBump,
    ephemeralSignerBumps,
    message,
  };
}

/**
 * Decodes `vault_transaction_create` instruction args (after 8-byte Anchor discriminator):
 * vault_index (u8), ephemeral_signers (u8), transaction_message (Borsh Vec<u8> = u32 LE len + msg bytes), memo (Option<String>)
 */
export function decodeVaultTransactionCreateArgs(
  ixData: Uint8Array
): {
  vaultIndex: number;
  ephemeralSigners: number;
  message: DecodedVaultTransactionMessage;
  memo?: string;
} {
  if (ixData.length < 14) throw new Error('vault_transaction_create data too short');
  const vaultIndex = ixData[8];
  const ephemeralSigners = ixData[9];
  const msgLen = readU32LE(ixData, 10);
  const msgStart = 14;
  const msgEnd = msgStart + msgLen;
  if (msgEnd > ixData.length) {
    throw new Error(`vault_transaction_create message length ${msgLen} exceeds buffer`);
  }
  const message = decodeVaultTransactionMessage(ixData.slice(msgStart, msgEnd), 0, 'smallvec-ix');

  let memo: string | undefined;
  if (msgEnd < ixData.length && ixData[msgEnd] === 1 && msgEnd + 5 <= ixData.length) {
    const memoLen = readU32LE(ixData, msgEnd + 1);
    if (msgEnd + 5 + memoLen <= ixData.length) {
      memo = new TextDecoder().decode(ixData.slice(msgEnd + 5, msgEnd + 5 + memoLen));
    }
  }
  return { vaultIndex, ephemeralSigners, message, memo };
}

export type SquadsConfigActionDecoded =
  | { kind: 'AddMember'; member: string; permissionsMask: number }
  | { kind: 'RemoveMember'; oldMember: string }
  | { kind: 'ChangeThreshold'; newThreshold: number }
  | { kind: 'SetTimeLock'; newTimeLock: number }
  | {
      kind: 'AddSpendingLimit';
      createKey: string;
      vaultIndex: number;
      mint: string;
      amount: bigint;
      period: number;
      membersCount: number;
      destinationsCount: number;
    }
  | { kind: 'RemoveSpendingLimit'; spendingLimit: string }
  | { kind: 'SetRentCollector'; newRentCollector: string | null }
  | { kind: 'Unknown'; variant: number };

/**
 * Clean-room MIT Borsh decoder for Squads v4 `config_transaction_create` instruction args.
 * Discriminator: 9bec57e4894b5127 (`global:config_transaction_create`)
 * Layout: [disc:8][actions: Vec<ConfigAction> (u32 len)][memo: Option<String>]
 * Matches Squads v4 on-chain Borsh layout (zero AGPL @sqds/multisig dependency).
 */
export function decodeSquadsConfigTransactionCreateArgs(ixData: Uint8Array): {
  actions: SquadsConfigActionDecoded[];
  memo?: string;
} {
  if (ixData.length < 12) {
    throw new Error(`config_transaction_create data too short (${ixData.length} bytes)`);
  }
  let off = 8;
  const actionCount = readU32LE(ixData, off);
  off += 4;
  if (actionCount > 64) {
    throw new Error(`Unreasonable Squads ConfigAction count (${actionCount})`);
  }

  const actions: SquadsConfigActionDecoded[] = [];
  for (let i = 0; i < actionCount; i++) {
    if (off >= ixData.length) throw new Error(`Truncated ConfigAction #${i}`);
    const variant = ixData[off++];
    if (variant === 0) {
      // AddMember { new_member: Member { key: Pubkey(32), permissions: Permissions(u8) } }
      if (off + 33 > ixData.length) throw new Error('Truncated AddMember');
      const member = bs58.encode(ixData.slice(off, off + 32));
      const permissionsMask = ixData[off + 32];
      off += 33;
      actions.push({ kind: 'AddMember', member, permissionsMask });
    } else if (variant === 1) {
      // RemoveMember { old_member: Pubkey(32) }
      if (off + 32 > ixData.length) throw new Error('Truncated RemoveMember');
      const oldMember = bs58.encode(ixData.slice(off, off + 32));
      off += 32;
      actions.push({ kind: 'RemoveMember', oldMember });
    } else if (variant === 2) {
      // ChangeThreshold { new_threshold: u16 }
      if (off + 2 > ixData.length) throw new Error('Truncated ChangeThreshold');
      const newThreshold = readU16LE(ixData, off);
      off += 2;
      actions.push({ kind: 'ChangeThreshold', newThreshold });
    } else if (variant === 3) {
      // SetTimeLock { new_time_lock: u32 }
      if (off + 4 > ixData.length) throw new Error('Truncated SetTimeLock');
      const newTimeLock = readU32LE(ixData, off);
      off += 4;
      actions.push({ kind: 'SetTimeLock', newTimeLock });
    } else if (variant === 4) {
      // AddSpendingLimit { create_key:32, vault_index:1, mint:32, amount:u64(8), period:u8(1), members:Vec<Pubkey>, destinations:Vec<Pubkey> }
      if (off + 74 > ixData.length) throw new Error('Truncated AddSpendingLimit');
      const createKey = bs58.encode(ixData.slice(off, off + 32));
      off += 32;
      const vaultIndex = ixData[off++];
      const mint = bs58.encode(ixData.slice(off, off + 32));
      off += 32;
      const amount = readU64LE(ixData, off);
      off += 8;
      const period = ixData[off++];
      const membersCount = readU32LE(ixData, off);
      off += 4 + membersCount * 32;
      const destinationsCount = readU32LE(ixData, off);
      off += 4 + destinationsCount * 32;
      if (off > ixData.length) throw new Error('Truncated AddSpendingLimit vectors');
      actions.push({
        kind: 'AddSpendingLimit',
        createKey,
        vaultIndex,
        mint,
        amount,
        period,
        membersCount,
        destinationsCount,
      });
    } else if (variant === 5) {
      // RemoveSpendingLimit { spending_limit: Pubkey(32) }
      if (off + 32 > ixData.length) throw new Error('Truncated RemoveSpendingLimit');
      const spendingLimit = bs58.encode(ixData.slice(off, off + 32));
      off += 32;
      actions.push({ kind: 'RemoveSpendingLimit', spendingLimit });
    } else if (variant === 6) {
      // SetRentCollector { new_rent_collector: Option<Pubkey> }
      if (off >= ixData.length) throw new Error('Truncated SetRentCollector');
      const hasCollector = ixData[off++] === 1;
      let newRentCollector: string | null = null;
      if (hasCollector) {
        if (off + 32 > ixData.length) throw new Error('Truncated SetRentCollector pubkey');
        newRentCollector = bs58.encode(ixData.slice(off, off + 32));
        off += 32;
      }
      actions.push({ kind: 'SetRentCollector', newRentCollector });
    } else {
      actions.push({ kind: 'Unknown', variant });
      break;
    }
  }

  let memo: string | undefined;
  if (off < ixData.length && ixData[off] === 1 && off + 5 <= ixData.length) {
    const memoLen = readU32LE(ixData, off + 1);
    if (off + 5 + memoLen <= ixData.length) {
      memo = new TextDecoder().decode(ixData.slice(off + 5, off + 5 + memoLen));
    }
  }
  return { actions, memo };
}

/**
 * Inspects decoded Squads v4 VaultTransactionAccount bytes against ProofGate's deterministic policy engine!
 */
export function inspectSquadsVaultTransactionBytes(
  vaultTxPda: string,
  rawAccountBytes: Uint8Array,
  profile: PolicyProfile,
  opts?: {
    durableNonceDetected?: boolean;
    timelockSeconds?: number;
    multisigThreshold?: number;
    multisigConfigAuthority?: string | null;
    multisigLookupFailed?: boolean;
    cluster?: string;
  }
): NormalizedVerdict {
  const started = performance.now();
  const policyHash = computePolicyHash(profile);
  const decoded = decodeSquadsVaultTransactionAccount(rawAccountBytes);
  const payloadHash = sha256Hex(
    canonicalJson({
      vaultTxPda,
      multisig: decoded.multisig,
      index: decoded.index.toString(),
      ixCount: decoded.message.instructions.length,
    })
  );

  const findings: ThreatFinding[] = [];
  const authorityChanges: AuthorityChange[] = [];
  const assetDeltas: AssetDelta[] = [];
  const trace: TraceNode[] = [
    {
      depth: 0,
      program: 'Squads v4 Multisig',
      programId: SQUADS_V4_PROGRAM_ID,
      action: `VaultTransaction #${decoded.index.toString()} (vault=${decoded.vaultIndex})`,
      target: decoded.multisig,
      risk: 'WARN',
      detail: `Creator ${decoded.creator.slice(0, 8)}… | ${decoded.message.instructions.length} inner ix(s) | ${decoded.message.addressTableLookups.length} ALT(s)`,
    },
  ];
  const programIds = new Set<string>([SQUADS_V4_PROGRAM_ID]);
  const actualActions: string[] = [`SquadsV4::VaultTransaction(#${decoded.index.toString()})`];
  const simState = {
    hasDurableNonce: Boolean(opts?.durableNonceDetected),
    hasAuthorityMutation: false,
    hasLighthouseGuard: false,
    totalSolOutLamports: 0n,
  };

  const decodedInner: SquadsProposalReport['decodedInnerInstructions'] = [];

  if (opts?.multisigLookupFailed) {
    findings.push({
      id: 'sqds-parent-multisig-unverified',
      ruleCode: 'SOL_SQUADS_PARENT_MULTISIG_UNVERIFIED',
      severity: 'HIGH',
      title: 'Parent Squads v4 Multisig PDA Lookup Failed (Fail-Closed)',
      summary: `Could not verify live time_lock, threshold, or config_authority on parent Multisig ${decoded.multisig.slice(0, 8)}… — fail-closed HOLD/REJECT.`,
      technicalDetail: 'Live parent Multisig PDA fetch failed or returned an unexpected discriminator; ProofGate never silently skips governance checks.',
      affectedAddress: decoded.multisig,
      incidentId: 'drift-2026',
    });
  }
  if (opts?.timelockSeconds === 0) {
    // Separated Governance Posture Warning (HIGH -> HOLD on routine benign proposals under institutional-multisig,
    // avoiding alert fatigue while keeping payload attacks like Drift::update_admin & ALTs at CRITICAL REJECT!)
    findings.push({
      id: 'sqds-zero-timelock',
      ruleCode: 'SOL_SQUADS_ZERO_TIMELOCK',
      severity: 'HIGH',
      title: 'Squads v4 Multisig Governance Posture: Zero Timelock (Same-Slot Execution Risk)',
      summary: `Live Multisig ${decoded.multisig.slice(0, 8)}… has time_lock=0s (threshold=${opts.multisigThreshold ?? 'unknown'}) — Drift Apr 2026 attackers executed immediately on the same timestamp as final approval.`,
      technicalDetail: 'Governance posture warning read live from parent Squads v4 Multisig PDA (bytes 74..78). Enforce timelock >= 3600s on institutional governance vaults.',
      affectedAddress: decoded.multisig,
      incidentId: 'drift-2026',
    });
  } else if (
    opts?.timelockSeconds !== undefined &&
    opts.timelockSeconds > 0 &&
    opts.timelockSeconds < 3600
  ) {
    findings.push({
      id: 'sqds-short-timelock',
      ruleCode: 'SOL_SQUADS_SHORT_TIMELOCK',
      severity: 'HIGH',
      title: `Squads v4 Multisig Timelock Too Short (${opts.timelockSeconds}s < 3600s)`,
      summary: `Live Multisig ${decoded.multisig.slice(0, 8)}… enforces only ${opts.timelockSeconds}s timelock (< 1 hour incident response window).`,
      technicalDetail: 'Read live from parent Squads v4 Multisig PDA (bytes 74..78).',
      affectedAddress: decoded.multisig,
      incidentId: 'drift-2026',
    });
  }
  if (opts?.multisigThreshold === 1) {
    findings.push({
      id: 'sqds-single-signer-threshold',
      ruleCode: 'SOL_SQUADS_SINGLE_SIGNER_THRESHOLD',
      severity: 'CRITICAL',
      title: 'Squads v4 Multisig Has 1-of-N Quorum Threshold (Single Point of Compromise)',
      summary: `Parent Multisig ${decoded.multisig.slice(0, 8)}… has threshold=1 — a single compromised signer can drain or hijack the vault.`,
      technicalDetail: 'Read live from parent Squads v4 Multisig PDA (bytes 72..74).',
      affectedAddress: decoded.multisig,
      incidentId: 'drift-2026',
    });
  }
  if (
    opts?.multisigConfigAuthority &&
    opts.multisigConfigAuthority !== '11111111111111111111111111111111'
  ) {
    findings.push({
      id: 'sqds-controlled-multisig',
      ruleCode: 'SOL_SQUADS_CONTROLLED_MULTISIG',
      severity: 'HIGH',
      title: 'Squads v4 Multisig Has Non-Zero Single-Key Config Authority',
      summary: `Parent Multisig ${decoded.multisig.slice(0, 8)}… grants config_authority to ${opts.multisigConfigAuthority.slice(0, 8)}…, allowing unilateral config/member changes without quorum vote.`,
      technicalDetail: 'Decoded live from Squads v4 Multisig account bytes 40..72.',
      affectedAddress: opts.multisigConfigAuthority,
      incidentId: 'drift-2026',
    });
  }

  if (decoded.message.addressTableLookups.length > 0) {
    findings.push({
      id: 'sqds-alt-unresolved',
      ruleCode: 'SOL_SQUADS_INNER_ALT_PRESENT',
      severity: 'CRITICAL',
      title: 'Squads v4 VaultTransaction Contains Unresolved Inner Address Lookup Tables (Fail-Closed)',
      summary: `${decoded.message.addressTableLookups.length} ALT(s) inside vault proposal require on-chain table resolution before approval.`,
      technicalDetail: 'Fail-closed CRITICAL against ALT-obscured inner instructions inside multisig proposals (cannot downgrade to HOLD under institutional-multisig).',
    });
  }

  for (let i = 0; i < decoded.message.instructions.length; i++) {
    const ix = decoded.message.instructions[i];
    programIds.add(ix.programId);
    const discHex = ix.data.length >= 8 ? bytesToHexLocal(ix.data.slice(0, 8)) : '';
    const knownAdminName = ANCHOR_ADMIN_DISCRIMINATORS[discHex];

    if (knownAdminName) {
      const label =
        ix.programId === DRIFT_PROGRAM_ID && knownAdminName === 'update_admin'
          ? 'Drift::update_admin'
          : `Protocol::${knownAdminName}`;
      const newAdminGuess =
        ix.data.length >= 40 ? bs58.encode(ix.data.slice(8, 40)) : ix.accounts[1] ?? 'Unknown';
      simState.hasAuthorityMutation = true;
      actualActions.push(label);
      authorityChanges.push({
        targetAccount: ix.accounts[0] ?? decoded.multisig,
        authorityType: label,
        newAuthority: newAdminGuess,
        irreversible: true,
        zeroBalanceDeltaMasking: true,
      });
      findings.push({
        id: `sqds-inner-admin-${i}`,
        ruleCode: 'SOL_SQUADS_INNER_PROTOCOL_ADMIN_MUTATION',
        severity: 'CRITICAL',
        title: `Drift-Class Alert: Squads v4 Proposal Executes ${label} ($0 Balance Delta)`,
        summary: `Inner instruction #${i} inside VaultTransaction #${decoded.index.toString()} calls ${label}, reassigning protocol admin to ${newAdminGuess.slice(0, 8)}….`,
        technicalDetail: `Decoded via MIT-clean Squads v4 Borsh VaultTransaction PDA (u32 LE Vec lengths). Program=${ix.programId}, disc=${discHex}.`,
        affectedAddress: newAdminGuess,
        zeroDeltaMasking: true,
        incidentId: 'drift-2026',
        mitigation: 'Reject proposal immediately and rotate compromised multisig quorum + enforce non-zero timelock.',
      });
      trace.push({
        depth: 1,
        program: ix.programId === DRIFT_PROGRAM_ID ? 'Drift Protocol' : 'Governance Program',
        programId: ix.programId,
        action: label,
        target: newAdminGuess,
        risk: 'CRITICAL',
        detail: `Inner Squads ix #${i} → ${label} (newAdmin=${newAdminGuess})`,
      });
      decodedInner.push({
        programId: ix.programId,
        programLabel: ix.programId === DRIFT_PROGRAM_ID ? 'Drift Protocol' : 'Protocol',
        action: label,
        accounts: ix.accounts,
        risk: 'CRITICAL',
        detail: `Admin/governance mutation to ${newAdminGuess}`,
      });
      continue;
    }

    const beforeCount = findings.length;
    inspectSingleSolanaInstruction(
      { programId: ix.programId, accounts: ix.accounts, data: ix.data },
      {
        feePayer: decoded.creator,
        profile,
        expectedActions: [],
        depth: 1,
        indexLabel: `sqds-inner-${i}`,
        findings,
        authorityChanges,
        assetDeltas,
        trace,
        programIds,
        actualActions,
        state: simState,
      }
    );
    const addedRisk =
      findings.slice(beforeCount).some((f) => f.severity === 'CRITICAL')
        ? 'CRITICAL'
        : findings.slice(beforeCount).length > 0
          ? 'WARN'
          : 'SAFE';
    decodedInner.push({
      programId: ix.programId,
      programLabel: ix.programId.slice(0, 8) + '…',
      action: actualActions[actualActions.length - 1] ?? `ix(${discHex || ix.data[0]})`,
      accounts: ix.accounts,
      risk: addedRisk,
      detail: trace[trace.length - 1]?.detail ?? `${ix.data.length}B payload`,
    });
  }

  // P0-4: Enforce SOL outflow cap & durable-nonce compound rules on Squads VaultTransaction PDAs!
  applySolanaCompoundRules(simState, profile, findings);

  const { verdict, riskScore } = evaluateVerdict(findings, profile);
  const incidentMatches = resolveIncidents(findings);

  const governanceCodes = new Set([
    'SOL_SQUADS_ZERO_TIMELOCK',
    'SOL_SQUADS_SHORT_TIMELOCK',
    'SOL_SQUADS_SINGLE_SIGNER_THRESHOLD',
    'SOL_SQUADS_CONTROLLED_MULTISIG',
    'SOL_SQUADS_PARENT_MULTISIG_UNVERIFIED',
  ]);
  const govFindings = findings.filter((f) => governanceCodes.has(f.ruleCode));
  const payloadFindings = findings.filter((f) => !governanceCodes.has(f.ruleCode));
  const governancePostureRisk: SquadsProposalReport['governancePostureRisk'] =
    opts?.timelockSeconds === 0 || opts?.multisigThreshold === 1
      ? 'CRITICAL'
      : govFindings.length > 0
        ? 'WARN'
        : 'HEALTHY';
  const payloadRisk: SquadsProposalReport['payloadRisk'] = payloadFindings.some(
    (f) => f.severity === 'CRITICAL'
  )
    ? 'CRITICAL'
    : payloadFindings.some((f) => f.severity === 'HIGH')
      ? 'HIGH'
      : 'SAFE';

  const squadsReport: SquadsProposalReport = {
    multisigPda: decoded.multisig,
    vaultTransactionPda: vaultTxPda,
    transactionIndex: decoded.index.toString(),
    vaultIndex: decoded.vaultIndex,
    creator: decoded.creator,
    decodedInnerInstructions: decodedInner,
    durableNonceDetected: Boolean(opts?.durableNonceDetected),
    timelockSeconds: opts?.timelockSeconds,
    governancePostureRisk,
    payloadRisk,
  };

  return {
    verdict,
    chain: 'solana',
    policyProfileId: profile.id,
    policyHash,
    payloadHash,
    headline:
      verdict === 'REJECT'
        ? `REJECTED: Squads v4 Proposal #${decoded.index.toString()} Contains Critical Inner Execution`
        : verdict === 'HOLD'
          ? `HOLD: Squads v4 Proposal #${decoded.index.toString()} Requires Quorum Verification`
          : `ALLOWED: Squads v4 Proposal #${decoded.index.toString()} Passed Inner Borsh Audit`,
    oneLineReason:
      findings[0]?.summary ??
      `Decoded ${decoded.message.instructions.length} inner instruction(s) from Squads v4 VaultTransaction PDA.`,
    riskScore,
    offlineDeterministic: true,
    llmUsedInVerdict: false,
    failClosed: true,
    engineClassification: 'core-deterministic',
    latencyMs: Number((performance.now() - started).toFixed(3)),
    intentDiff: {
      displayedUiIntent: `Squads v4 Proposal #${decoded.index.toString()} Approval (No Blind Signing — Inner PDA Decoded)`,
      actualExecutedSummary: actualActions.join(' → '),
      mismatchDetected: verdict === 'REJECT' || authorityChanges.length > 0,
      expectedActions: [],
      actualActions,
      hiddenActions: findings.map((f) => f.ruleCode),
    },
    assetDeltas,
    authorityChanges,
    findings,
    trace,
    programIds: Array.from(programIds),
    incidentMatches,
    squadsReport,
    actionableSummary: {
      refusalSentenceKo:
        verdict === 'REJECT'
          ? `승인 금지. Squads v4 제안 #${decoded.index.toString()} 내부 명령어에서 치명적 권한 변경(${findings[0]?.ruleCode})이 디코딩되었습니다. 서명하지 마세요.`
          : `Squads v4 제안 #${decoded.index.toString()} 내부 ${decoded.message.instructions.length}개 명령어 디코딩 완료 (${verdict}).`,
      refusalSentenceEn:
        verdict === 'REJECT'
          ? `DO NOT APPROVE. Squads v4 Proposal #${decoded.index.toString()} executes ${findings[0]?.ruleCode} inside the VaultTransaction PDA.`
          : `Squads v4 Proposal #${decoded.index.toString()} decoded ${decoded.message.instructions.length} inner instruction(s) (${verdict}).`,
      cliCommand: `pnpm --filter @proofgate/cli start -- inspect-squads ${vaultTxPda} --cluster ${opts?.cluster ?? 'mainnet'}`,
      explorerUrl: `https://solscan.io/account/${vaultTxPda}${opts?.cluster === 'devnet' ? '?cluster=devnet' : ''}`,
    },
    scopeBoundary: SCOPE_BOUNDARY,
  };
}

/**
 * Fetches a live Squads v4 VaultTransaction PDA account AND its parent Multisig PDA from Solana RPC,
 * auditing inner Borsh instructions + live `time_lock` / `threshold` / `config_authority` governance posture.
 */
export async function inspectLiveSquadsVaultTransaction(
  vaultTxPda: string,
  rpcUrl: string,
  profile: PolicyProfile,
  cluster: 'mainnet-beta' | 'devnet' = 'mainnet-beta'
): Promise<NormalizedVerdict> {
  const conn = new Connection(rpcUrl, 'confirmed');
  const pubkey = new PublicKey(vaultTxPda);
  const info = await conn.getAccountInfo(pubkey);
  if (!info) {
    throw new Error(`Squads VaultTransaction PDA ${vaultTxPda} not found on ${cluster}.`);
  }
  if (info.owner.toBase58() !== SQUADS_V4_PROGRAM_ID) {
    throw new Error(
      `Account ${vaultTxPda} is owned by ${info.owner.toBase58()}, not Squads v4 (${SQUADS_V4_PROGRAM_ID}).`
    );
  }

  const rawBytes = new Uint8Array(info.data);
  let timelockSeconds: number | undefined;
  let multisigThreshold: number | undefined;
  let multisigConfigAuthority: string | null | undefined;
  let multisigLookupFailed = false;

  // Fetch parent Multisig PDA to inspect live time_lock, threshold, and config_authority (FAIL-CLOSED!)
  try {
    const decodedPeek = decodeSquadsVaultTransactionAccount(rawBytes);
    const msInfo = await conn.getAccountInfo(new PublicKey(decodedPeek.multisig));
    if (
      msInfo &&
      msInfo.owner.toBase58() === SQUADS_V4_PROGRAM_ID &&
      msInfo.data.length >= 78 &&
      bytesToHexLocal(new Uint8Array(msInfo.data.slice(0, 8))) === MULTISIG_ACCOUNT_DISC_HEX
    ) {
      const msBytes = new Uint8Array(msInfo.data);
      const cfgAuth = bs58.encode(msBytes.slice(40, 72));
      multisigConfigAuthority = cfgAuth === '11111111111111111111111111111111' ? null : cfgAuth;
      multisigThreshold = readU16LE(msBytes, 72);
      timelockSeconds = readU32LE(msBytes, 74);
    } else {
      multisigLookupFailed = true;
    }
  } catch {
    multisigLookupFailed = true;
  }

  return inspectSquadsVaultTransactionBytes(
    vaultTxPda,
    rawBytes,
    profile,
    {
      cluster: cluster === 'devnet' ? 'devnet' : 'mainnet',
      timelockSeconds,
      multisigThreshold,
      multisigConfigAuthority,
      multisigLookupFailed,
    }
  );
}
