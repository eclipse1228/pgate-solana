import {
  PublicKey,
  StakeProgram,
  SystemProgram,
  Transaction,
  VersionedTransaction,
} from '@solana/web3.js';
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
  InspectRequest,
  LighthouseGuardSpec,
  NormalizedVerdict,
  PolicyProfile,
  ThreatFinding,
  TraceNode,
} from '../schema.js';
import { checkOriginPhishing } from './evm.js';
import { inspectToken2022Fixture } from './solana-token2022.js';

export const SYSTEM_PROGRAM_ID = SystemProgram.programId.toBase58();
export const SPL_TOKEN_PROGRAM_ID = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
export const TOKEN_2022_PROGRAM_ID = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';
export const STAKE_PROGRAM_ID = StakeProgram.programId.toBase58();
export const BPF_UPGRADEABLE_LOADER_ID = 'BPFLoaderUpgradeab1e11111111111111111111111';
export const BPF_LOADER_V4_ID = 'LoaderV411111111111111111111111111111111111';
export const COMPUTE_BUDGET_PROGRAM_ID = 'ComputeBudget111111111111111111111111111111';
export const MEMO_PROGRAM_ID = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
export const ASSOCIATED_TOKEN_PROGRAM_ID = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
export const SQUADS_V4_PROGRAM_ID = 'SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf';
export const LIGHTHOUSE_PROGRAM_ID = 'L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95';

const PROGRAM_LABELS: Record<string, string> = {
  [SYSTEM_PROGRAM_ID]: 'SystemProgram',
  [SPL_TOKEN_PROGRAM_ID]: 'SPL Token',
  [TOKEN_2022_PROGRAM_ID]: 'Token-2022',
  [STAKE_PROGRAM_ID]: 'StakeProgram',
  [BPF_UPGRADEABLE_LOADER_ID]: 'BPFUpgradeableLoader',
  [BPF_LOADER_V4_ID]: 'BPFLoaderV4',
  [COMPUTE_BUDGET_PROGRAM_ID]: 'ComputeBudget',
  [MEMO_PROGRAM_ID]: 'SPL Memo',
  [ASSOCIATED_TOKEN_PROGRAM_ID]: 'AssociatedToken',
  [SQUADS_V4_PROGRAM_ID]: 'Squads v4 Multisig',
  [LIGHTHOUSE_PROGRAM_ID]: 'Lighthouse Guard',
};

// Complete SPL Token + Token-2022 AuthorityType enum (0..16)
const SPL_AUTHORITY_TYPES: Record<number, string> = {
  0: 'MintTokens',
  1: 'FreezeAccount',
  2: 'AccountOwner',
  3: 'CloseAccount',
  4: 'TransferFeeConfig',
  5: 'WithheldWithdraw',
  6: 'CloseMint',
  7: 'InterestRate',
  8: 'PermanentDelegate',
  9: 'ConfidentialTransferMint',
  10: 'TransferHookProgramId',
  11: 'ConfidentialTransferFeeConfig',
  12: 'MetadataPointer',
  13: 'GroupPointer',
  14: 'GroupMemberPointer',
  15: 'ScaledUiAmount',
  16: 'Pause',
};

const STAKE_AUTHORIZE_TYPES: Record<number, string> = {
  0: 'Staker',
  1: 'Withdrawer',
};

const U64_MAX_HALF = (1n << 63n) - 1n;

export interface DecodedInstruction {
  programId: string;
  accounts: string[];
  data: Uint8Array;
}

export interface InstructionEvalContext {
  feePayer: string;
  profile: PolicyProfile;
  expectedActions: string[];
  depth: number;
  indexLabel: string;
  findings: ThreatFinding[];
  authorityChanges: AuthorityChange[];
  assetDeltas: AssetDelta[];
  trace: TraceNode[];
  programIds: Set<string>;
  actualActions: string[];
  state: {
    hasDurableNonce: boolean;
    hasAuthorityMutation: boolean;
    hasLighthouseGuard: boolean;
    totalSolOutLamports: bigint;
  };
}

function readU32LE(data: Uint8Array, offset: number): number {
  if (data.length < offset + 4) return -1;
  return (
    (data[offset] |
      (data[offset + 1] << 8) |
      (data[offset + 2] << 16) |
      (data[offset + 3] << 24)) >>>
    0
  );
}

function readU64LE(data: Uint8Array, offset: number): bigint {
  if (data.length < offset + 8) return 0n;
  let val = 0n;
  for (let i = 0; i < 8; i++) {
    val |= BigInt(data[offset + i]) << BigInt(8 * i);
  }
  return val;
}

function readPubkeyAt(data: Uint8Array, offset: number): string | null {
  if (data.length < offset + 32) return null;
  try {
    return bs58.encode(data.slice(offset, offset + 32));
  } catch {
    return null;
  }
}

function isLookalikeAddress(a: string, b: string): boolean {
  if (!a || !b || a === b || a.length < 32 || b.length < 32) return false;
  return a.slice(0, 4) === b.slice(0, 4) && a.slice(-4) === b.slice(-4);
}

function decodeBase64Bytes(base64: string): Uint8Array {
  const cleaned = base64.trim();
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(cleaned, 'base64'));
  }
  const bin = atob(cleaned);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function decodeSolanaWireTransaction(
  base64: string,
  resolvedAltAddresses?: string[]
): {
  version: 'legacy' | 'v0';
  feePayer: string;
  recentBlockhash: string;
  hasAddressTableLookups: boolean;
  altLookupCount: number;
  instructions: DecodedInstruction[];
} {
  const raw = decodeBase64Bytes(base64);
  try {
    const vtx = VersionedTransaction.deserialize(raw);
    const msg = vtx.message;
    const staticKeys = msg.staticAccountKeys.map((k) => k.toBase58());
    const allKeys = resolvedAltAddresses ? [...staticKeys, ...resolvedAltAddresses] : staticKeys;
    const altLookups =
      'addressTableLookups' in msg && Array.isArray(msg.addressTableLookups)
        ? msg.addressTableLookups
        : [];

    const instructions: DecodedInstruction[] = msg.compiledInstructions.map((ix) => {
      const programId = allKeys[ix.programIdIndex] ?? `UNRESOLVED_ALT_INDEX_${ix.programIdIndex}`;
      const accounts = ix.accountKeyIndexes.map(
        (idx) => allKeys[idx] ?? `UNRESOLVED_ALT_ACCOUNT_${idx}`
      );
      return {
        programId,
        accounts,
        data: new Uint8Array(ix.data),
      };
    });

    return {
      version: vtx.version === 'legacy' ? 'legacy' : 'v0',
      feePayer: staticKeys[0] ?? 'UnknownFeePayer',
      recentBlockhash: msg.recentBlockhash,
      hasAddressTableLookups: altLookups.length > 0,
      altLookupCount: altLookups.length,
      instructions,
    };
  } catch {
    const tx = Transaction.from(raw);
    const feePayer =
      tx.feePayer?.toBase58() ?? tx.signatures[0]?.publicKey.toBase58() ?? 'UnknownFeePayer';
    const instructions: DecodedInstruction[] = tx.instructions.map((ix) => ({
      programId: ix.programId.toBase58(),
      accounts: ix.keys.map((k) => k.pubkey.toBase58()),
      data: new Uint8Array(ix.data),
    }));
    return {
      version: 'legacy',
      feePayer,
      recentBlockhash: tx.recentBlockhash ?? 'Unknown',
      hasAddressTableLookups: false,
      altLookupCount: 0,
      instructions,
    };
  }
}

/**
 * Shared deterministic Solana instruction analyzer.
 * Used identically for BOTH top-level instructions AND inner CPI instructions returned
 * by simulateTransaction (so wrapper programs can NEVER hide Assign/SetAuthority/Stake::Authorize!).
 */
export function inspectSingleSolanaInstruction(
  ix: DecodedInstruction,
  ctx: InstructionEvalContext
): void {
  const {
    profile,
    feePayer,
    depth,
    indexLabel,
    findings,
    authorityChanges,
    assetDeltas,
    trace,
    programIds,
    actualActions,
    expectedActions,
    state,
  } = ctx;

  programIds.add(ix.programId);
  const progName = PROGRAM_LABELS[ix.programId] ?? `Unknown(${ix.programId.slice(0, 8)}…)`;
  const cpiPrefix = depth > 0 ? '[CPI] ' : '';

  if (ix.programId === SYSTEM_PROGRAM_ID) {
    const disc = readU32LE(ix.data, 0);
    if (disc === 1 || disc === 10) {
      // Assign (1) or AssignWithSeed (10)
      const target = ix.accounts[0] ?? 'UnknownAccount';
      let newOwner = 'UnknownOwner';
      if (disc === 1) {
        newOwner = readPubkeyAt(ix.data, 4) ?? 'UnknownOwner';
      } else {
        // AssignWithSeed: u32 disc(4) + base(32) + seed_len(8) + seed(seed_len) + owner(32)
        const seedLen = Number(readU64LE(ix.data, 36));
        const ownerOff = 44 + (Number.isFinite(seedLen) && seedLen >= 0 && seedLen < 256 ? seedLen : 0);
        newOwner = readPubkeyAt(ix.data, ownerOff) ?? 'SeedDerivedProgram';
      }
      state.hasAuthorityMutation = true;
      actualActions.push(disc === 10 ? 'SystemProgram::AssignWithSeed' : 'SystemProgram::Assign');
      authorityChanges.push({
        targetAccount: target,
        authorityType: 'SystemAccountOwner',
        previousAuthority: SYSTEM_PROGRAM_ID,
        newAuthority: newOwner,
        irreversible: true,
        zeroBalanceDeltaMasking: true,
      });
      findings.push({
        id: `sol-assign-${indexLabel}`,
        ruleCode: 'SOL_SYSTEM_ASSIGN',
        severity: 'CRITICAL',
        title: `${cpiPrefix}Silent Wallet Takeover: SystemProgram::${disc === 10 ? 'AssignWithSeed' : 'Assign'} ($0 Balance Delta)`,
        summary: `Transfers ownership of account ${target.slice(0, 8)}… to ${newOwner.slice(0, 8)}… while wallet previews show 0 SOL moved.`,
        technicalDetail:
          'Once an account owner is reassigned from SystemProgram to an attacker-controlled program, the victim can still see their balance in explorers but can never sign transfers again.',
        affectedAddress: target,
        zeroDeltaMasking: true,
        incidentId: 'slowmist-assign-2025',
        mitigation: 'Hard-block SystemProgram::Assign / AssignWithSeed on any user/treasury wallet account.',
      });
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: disc === 10 ? 'AssignWithSeed' : 'Assign',
        target: newOwner,
        risk: 'CRITICAL',
        detail: `${cpiPrefix}Reassigns owner of ${target.slice(0, 8)}… → ${newOwner.slice(0, 8)}… ($0 balance delta)`,
      });
    } else if (disc === 4) {
      const nonceAccount = ix.accounts[0] ?? 'NonceAccount';
      state.hasDurableNonce = true;
      actualActions.push('SystemProgram::AdvanceNonceAccount');
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: 'AdvanceNonceAccount',
        target: nonceAccount,
        risk: 'WARN',
        detail: `${cpiPrefix}Durable Nonce removes ~150-slot blockhash expiry until nonce ${nonceAccount.slice(0, 8)}… advances.`,
      });
    } else if (disc === 6) {
      const nonceAccount = ix.accounts[0] ?? 'NonceAccount';
      const newAuth = readPubkeyAt(ix.data, 4) ?? 'UnknownAuth';
      state.hasDurableNonce = true;
      actualActions.push('SystemProgram::InitializeNonceAccount');
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: 'InitializeNonceAccount',
        target: newAuth,
        risk: 'WARN',
        detail: `${cpiPrefix}Initializes durable nonce ${nonceAccount.slice(0, 8)}… with authority ${newAuth.slice(0, 8)}…`,
      });
    } else if (disc === 7) {
      const nonceAccount = ix.accounts[0] ?? 'NonceAccount';
      const newAuth = readPubkeyAt(ix.data, 4) ?? 'UnknownAuth';
      state.hasAuthorityMutation = true;
      actualActions.push('SystemProgram::AuthorizeNonceAccount');
      authorityChanges.push({
        targetAccount: nonceAccount,
        authorityType: 'NonceAuthority',
        newAuthority: newAuth,
        irreversible: true,
        zeroBalanceDeltaMasking: true,
      });
      findings.push({
        id: `sol-nonce-auth-${indexLabel}`,
        ruleCode: 'SOL_NONCE_AUTHORIZE',
        severity: 'CRITICAL',
        title: `${cpiPrefix}Durable Nonce Authority Transfer`,
        summary: `Hands nonce control of ${nonceAccount.slice(0, 8)}… to ${newAuth.slice(0, 8)}….`,
        technicalDetail: 'Attacker controlling nonce authority can schedule delayed pre-signed tx execution.',
        affectedAddress: nonceAccount,
        zeroDeltaMasking: true,
        incidentId: 'drift-2026',
      });
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: 'AuthorizeNonceAccount',
        target: newAuth,
        risk: 'CRITICAL',
        detail: `${cpiPrefix}Nonce authority → ${newAuth.slice(0, 8)}…`,
      });
    } else if (disc === 2 || disc === 11 || disc === 5 || disc === 0 || disc === 3) {
      // Transfer (2), TransferWithSeed (11), WithdrawNonceAccount (5), CreateAccount (0), CreateAccountWithSeed (3)
      let lamports = readU64LE(ix.data, 4);
      let label = 'Transfer';
      let dest = ix.accounts[1] ?? 'To';
      if (disc === 11) {
        label = 'TransferWithSeed';
        dest = ix.accounts[2] ?? 'To';
      } else if (disc === 5) {
        label = 'WithdrawNonceAccount';
        dest = ix.accounts[1] ?? 'To';
      } else if (disc === 0) {
        label = 'CreateAccount';
        dest = ix.accounts[1] ?? 'NewAccount';
        const owner = readPubkeyAt(ix.data, 20);
        if (owner && owner !== SYSTEM_PROGRAM_ID && owner !== SPL_TOKEN_PROGRAM_ID && owner !== TOKEN_2022_PROGRAM_ID) {
          if (!profile.allowUnknownPrograms) {
            findings.push({
              id: `sol-create-owner-${indexLabel}`,
              ruleCode: 'SOL_CREATE_ACCOUNT_UNKNOWN_OWNER',
              severity: 'HIGH',
              title: `${cpiPrefix}CreateAccount Assigns New Account to Non-Allowlisted Program`,
              summary: `Allocates SOL into ${dest.slice(0, 8)}… owned by unverified program ${owner.slice(0, 8)}….`,
              technicalDetail: `Program owner: ${owner}`,
              affectedAddress: owner,
            });
          }
        }
      } else if (disc === 3) {
        label = 'CreateAccountWithSeed';
        const seedLen = Number(readU64LE(ix.data, 36));
        const lamportsOff = 44 + (Number.isFinite(seedLen) && seedLen >= 0 && seedLen < 256 ? seedLen : 0);
        lamports = readU64LE(ix.data, lamportsOff);
      }

      const sol = Number(lamports) / 1e9;
      const from = ix.accounts[0] ?? feePayer;
      state.totalSolOutLamports += lamports;
      actualActions.push(`SystemProgram::${label}`);
      assetDeltas.push({
        asset: `Native SOL (${label})`,
        symbol: 'SOL',
        delta: `-${sol.toFixed(4)} SOL`,
        direction: 'OUT',
      });
      if (isLookalikeAddress(from, dest)) {
        findings.push({
          id: `sol-lookalike-${indexLabel}`,
          ruleCode: 'SOL_LOOKALIKE_ADDRESS',
          severity: 'CRITICAL',
          title: `${cpiPrefix}Address Poisoning / Lookalike Recipient Detected`,
          summary: `Destination ${dest.slice(0, 6)}…${dest.slice(-4)} mimics sender prefix/suffix.`,
          technicalDetail: 'Classic vanity-generator address poisoning attack.',
          affectedAddress: dest,
        });
      }
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: label,
        target: dest,
        risk: sol > profile.maxSolOutflow ? 'CRITICAL' : 'SAFE',
        detail: `${cpiPrefix}${label} ${sol.toFixed(4)} SOL → ${dest.slice(0, 8)}…`,
      });
    } else {
      actualActions.push(`SystemProgram::Op(${disc})`);
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: `Op(${disc})`,
        risk: 'SAFE',
        detail: `${cpiPrefix}SystemProgram instruction discriminant ${disc}`,
      });
    }
  } else if (ix.programId === SPL_TOKEN_PROGRAM_ID || ix.programId === TOKEN_2022_PROGRAM_ID) {
    const opcode = ix.data[0] ?? -1;
    const isT22 = ix.programId === TOKEN_2022_PROGRAM_ID;
    const prefix = isT22 ? 'Token2022' : 'SPLToken';

    if (opcode === 6) {
      // SetAuthority (supports BOTH SPL 0..3 AND Token-2022 4..16!)
      const authTypeCode = ix.data[1] ?? 2;
      const authLabel = SPL_AUTHORITY_TYPES[authTypeCode] ?? `ExtendedAuthority(${authTypeCode})`;
      const hasNewAuth = ix.data[2] === 1;
      const newAuth = hasNewAuth ? readPubkeyAt(ix.data, 3) ?? 'UnknownNewAuth' : 'None (Revoked)';
      const target = ix.accounts[0] ?? 'TokenAccount';
      const currentAuth = ix.accounts[1] ?? 'CurrentAuthority';

      actualActions.push(`${prefix}::SetAuthority(${authLabel})`);
      if (hasNewAuth) {
        state.hasAuthorityMutation = true;
        authorityChanges.push({
          targetAccount: target,
          authorityType: `${prefix}:${authLabel}`,
          previousAuthority: currentAuth,
          newAuthority: newAuth,
          irreversible: true,
          zeroBalanceDeltaMasking: true,
        });
        findings.push({
          id: `sol-setauth-${indexLabel}`,
          ruleCode: 'SOL_SPL_SET_AUTHORITY',
          severity: 'CRITICAL',
          title: `${cpiPrefix}Hidden Authority Transfer: ${prefix}::SetAuthority (${authLabel})`,
          summary: `Transfers ${authLabel} of ${target.slice(0, 8)}… to ${newAuth.slice(0, 8)}… with $0 visible balance change.`,
          technicalDetail:
            'Account-authority transfers account for ~74% of measured Solana phishing dollar losses (SolPhishHunter / SlowMist). Covers all Token-2022 extended authority types (0–16).',
          affectedAddress: target,
          zeroDeltaMasking: true,
          incidentId: 'slowmist-assign-2025',
          mitigation: 'Reject SetAuthority unless explicitly authorized by a verified multisig change ticket.',
        });
      }
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: `SetAuthority(${authLabel})`,
        target: newAuth,
        risk: hasNewAuth ? 'CRITICAL' : 'WARN',
        detail: `${cpiPrefix}${authLabel} on ${target.slice(0, 8)}… → ${newAuth.slice(0, 12)}…`,
      });
    } else if (opcode === 4 || opcode === 13) {
      // Approve (4): [source, delegate, owner]; ApproveChecked (13): [source, mint, delegate, owner]
      const amount = readU64LE(ix.data, 1);
      const source = ix.accounts[0] ?? 'TokenAccount';
      const delegate =
        opcode === 13 ? (ix.accounts[2] ?? 'UnknownDelegate') : (ix.accounts[1] ?? 'UnknownDelegate');
      const isUnlimited = amount >= U64_MAX_HALF;
      actualActions.push(opcode === 13 ? `${prefix}::ApproveChecked` : `${prefix}::Approve`);
      state.hasAuthorityMutation = true;
      authorityChanges.push({
        targetAccount: source,
        authorityType: 'SPLTokenDelegate',
        newAuthority: delegate,
        irreversible: false,
        zeroBalanceDeltaMasking: true,
      });
      assetDeltas.push({
        asset: `SPL Token (${source.slice(0, 6)}…)`,
        symbol: 'SPL',
        delta: isUnlimited ? 'UNLIMITED (u64::MAX)' : `${amount.toString()} raw units`,
        direction: isUnlimited ? 'UNLIMITED_EXPOSURE' : 'UNCHANGED',
        hiddenRisk: `Delegate ${delegate.slice(0, 8)}… can drain up to approved cap without further signature`,
      });
      findings.push({
        id: `sol-approve-${indexLabel}`,
        ruleCode: isUnlimited ? 'SOL_SPL_UNLIMITED_APPROVE' : 'SOL_SPL_DELEGATE_APPROVE',
        severity: isUnlimited ? 'CRITICAL' : 'HIGH',
        title: isUnlimited
          ? `${cpiPrefix}Unlimited SPL Token Delegate Approval (u64::MAX)`
          : `${cpiPrefix}SPL Token Delegate Approval Requested`,
        summary: `Grants delegate ${delegate.slice(0, 8)}… spend rights over ${source.slice(0, 8)}… with $0 immediate balance change.`,
        technicalDetail: `Approved raw amount: ${amount.toString()}`,
        affectedAddress: delegate,
        zeroDeltaMasking: true,
        incidentId: 'slowmist-assign-2025',
      });
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: isUnlimited ? 'Approve(u64::MAX)' : 'Approve',
        target: delegate,
        risk: isUnlimited ? 'CRITICAL' : 'WARN',
        detail: `${cpiPrefix}Delegate ${delegate.slice(0, 8)}… approved for ${isUnlimited ? 'UNLIMITED' : amount.toString()}`,
      });
    } else if (opcode === 9) {
      // CloseAccount
      const account = ix.accounts[0] ?? 'TokenAccount';
      const dest = ix.accounts[1] ?? 'RentDestination';
      const owner = ix.accounts[2] ?? feePayer;
      const unresolvedDest = dest.startsWith('UNRESOLVED_ALT');
      const strangerRent = unresolvedDest || (dest !== owner && dest !== feePayer);
      actualActions.push(`${prefix}::CloseAccount`);
      if (strangerRent) {
        findings.push({
          id: `sol-close-${indexLabel}`,
          ruleCode: 'SOL_SPL_CLOSE_TO_STRANGER',
          severity: 'CRITICAL',
          title: `${cpiPrefix}CloseAccount Redirects Rent to Third-Party / Unresolved Address`,
          summary: `Closes ${account.slice(0, 8)}… and sends rent SOL to ${dest.slice(0, 12)}….`,
          technicalDetail: `Expected rent recipient ${owner.slice(0, 8)}…, got ${dest}.`,
          affectedAddress: dest,
        });
      }
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: 'CloseAccount',
        target: dest,
        risk: strangerRent ? 'CRITICAL' : 'SAFE',
        detail: `${cpiPrefix}Close ${account.slice(0, 8)}… → rent to ${dest.slice(0, 8)}…`,
      });
    } else if (opcode === 8 || opcode === 15) {
      // Burn / BurnChecked
      const amount = readU64LE(ix.data, 1);
      const account = ix.accounts[0] ?? 'TokenAccount';
      actualActions.push(opcode === 15 ? `${prefix}::BurnChecked` : `${prefix}::Burn`);
      const explicitlyExpected = expectedActions.some((e) => e.toLowerCase().includes('burn'));
      if (!explicitlyExpected) {
        findings.push({
          id: `sol-burn-${indexLabel}`,
          ruleCode: 'SOL_SPL_UNEXPECTED_BURN',
          severity: 'CRITICAL',
          title: `${cpiPrefix}Unexpected Token Burn (${opcode === 15 ? 'BurnChecked' : 'Burn'})`,
          summary: `Destroys ${amount.toString()} raw token units from ${account.slice(0, 8)}….`,
          technicalDetail: 'PermanentDelegate and phishing drainers frequently invoke BurnChecked to wipe holder balances.',
          affectedAddress: account,
          incidentId: 'token2022-pd-2026',
        });
      }
      assetDeltas.push({
        asset: `${prefix} Burn`,
        symbol: 'TOKEN',
        delta: `-${amount.toString()} raw units (BURNED)`,
        direction: 'OUT',
      });
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: opcode === 15 ? 'BurnChecked' : 'Burn',
        target: account,
        risk: explicitlyExpected ? 'WARN' : 'CRITICAL',
        detail: `${cpiPrefix}Burns ${amount.toString()} raw units from ${account.slice(0, 8)}…`,
      });
    } else if (opcode === 7 || opcode === 14) {
      // MintTo / MintToChecked
      const amount = readU64LE(ix.data, 1);
      const dest = ix.accounts[1] ?? 'DestAccount';
      actualActions.push(opcode === 14 ? `${prefix}::MintToChecked` : `${prefix}::MintTo`);
      if (!expectedActions.some((e) => e.toLowerCase().includes('mint'))) {
        findings.push({
          id: `sol-mintto-${indexLabel}`,
          ruleCode: 'SOL_SPL_UNEXPECTED_MINT',
          severity: 'HIGH',
          title: `${cpiPrefix}Unexpected Token Minting (${opcode === 14 ? 'MintToChecked' : 'MintTo'})`,
          summary: `Mints ${amount.toString()} raw units to ${dest.slice(0, 8)}… without declared issuance intent.`,
          technicalDetail: 'Guards STO issuance keys against unauthorized supply inflation.',
          affectedAddress: dest,
        });
      }
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: opcode === 14 ? 'MintToChecked' : 'MintTo',
        target: dest,
        risk: 'WARN',
        detail: `${cpiPrefix}MintTo ${amount.toString()} → ${dest.slice(0, 8)}…`,
      });
    } else if (opcode === 10) {
      // FreezeAccount
      const account = ix.accounts[0] ?? 'TokenAccount';
      actualActions.push(`${prefix}::FreezeAccount`);
      findings.push({
        id: `sol-freeze-${indexLabel}`,
        ruleCode: 'SOL_SPL_FREEZE_ACCOUNT',
        severity: 'HIGH',
        title: `${cpiPrefix}Token Account Freeze Requested`,
        summary: `Freezes token account ${account.slice(0, 8)}…, locking all outgoing transfers.`,
        technicalDetail: 'Requires explicit compliance approval.',
        affectedAddress: account,
      });
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: 'FreezeAccount',
        target: account,
        risk: 'WARN',
        detail: `${cpiPrefix}Freezes ${account.slice(0, 8)}…`,
      });
    } else if (
      isT22 &&
      (opcode === 25 ||
        (opcode === 26 && (ix.data[1] ?? 0) !== 1 && (ix.data[1] ?? 0) !== 4) ||
        opcode === 28 ||
        opcode === 32 ||
        opcode === 33 ||
        opcode === 35 ||
        opcode === 36 ||
        opcode === 38 ||
        opcode === 43 ||
        opcode === 44)
    ) {
      // Token-2022 Dangerous Extension Initializers & Mutators!
      const subOp = ix.data[1] ?? 0;
      const mint = ix.accounts[0] ?? 'Mint';
      let extAction = `Token2022::ExtOp(${opcode}:${subOp})`;
      let ruleCode = 'SOL_TOKEN2022_EXTENSION_MUTATION';
      let title = `${cpiPrefix}Token-2022 Privileged Extension Mutation`;
      let summary = `Modifies Token-2022 extension (opcode=${opcode}, sub=${subOp}) on mint ${mint.slice(0, 8)}….`;

      if (opcode === 35) {
        const delegate = readPubkeyAt(ix.data, 1) ?? 'UnknownDelegate';
        extAction = 'Token2022::InitializePermanentDelegate';
        ruleCode = 'SOL_TOKEN2022_PERMANENT_DELEGATE';
        title = `${cpiPrefix}Token-2022 PermanentDelegate Extension Initialized`;
        summary = `Delegate ${delegate.slice(0, 8)}… gains unilateral burn/transfer authority over all holders.`;
        authorityChanges.push({
          targetAccount: mint,
          authorityType: 'Token2022:PermanentDelegate',
          newAuthority: delegate,
          irreversible: true,
          zeroBalanceDeltaMasking: true,
        });
      } else if (opcode === 36) {
        extAction = subOp === 1 ? 'Token2022::TransferHook::Update' : 'Token2022::TransferHook::Initialize';
        ruleCode = 'SOL_TOKEN2022_TRANSFER_HOOK_MUTATION';
        title = `${cpiPrefix}Token-2022 TransferHook Program Swapped / Initialized`;
        summary = `Attaches or updates external CPI hook executed on every transfer_checked of ${mint.slice(0, 8)}….`;
      } else if (opcode === 26) {
        extAction = subOp === 5 ? 'Token2022::TransferFee::SetTransferFee' : `Token2022::TransferFee(${subOp})`;
        ruleCode = 'SOL_TOKEN2022_TRANSFER_FEE_MUTATION';
        title = `${cpiPrefix}Token-2022 TransferFee Configuration Mutated`;
        summary = `Alters transfer fee rate or withheld fee withdrawal on mint ${mint.slice(0, 8)}….`;
      } else if (opcode === 28) {
        extAction = 'Token2022::DefaultAccountState::Update';
        ruleCode = 'SOL_TOKEN2022_DEFAULT_STATE_MUTATION';
        title = `${cpiPrefix}Token-2022 DefaultAccountState Mutated (Potential Freeze Lock)`;
      } else if (opcode === 44) {
        extAction = 'Token2022::Pausable::Mutate';
        ruleCode = 'SOL_TOKEN2022_PAUSABLE_MUTATION';
        title = `${cpiPrefix}Token-2022 Pausable State Mutated`;
      }

      state.hasAuthorityMutation = true;
      actualActions.push(extAction);
      findings.push({
        id: `sol-t22-ext-${indexLabel}`,
        ruleCode,
        severity: 'CRITICAL',
        title,
        summary,
        technicalDetail: `Token-2022 extension opcode=${opcode}, subOpcode=${subOp}`,
        affectedAddress: mint,
        zeroDeltaMasking: true,
        incidentId: 'token2022-pd-2026',
      });
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: extAction,
        target: mint,
        risk: 'CRITICAL',
        detail: `${cpiPrefix}${summary}`,
      });
    } else if (opcode === 3 || opcode === 12) {
      const amount = readU64LE(ix.data, 1);
      const source = ix.accounts[0] ?? 'Source';
      const dest = opcode === 12 ? ix.accounts[2] : ix.accounts[1];
      actualActions.push(opcode === 12 ? `${prefix}::TransferChecked` : `${prefix}::Transfer`);
      if (dest && isLookalikeAddress(source, dest)) {
        findings.push({
          id: `sol-spl-lookalike-${indexLabel}`,
          ruleCode: 'SOL_LOOKALIKE_ADDRESS',
          severity: 'CRITICAL',
          title: `${cpiPrefix}SPL Token Lookalike / Address Poisoning Destination`,
          summary: `Destination ${dest.slice(0, 6)}…${dest.slice(-4)} mimics source token account.`,
          technicalDetail: 'Vanity address poisoning check.',
          affectedAddress: dest,
        });
      }
      assetDeltas.push({
        asset: `${prefix} Transfer`,
        symbol: 'TOKEN',
        delta: `-${amount.toString()} raw units`,
        direction: 'OUT',
      });
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: opcode === 12 ? 'TransferChecked' : 'Transfer',
        target: dest,
        risk: 'SAFE',
        detail: `${cpiPrefix}Transfer ${amount.toString()} units → ${(dest ?? 'Dest').slice(0, 8)}…`,
      });
    } else {
      actualActions.push(`${prefix}::Op(${opcode})`);
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: `Op(${opcode})`,
        risk: 'SAFE',
        detail: `${cpiPrefix}${prefix} instruction opcode ${opcode}`,
      });
    }
  } else if (ix.programId === STAKE_PROGRAM_ID) {
    const disc = readU32LE(ix.data, 0);
    if (disc === 1 || disc === 8 || disc === 10 || disc === 11) {
      // Authorize(1), AuthorizeWithSeed(8), AuthorizeChecked(10), AuthorizeCheckedWithSeed(11)
      const stakeAccount = ix.accounts[0] ?? 'StakeAccount';
      const newAuth =
        disc === 10 || disc === 11
          ? (ix.accounts[3] ?? 'NewAuthority')
          : (readPubkeyAt(ix.data, 4) ?? 'NewAuthority');
      const authTypeNum =
        disc === 1
          ? readU32LE(ix.data, 36)
          : disc === 10
            ? readU32LE(ix.data, 4)
            : disc === 8
              ? readU32LE(ix.data, 36)
              : readU32LE(ix.data, 4);
      const authRole = STAKE_AUTHORIZE_TYPES[authTypeNum] ?? 'Withdrawer';
      state.hasAuthorityMutation = true;
      actualActions.push(`StakeProgram::Authorize(${authRole})`);
      authorityChanges.push({
        targetAccount: stakeAccount,
        authorityType: `Stake:${authRole}`,
        newAuthority: newAuth,
        irreversible: true,
        zeroBalanceDeltaMasking: true,
      });
      findings.push({
        id: `sol-stake-auth-${indexLabel}`,
        ruleCode: 'SOL_STAKE_AUTHORIZE_CHANGE',
        severity: 'CRITICAL',
        title: `${cpiPrefix}Hidden Stake Authority Hijack: Stake::Authorize(${authRole}) [disc=${disc}]`,
        summary: `Changes ${authRole} authority of stake account ${stakeAccount.slice(0, 8)}… to ${newAuth.slice(0, 8)}… while SOL balance preview stays $0.`,
        technicalDetail:
          'Covers all 4 Solana Stake authorize variants (Authorize=1, AuthorizeWithSeed=8, AuthorizeChecked=10, AuthorizeCheckedWithSeed=11) — blocks SwissBorg/Kiln ($41.5M) attacks.',
        affectedAddress: stakeAccount,
        zeroDeltaMasking: true,
        incidentId: 'kiln-swissborg-2025',
        mitigation: 'Reject any Stake::Authorize variant not matching the declared operator intent.',
      });
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: `Authorize(${authRole})`,
        target: newAuth,
        risk: 'CRITICAL',
        detail: `${cpiPrefix}Reassigns stake ${authRole} authority → ${newAuth.slice(0, 8)}… ($0 moved now)`,
      });
    } else if (disc === 4 || disc === 17) {
      // Stake Withdraw (4) / MoveLamports (17) -> enforces maxSolOutflow cap!
      const lamports = readU64LE(ix.data, 4);
      const sol = Number(lamports) / 1e9;
      const dest = ix.accounts[1] ?? 'Recipient';
      const opLabel = disc === 17 ? 'MoveLamports' : 'Withdraw';
      state.totalSolOutLamports += lamports;
      actualActions.push(`StakeProgram::${opLabel}`);
      assetDeltas.push({
        asset: `Staked SOL (${opLabel})`,
        symbol: 'SOL',
        delta: `-${sol.toFixed(4)} SOL`,
        direction: 'OUT',
      });
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: opLabel,
        target: dest,
        risk: sol > profile.maxSolOutflow ? 'CRITICAL' : 'WARN',
        detail: `${cpiPrefix}${opLabel} ${sol.toFixed(4)} SOL → ${dest.slice(0, 8)}…`,
      });
    } else if (disc === 6 || disc === 12) {
      // SetLockup / SetLockupChecked
      const stakeAccount = ix.accounts[0] ?? 'StakeAccount';
      state.hasAuthorityMutation = true;
      actualActions.push('StakeProgram::SetLockup');
      findings.push({
        id: `sol-stake-lockup-${indexLabel}`,
        ruleCode: 'SOL_STAKE_SET_LOCKUP',
        severity: 'HIGH',
        title: `${cpiPrefix}Stake Lockup Custodian / Epoch Mutation`,
        summary: `Modifies lockup custodian or unlock epoch on stake account ${stakeAccount.slice(0, 8)}….`,
        technicalDetail: 'Malicious lockup can freeze institutional stake liquidity for years.',
        affectedAddress: stakeAccount,
      });
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: 'SetLockup',
        target: stakeAccount,
        risk: 'WARN',
        detail: `${cpiPrefix}SetLockup on ${stakeAccount.slice(0, 8)}…`,
      });
    } else if (disc === 5) {
      const stakeAccount = ix.accounts[0] ?? 'StakeAccount';
      actualActions.push('StakeProgram::Deactivate');
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: 'Deactivate',
        target: stakeAccount,
        risk: 'SAFE',
        detail: `${cpiPrefix}Deactivates stake account ${stakeAccount.slice(0, 8)}…`,
      });
    } else {
      actualActions.push(`StakeProgram::Op(${disc})`);
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: `Op(${disc})`,
        risk: 'SAFE',
        detail: `${cpiPrefix}StakeProgram instruction ${disc}`,
      });
    }
  } else if (ix.programId === BPF_UPGRADEABLE_LOADER_ID || ix.programId === BPF_LOADER_V4_ID) {
    const disc = readU32LE(ix.data, 0);
    const target = ix.accounts[0] ?? 'ProgramData';
    const isV4 = ix.programId === BPF_LOADER_V4_ID;
    if (isV4 || disc === 3 || disc === 4 || disc === 5 || disc === 7) {
      const opName = isV4
        ? `LoaderV4Op(${disc})`
        : disc === 3
          ? 'Upgrade'
          : disc === 5
            ? 'Close'
            : 'SetAuthority';
      state.hasAuthorityMutation = true;
      actualActions.push(`BPFUpgradeableLoader::${opName}`);
      const newAuth = ix.accounts[2] ?? 'NewAuthority';
      authorityChanges.push({
        targetAccount: target,
        authorityType: `Program:${opName}`,
        newAuthority: newAuth,
        irreversible: true,
        zeroBalanceDeltaMasking: true,
      });
      findings.push({
        id: `sol-bpf-${indexLabel}`,
        ruleCode: isV4 ? 'SOL_BPF_V4_MUTATION' : `SOL_BPF_${opName.toUpperCase()}`,
        severity: 'CRITICAL',
        title: `${cpiPrefix}Program Binary / Upgrade Authority Mutation (${opName})`,
        summary: `Modifies executable program authority or bytecode for ${target.slice(0, 8)}….`,
        technicalDetail:
          'Unintended BPFUpgradeableLoader / LoaderV4 mutations allow complete rugging of protocol/STO vaults and TransferHooks.',
        affectedAddress: target,
        zeroDeltaMasking: true,
        incidentId: 'drift-2026',
      });
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: opName,
        target,
        risk: 'CRITICAL',
        detail: `${cpiPrefix}${progName}::${opName} on ${target.slice(0, 8)}…`,
      });
    }
  } else if (ix.programId === LIGHTHOUSE_PROGRAM_ID) {
    const disc = ix.data[0] ?? 255;
    if (disc >= 2 && disc <= 17) {
      state.hasLighthouseGuard = true;
      actualActions.push(`Lighthouse::Assert(${disc})`);
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: `Assert(disc=${disc})`,
        risk: 'SAFE',
        detail: `${cpiPrefix}Valid Lighthouse on-chain post-state assertion (blocks simulation spoofing / TOCTOU).`,
      });
    } else {
      actualActions.push(`Lighthouse::UnsafeVariant(${disc})`);
      findings.push({
        id: `sol-lh-bad-${indexLabel}`,
        ruleCode: 'SOL_LIGHTHOUSE_DISALLOWED_VARIANT',
        severity: 'CRITICAL',
        title: `${cpiPrefix}Disallowed Lighthouse Instruction Discriminator (${disc})`,
        summary: 'Only Lighthouse assertion discriminators 2–17 are permitted; MemoryWrite(0)/MemoryClose(1) are rejected.',
        technicalDetail: 'Matches Solana Foundation x402 SVM exact-scheme guardrails.',
      });
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: `UnsafeVariant(${disc})`,
        risk: 'CRITICAL',
        detail: `${cpiPrefix}Disallowed Lighthouse discriminator ${disc} (MemoryWrite/Close blocked)`,
      });
    }
  } else if (ix.programId === SQUADS_V4_PROGRAM_ID) {
    // Fail-closed read-only Squads v4 instruction guard (ZERO AGPL SDK imported!)
    const anchorDiscHex = Buffer.from(ix.data.slice(0, 8)).toString('hex');
    actualActions.push(`SquadsV4::Instruction(${anchorDiscHex})`);
    state.hasAuthorityMutation = true;
    findings.push({
      id: `sol-squads-${indexLabel}`,
      ruleCode: 'SOL_SQUADS_V4_PROPOSAL_REVIEW',
      severity: 'HIGH',
      title: `${cpiPrefix}Squads v4 Multisig Governance / Vault Execution Requires Inner-Payload Verification`,
      summary: `Invokes Squads v4 (${anchorDiscHex}) on multisig ${(ix.accounts[0] ?? '').slice(0, 8)}… — fail-closed HOLD/REJECT until inner vault transaction bytes are decoded.`,
      technicalDetail:
        'Read-only Squads v4 Anchor discriminator check (MIT-clean, no AGPL @sqds/multisig import). Prevents opaque multisig config/member/threshold hijacks.',
      affectedAddress: ix.accounts[0],
      zeroDeltaMasking: true,
      incidentId: 'drift-2026',
    });
    trace.push({
      depth,
      program: progName,
      programId: ix.programId,
      action: `SquadsV4(${anchorDiscHex})`,
      target: ix.accounts[0],
      risk: 'WARN',
      detail: `${cpiPrefix}Squads v4 instruction on ${(ix.accounts[0] ?? '').slice(0, 8)}… (requires inner payload decode)`,
    });
  } else if (ix.programId === ASSOCIATED_TOKEN_PROGRAM_ID) {
    // Safe standard ATA creation (empty data or CreateIdempotent=1) — fixes Red-Team false positive!
    const ataOp = ix.data.length === 0 ? 0 : ix.data[0];
    if (ataOp === 0 || ataOp === 1) {
      actualActions.push(ataOp === 1 ? 'AssociatedToken::CreateIdempotent' : 'AssociatedToken::Create');
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: ataOp === 1 ? 'CreateIdempotent' : 'Create',
        target: ix.accounts[1],
        risk: 'SAFE',
        detail: `${cpiPrefix}Standard Associated Token Account creation for ${(ix.accounts[2] ?? '').slice(0, 8)}…`,
      });
    } else {
      actualActions.push(`AssociatedToken::RecoverNested(${ataOp})`);
      findings.push({
        id: `sol-ata-nonstd-${indexLabel}`,
        ruleCode: 'SOL_ATA_NONSTANDARD_OP',
        severity: 'HIGH',
        title: `${cpiPrefix}Non-Standard AssociatedToken Operation (${ataOp})`,
        summary: 'AssociatedToken instruction is not standard Create/CreateIdempotent.',
        technicalDetail: `ATA opcode=${ataOp}`,
      });
    }
  } else if (ix.programId === COMPUTE_BUDGET_PROGRAM_ID) {
    const cbDisc = ix.data[0] ?? -1;
    if (cbDisc === 3) {
      // SetComputeUnitPrice (microLamports per CU) — detect priority-fee bombing!
      const microLamports = readU64LE(ix.data, 1);
      actualActions.push('ComputeBudget::SetComputeUnitPrice');
      if (microLamports > 50_000_000n) {
        findings.push({
          id: `sol-cb-feebomb-${indexLabel}`,
          ruleCode: 'SOL_PRIORITY_FEE_BOMB',
          severity: 'CRITICAL',
          title: `${cpiPrefix}Priority Fee Drain Attack Detected (${microLamports.toString()} µLamports/CU)`,
          summary: 'Abnormal ComputeBudget::SetComputeUnitPrice would drain SOL via transaction fees.',
          technicalDetail: 'Catches malicious fee-bombing transactions that hide SOL outflow inside priority fees.',
        });
      }
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: 'SetComputeUnitPrice',
        risk: microLamports > 50_000_000n ? 'CRITICAL' : 'SAFE',
        detail: `${cpiPrefix}Priority fee ${microLamports.toString()} micro-lamports/CU`,
      });
    } else {
      actualActions.push('ComputeBudget::Config');
      trace.push({
        depth,
        program: progName,
        programId: ix.programId,
        action: `Config(${cbDisc})`,
        risk: 'SAFE',
        detail: `${cpiPrefix}ComputeBudget instruction ${cbDisc}`,
      });
    }
  } else if (ix.programId === MEMO_PROGRAM_ID) {
    actualActions.push('SPL Memo::Config');
    trace.push({
      depth,
      program: progName,
      programId: ix.programId,
      action: 'Memo',
      risk: 'SAFE',
      detail: `${cpiPrefix}SPL Memo metadata instruction`,
    });
  } else {
    actualActions.push(`UnknownProgram::${ix.programId.slice(0, 8)}`);
    if (!profile.allowUnknownPrograms) {
      findings.push({
        id: `sol-unknown-prog-${indexLabel}`,
        ruleCode: 'SOL_UNKNOWN_PROGRAM_ID',
        severity: 'HIGH',
        title: `${cpiPrefix}Unverified / Non-Allowlisted Program ID (${ix.programId.slice(0, 8)}…)`,
        summary: `Program ${ix.programId} is not in the active policy allowlist (${profile.name}).`,
        technicalDetail:
          'Strict fail-closed custody policies reject unrecognized programs to prevent Loopscale-style fake CPI / drainer execution.',
        affectedAddress: ix.programId,
        incidentId: 'loopscale-2025',
      });
    }
    trace.push({
      depth,
      program: progName,
      programId: ix.programId,
      action: 'InvokeUnknown',
      target: ix.programId,
      risk: profile.allowUnknownPrograms ? 'WARN' : 'CRITICAL',
      detail: `${cpiPrefix}Unrecognized program ${ix.programId}`,
    });
  }
}

export function inspectSolanaRequest(
  req: InspectRequest,
  profile: PolicyProfile,
  resolvedAltAddresses?: string[]
): NormalizedVerdict {
  const started = performance.now();
  const policyHash = computePolicyHash(profile);

  if (req.solanaMintFixture && !req.solanaTxBase64) {
    return inspectToken2022Fixture(req.solanaMintFixture, profile, req.displayedIntent);
  }
  const combinedMintVerdict = req.solanaMintFixture
    ? inspectToken2022Fixture(req.solanaMintFixture, profile, req.displayedIntent)
    : null;

  // Canonical payloadHash binds tx bytes + originDomain + displayedIntent + expectedActions!
  const payloadHash = sha256Hex(
    canonicalJson({
      solanaTxBase64: req.solanaTxBase64 ?? null,
      solanaBlinkUrl: req.solanaBlinkUrl ?? null,
      originDomain: req.originDomain ?? null,
      displayedIntent: req.displayedIntent ?? null,
      expectedActions: req.expectedActions ?? [],
    })
  );

  const findings: ThreatFinding[] = [];
  const authorityChanges: AuthorityChange[] = [];
  const assetDeltas: AssetDelta[] = [];
  const trace: TraceNode[] = [];
  const programIds = new Set<string>();
  const actualActions: string[] = [];

  // Check PhishDestroy / lookalike origin domain on Solana too!
  const originCheck = checkOriginPhishing(req.originDomain);
  if (originCheck.suspicious) {
    findings.push({
      id: 'sol-phish-origin',
      ruleCode: 'SOL_PHISHING_ORIGIN_DOMAIN',
      severity: 'CRITICAL',
      title: `Phishing Origin Blocked: ${req.originDomain}`,
      summary: originCheck.reason!,
      technicalDetail: 'Checked offline against PhishDestroy (CC0) blocklist and IDN homograph rules.',
      affectedAddress: req.originDomain,
      incidentId: 'slowmist-assign-2025',
    });
  }

  if (!req.solanaTxBase64) {
    findings.push({
      id: 'sol-missing-tx',
      ruleCode: 'SOL_UNVERIFIED_PAYLOAD',
      severity: 'CRITICAL',
      title: 'Missing Unsigned Transaction Bytes (Fail-Closed)',
      summary: 'No serialized Solana transaction was provided for deterministic inspection.',
      technicalDetail:
        'ProofGate operates fail-closed. Blinks/Actions URLs must be resolved to raw unsigned transaction bytes before signing.',
      mitigation: 'Resolve Action POST payload and re-submit base64 transaction bytes.',
    });
    if (combinedMintVerdict) {
    findings.push(...combinedMintVerdict.findings);
    authorityChanges.push(...combinedMintVerdict.authorityChanges);
    assetDeltas.push(...combinedMintVerdict.assetDeltas);
    trace.push(...combinedMintVerdict.trace);
  }

  const { verdict, riskScore } = evaluateVerdict(
    findings,
    profile,
    combinedMintVerdict?.verdict
  );
    return {
      verdict,
      chain: 'solana',
      policyProfileId: profile.id,
      policyHash,
      payloadHash,
      headline: 'Blocked: Unsigned Solana transaction bytes missing (Fail-Closed)',
      oneLineReason: 'Cannot verify transaction semantics without serialized wire bytes.',
      riskScore,
      offlineDeterministic: true,
      llmUsedInVerdict: false,
      failClosed: true,
      latencyMs: Number((performance.now() - started).toFixed(3)),
      originDomain: req.originDomain,
      intentDiff: {
        displayedUiIntent: req.displayedIntent ?? 'Unspecified Solana Action',
        actualExecutedSummary: 'Unresolved payload — blocked fail-closed',
        mismatchDetected: true,
        expectedActions: req.expectedActions ?? [],
        actualActions: [],
        hiddenActions: ['UNRESOLVED_PAYLOAD'],
      },
      assetDeltas,
      authorityChanges,
      findings,
      trace,
      programIds: [],
      incidentMatches: resolveIncidents(findings),
      scopeBoundary: SCOPE_BOUNDARY,
    };
  }

  let decoded: ReturnType<typeof decodeSolanaWireTransaction>;
  try {
    decoded = decodeSolanaWireTransaction(req.solanaTxBase64, resolvedAltAddresses);
  } catch (err) {
    findings.push({
      id: 'sol-decode-fail',
      ruleCode: 'SOL_WIRE_DECODE_FAILURE',
      severity: 'CRITICAL',
      title: 'Malformed Solana Wire Transaction (Fail-Closed)',
      summary: 'Transaction bytes failed deterministic bincode/message deserialization.',
      technicalDetail: err instanceof Error ? err.message : String(err),
      mitigation: 'Reject unparseable payloads rather than allowing blind signing.',
    });
    if (combinedMintVerdict) {
    findings.push(...combinedMintVerdict.findings);
    authorityChanges.push(...combinedMintVerdict.authorityChanges);
    assetDeltas.push(...combinedMintVerdict.assetDeltas);
    trace.push(...combinedMintVerdict.trace);
  }

  const { verdict, riskScore } = evaluateVerdict(
    findings,
    profile,
    combinedMintVerdict?.verdict
  );
    return {
      verdict,
      chain: 'solana',
      policyProfileId: profile.id,
      policyHash,
      payloadHash,
      headline: 'Blocked: Malformed Solana wire transaction',
      oneLineReason: 'Deserialization failed; fail-closed gate refuses blind signing.',
      riskScore,
      offlineDeterministic: true,
      llmUsedInVerdict: false,
      failClosed: true,
      latencyMs: Number((performance.now() - started).toFixed(3)),
      originDomain: req.originDomain,
      intentDiff: {
        displayedUiIntent: req.displayedIntent ?? 'Solana Transaction',
        actualExecutedSummary: 'Unparseable wire bytes',
        mismatchDetected: true,
        expectedActions: req.expectedActions ?? [],
        actualActions: [],
        hiddenActions: ['MALFORMED_TX'],
      },
      assetDeltas,
      authorityChanges,
      findings,
      trace,
      programIds: [],
      incidentMatches: resolveIncidents(findings),
      scopeBoundary: SCOPE_BOUNDARY,
    };
  }

  // Fail-closed check for unresolved Versioned v0 Address Lookup Tables (ALTs)!
  if (decoded.hasAddressTableLookups && !resolvedAltAddresses) {
    findings.push({
      id: 'sol-unresolved-alt',
      ruleCode: 'SOL_UNRESOLVED_ADDRESS_LOOKUP_TABLE',
      severity: profile.allowUnknownPrograms ? 'HIGH' : 'CRITICAL',
      title: `Unresolved Versioned v0 Address Lookup Table (${decoded.altLookupCount} ALT ref(s))`,
      summary:
        'Transaction references on-chain Address Lookup Tables (ALTs) not resolved offline — account/program targets cannot be verified without RPC ALT resolution.',
      technicalDetail:
        'Prevents attackers from hiding malicious recipients or programs behind ALT account indices in offline inspection.',
      mitigation: 'Resolve ALT accounts via trusted RPC / Surfpool before allowing signing.',
    });
  }

  const state = {
    hasDurableNonce: false,
    hasAuthorityMutation: false,
    hasLighthouseGuard: false,
    totalSolOutLamports: 0n,
  };

  const expected = req.expectedActions ?? [];

  for (let i = 0; i < decoded.instructions.length; i++) {
    inspectSingleSolanaInstruction(decoded.instructions[i], {
      feePayer: decoded.feePayer,
      profile,
      expectedActions: expected,
      depth: 0,
      indexLabel: String(i),
      findings,
      authorityChanges,
      assetDeltas,
      trace,
      programIds,
      actualActions,
      state,
    });
  }

  // Compound Rule 1: Durable Nonce + Authority Change (Drift $285M pattern!)
  if (state.hasDurableNonce && state.hasAuthorityMutation) {
    findings.push({
      id: 'sol-durable-nonce-authority',
      ruleCode: 'SOL_DURABLE_NONCE_AUTHORITY_COMBO',
      severity: 'CRITICAL',
      title: 'Drift-Class Threat: Durable Nonce Combined With Authority Mutation',
      summary:
        'Pre-signed transaction uses a Durable Nonce (never expires after ~150 slots) AND modifies account/program authority.',
      technicalDetail:
        'Exact mechanism of the Apr 2026 Drift $285M takeover: attackers collect routine-looking durable-nonce signatures and broadcast the admin handoff days later.',
      zeroDeltaMasking: true,
      incidentId: 'drift-2026',
      mitigation: 'Hard-block durable-nonce transactions containing any authority, ownership, or upgrade instruction.',
    });
  } else if (state.hasDurableNonce && !profile.allowDurableNonce) {
    findings.push({
      id: 'sol-durable-nonce-only',
      ruleCode: 'SOL_DURABLE_NONCE_POLICY',
      severity: 'HIGH',
      title: 'Durable Nonce Removes ~150-Slot Expiry Protection',
      summary: `Policy '${profile.name}' disallows durable-nonce transactions because signatures stay executable indefinitely.`,
      technicalDetail:
        'Durable nonce signatures can be held off-chain by an attacker and executed later after state conditions change.',
      incidentId: 'drift-2026',
    });
  }

  // Compound Rule 2: SOL outflow cap (covers Transfer, TransferWithSeed, WithdrawNonce, Stake::Withdraw, CreateAccount!)
  const totalSolOut = Number(state.totalSolOutLamports) / 1e9;
  if (totalSolOut > profile.maxSolOutflow) {
    findings.push({
      id: 'sol-outflow-cap',
      ruleCode: 'SOL_POLICY_OUTFLOW_EXCEEDED',
      severity: 'CRITICAL',
      title: `SOL Outflow (${totalSolOut.toFixed(2)} SOL) Exceeds Policy Cap (${profile.maxSolOutflow} SOL)`,
      summary: `Transaction transfers/withdraws ${totalSolOut.toFixed(4)} SOL, violating ${profile.name} single-tx limit.`,
      technicalDetail: `Configured maxSolOutflow=${profile.maxSolOutflow} SOL.`,
    });
  }

  // Compound Rule 3: Normalized Expected vs Actual Intent Diff (strict exact/prefix match)
  const hiddenActions =
    expected.length > 0
      ? actualActions.filter(
          (act) =>
            !act.startsWith('ComputeBudget::') &&
            !act.startsWith('SPL Memo::') &&
            !act.startsWith('Lighthouse::Assert') &&
            !act.startsWith('AssociatedToken::Create') &&
            !expected.some((exp) => act.toLowerCase() === exp.toLowerCase())
        )
      : [];

  if (hiddenActions.length > 0) {
    findings.push({
      id: 'sol-intent-diff',
      ruleCode: 'INTENT_PAYLOAD_MISMATCH',
      severity: 'CRITICAL',
      title: 'Intent-vs-Payload Mismatch: Hidden Instructions Injected',
      summary: `UI/API declared [${expected.join(', ')}] but wire bytes execute hidden action(s): [${hiddenActions.join(', ')}].`,
      technicalDetail:
        'Directly catches Kiln/SwissBorg ($41.5M) API-tampering and Blink/Action endpoint bait-and-switch attacks.',
      zeroDeltaMasking: true,
      incidentId: 'kiln-swissborg-2025',
    });
  }

  if (assetDeltas.length === 0 && authorityChanges.length > 0) {
    assetDeltas.push({
      asset: 'Wallet Preview Delta',
      symbol: 'SOL / SPL',
      delta: '$0.00 (No immediate transfer)',
      direction: 'UNCHANGED',
      hiddenRisk: `${authorityChanges.length} SILENT AUTHORITY CHANGE(S) MASKED BY $0 PREVIEW`,
    });
  }

  if (combinedMintVerdict) {
    findings.push(...combinedMintVerdict.findings);
    authorityChanges.push(...combinedMintVerdict.authorityChanges);
    assetDeltas.push(...combinedMintVerdict.assetDeltas);
    trace.push(...combinedMintVerdict.trace);
  }

  const { verdict, riskScore } = evaluateVerdict(
    findings,
    profile,
    combinedMintVerdict?.verdict
  );
  const incidentMatches = resolveIncidents(findings);

  const lighthouseGuard: LighthouseGuardSpec = {
    recommended: profile.requireLighthouseGuard && !state.hasLighthouseGuard,
    programId: LIGHTHOUSE_PROGRAM_ID,
    assertions: [
      {
        type: 'AccountOwner',
        target: decoded.feePayer,
        condition: `owner == ${SYSTEM_PROGRAM_ID}`,
        rationale: 'Reverts on-chain if any hidden CPI attempts SystemProgram::Assign.',
      },
      {
        type: 'AccountDelta',
        target: decoded.feePayer,
        condition: `postLamports >= preLamports - ${Math.floor(profile.maxSolOutflow * 1e9)}`,
        rationale: 'Prevents Blockaid/Vanish-style simulation spoofing (TOCTOU) between preview and slot inclusion.',
      },
    ],
  };

  const headline =
    verdict === 'REJECT'
      ? `REJECTED: ${findings[0]?.title ?? 'Critical Solana pre-sign violation'}`
      : verdict === 'HOLD'
        ? `HOLD FOR REVIEW: ${findings[0]?.title ?? 'Elevated risk detected'}`
        : `ALLOWED: All ${decoded.instructions.length} instruction(s) passed ${profile.name}`;

  const oneLineReason =
    verdict === 'ALLOW'
      ? `No authority hijacks, durable-nonce traps, or intent mismatches detected across ${decoded.instructions.length} instruction(s).`
      : findings[0]?.summary ?? 'Blocked by fail-closed policy.';

  return {
    verdict,
    chain: 'solana',
    policyProfileId: profile.id,
    policyHash,
    payloadHash,
    headline,
    oneLineReason,
    riskScore,
    offlineDeterministic: true,
    llmUsedInVerdict: false,
    failClosed: true,
    latencyMs: Number((performance.now() - started).toFixed(3)),
    originDomain: req.originDomain,
    intentDiff: {
      displayedUiIntent: req.displayedIntent ?? 'Routine Solana Transaction',
      actualExecutedSummary: actualActions.join(' → ') || 'No instructions',
      mismatchDetected: hiddenActions.length > 0 || authorityChanges.length > 0,
      expectedActions: expected,
      actualActions,
      hiddenActions:
        hiddenActions.length > 0
          ? hiddenActions
          : authorityChanges.map((a) => `${a.authorityType} → ${a.newAuthority.slice(0, 8)}…`),
    },
    assetDeltas,
    authorityChanges,
    findings,
    trace,
    programIds: Array.from(programIds),
    incidentMatches,
    lighthouseGuard,
    scopeBoundary: SCOPE_BOUNDARY,
  };
}

export function isValidSolanaAddress(address: string): boolean {
  try {
    new PublicKey(address);
    return true;
  } catch {
    return false;
  }
}
