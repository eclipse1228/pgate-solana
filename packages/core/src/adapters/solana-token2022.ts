import {
  AccountState,
  ExtensionType,
  getDefaultAccountState,
  getExtensionTypes,
  getMintCloseAuthority,
  getPermanentDelegate,
  getTransferFeeConfig,
  getTransferHook,
  TOKEN_2022_PROGRAM_ID,
  unpackMint,
} from '@solana/spl-token';
import { Connection, PublicKey } from '@solana/web3.js';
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
  NormalizedVerdict,
  PolicyProfile,
  ThreatFinding,
  Token2022ExtensionReport,
  TraceNode,
} from '../schema.js';

export type Token2022Fixture = NonNullable<InspectRequest['solanaMintFixture']>;

/**
 * Deterministic offline Token-2022 Mint Extension Allowlist Evaluator.
 * Hardened against Red-Team Gate #1 bypasses:
 * - Catches 0 bps transfer fee with mutable transferFeeAuthority
 * - Catches empty TransferHook programId when transferHookAuthority is still active
 * - Fail-closed 2nd-hop BPF ProgramData upgradeability check
 * - Catches Pausable extension & Renouncement Theatre
 */
export function inspectToken2022Fixture(
  fixture: Token2022Fixture,
  profile: PolicyProfile,
  displayedIntent?: string,
  cluster: Token2022ExtensionReport['cluster'] = 'offline-fixture'
): NormalizedVerdict {
  const started = performance.now();
  const policyHash = computePolicyHash(profile);
  const payloadHash = sha256Hex(
    canonicalJson({ fixture, displayedIntent, cluster })
  );

  const findings: ThreatFinding[] = [];
  const authorityChanges: AuthorityChange[] = [];
  const assetDeltas: AssetDelta[] = [];
  const trace: TraceNode[] = [];
  const extensions: Token2022ExtensionReport['extensions'] = [];

  const mintRevoked = fixture.mintAuthority === null;
  const freezeRevoked = fixture.freezeAuthority === null;
  let hiddenDangerousExt = false;

  // 1. PermanentDelegate (Extension Type 12)
  if (fixture.permanentDelegate) {
    hiddenDangerousExt = true;
    extensions.push({
      type: 'PermanentDelegate (TLV #12)',
      risk: 'CRITICAL',
      detail: `Delegate ${fixture.permanentDelegate} can transfer or burn ANY holder or RWA vault balance without holder signature.`,
      authority: fixture.permanentDelegate,
    });
    authorityChanges.push({
      targetAccount: fixture.mintAddress,
      authorityType: 'Token2022:PermanentDelegate',
      newAuthority: fixture.permanentDelegate,
      irreversible: true,
      zeroBalanceDeltaMasking: true,
    });
    if (!profile.allowPermanentDelegate) {
      findings.push({
        id: 't22-permanent-delegate',
        ruleCode: 'SOL_TOKEN2022_PERMANENT_DELEGATE',
        severity: 'CRITICAL',
        title: 'Token-2022 PermanentDelegate Can Drain Any Holder / Vault Without Signature',
        summary: `Mint ${fixture.mintAddress.slice(0, 8)}… grants PermanentDelegate to ${fixture.permanentDelegate.slice(0, 8)}… — all holder balances can be unilaterally burned or swept.`,
        technicalDetail:
          'Classic 2026 "Renouncement Theatre": Mint & Freeze authorities show revoked (green badges), while PermanentDelegate allows draining vaults or burning buyer tokens 1 slot after purchase.',
        affectedAddress: fixture.permanentDelegate,
        zeroDeltaMasking: true,
        incidentId: 'token2022-pd-2026',
        mitigation: 'Reject any Token-2022 mint with PermanentDelegate from STO vaults, DEX pools, and collateral onboarding.',
      });
    }
    trace.push({
      depth: 0,
      program: 'Token-2022 TLV',
      programId: TOKEN_2022_PROGRAM_ID.toBase58(),
      action: 'Extension::PermanentDelegate',
      target: fixture.permanentDelegate,
      risk: 'CRITICAL',
      detail: `Active PermanentDelegate: ${fixture.permanentDelegate}`,
    });
  }

  // 2. TransferHook (Extension Type 14) — checks BOTH active hook program AND empty-program mutable hook authority!
  if (fixture.transferHookProgram || fixture.transferHookAuthority) {
    const hasMutableHookAuth = Boolean(fixture.transferHookAuthority);
    const upgradeable = fixture.transferHookProgram
      ? fixture.transferHookUpgradeable !== false
      : true;
    const criticalHookRisk = upgradeable || hasMutableHookAuth;
    if (criticalHookRisk) hiddenDangerousExt = true;

    extensions.push({
      type: 'TransferHook (TLV #14)',
      risk: criticalHookRisk ? 'CRITICAL' : 'WARN',
      detail: fixture.transferHookProgram
        ? upgradeable
          ? `Hook program ${fixture.transferHookProgram} is UPGRADEABLE${hasMutableHookAuth ? ` & hook authority ${fixture.transferHookAuthority} is mutable` : ''} — arbitrary CPI swap possible post-listing.`
          : hasMutableHookAuth
            ? `Hook program ${fixture.transferHookProgram} is immutable, BUT TransferHook authority ${fixture.transferHookAuthority} can swap to a malicious hook program later.`
            : `Hook program ${fixture.transferHookProgram} is immutable and hook authority is revoked.`
        : `TransferHook program is currently empty, BUT active TransferHook authority ${fixture.transferHookAuthority} can attach a malicious CPI hook after vault onboarding!`,
      authority: fixture.transferHookAuthority ?? fixture.transferHookProgram,
      upgradeableHookProgram: upgradeable,
    });

    if (criticalHookRisk && !profile.allowUpgradeableTransferHook) {
      findings.push({
        id: 't22-upgradeable-hook',
        ruleCode: fixture.transferHookProgram
          ? 'SOL_TOKEN2022_UPGRADEABLE_TRANSFER_HOOK'
          : 'SOL_TOKEN2022_MUTABLE_HOOK_AUTHORITY',
        severity: 'CRITICAL',
        title: fixture.transferHookProgram
          ? 'Upgradeable / Mutable Token-2022 TransferHook Detected (2nd-Hop BPF Check)'
          : 'Dormant TransferHook Trap: Empty Hook Program With Active Hook Authority',
        summary: fixture.transferHookProgram
          ? `TransferHook ${fixture.transferHookProgram.slice(0, 8)}… retains upgradeable BPF bytecode or mutable hook authority, enabling post-onboarding CPI hijack.`
          : `Mint omits a hook program today so naive scanners pass it, while authority ${fixture.transferHookAuthority!.slice(0, 8)}… can call TransferHook::Update later.`,
        technicalDetail:
          'ProofGate performs a fail-closed 2nd-hop BPF ProgramData check AND verifies whether TransferHook.authority is revoked.',
        affectedAddress: fixture.transferHookAuthority ?? fixture.transferHookProgram ?? undefined,
        zeroDeltaMasking: true,
        incidentId: 'token2022-pd-2026',
        mitigation: 'Require both BPF upgrade authority AND TransferHook update authority to be null (revoked).',
      });
    } else if (!criticalHookRisk) {
      findings.push({
        id: 't22-immutable-hook',
        ruleCode: 'SOL_TOKEN2022_TRANSFER_HOOK_REVIEW',
        severity: 'MEDIUM',
        title: 'Immutable TransferHook Present (Requires CPI Allowlist)',
        summary: `Every transfer invokes external program ${fixture.transferHookProgram!.slice(0, 8)}….`,
        technicalDetail: 'Verify hook CU cost and account-meta compatibility with vault PDAs.',
        affectedAddress: fixture.transferHookProgram ?? undefined,
      });
    }

    trace.push({
      depth: 0,
      program: 'Token-2022 TLV',
      programId: TOKEN_2022_PROGRAM_ID.toBase58(),
      action: 'Extension::TransferHook',
      target: fixture.transferHookProgram ?? fixture.transferHookAuthority ?? undefined,
      risk: criticalHookRisk ? 'CRITICAL' : 'WARN',
      detail: `Hook=${fixture.transferHookProgram?.slice(0, 8) ?? 'NULL'} | Auth=${fixture.transferHookAuthority?.slice(0, 8) ?? 'Revoked'} | BPFUpgradeable=${upgradeable}`,
    });
  }

  // 3. TransferFeeConfig (Extension Type 1) — catches 0 bps + mutable fee authority!
  const feeBps = fixture.transferFeeBps ?? 0;
  if (feeBps > 0 || fixture.transferFeeAuthority) {
    const feePct = (feeBps / 100).toFixed(2);
    const extreme = feeBps >= 500 || Boolean(fixture.transferFeeAuthority);
    extensions.push({
      type: 'TransferFeeConfig (TLV #1)',
      risk: feeBps >= 2000 ? 'CRITICAL' : extreme ? 'WARN' : 'SAFE',
      detail: `Transfer fee ${feeBps} bps (${feePct}%). Fee config authority: ${fixture.transferFeeAuthority ?? 'Revoked'}.`,
      authority: fixture.transferFeeAuthority,
    });
    if (feeBps >= 2000) {
      hiddenDangerousExt = true;
      findings.push({
        id: 't22-extreme-fee',
        ruleCode: 'SOL_TOKEN2022_EXTREME_TRANSFER_FEE',
        severity: 'CRITICAL',
        title: `Predatory Token-2022 Transfer Fee (${feePct}%)`,
        summary: `Transfer fee of ${feeBps} bps extracts ${feePct}% on every movement and breaks 1:1 vault accounting.`,
        technicalDetail: 'Solana Foundation Token-2022 security guidance: transfer fees are withheld from recipient amount; 1:1 accounting vaults leak funds.',
        incidentId: 'token2022-pd-2026',
      });
    } else if (fixture.transferFeeAuthority) {
      hiddenDangerousExt = true;
      findings.push({
        id: 't22-mutable-fee',
        ruleCode: 'SOL_TOKEN2022_MUTABLE_TRANSFER_FEE',
        severity: 'HIGH',
        title:
          feeBps === 0
            ? 'Dormant Fee Rug Trap: 0% TransferFee With Active Mutable Fee Authority'
            : `Mutable TransferFee Authority (${feePct}% today, Can Raise to 100%)`,
        summary: `Authority ${fixture.transferFeeAuthority.slice(0, 8)}… can unilaterally crank transfer fee up to 100% post-deposit (currently ${feePct}%).`,
        technicalDetail: 'Checking only feeBps > 0 misses 0 bps sleeper traps; ProofGate inspects transferFeeConfigAuthority directly.',
        affectedAddress: fixture.transferFeeAuthority,
        incidentId: 'token2022-pd-2026',
      });
    }
    trace.push({
      depth: 0,
      program: 'Token-2022 TLV',
      programId: TOKEN_2022_PROGRAM_ID.toBase58(),
      action: 'Extension::TransferFeeConfig',
      risk: feeBps >= 2000 ? 'CRITICAL' : 'WARN',
      detail: `Fee ${feePct}% | Mutable authority: ${fixture.transferFeeAuthority ? 'YES' : 'NO'}`,
    });
  }

  // 4. MintCloseAuthority (Extension Type 3)
  if (fixture.mintCloseAuthority) {
    hiddenDangerousExt = true;
    extensions.push({
      type: 'MintCloseAuthority (TLV #3)',
      risk: 'WARN',
      detail: `Authority ${fixture.mintCloseAuthority} can close and re-initialize the mint address.`,
      authority: fixture.mintCloseAuthority,
    });
    if (!profile.allowCloseAuthority) {
      findings.push({
        id: 't22-mint-close',
        ruleCode: 'SOL_TOKEN2022_MINT_CLOSE_AUTHORITY',
        severity: 'HIGH',
        title: 'Token-2022 MintCloseAuthority Enables Mint Re-Initialization Trap',
        summary: `Authority ${fixture.mintCloseAuthority.slice(0, 8)}… can close mint when supply=0 and re-create it with altered decimals/extensions.`,
        technicalDetail: 'Flagged in Solana Foundation Token-2022 security checklist.',
        affectedAddress: fixture.mintCloseAuthority,
        incidentId: 'token2022-pd-2026',
      });
    }
    trace.push({
      depth: 0,
      program: 'Token-2022 TLV',
      programId: TOKEN_2022_PROGRAM_ID.toBase58(),
      action: 'Extension::MintCloseAuthority',
      target: fixture.mintCloseAuthority,
      risk: 'WARN',
      detail: `MintCloseAuthority: ${fixture.mintCloseAuthority.slice(0, 8)}…`,
    });
  }

  // 5. DefaultAccountState = Frozen (Extension Type 6)
  if (fixture.defaultAccountState === 'Frozen') {
    hiddenDangerousExt = true;
    extensions.push({
      type: 'DefaultAccountState (TLV #6)',
      risk: 'WARN',
      detail: 'All newly created token accounts default to FROZEN (honeypot / deposit lock risk).',
    });
    findings.push({
      id: 't22-default-frozen',
      ruleCode: 'SOL_TOKEN2022_DEFAULT_FROZEN',
      severity: 'HIGH',
      title: 'DefaultAccountState=Frozen (Honeypot / Vault Deposit Lock)',
      summary: 'New ATAs are frozen on creation, allowing deposits to be trapped unless thawed by freeze authority.',
      technicalDetail: 'Flagged in Hashlock Spectrum 2026 audit & OAK Token-2022 research.',
      incidentId: 'token2022-pd-2026',
    });
  }

  // 6. Pausable Extension
  if (fixture.pausableAuthority) {
    hiddenDangerousExt = true;
    extensions.push({
      type: 'Pausable (Token-2022)',
      risk: 'WARN',
      detail: `Authority ${fixture.pausableAuthority} can globally freeze all transfers/burns/mints across every holder.`,
      authority: fixture.pausableAuthority,
    });
    findings.push({
      id: 't22-pausable',
      ruleCode: 'SOL_TOKEN2022_PAUSABLE_AUTHORITY',
      severity: 'HIGH',
      title: 'Token-2022 Pausable Extension Active',
      summary: `Authority ${fixture.pausableAuthority.slice(0, 8)}… can halt all mint transfers globally.`,
      technicalDetail: 'Review governance controls on pausable authority before collateral onboarding.',
      affectedAddress: fixture.pausableAuthority,
      incidentId: 'token2022-pd-2026',
    });
  }

  const renouncementTheatreDetected = mintRevoked && freezeRevoked && hiddenDangerousExt;

  if (renouncementTheatreDetected) {
    assetDeltas.push({
      asset: `Token-2022 Mint (${fixture.mintAddress.slice(0, 8)}…)`,
      symbol: 'STO / T22',
      delta: 'Mint & Freeze Revoked ✓ — BUT VAULT TVL 100% EXPOSED',
      direction: 'UNLIMITED_EXPOSURE',
      hiddenRisk: 'Renouncement Theatre: legacy rug checkers show ALL GREEN while Token-2022 TLV retains confiscation control.',
    });
  } else if (extensions.length === 0) {
    assetDeltas.push({
      asset: `Token-2022 Mint (${fixture.mintAddress.slice(0, 8)}…)`,
      symbol: 'T22',
      delta: 'Clean TLV Extension Set (0 dangerous extensions)',
      direction: 'UNCHANGED',
    });
  }

  const report: Token2022ExtensionReport = {
    mintAddress: fixture.mintAddress,
    cluster,
    mintAuthority: fixture.mintAuthority,
    freezeAuthority: fixture.freezeAuthority,
    decimals: fixture.decimals,
    supply: fixture.supply,
    renouncementTheatreDetected,
    extensions,
  };

  const { verdict, riskScore } = evaluateVerdict(findings, profile);
  const incidentMatches = resolveIncidents(findings);

  return {
    verdict,
    chain: 'solana',
    policyProfileId: profile.id,
    policyHash,
    payloadHash,
    headline: renouncementTheatreDetected
      ? 'REJECTED: Token-2022 "Renouncement Theatre" Detected (Mint/Freeze Revoked, Hidden Drain Extension Active)'
      : verdict === 'REJECT'
        ? `REJECTED: Dangerous Token-2022 Extension on ${fixture.mintAddress.slice(0, 8)}…`
        : verdict === 'HOLD'
          ? `HOLD: Token-2022 Extension Requires Manual Sign-off`
          : `ALLOWED: Token-2022 Mint ${fixture.mintAddress.slice(0, 8)}… Passed Extension Allowlist`,
    oneLineReason:
      findings[0]?.summary ??
      'No dangerous Token-2022 TLV extensions (PermanentDelegate, Upgradeable Hook, Mutable Fee, CloseAuthority) found.',
    riskScore,
    offlineDeterministic: true,
    llmUsedInVerdict: false,
    failClosed: true,
    latencyMs: Number((performance.now() - started).toFixed(3)),
    intentDiff: {
      displayedUiIntent:
        displayedIntent ??
        'List / Custody Token-2022 Asset (Legacy Checker: Mint Revoked ✓, Freeze Revoked ✓)',
      actualExecutedSummary:
        extensions.length > 0
          ? `TLV Extensions Active: ${extensions.map((e) => e.type).join(', ')}`
          : 'Standard Mint (no dangerous TLV extensions)',
      mismatchDetected: renouncementTheatreDetected || findings.length > 0,
      expectedActions: ['MintAuthority=Revoked', 'FreezeAuthority=Revoked', 'NoHolderConfiscation'],
      actualActions: extensions.map((e) => e.type),
      hiddenActions: extensions.filter((e) => e.risk !== 'SAFE').map((e) => e.type),
    },
    assetDeltas,
    authorityChanges,
    findings,
    trace,
    programIds: [TOKEN_2022_PROGRAM_ID.toBase58()],
    incidentMatches,
    token2022Report: report,
    scopeBoundary: SCOPE_BOUNDARY,
  };
}

/**
 * LIVE On-Chain Token-2022 Mint Inspector via Solana RPC (Mainnet, Devnet, or Surfpool local).
 * Performs FAIL-CLOSED 2nd-hop BPF Upgradeable Loader check on TransferHook programdata!
 */
export async function inspectLiveToken2022Mint(
  mintAddress: string,
  rpcUrl: string,
  profile: PolicyProfile,
  cluster: Token2022ExtensionReport['cluster'] = 'devnet'
): Promise<NormalizedVerdict> {
  const conn = new Connection(rpcUrl, 'confirmed');
  const mintPubkey = new PublicKey(mintAddress);
  const accountInfo = await conn.getAccountInfo(mintPubkey);

  if (!accountInfo) {
    throw new Error(`Mint account ${mintAddress} not found on ${cluster} (${rpcUrl}).`);
  }

  const isToken2022 = accountInfo.owner.equals(TOKEN_2022_PROGRAM_ID);
  const mint = unpackMint(mintPubkey, accountInfo, accountInfo.owner);

  let permanentDelegate: string | null = null;
  let transferHookProgram: string | null = null;
  let transferHookAuthority: string | null = null;
  // Fail-closed default: immutable ONLY when proven revoked!
  let transferHookUpgradeable = true;
  let transferFeeBps = 0;
  let transferFeeAuthority: string | null = null;
  let mintCloseAuthority: string | null = null;
  let defaultAccountState: 'Initialized' | 'Frozen' = 'Initialized';

  if (isToken2022 && mint.tlvData.length > 0) {
    const extTypes = getExtensionTypes(mint.tlvData);
    if (extTypes.includes(ExtensionType.PermanentDelegate)) {
      const pd = getPermanentDelegate(mint);
      permanentDelegate =
        pd?.delegate && !pd.delegate.equals(PublicKey.default)
          ? pd.delegate.toBase58()
          : null;
    }
    if (extTypes.includes(ExtensionType.TransferHook)) {
      const hook = getTransferHook(mint);
      if (hook?.authority && !hook.authority.equals(PublicKey.default)) {
        transferHookAuthority = hook.authority.toBase58();
      }
      if (hook?.programId && !hook.programId.equals(PublicKey.default)) {
        transferHookProgram = hook.programId.toBase58();
        try {
          const bpfLoaderKey = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');
          const hookProgInfo = await conn.getAccountInfo(hook.programId);
          if (
            hookProgInfo &&
            hookProgInfo.owner.equals(bpfLoaderKey) &&
            hookProgInfo.data.length >= 36
          ) {
            const tag = hookProgInfo.data.readUInt32LE(0);
            if (tag === 2) {
              const programDataKey = new PublicKey(hookProgInfo.data.subarray(4, 36));
              const pdInfo = await conn.getAccountInfo(programDataKey);
              // Proven immutable ONLY when owned by BPFUpgradeableLoader, tag==3, and Option<Pubkey> byte==0
              if (
                pdInfo &&
                pdInfo.owner.equals(bpfLoaderKey) &&
                pdInfo.data.length >= 45 &&
                pdInfo.data.readUInt32LE(0) === 3 &&
                pdInfo.data[12] === 0
              ) {
                transferHookUpgradeable = false;
              }
            }
          }
        } catch {
          transferHookUpgradeable = true; // fail-closed
        }
      }
    }
    if (extTypes.includes(ExtensionType.TransferFeeConfig)) {
      const feeCfg = getTransferFeeConfig(mint);
      if (feeCfg) {
        transferFeeBps = Math.max(
          feeCfg.olderTransferFee.transferFeeBasisPoints,
          feeCfg.newerTransferFee.transferFeeBasisPoints
        );
        transferFeeAuthority =
          feeCfg.transferFeeConfigAuthority &&
          !feeCfg.transferFeeConfigAuthority.equals(PublicKey.default)
            ? feeCfg.transferFeeConfigAuthority.toBase58()
            : null;
      }
    }
    if (extTypes.includes(ExtensionType.MintCloseAuthority)) {
      const closeAuth = getMintCloseAuthority(mint);
      mintCloseAuthority =
        closeAuth?.closeAuthority && !closeAuth.closeAuthority.equals(PublicKey.default)
          ? closeAuth.closeAuthority.toBase58()
          : null;
    }
    if (extTypes.includes(ExtensionType.DefaultAccountState)) {
      const das = getDefaultAccountState(mint);
      if (das?.state === AccountState.Frozen) {
        defaultAccountState = 'Frozen';
      }
    }
  }

  return inspectToken2022Fixture(
    {
      mintAddress,
      mintAuthority: mint.mintAuthority ? mint.mintAuthority.toBase58() : null,
      freezeAuthority: mint.freezeAuthority ? mint.freezeAuthority.toBase58() : null,
      decimals: mint.decimals,
      supply: mint.supply.toString(),
      permanentDelegate,
      transferHookProgram,
      transferHookAuthority,
      transferHookUpgradeable,
      transferFeeBps,
      transferFeeAuthority,
      mintCloseAuthority,
      defaultAccountState,
    },
    profile,
    `Live On-Chain Mint Inspection (${cluster})`,
    cluster
  );
}
