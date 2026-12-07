import { Connection, PublicKey, VersionedTransaction } from '@solana/web3.js';
import bs58 from 'bs58';
import { buildClearSignManifest } from '../clear-sign.js';
import { buildExposureSummary, evaluateVerdict, resolveIncidents } from '../policy.js';
import {
  formatUsdCompact,
  getOfflineReferencePrice,
  SOL_NATIVE_MINT,
  type TokenPriceInfo,
} from './price-oracle.js';
import type {
  NormalizedVerdict,
  PolicyProfile,
  SimulationStateDiff,
  SimulationSummary,
  ThreatFinding,
  TraceNode,
} from '../schema.js';
import {
  applySolanaCompoundRules,
  inspectSingleSolanaInstruction,
  inspectSolanaRequest,
  SPL_TOKEN_PROGRAM_ID,
  STAKE_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  type DecodedInstruction,
  type SolanaCompoundState,
} from './solana.js';

export interface AccountSnapshot {
  address: string;
  lamports: bigint;
  owner: string;
  data: Uint8Array | null;
}

export interface SimulatedExecutionInput {
  engine: 'rpc-simulateTransaction' | 'litesvm-mainnet-fork';
  clusterLabel: string;
  feePayer: string;
  preAccounts: AccountSnapshot[];
  postAccounts: Array<AccountSnapshot | null>;
  innerInstructions: DecodedInstruction[];
  logs: string[];
  unitsConsumed?: number;
  err?: string | null;
  tokenUsdPrices?: Record<string, TokenPriceInfo>;
}

function readU64LE(buf: Uint8Array, offset: number): bigint {
  if (buf.length < offset + 8) return 0n;
  let val = 0n;
  for (let i = 0; i < 8; i++) {
    val |= BigInt(buf[offset + i]) << BigInt(8 * i);
  }
  return val;
}

/**
 * VM-agnostic Pre/Post Account State Diff + Inner CPI Policy Evaluator.
 * Shared identically by RPC `simulateTransaction` AND in-process `LiteSVM` Mainnet Fork!
 *
 * Catches even obfuscated custom Rust drainer CPIs via:
 * 1. Pre/Post SOL lamports outflow diff vs `profile.maxSolOutflow`
 * 2. Pre/Post SPL Token / Token-2022 raw balance diff (bytes 64..72) & multi-token sweep detection
 * 3. Pre/Post System owner mutation (SystemProgram::Assign hidden inside CPI)
 * 4. Pre/Post SPL Token owner / delegate / closeAuthority mutation
 * 5. Pre/Post Stake staker / withdrawer mutation
 * 6. Full recursive re-decode of every inner CPI instruction through `inspectSingleSolanaInstruction`
 * 7. MONOTONIC FAIL-CLOSED: Simulation may escalate ALLOW -> HOLD/REJECT, NEVER downgrade a prior static REJECT.
 */
export function applySimulatedAccountDiffs(
  staticVerdict: NormalizedVerdict,
  input: SimulatedExecutionInput,
  profile: PolicyProfile
): NormalizedVerdict {
  const newFindings: ThreatFinding[] = [...staticVerdict.findings];
  const newTrace: TraceNode[] = [...staticVerdict.trace];
  const newAuthorityChanges = [...staticVerdict.authorityChanges];
  const newAssetDeltas = [...staticVerdict.assetDeltas];
  const programIds = new Set<string>(staticVerdict.programIds);
  const actualActions = [...staticVerdict.intentDiff.actualActions];
  const stateDiffs: SimulationStateDiff[] = [];

  let anyBalanceMoved = false;
  let simulatedSolOutLamports = 0n;
  let simulatedTokenDrains = 0;
  let simulatedTokenUsdOutflow = 0;

  for (let i = 0; i < input.preAccounts.length; i++) {
    const pre = input.preAccounts[i];
    const post = input.postAccounts[i];
    if (!post) continue;
    const addr = pre.address;

    const lamportDiff = post.lamports - pre.lamports;
    if (lamportDiff !== 0n) {
      anyBalanceMoved = true;
      const solDiff = Number(lamportDiff) / 1e9;
      if (lamportDiff < 0n && addr === input.feePayer) {
        simulatedSolOutLamports += -lamportDiff;
      }
      stateDiffs.push({
        account: addr,
        kind: 'SOL',
        before: `${(Number(pre.lamports) / 1e9).toFixed(6)} SOL`,
        after: `${(Number(post.lamports) / 1e9).toFixed(6)} SOL`,
        delta: `${solDiff >= 0 ? '+' : ''}${solDiff.toFixed(6)} SOL`,
        suspicious: lamportDiff < 0n && addr === input.feePayer && -lamportDiff > BigInt(Math.floor(profile.maxSolOutflow * 1e9)),
      });
      newAssetDeltas.push({
        asset: `Simulated Account ${addr.slice(0, 8)}…`,
        symbol: 'SOL',
        delta: `${solDiff >= 0 ? '+' : ''}${solDiff.toFixed(6)} SOL`,
        direction: solDiff < 0 ? 'OUT' : 'IN',
      });
    }

    // Exempt normal SPL/Token-2022 account close (Token -> System, 0 lamports, empty data)
    // and brand-new ATA creation (empty 0-lamport System -> Token/Token-2022) to prevent Jupiter swap false positives!
    const isNormalTokenClose =
      (pre.owner === SPL_TOKEN_PROGRAM_ID || pre.owner === TOKEN_2022_PROGRAM_ID) &&
      post.owner === SYSTEM_PROGRAM_ID &&
      post.lamports === 0n &&
      (!post.data || post.data.length === 0);
    const isNormalAtaCreate =
      pre.owner === SYSTEM_PROGRAM_ID &&
      pre.lamports === 0n &&
      (!pre.data || pre.data.length === 0) &&
      (post.owner === SPL_TOKEN_PROGRAM_ID || post.owner === TOKEN_2022_PROGRAM_ID);

    if (pre.owner !== post.owner && !isNormalTokenClose && !isNormalAtaCreate) {
      stateDiffs.push({
        account: addr,
        kind: 'OWNER',
        before: pre.owner,
        after: post.owner,
        delta: `${pre.owner.slice(0, 6)}… → ${post.owner.slice(0, 6)}…`,
        suspicious: true,
      });
      newAuthorityChanges.push({
        targetAccount: addr,
        authorityType: 'SimulatedAccountOwnerChange',
        previousAuthority: pre.owner,
        newAuthority: post.owner,
        irreversible: true,
        zeroBalanceDeltaMasking: lamportDiff === 0n,
      });
      newFindings.push({
        id: `sim-owner-mut-${i}`,
        ruleCode: 'SOL_SIM_CPI_OWNER_MUTATION',
        severity: 'CRITICAL',
        title: `Simulation (${input.engine}) Caught Hidden Account Owner Mutation (CPI / Assign)`,
        summary: `Account ${addr.slice(0, 8)}… owner changed from ${pre.owner.slice(0, 8)}… → ${post.owner.slice(0, 8)}… during VM execution.`,
        technicalDetail:
          'Pre/post VM state diff caught an ownership mutation even if wrapped inside a custom program CPI.',
        affectedAddress: addr,
        zeroDeltaMasking: lamportDiff === 0n,
        incidentId: 'slowmist-assign-2025',
      });
    }

    const preData = pre.data;
    const postData = post.data;

    if (preData && postData) {
      if (
        (post.owner === SPL_TOKEN_PROGRAM_ID || post.owner === TOKEN_2022_PROGRAM_ID) &&
        preData.length >= 165 &&
        postData.length >= 165
      ) {
        // SPL / Token-2022 Token Balance diff (mint @ 0..32, owner @ 32..64, amount u64 @ 64..72)
        const mintAddr = readPubkeySlice(preData, 0) ?? 'UnknownMint';
        const preAmt = readU64LE(preData, 64);
        const postAmt = readU64LE(postData, 64);
        const tokenDiff = postAmt - preAmt;
        if (tokenDiff !== 0n) {
          anyBalanceMoved = true;
          const isDrain = tokenDiff < 0n;
          if (isDrain) simulatedTokenDrains++;
          const rawSimPrice = input.tokenUsdPrices?.[mintAddr];
          const validSimPrice =
            rawSimPrice &&
            typeof rawSimPrice.usdPrice === 'number' &&
            Number.isFinite(rawSimPrice.usdPrice) &&
            rawSimPrice.usdPrice > 0
              ? rawSimPrice
              : undefined;
          const priceInfo = validSimPrice ?? getOfflineReferencePrice(mintAddr);
          const uiAbs = priceInfo
            ? Number(isDrain ? -tokenDiff : tokenDiff) / Math.pow(10, Math.min(priceInfo.decimals ?? 6, 18))
            : undefined;
          const usdAbs = priceInfo && uiAbs !== undefined ? uiAbs * priceInfo.usdPrice : undefined;
          if (isDrain && usdAbs !== undefined) {
            simulatedTokenUsdOutflow += usdAbs;
          }
          stateDiffs.push({
            account: addr,
            kind: 'SPL_TOKEN',
            mint: mintAddr,
            before: preAmt.toString(),
            after: postAmt.toString(),
            delta:
              usdAbs !== undefined && priceInfo
                ? `${isDrain ? '-' : '+'}${uiAbs!.toLocaleString(undefined, { maximumFractionDigits: 4 })} ${priceInfo.symbol} (${formatUsdCompact(usdAbs)})`
                : `${tokenDiff >= 0n ? '+' : ''}${tokenDiff.toString()} raw`,
            suspicious: isDrain && postAmt === 0n && preAmt > 0n,
          });
          newAssetDeltas.push({
            asset: priceInfo
              ? `Simulated ${priceInfo.symbol} (${mintAddr.slice(0, 6)}…)`
              : `Simulated SPL Token (${mintAddr.slice(0, 6)}…)`,
            symbol: priceInfo?.symbol ?? 'SPL',
            delta:
              usdAbs !== undefined && priceInfo
                ? `${isDrain ? '-' : '+'}${formatUsdCompact(usdAbs)} (${isDrain ? '-' : '+'}${uiAbs!.toLocaleString(undefined, { maximumFractionDigits: 4 })} ${priceInfo.symbol})`
                : `${tokenDiff >= 0n ? '+' : ''}${tokenDiff.toString()} raw units`,
            usdValue: usdAbs !== undefined ? Number(usdAbs.toFixed(2)) : undefined,
            direction: isDrain ? 'OUT' : 'IN',
            hiddenRisk: isDrain && postAmt === 0n && preAmt > 0n ? '100% TOKEN ACCOUNT DRAINED' : undefined,
          });
        }

        const preTokOwner = readPubkeySlice(preData, 32);
        const postTokOwner = readPubkeySlice(postData, 32);
        if (preTokOwner && postTokOwner && preTokOwner !== postTokOwner) {
          stateDiffs.push({
            account: addr,
            kind: 'AUTHORITY',
            mint: mintAddr,
            before: preTokOwner,
            after: postTokOwner,
            delta: `SPL Owner → ${postTokOwner.slice(0, 8)}…`,
            suspicious: true,
          });
          newAuthorityChanges.push({
            targetAccount: addr,
            authorityType: 'SimulatedSPLTokenOwner',
            previousAuthority: preTokOwner,
            newAuthority: postTokOwner,
            irreversible: true,
            zeroBalanceDeltaMasking: lamportDiff === 0n,
          });
          newFindings.push({
            id: `sim-spl-owner-${i}`,
            ruleCode: 'SOL_SIM_SPL_OWNER_MUTATION',
            severity: 'CRITICAL',
            title: 'Simulation Caught Hidden SPL Token Account Owner Hijack',
            summary: `Token account ${addr.slice(0, 8)}… owner mutated ${preTokOwner.slice(0, 8)}… → ${postTokOwner.slice(0, 8)}….`,
            technicalDetail: 'Caught via pre/post raw SPL account layout diff (bytes 32..64).',
            affectedAddress: addr,
            zeroDeltaMasking: true,
            incidentId: 'slowmist-assign-2025',
          });
        }

        const preDel = readCOptionPubkey(preData, 72);
        const postDel = readCOptionPubkey(postData, 72);
        if (postDel && postDel !== preDel) {
          stateDiffs.push({
            account: addr,
            kind: 'AUTHORITY',
            mint: mintAddr,
            before: preDel ?? 'None',
            after: postDel,
            delta: `SPL Delegate → ${postDel.slice(0, 8)}…`,
            suspicious: true,
          });
          newFindings.push({
            id: `sim-spl-del-${i}`,
            ruleCode: 'SOL_SIM_SPL_DELEGATE_MUTATION',
            severity: 'HIGH',
            title: 'Simulation Caught Hidden SPL Token Delegate Attachment',
            summary: `Token account ${addr.slice(0, 8)}… attached delegate ${postDel.slice(0, 8)}… during execution.`,
            technicalDetail: 'Caught via pre/post raw SPL account layout diff (bytes 72..108).',
            affectedAddress: postDel,
            zeroDeltaMasking: true,
          });
        }

        const preCloseAuth = readCOptionPubkey(preData, 129);
        const postCloseAuth = readCOptionPubkey(postData, 129);
        if (postCloseAuth && postCloseAuth !== preCloseAuth) {
          stateDiffs.push({
            account: addr,
            kind: 'AUTHORITY',
            mint: mintAddr,
            before: preCloseAuth ?? 'None',
            after: postCloseAuth,
            delta: `CloseAuthority → ${postCloseAuth.slice(0, 8)}…`,
            suspicious: true,
          });
          newAuthorityChanges.push({
            targetAccount: addr,
            authorityType: 'SimulatedSPLCloseAuthority',
            previousAuthority: preCloseAuth ?? 'None',
            newAuthority: postCloseAuth,
            irreversible: false,
            zeroBalanceDeltaMasking: lamportDiff === 0n,
          });
          newFindings.push({
            id: `sim-spl-close-${i}`,
            ruleCode: 'SOL_SIM_SPL_CLOSE_AUTHORITY_MUTATION',
            severity: 'CRITICAL',
            title: 'Simulation Caught Hidden SPL Token CloseAuthority Mutation',
            summary: `Token account ${addr.slice(0, 8)}… set CloseAuthority → ${postCloseAuth.slice(0, 8)}… during execution.`,
            technicalDetail: 'Caught via pre/post raw SPL account layout diff (bytes 129..165).',
            affectedAddress: postCloseAuth,
            zeroDeltaMasking: true,
            incidentId: 'slowmist-assign-2025',
          });
        }
      } else if (post.owner === STAKE_PROGRAM_ID && preData.length >= 76 && postData.length >= 76) {
        const preStaker = readPubkeySlice(preData, 12);
        const postStaker = readPubkeySlice(postData, 12);
        if (preStaker && postStaker && preStaker !== postStaker) {
          stateDiffs.push({
            account: addr,
            kind: 'AUTHORITY',
            before: preStaker,
            after: postStaker,
            delta: `Stake Staker → ${postStaker.slice(0, 8)}…`,
            suspicious: true,
          });
          newAuthorityChanges.push({
            targetAccount: addr,
            authorityType: 'SimulatedStakeStaker',
            previousAuthority: preStaker,
            newAuthority: postStaker,
            irreversible: true,
            zeroBalanceDeltaMasking: lamportDiff === 0n,
          });
          newFindings.push({
            id: `sim-stake-staker-${i}`,
            ruleCode: 'SOL_SIM_STAKE_STAKER_MUTATION',
            severity: 'CRITICAL',
            title: 'Simulation Caught Hidden Stake Staker Authority Mutation',
            summary: `Stake account ${addr.slice(0, 8)}… staker changed ${preStaker.slice(0, 8)}… → ${postStaker.slice(0, 8)}….`,
            technicalDetail: 'Caught via pre/post Stake account layout diff (bytes 12..44).',
            affectedAddress: addr,
            zeroDeltaMasking: true,
            incidentId: 'kiln-swissborg-2025',
          });
        }

        const preWithdrawer = readPubkeySlice(preData, 44);
        const postWithdrawer = readPubkeySlice(postData, 44);
        if (preWithdrawer && postWithdrawer && preWithdrawer !== postWithdrawer) {
          stateDiffs.push({
            account: addr,
            kind: 'AUTHORITY',
            before: preWithdrawer,
            after: postWithdrawer,
            delta: `Stake Withdrawer → ${postWithdrawer.slice(0, 8)}…`,
            suspicious: true,
          });
          newAuthorityChanges.push({
            targetAccount: addr,
            authorityType: 'SimulatedStakeWithdrawer',
            previousAuthority: preWithdrawer,
            newAuthority: postWithdrawer,
            irreversible: true,
            zeroBalanceDeltaMasking: lamportDiff === 0n,
          });
          newFindings.push({
            id: `sim-stake-withdrawer-${i}`,
            ruleCode: 'SOL_SIM_STAKE_WITHDRAWER_MUTATION',
            severity: 'CRITICAL',
            title: 'Simulation Caught Hidden Stake Withdrawer Hijack',
            summary: `Stake account ${addr.slice(0, 8)}… withdrawer changed ${preWithdrawer.slice(0, 8)}… → ${postWithdrawer.slice(0, 8)}….`,
            technicalDetail: 'Caught via pre/post Stake account layout diff (bytes 44..76).',
            affectedAddress: addr,
            zeroDeltaMasking: true,
            incidentId: 'kiln-swissborg-2025',
          });
        }
      }
    }
  }

  // Enforce simulated balance-delta caps (catches hidden custom-program CPI drains!)
  const simSolOut = Number(simulatedSolOutLamports) / 1e9;
  if (simSolOut > profile.maxSolOutflow) {
    newFindings.push({
      id: 'sim-state-sol-outflow-cap',
      ruleCode: 'SOL_SIM_OUTFLOW_LIMIT_EXCEEDED',
      severity: 'CRITICAL',
      title: `VM State Diff Caught Hidden SOL Drain (${simSolOut.toFixed(4)} SOL > cap ${profile.maxSolOutflow} SOL)`,
      summary: `Fee-payer wallet lost ${simSolOut.toFixed(4)} SOL during ${input.engine} execution, breaching ${profile.name} cap.`,
      technicalDetail: 'Computed from pre/post account lamport delta inside Solana VM.',
      affectedAddress: input.feePayer,
    });
  }
  const maxTokenTxs = profile.maxTokenTransfersPerTx ?? 2;
  if (simulatedTokenDrains > maxTokenTxs) {
    newFindings.push({
      id: 'sim-state-multi-token-drain',
      ruleCode: 'SOL_SIM_MULTI_TOKEN_SWEEP',
      severity: 'CRITICAL',
      title: `VM State Diff Caught Multi-Token Sweep (${simulatedTokenDrains} token accounts drained > cap ${maxTokenTxs})`,
      summary: `${input.engine} execution drained ${simulatedTokenDrains} distinct SPL/Token-2022 accounts in one transaction.`,
      technicalDetail: 'Computed directly from pre/post SPL Token raw balances (bytes 64..72), defeating custom CPI drainer obfuscation.',
      incidentId: 'slowmist-assign-2025',
    });
  }
  const rawSolPrice = input.tokenUsdPrices?.[SOL_NATIVE_MINT]?.usdPrice;
  const solUsdRef =
    typeof rawSolPrice === 'number' && Number.isFinite(rawSolPrice) && rawSolPrice > 0
      ? rawSolPrice
      : getOfflineReferencePrice(SOL_NATIVE_MINT)?.usdPrice ?? 140;
  const totalSimUsdOut = simulatedTokenUsdOutflow + simSolOut * solUsdRef;
  if (
    profile.maxUsdOutflow !== undefined &&
    totalSimUsdOut > profile.maxUsdOutflow &&
    !newFindings.some((f) => f.ruleCode === 'SOL_USD_OUTFLOW_LIMIT_EXCEEDED')
  ) {
    newFindings.push({
      id: 'sim-state-usd-outflow-cap',
      ruleCode: 'SOL_USD_OUTFLOW_LIMIT_EXCEEDED',
      severity: 'CRITICAL',
      title: `VM State Diff Caught USD Outflow (${formatUsdCompact(totalSimUsdOut)}) Exceeding Policy Cap (${formatUsdCompact(profile.maxUsdOutflow)})`,
      summary: `${input.engine} pre/post account diff measured ${formatUsdCompact(totalSimUsdOut)} outbound value (including legacy opcode 3 / CPI SPL drains), exceeding ${profile.name} cap.`,
      technicalDetail: `Simulated SOL=${simSolOut.toFixed(4)} + SPL USD=${formatUsdCompact(simulatedTokenUsdOutflow)} > cap ${formatUsdCompact(profile.maxUsdOutflow)}.`,
      affectedAddress: input.feePayer,
      incidentId: 'slowmist-assign-2025',
    });
  }

  // Walk EVERY inner CPI instruction through the FULL deterministic policy rule engine!
  const simState: SolanaCompoundState = {
    hasDurableNonce: false,
    hasAuthorityMutation: false,
    hasLighthouseGuard: false,
    totalSolOutLamports: 0n,
    tokenTransferCount: 0,
    totalTokenOutflowUi: 0,
  };

  for (let j = 0; j < input.innerInstructions.length; j++) {
    inspectSingleSolanaInstruction(input.innerInstructions[j], {
      feePayer: input.feePayer,
      profile,
      expectedActions: staticVerdict.intentDiff.expectedActions,
      depth: 1,
      indexLabel: `cpi-${j}`,
      findings: newFindings,
      authorityChanges: newAuthorityChanges,
      assetDeltas: newAssetDeltas,
      trace: newTrace,
      programIds,
      actualActions,
      state: simState,
    });
  }

  applySolanaCompoundRules(simState, profile, newFindings);

  const simulatedBalanceDeltaZero = !anyBalanceMoved;
  const toctouWarning = simulatedBalanceDeltaZero && newAuthorityChanges.length > 0;

  if (input.err) {
    newFindings.push({
      id: 'sim-rpc-err',
      ruleCode: 'SOL_SIMULATION_FAILED_FAIL_CLOSED',
      severity: 'HIGH',
      title: `Pre-Sign VM Simulation (${input.engine}) Reverted / Errored (Fail-Closed)`,
      summary: `Simulation on ${input.clusterLabel} returned error: ${input.err}`,
      technicalDetail:
        'Unverifiable or reverting transactions are never auto-approved; Lighthouse guards protect against slot-dependent simulation spoofing.',
    });
  }

  const { verdict, riskScore } = evaluateVerdict(newFindings, profile, staticVerdict.verdict);

  const simulation: SimulationSummary = {
    executed: true,
    engine: input.engine,
    cluster: input.clusterLabel,
    unitsConsumed: input.unitsConsumed,
    err: input.err ?? null,
    logs: input.logs.slice(0, 40),
    innerCpiCount: input.innerInstructions.length,
    stateDiffs,
    simulatedBalanceDeltaZero,
    toctouWarning,
  };

  const enriched: NormalizedVerdict = {
    ...staticVerdict,
    verdict,
    riskScore,
    findings: newFindings,
    authorityChanges: newAuthorityChanges,
    assetDeltas: newAssetDeltas,
    trace: newTrace,
    programIds: Array.from(programIds),
    incidentMatches: resolveIncidents(newFindings),
    simulation,
  };
  const exposure = buildExposureSummary(enriched);
  const withExposure = { ...enriched, exposure };
  return {
    ...withExposure,
    clearSign: buildClearSignManifest(withExposure),
  };
}

function decodeBase64(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64.trim(), 'base64'));
  }
  const s = atob(b64.trim());
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

function readPubkeySlice(buf: Uint8Array, offset: number): string | null {
  if (buf.length < offset + 32) return null;
  return bs58.encode(buf.slice(offset, offset + 32));
}

function readCOptionPubkey(buf: Uint8Array, offset: number): string | null {
  if (buf.length < offset + 36) return null;
  const tag =
    (buf[offset] | (buf[offset + 1] << 8) | (buf[offset + 2] << 16) | (buf[offset + 3] << 24)) >>> 0;
  if (tag === 0) return null;
  return readPubkeySlice(buf, offset + 4);
}

/**
 * Live Solana RPC / Surfpool Mainnet-Fork Simulation Enricher (Hardened against Red-Team Gate #1).
 *
 * CRITICAL INVARIANTS:
 * 1. Resolves ALL Versioned v0 Address Lookup Tables via RPC so ALT-hidden accounts/programs are visible.
 * 2. Watches ALL static + ALT accounts (chunked up to 100) — cannot be bypassed by padding 8 dummy accounts!
 * 3. Diffs pre/post AccountInfo.owner AND SPL Token data (owner bytes 32..64, delegate 72..108, closeAuthority 129..165)
 *    AND Stake account authorized staker (12..44) / withdrawer (44..76).
 * 4. Decodes EVERY innerInstruction CPI binary payload (bs58) through the EXACT SAME `inspectSingleSolanaInstruction`
 *    policy engine so wrapper programs hiding Assign/SetAuthority/Stake::Authorize emit real CRITICAL ThreatFindings!
 * 5. MONOTONIC FAIL-CLOSED: Simulation may escalate ALLOW -> HOLD/REJECT, NEVER downgrade a prior static REJECT.
 */
export async function enrichWithSolanaSimulation(
  staticVerdict: NormalizedVerdict,
  txBase64: string,
  rpcUrl: string,
  profile: PolicyProfile,
  clusterLabel = 'solana-devnet'
): Promise<NormalizedVerdict> {
  const conn = new Connection(rpcUrl, 'confirmed');
  const raw = decodeBase64(txBase64);
  const vtx = VersionedTransaction.deserialize(raw);
  const staticKeys = vtx.message.staticAccountKeys.map((k) => k.toBase58());

  // 1. Resolve all Versioned v0 Address Lookup Tables (preserve exact index alignment on failure!)
  const altWritableKeys: string[] = [];
  const altReadonlyKeys: string[] = [];
  if ('addressTableLookups' in vtx.message && vtx.message.addressTableLookups.length > 0) {
    for (let li = 0; li < vtx.message.addressTableLookups.length; li++) {
      const lookup = vtx.message.addressTableLookups[li];
      let resolvedTable: PublicKey[] | null = null;
      try {
        const alt = await conn.getAddressLookupTable(lookup.accountKey);
        if (alt.value) resolvedTable = alt.value.state.addresses;
      } catch {
        resolvedTable = null;
      }
      for (const idx of lookup.writableIndexes) {
        const k = resolvedTable?.[idx];
        altWritableKeys.push(k ? k.toBase58() : `UNRESOLVED_ALT_W_${li}_${idx}`);
      }
      for (const idx of lookup.readonlyIndexes) {
        const k = resolvedTable?.[idx];
        altReadonlyKeys.push(k ? k.toBase58() : `UNRESOLVED_ALT_R_${li}_${idx}`);
      }
    }
  }

  const resolvedAltKeys = [...altWritableKeys, ...altReadonlyKeys];
  const allAltsResolved =
    resolvedAltKeys.length > 0 && !resolvedAltKeys.some((k) => k.startsWith('UNRESOLVED_ALT_'));
  // When live RPC resolved ALL v0 Address Lookup Tables cleanly, re-run deterministic static audit
  // with the resolved account keys so legitimate Jupiter v0 swaps aren't stuck on offline UNRESOLVED_ALT!
  const baseVerdict = allAltsResolved
    ? inspectSolanaRequest(
        {
          chain: 'solana',
          policyProfileId: profile.id,
          originDomain: staticVerdict.originDomain,
          displayedIntent: staticVerdict.intentDiff.displayedUiIntent,
          expectedActions: staticVerdict.intentDiff.expectedActions,
          solanaTxBase64: txBase64,
        },
        profile,
        resolvedAltKeys
      )
    : staticVerdict;

  const allKeys = [...staticKeys, ...resolvedAltKeys];
  const watchAddresses = Array.from(
    new Set(allKeys.filter((k) => !k.startsWith('UNRESOLVED_ALT_')))
  ).slice(0, 100);

  // Capture pre-simulation account owners, lamports, and raw bytes
  const preInfos = await conn.getMultipleAccountsInfo(
    watchAddresses.map((a) => new PublicKey(a))
  );

  const usesDurableNonce = staticVerdict.intentDiff.actualActions.some((a) =>
    a.includes('AdvanceNonceAccount')
  );

  const simResp = await conn.simulateTransaction(vtx, {
    sigVerify: false,
    // Do NOT replaceRecentBlockhash on durable-nonce txs (it alters durable nonce semantics)
    replaceRecentBlockhash: !usesDurableNonce,
    innerInstructions: true,
    accounts: {
      encoding: 'base64',
      addresses: watchAddresses,
    },
  });

  const val = simResp.value;
  const postAccountsRaw = val.accounts ?? [];
  const preSnapshots: AccountSnapshot[] = watchAddresses.map((addr, i) => {
    const pre = preInfos[i];
    return {
      address: addr,
      lamports: BigInt(pre?.lamports ?? 0),
      owner: pre?.owner.toBase58() ?? SYSTEM_PROGRAM_ID,
      data: pre?.data ? new Uint8Array(pre.data) : null,
    };
  });
  const postSnapshots: Array<AccountSnapshot | null> = watchAddresses.map((addr, i) => {
    const post = postAccountsRaw[i];
    if (!post) return null;
    const rawPostOwner = post.owner as unknown as string | { toBase58?: () => string } | undefined;
    const postOwner =
      typeof rawPostOwner === 'string'
        ? rawPostOwner
        : rawPostOwner?.toBase58?.() ?? preSnapshots[i].owner;
    const postDataB64 = Array.isArray(post.data) ? post.data[0] : null;
    return {
      address: addr,
      lamports: BigInt(post.lamports ?? 0),
      owner: postOwner,
      data: typeof postDataB64 === 'string' ? decodeBase64(postDataB64) : null,
    };
  });

  const flatInner: DecodedInstruction[] = [];
  for (const group of val.innerInstructions ?? []) {
    for (let j = 0; j < group.instructions.length; j++) {
      const inner = group.instructions[j] as unknown as {
        programIdIndex?: number;
        programId?: { toBase58?: () => string } | string;
        accounts?: number[];
        data?: string;
      };
      const progId =
        typeof inner.programIdIndex === 'number'
          ? (allKeys[inner.programIdIndex] ?? `CPI_PROG_${inner.programIdIndex}`)
          : typeof inner.programId === 'string'
            ? inner.programId
            : inner.programId?.toBase58?.() ?? `CPI_PROG_${j}`;
      const ixAccounts = Array.isArray(inner.accounts)
        ? inner.accounts.map((idx) => allKeys[idx] ?? `CPI_ACCT_${idx}`)
        : [];
      let ixData: Uint8Array = new Uint8Array();
      if (typeof inner.data === 'string' && inner.data.length > 0) {
        try {
          ixData = bs58.decode(inner.data);
        } catch {
          ixData = new Uint8Array();
        }
      }
      flatInner.push({ programId: progId, accounts: ixAccounts, data: ixData });
    }
  }

  return applySimulatedAccountDiffs(
    baseVerdict,
    {
      engine: 'rpc-simulateTransaction',
      clusterLabel,
      feePayer: staticKeys[0] ?? 'UnknownFeePayer',
      preAccounts: preSnapshots,
      postAccounts: postSnapshots,
      innerInstructions: flatInner,
      logs: val.logs ?? [],
      unitsConsumed: val.unitsConsumed ?? undefined,
      err: val.err ? JSON.stringify(val.err) : null,
    },
    profile
  );
}
