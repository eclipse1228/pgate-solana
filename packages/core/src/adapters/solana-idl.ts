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
  AnchorIdlAuditReport,
  AnchorIdlFindingDetail,
  NormalizedVerdict,
  PolicyProfile,
  ThreatFinding,
  TraceNode,
} from '../schema.js';

/**
 * Deterministic 9-Rule Anchor IDL & On-Chain ProgramData Auditor (Track 03 Smart Contract Audit).
 * Normalizes BOTH Anchor Spec 0.30+ and Legacy Anchor IDLs cleanly.
 *
 * 9 Closed Deterministic Rules:
 *  1. SOL_IDL_MALFORMED                — invalid or truncated IDL JSON
 *  2. SOL_IDL_UNPINNED_CPI_PROGRAM     — program/oracle/cpi account missing pinned address (Loopscale-class)
 *  3. SOL_IDL_TOKEN_INTERFACE_UNPINNED — TokenInterface / Token-2022 program accepted without extension constraints
 *  4. SOL_IDL_UNCONSTRAINED_WRITABLE   — mutable non-signer, non-PDA, non-pinned account without relations
 *  5. SOL_IDL_OWNER_CHECK_UNDECLARED   — privileged authority/admin/vault account lacks signer or PDA constraint
 *  6. SOL_IDL_TOKEN_MINT_UNRELATED     — mint & token/vault accounts appear in ix without relations/PDA binding
 *  7. SOL_IDL_NONCANONICAL_BUMP        — instruction accepts user-supplied bump arg alongside PDA
 *  8. SOL_IDL_PDA_NO_DOMAIN_SEPARATOR  — PDA seeds omit static constant domain prefix (collision risk)
 *  9. SOL_IDL_UPGRADE_AUTHORITY_LIVE   — on-chain BPF ProgramData retains active upgrade authority
 */

interface NormalizedIdlAccount {
  name: string;
  writable: boolean;
  signer: boolean;
  address?: string;
  pda?: { seeds?: Array<{ kind?: string; value?: unknown; path?: string }> };
  relations: string[];
}

interface NormalizedIdlInstruction {
  name: string;
  accounts: NormalizedIdlAccount[];
  args: Array<{ name: string; type: unknown }>;
}

// P0-5: Never whitelist sysvars/system programs by name alone (Wormhole $325M unpinned instructions sysvar class!)
// Instead, verify that the account carries its exact canonical on-chain address.
const CANONICAL_SYSVAR_AND_PROGRAM_ADDRESSES: Record<string, string> = {
  system_program: '11111111111111111111111111111111',
  systemprogram: '11111111111111111111111111111111',
  rent: 'SysvarRent111111111111111111111111111111111',
  clock: 'SysvarC1ock11111111111111111111111111111111',
  instructions: 'Sysvar1nstructions1111111111111111111111111',
  sysvar_instructions: 'Sysvar1nstructions1111111111111111111111111',
  instruction_sysvar: 'Sysvar1nstructions1111111111111111111111111',
  associated_token_program: 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL',
  associatedtokenprogram: 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL',
  slot_hashes: 'SysvarS1otHashes111111111111111111111111111',
  stake_history: 'SysvarStakeHistory1111111111111111111111111',
  epoch_schedule: 'SysvarEpochSchedu1e111111111111111111111111',
};

function flattenAccounts(rawAccounts: unknown[]): NormalizedIdlAccount[] {
  const out: NormalizedIdlAccount[] = [];
  for (const item of rawAccounts) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    if (Array.isArray(obj.accounts)) {
      out.push(...flattenAccounts(obj.accounts));
      continue;
    }
    const name = typeof obj.name === 'string' ? obj.name : 'unnamed_account';
    const writable = Boolean(obj.writable ?? obj.isMut ?? false);
    const signer = Boolean(obj.signer ?? obj.isSigner ?? false);
    const address = typeof obj.address === 'string' ? obj.address : undefined;
    const pda =
      obj.pda && typeof obj.pda === 'object'
        ? (obj.pda as NormalizedIdlAccount['pda'])
        : undefined;
    const relations = Array.isArray(obj.relations)
      ? obj.relations.filter((r): r is string => typeof r === 'string')
      : [];
    out.push({ name, writable, signer, address, pda, relations });
  }
  return out;
}

function normalizeAnchorIdl(idl: Record<string, unknown>): {
  specVersion: '0.30' | 'legacy' | 'malformed';
  programName: string;
  programAddress?: string;
  instructions: NormalizedIdlInstruction[];
  accountStructCount: number;
  typedAccountNames: Set<string>;
} {
  if (!idl || typeof idl !== 'object' || !Array.isArray(idl.instructions)) {
    return {
      specVersion: 'malformed',
      programName: 'UnknownProgram',
      instructions: [],
      accountStructCount: 0,
      typedAccountNames: new Set<string>(),
    };
  }

  const metadata =
    idl.metadata && typeof idl.metadata === 'object'
      ? (idl.metadata as Record<string, unknown>)
      : undefined;
  const isSpec030 = Boolean(
    typeof idl.address === 'string' || (metadata && typeof metadata.spec === 'string')
  );
  const programName =
    (typeof metadata?.name === 'string' && metadata.name) ||
    (typeof idl.name === 'string' && idl.name) ||
    'UnnamedAnchorProgram';
  const programAddress =
    typeof idl.address === 'string'
      ? idl.address
      : typeof metadata?.address === 'string'
        ? metadata.address
        : undefined;

  const instructions: NormalizedIdlInstruction[] = [];
  for (const rawIx of idl.instructions) {
    if (!rawIx || typeof rawIx !== 'object') continue;
    const ixObj = rawIx as Record<string, unknown>;
    const name = typeof ixObj.name === 'string' ? ixObj.name : 'unnamed_ix';
    const accounts = Array.isArray(ixObj.accounts) ? flattenAccounts(ixObj.accounts) : [];
    const args = Array.isArray(ixObj.args)
      ? ixObj.args
          .filter((a): a is Record<string, unknown> => Boolean(a && typeof a === 'object'))
          .map((a) => ({ name: String(a.name ?? ''), type: a.type }))
      : [];
    instructions.push({ name, accounts, args });
  }

    const accountStructCount = Array.isArray(idl.accounts) ? idl.accounts.length : 0;
    const typedAccountNames = new Set(
      Array.isArray(idl.accounts)
        ? idl.accounts
            .map((a) => (a && typeof a === 'object' ? String((a as Record<string, unknown>).name ?? '').toLowerCase() : ''))
            .filter(Boolean)
        : []
    );

  return {
    specVersion: isSpec030 ? '0.30' : 'legacy',
    programName,
    programAddress,
    instructions,
    accountStructCount,
    typedAccountNames,
  };
}

export function inspectAnchorIdl(
  idl: Record<string, unknown>,
  profile: PolicyProfile,
  opts?: { programId?: string; upgradeAuthority?: string | null; cluster?: string }
): NormalizedVerdict {
  const started = performance.now();
  const policyHash = computePolicyHash(profile);
  const norm = normalizeAnchorIdl(idl);
  const effectiveProgramId = opts?.programId ?? norm.programAddress;

  const payloadHash = sha256Hex(
    canonicalJson({
      programId: effectiveProgramId ?? null,
      programName: norm.programName,
      specVersion: norm.specVersion,
      instructionCount: norm.instructions.length,
      upgradeAuthority: opts?.upgradeAuthority ?? null,
    })
  );

  const findings: ThreatFinding[] = [];
  const idlDetails: AnchorIdlFindingDetail[] = [];
  const trace: TraceNode[] = [];

  const pushFinding = (f: AnchorIdlFindingDetail, incidentId?: string) => {
    idlDetails.push(f);
    findings.push({
      id: `idl-${f.ruleCode}-${findings.length}`,
      ruleCode: f.ruleCode,
      severity: f.severity,
      title: f.title,
      summary: `${f.instruction ? `[${f.instruction}${f.account ? `::${f.account}` : ''}] ` : ''}${f.detail}`,
      technicalDetail: f.detail,
      affectedAddress: effectiveProgramId,
      incidentId,
      mitigation: f.mitigation,
    });
  };

  // Rule 1: Malformed IDL
  if (norm.specVersion === 'malformed' || norm.instructions.length === 0) {
    pushFinding({
      ruleCode: 'SOL_IDL_MALFORMED',
      severity: 'CRITICAL',
      title: 'Malformed or Empty Anchor IDL JSON (Fail-Closed)',
      detail: 'IDL is missing a valid instructions[] array and cannot be audited deterministically.',
      mitigation: 'Supply a valid Anchor 0.30+ or legacy Anchor IDL JSON file generated by `anchor build`.',
    });
  }

  // Rule 9: Live On-Chain Upgrade Authority
  if (opts?.upgradeAuthority) {
    pushFinding({
      ruleCode: 'SOL_IDL_UPGRADE_AUTHORITY_LIVE',
      severity: 'HIGH',
      title: 'On-Chain BPF Upgrade Authority Is Active (Mutable Program Bytecode)',
      detail: `Program ${effectiveProgramId?.slice(0, 8) ?? norm.programName}… retains live upgrade authority ${opts.upgradeAuthority} — bytecode can be silently swapped after audit.`,
      mitigation: 'Transfer upgrade authority to a timelocked Squads v4 multisig or revoke via `solana program set-upgrade-authority --final`.',
    });
  }

  for (const ix of norm.instructions) {
    let ixRisk: 'SAFE' | 'WARN' | 'CRITICAL' = 'SAFE';
    const hasMint = ix.accounts.some((a) => /mint/i.test(a.name));
    const hasTokenOrVault = ix.accounts.some(
      (a) => /(vault|token_account|ata|pool|escrow)/i.test(a.name) && !/program/i.test(a.name)
    );
    const anyTokenRelation = ix.accounts.some(
      (a) =>
        /(vault|token_account|ata|pool|escrow|mint)/i.test(a.name) &&
        (a.relations.length > 0 || Boolean(a.pda))
    );

    // Rule 6: Token / Mint Unrelated
    if (hasMint && hasTokenOrVault && !anyTokenRelation) {
      ixRisk = 'WARN';
      pushFinding({
        ruleCode: 'SOL_IDL_TOKEN_MINT_UNRELATED',
        severity: 'HIGH',
        instruction: ix.name,
        title: `Unbound Mint & Token/Vault Accounts in '${ix.name}'`,
        detail: `Instruction '${ix.name}' accepts both a mint and token/vault account without declared PDA/relations binding them (mint substitution risk).`,
        mitigation: 'Enforce `token::mint = mint` constraint or PDA seed binding in Anchor account struct.',
      });
    }

    // Rule 7: Non-canonical bump argument alongside PDA
    const hasPda = ix.accounts.some((a) => Boolean(a.pda));
    const bumpArg = ix.args.find((arg) => /^bump$|_bump$/i.test(arg.name));
    if (hasPda && bumpArg) {
      if (ixRisk === 'SAFE') ixRisk = 'WARN';
      pushFinding({
        ruleCode: 'SOL_IDL_NONCANONICAL_BUMP',
        severity: 'MEDIUM',
        instruction: ix.name,
        title: `User-Supplied Bump Argument '${bumpArg.name}' Alongside PDA in '${ix.name}'`,
        detail: `Accepting '${bumpArg.name}' as an instruction arg instead of canonical Anchor ` + '`bump`' + ` enables non-canonical PDA shadow accounts.`,
        mitigation: 'Derive and store canonical bump via Anchor `seeds = [...], bump` constraint.',
      });
    }

    for (const acc of ix.accounts) {
      const lower = acc.name.toLowerCase();
      const canonicalSysvarAddr = CANONICAL_SYSVAR_AND_PROGRAM_ADDRESSES[lower];
      const looksLikeSysvarByRegex =
        !canonicalSysvarAddr &&
        /(^|_)(instruction|instructions|instruction_acc|ix_sysvar|sysvar|clock|rent|slot_hash|stake_history|epoch_schedule)/i.test(
          lower
        );
      if (canonicalSysvarAddr || looksLikeSysvarByRegex) {
        const expectedAddr =
          canonicalSysvarAddr ??
          (/instruction|ix_sysvar/i.test(lower)
            ? 'Sysvar1nstructions1111111111111111111111111'
            : undefined);
        if (!acc.address) {
          const isInstructionsSysvar = /instruction|ix_sysvar/i.test(lower);
          if (isInstructionsSysvar) ixRisk = 'CRITICAL';
          else if (ixRisk === 'SAFE') ixRisk = 'WARN';
          pushFinding({
            ruleCode: 'SOL_IDL_SYSVAR_UNPINNED',
            severity: isInstructionsSysvar ? 'CRITICAL' : 'HIGH',
            instruction: ix.name,
            account: acc.name,
            title: `Unpinned Sysvar / System Program '${acc.name}' (Wormhole-Class Risk)`,
            detail: `Account '${acc.name}' in '${ix.name}' has no pinned canonical address${expectedAddr ? ` (${expectedAddr})` : ''} — caller can pass a forged account!`,
            mitigation: expectedAddr
              ? `Use Program<'info, System> / Sysvar<'info, T> or pin #[account(address = ${expectedAddr})].`
              : `Use Sysvar<'info, T> or pin the exact canonical Sysvar address.`,
          });
        } else if (expectedAddr && acc.address !== expectedAddr) {
          ixRisk = 'CRITICAL';
          pushFinding({
            ruleCode: 'SOL_IDL_SYSVAR_ADDRESS_MISMATCH',
            severity: 'CRITICAL',
            instruction: ix.name,
            account: acc.name,
            title: `Spoofed Sysvar / System Address on '${acc.name}'`,
            detail: `Account '${acc.name}' pins ${acc.address} instead of canonical ${expectedAddr}!`,
            mitigation: `Fix address constraint to exact canonical ID ${expectedAddr}.`,
          });
        }
        continue;
      }

      // Rule 2: Unpinned CPI Program / Oracle Account (Loopscale-class!)
      // Opus F fix: distinguish unpinned CPI programs (CRITICAL) from typed Account<T> oracle feeds (check PDA/relations/idl.accounts)
      const looksLikeCpiProgram =
        /(program|cpi|callee|hook|swap_prog|lending_prog)/i.test(lower) &&
        !/token_program|token_interface/i.test(lower);
      const looksLikeOracle = /(oracle|price_feed|pyth|switchboard)/i.test(lower);
      const hasTypedOracleBacking =
        Boolean(acc.pda) ||
        acc.relations.length > 0 ||
        Array.from(norm.typedAccountNames).some(
          (t) =>
            t.includes('price') ||
            t.includes('oracle') ||
            t.includes('feed') ||
            t === lower
        );
      if (looksLikeCpiProgram && !acc.address) {
        ixRisk = 'CRITICAL';
        pushFinding(
          {
            ruleCode: 'SOL_IDL_UNPINNED_CPI_PROGRAM',
            severity: 'CRITICAL',
            instruction: ix.name,
            account: acc.name,
            title: `Unpinned CPI Program Account '${acc.name}' (Loopscale-Class Risk)`,
            detail: `Account '${acc.name}' in '${ix.name}' has no pinned Anchor 'address' constraint — caller can pass an arbitrary attacker program!`,
            mitigation: 'Pin exact Program ID via `Program<\'info, T>` or `#[account(address = EXPECTED_ID)]`.',
          },
          'loopscale-2025'
        );
      } else if (looksLikeOracle && !acc.address && !hasTypedOracleBacking) {
        if (ixRisk === 'SAFE') ixRisk = 'WARN';
        pushFinding(
          {
            ruleCode: 'SOL_IDL_UNPINNED_CPI_PROGRAM',
            severity: 'HIGH',
            instruction: ix.name,
            account: acc.name,
            title: `Unpinned Oracle Account '${acc.name}' (Verify Owner / Feed ID)`,
            detail: `Account '${acc.name}' in '${ix.name}' has no pinned address, PDA seeds, relations, or typed Account<PriceUpdate> discriminator declared in IDL.`,
            mitigation: 'Use typed `Account<\'info, PriceUpdateV2>` with owner/feed-id verification or pin `#[account(address = ...)]`.',
          },
          'loopscale-2025'
        );
      }

      // Rule 3: TokenInterface / Token-2022 unpinned (composes with Token-2022 TLV!)
      if (/token_program|token_interface|token_2022/i.test(lower) && !acc.address) {
        if (ixRisk === 'SAFE') ixRisk = 'WARN';
        pushFinding(
          {
            ruleCode: 'SOL_IDL_TOKEN_INTERFACE_UNPINNED',
            severity: 'HIGH',
            instruction: ix.name,
            account: acc.name,
            title: `Unpinned TokenInterface '${acc.name}' Accepts Arbitrary Token-2022 Extensions`,
            detail: `Instruction '${ix.name}' accepts an unpinned token program ('${acc.name}') — Token-2022 mints with PermanentDelegate, TransferFee, or TransferHook can break vault accounting.`,
            mitigation: 'Pair with ProofGate Token-2022 TLV mint allowlist or reject hazardous extensions on deposit.',
          },
          'token2022-pd-2026'
        );
      }

      // Rule 5: Privileged authority/admin/owner without signer or PDA
      const looksPrivileged =
        /(^|_)(admin|authority|owner|governance|guardian|treasury_auth|withdrawer|signer)(_|$)/i.test(
          lower
        ) && !/program/i.test(lower);
      if (looksPrivileged && !acc.signer && !acc.pda && !acc.address) {
        ixRisk = 'CRITICAL';
        pushFinding({
          ruleCode: 'SOL_IDL_OWNER_CHECK_UNDECLARED',
          severity: 'CRITICAL',
          instruction: ix.name,
          account: acc.name,
          title: `Missing Signer Constraint on Privileged Account '${acc.name}'`,
          detail: `Privileged account '${acc.name}' in '${ix.name}' is neither a Signer, a PDA, nor address-pinned — classic Sealevel missing-signer exploit vector.`,
          mitigation: 'Declare `Signer<\'info>` and bind via `has_one = authority` on the config/vault PDA.',
        });
      }

      // Rule 4: Unconstrained writable account
      if (
        acc.writable &&
        !acc.signer &&
        !acc.pda &&
        !acc.address &&
        acc.relations.length === 0 &&
        !looksPrivileged
      ) {
        if (ixRisk === 'SAFE') ixRisk = 'WARN';
        pushFinding({
          ruleCode: 'SOL_IDL_UNCONSTRAINED_WRITABLE',
          severity: 'HIGH',
          instruction: ix.name,
          account: acc.name,
          title: `Unconstrained Writable Account '${acc.name}' in '${ix.name}'`,
          detail: `Writable account '${acc.name}' declares no signer, PDA seeds, address pin, or has_one relation in the IDL (arbitrary account substitution risk).`,
          mitigation: 'Add `has_one`, PDA `seeds`, or explicit owner/discriminator checks in Anchor.',
        });
      }

      // Rule 8: PDA missing static domain separator
      if (acc.pda && Array.isArray(acc.pda.seeds) && acc.pda.seeds.length > 0) {
        const hasConstSeed = acc.pda.seeds.some((s) => s.kind === 'const');
        if (!hasConstSeed) {
          if (ixRisk === 'SAFE') ixRisk = 'WARN';
          pushFinding({
            ruleCode: 'SOL_IDL_PDA_NO_DOMAIN_SEPARATOR',
            severity: 'MEDIUM',
            instruction: ix.name,
            account: acc.name,
            title: `PDA '${acc.name}' Lacks Static Domain Separator Seed`,
            detail: `PDA seeds on '${acc.name}' in '${ix.name}' contain no constant prefix (e.g. b"vault"), risking cross-type PDA seed collision.`,
            mitigation: 'Prefix PDA seeds with a unique static byte literal such as `b"vault"` or `b"config"`.',
          });
        }
      }
    }

    trace.push({
      depth: 0,
      program: norm.programName,
      programId: effectiveProgramId,
      action: `ix::${ix.name}(${ix.accounts.length} accts)`,
      risk: ixRisk,
      detail: `${ix.accounts.filter((a) => a.writable).length} writable, ${ix.accounts.filter((a) => a.signer).length} signer, ${ix.accounts.filter((a) => a.pda).length} PDA`,
    });
  }

  const { verdict, riskScore } = evaluateVerdict(findings, profile);
  const incidentMatches = resolveIncidents(findings);

  const anchorIdlReport: AnchorIdlAuditReport = {
    programId: effectiveProgramId,
    programName: norm.programName,
    idlSpecVersion: norm.specVersion,
    upgradeAuthority: opts?.upgradeAuthority,
    instructionCount: norm.instructions.length,
    accountStructCount: norm.accountStructCount,
    rulesEvaluated: 9,
    findings: idlDetails,
    scopeCaveat:
      'Deterministic static audit over declared Anchor IDL constraints + on-chain BPF ProgramData upgrade authority. Does not fuzz or prove deployed SBF bytecode equals IDL (pair with solana-verify).',
  };

  return {
    verdict,
    chain: 'solana',
    policyProfileId: profile.id,
    policyHash,
    payloadHash,
    headline:
      verdict === 'REJECT'
        ? `REJECTED: Anchor Program '${norm.programName}' Failed Deterministic IDL Security Audit (${findings.length} finding(s))`
        : verdict === 'HOLD'
          ? `HOLD: Anchor Program '${norm.programName}' Has ${findings.length} Audit Warning(s)`
          : `ALLOWED: Anchor Program '${norm.programName}' Passed All 9 Deterministic IDL Rules`,
    oneLineReason:
      findings[0]?.summary ??
      `Audited ${norm.instructions.length} instruction(s) across 9 deterministic Anchor IDL security rules with 0 violations.`,
    riskScore,
    offlineDeterministic: true,
    llmUsedInVerdict: false,
    failClosed: true,
    engineClassification: 'core-deterministic',
    latencyMs: Number((performance.now() - started).toFixed(3)),
    intentDiff: {
      displayedUiIntent: `Anchor Smart Contract Audit: ${norm.programName} (${norm.instructions.length} instructions)`,
      actualExecutedSummary:
        findings.length > 0
          ? `Detected ${findings.length} IDL vulnerability pattern(s): ${Array.from(new Set(findings.map((f) => f.ruleCode))).join(', ')}`
          : `All ${norm.instructions.length} instructions satisfy 9 deterministic Anchor IDL safety rules`,
      mismatchDetected: verdict === 'REJECT',
      expectedActions: ['PinnedCPIPrograms', 'SignerChecksOnAuthority', 'ConstrainedWritableAccounts'],
      actualActions: Array.from(new Set(findings.map((f) => f.ruleCode))),
      hiddenActions: findings.filter((f) => f.severity === 'CRITICAL').map((f) => f.ruleCode),
    },
    assetDeltas: [],
    authorityChanges: opts?.upgradeAuthority
      ? [
          {
            targetAccount: effectiveProgramId ?? norm.programName,
            authorityType: 'BPFLoaderUpgradeable:UpgradeAuthority',
            newAuthority: opts.upgradeAuthority,
            irreversible: false,
            zeroBalanceDeltaMasking: true,
          },
        ]
      : [],
    findings,
    trace,
    programIds: effectiveProgramId ? [effectiveProgramId] : [],
    incidentMatches,
    anchorIdlReport,
    actionableSummary: {
      refusalSentenceKo:
        verdict === 'REJECT'
          ? `배포/연동 차단. Anchor 컨트랙트 '${norm.programName}'에서 ${findings.length}건의 결정론적 IDL 취약점(${findings[0]?.ruleCode})이 검출되었습니다.`
          : `Anchor 컨트랙트 '${norm.programName}' 9개 규칙 감사 완료 (${verdict}, 발견 ${findings.length}건).`,
      refusalSentenceEn:
        verdict === 'REJECT'
          ? `BLOCK DEPLOYMENT. Anchor program '${norm.programName}' failed deterministic IDL audit with ${findings.length} finding(s) (${findings[0]?.ruleCode}).`
          : `Anchor program '${norm.programName}' audited across 9 rules (${verdict}, ${findings.length} finding(s)).`,
      cliCommand: `pnpm --filter @proofgate/cli start -- audit-idl ./target/idl/${norm.programName}.json${effectiveProgramId ? ` --program ${effectiveProgramId}` : ''}`,
      explorerUrl: effectiveProgramId
        ? `https://solscan.io/account/${effectiveProgramId}${opts?.cluster === 'devnet' ? '?cluster=devnet' : ''}`
        : undefined,
    },
    scopeBoundary: SCOPE_BOUNDARY,
  };
}

/**
 * Inspects on-chain BPF Upgradeable Loader ProgramData authority for a live Solana Program ID,
 * and optionally combines with a supplied Anchor IDL JSON.
 */
export async function inspectLiveSolanaProgram(
  programId: string,
  rpcUrl: string,
  profile: PolicyProfile,
  idl?: Record<string, unknown>,
  cluster: 'mainnet-beta' | 'devnet' = 'mainnet-beta'
): Promise<NormalizedVerdict> {
  const conn = new Connection(rpcUrl, 'confirmed');
  const progPubkey = new PublicKey(programId);
  const bpfLoaderKey = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');
  const progInfo = await conn.getAccountInfo(progPubkey);
  if (!progInfo) {
    throw new Error(`Program ${programId} not found on ${cluster}.`);
  }

  let upgradeAuthority: string | null = null;
  let programDataUnverifiable = false;
  if (progInfo.owner.equals(bpfLoaderKey) && progInfo.data.length >= 36) {
    const tag = progInfo.data.readUInt32LE(0);
    if (tag === 2) {
      const programDataKey = new PublicKey(progInfo.data.subarray(4, 36));
      const pdInfo = await conn.getAccountInfo(programDataKey);
      if (
        !pdInfo ||
        !pdInfo.owner.equals(bpfLoaderKey) ||
        pdInfo.data.length < 45 ||
        pdInfo.data.readUInt32LE(0) !== 3
      ) {
        programDataUnverifiable = true;
      } else if (pdInfo.data[12] === 1) {
        upgradeAuthority = new PublicKey(pdInfo.data.subarray(13, 45)).toBase58();
      }
    }
  }

  if (idl) {
    return inspectAnchorIdl(idl, profile, {
      programId,
      upgradeAuthority,
      cluster: cluster === 'devnet' ? 'devnet' : 'mainnet',
    });
  }

  // Honest BPF-only audit when NO Anchor IDL JSON was supplied (NEVER claim "Passed All 9 IDL Rules"!)
  const started = performance.now();
  const policyHash = computePolicyHash(profile);
  const payloadHash = sha256Hex(
    canonicalJson({ programId, cluster, upgradeAuthority, programDataUnverifiable })
  );
  const findings: ThreatFinding[] = [];
  const idlFindings: AnchorIdlFindingDetail[] = [];

  if (programDataUnverifiable) {
    const detail = `BPF ProgramData account for ${programId} could not be verified on ${cluster} (fail-closed).`;
    idlFindings.push({
      ruleCode: 'SOL_IDL_UPGRADE_AUTHORITY_UNVERIFIABLE',
      severity: 'HIGH',
      title: 'BPF ProgramData Upgrade Authority Unverifiable (Fail-Closed)',
      detail,
      mitigation: 'Retry against an archival RPC node before trusting program immutability.',
    });
    findings.push({
      id: 'bpf-unverifiable',
      ruleCode: 'SOL_IDL_UPGRADE_AUTHORITY_UNVERIFIABLE',
      severity: 'HIGH',
      title: 'BPF ProgramData Upgrade Authority Unverifiable (Fail-Closed)',
      summary: detail,
      technicalDetail: detail,
      affectedAddress: programId,
    });
  } else if (upgradeAuthority) {
    const detail = `Program ${programId.slice(0, 8)}… retains live BPF upgrade authority ${upgradeAuthority} — bytecode can be mutated post-audit.`;
    idlFindings.push({
      ruleCode: 'SOL_IDL_UPGRADE_AUTHORITY_LIVE',
      severity: 'HIGH',
      title: 'On-Chain BPF Upgrade Authority Is Active (Mutable Program Bytecode)',
      detail,
      mitigation: 'Transfer upgrade authority to a timelocked Squads v4 multisig or finalize via --final.',
    });
    findings.push({
      id: 'bpf-upgrade-live',
      ruleCode: 'SOL_IDL_UPGRADE_AUTHORITY_LIVE',
      severity: 'HIGH',
      title: 'On-Chain BPF Upgrade Authority Is Active (Mutable Program Bytecode)',
      summary: detail,
      technicalDetail: detail,
      affectedAddress: programId,
    });
  }

  const { verdict, riskScore } = evaluateVerdict(findings, profile);
  return {
    verdict,
    chain: 'solana',
    policyProfileId: profile.id,
    policyHash,
    payloadHash,
    headline: upgradeAuthority
      ? `REJECTED / MUTABLE: BPF Upgrade Authority Active on ${programId.slice(0, 8)}… (BPF-Only Audit — No IDL Uploaded)`
      : programDataUnverifiable
        ? `HOLD: BPF ProgramData Unverifiable on ${programId.slice(0, 8)}…`
        : `BPF IMMUTABLE (1/1 Check): ${programId.slice(0, 8)}… Has Revoked Upgrade Authority (Upload IDL JSON for 9-Rule Audit)`,
    oneLineReason:
      findings[0]?.summary ??
      'On-chain BPF Upgrade Authority is revoked (immutable). Upload an Anchor IDL JSON to run the full 9-rule instruction & account audit.',
    riskScore,
    offlineDeterministic: true,
    llmUsedInVerdict: false,
    failClosed: true,
    engineClassification: 'core-deterministic',
    latencyMs: Number((performance.now() - started).toFixed(3)),
    intentDiff: {
      displayedUiIntent: `Live BPF ProgramData Upgrade Authority Inspection (${cluster})`,
      actualExecutedSummary: upgradeAuthority
        ? `Mutable BPF Upgrade Authority: ${upgradeAuthority}`
        : programDataUnverifiable
          ? 'BPF ProgramData unverifiable (fail-closed)'
          : 'Immutable BPF Program (upgrade authority = null; no IDL uploaded)',
      mismatchDetected: Boolean(upgradeAuthority || programDataUnverifiable),
      expectedActions: ['BPFUpgradeAuthorityRevoked'],
      actualActions: [upgradeAuthority ? 'BPFLoader::UpgradeAuthorityActive' : 'BPFLoader::Immutable'],
      hiddenActions: findings.map((f) => f.ruleCode),
    },
    assetDeltas: [],
    authorityChanges: upgradeAuthority
      ? [
          {
            targetAccount: programId,
            authorityType: 'BPFLoaderUpgradeable:UpgradeAuthority',
            newAuthority: upgradeAuthority,
            irreversible: false,
            zeroBalanceDeltaMasking: true,
          },
        ]
      : [],
    findings,
    trace: [
      {
        depth: 0,
        program: 'BPFLoaderUpgradeable',
        programId,
        action: upgradeAuthority ? 'UpgradeAuthority::ACTIVE' : 'UpgradeAuthority::REVOKED',
        target: upgradeAuthority ?? undefined,
        risk: upgradeAuthority || programDataUnverifiable ? 'CRITICAL' : 'SAFE',
        detail: upgradeAuthority
          ? `Live upgrade authority: ${upgradeAuthority}`
          : 'Immutable on-chain binary (no IDL JSON uploaded)',
      },
    ],
    programIds: [programId],
    incidentMatches: [],
    anchorIdlReport: {
      programId,
      programName: `OnChainProgram_${programId.slice(0, 6)}`,
      idlSpecVersion: 'bpf-only',
      upgradeAuthority,
      instructionCount: 0,
      accountStructCount: 0,
      rulesEvaluated: 1,
      findings: idlFindings,
      scopeCaveat:
        'BPF-Only check (1 rule: live upgrade authority). No Anchor IDL JSON was supplied, so instruction/account rules were NOT evaluated. Upload idl.json for full 9-rule audit.',
    },
    actionableSummary: {
      refusalSentenceKo: upgradeAuthority
        ? `주의: 프로그램(${programId.slice(0, 8)}…)에 활성 BPF 업그레이드 권한(${upgradeAuthority.slice(0, 8)}…)이 남아 있습니다. (IDL 미제출 — BPF 권한만 검사됨)`
        : `프로그램(${programId.slice(0, 8)}…)의 BPF 업그레이드 권한이 포기(불변) 상태입니다. 전체 9규칙 감사를 위해 Anchor IDL JSON을 업로드하세요.`,
      refusalSentenceEn: upgradeAuthority
        ? `WARNING: Program ${programId.slice(0, 8)}… retains live BPF upgrade authority ${upgradeAuthority.slice(0, 8)}… (BPF-only check; upload IDL for full 9-rule audit).`
        : `Program ${programId.slice(0, 8)}… BPF upgrade authority is immutable (BPF-only check; upload IDL for 9-rule audit).`,
      cliCommand: `pnpm --filter @proofgate/cli start -- watch-program ${programId} --cluster ${cluster === 'devnet' ? 'devnet' : 'mainnet'}`,
      explorerUrl: `https://solscan.io/account/${programId}${cluster === 'devnet' ? '?cluster=devnet' : ''}`,
    },
    scopeBoundary: SCOPE_BOUNDARY,
  };
}
