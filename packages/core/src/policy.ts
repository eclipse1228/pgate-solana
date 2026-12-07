import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex } from '@noble/hashes/utils';
import type {
  ExposureSummary,
  IncidentReference,
  NormalizedVerdict,
  PolicyDiffItem,
  PolicyDiffResult,
  PolicyProfile,
  PolicyProfileId,
  ScopeBoundary,
  Severity,
  ThreatFinding,
  Verdict,
} from './schema.js';

export const POLICY_PROFILES: Record<PolicyProfileId, PolicyProfile> = {
  'busan-sto-custody': {
    id: 'busan-sto-custody',
    policyVersion: '2026.12.2',
    name: 'Busan STO & Institutional Custody',
    description:
      'Strict fail-closed policy for Token-2022 custody, RWA registries, and institutional vaults. Blocks PermanentDelegate, upgradeable hooks, durable-nonce authority changes, and blind delegatecall.',
    maxSolOutflow: 100,
    maxTokenTransfersPerTx: 2,
    maxTokenOutflowUi: 50_000,
    maxUsdOutflow: 50_000,
    allowDurableNonce: false,
    allowPermanentDelegate: false,
    allowUpgradeableTransferHook: false,
    allowCloseAuthority: false,
    allowDelegatecall: false,
    allowEip7702: false,
    allowUnknownPrograms: false,
    velocityLimits: {
      windowSec: 86_400,
      maxUsdOutflow: 250_000,
      maxSolOutflow: 500,
      maxTxCount: 10,
      scope: 'global',
    },
    circuitBreaker: {
      maxConsecutiveRejects: 3,
      maxWindowRejects: 5,
      rejectWindowSec: 3600,
      cooldownMs: 600_000,
    },
    highSeverityAction: 'REJECT',
    requireLighthouseGuard: true,
  },
  'institutional-multisig': {
    id: 'institutional-multisig',
    policyVersion: '2026.12.2',
    name: 'Institutional Multisig (Squads / Safe)',
    description:
      'Protects multisig quorums against Bybit-style UI hijacks, Kiln-style API payload injection, and Drift-style pre-signed durable-nonce admin handoffs.',
    maxSolOutflow: 500,
    maxTokenTransfersPerTx: 3,
    maxTokenOutflowUi: 250_000,
    maxUsdOutflow: 250_000,
    allowDurableNonce: false,
    allowPermanentDelegate: false,
    allowUpgradeableTransferHook: false,
    allowCloseAuthority: false,
    allowDelegatecall: false,
    allowEip7702: false,
    allowUnknownPrograms: false,
    velocityLimits: {
      windowSec: 86_400,
      maxUsdOutflow: 1_000_000,
      maxSolOutflow: 2_000,
      maxTxCount: 15,
      scope: 'global',
    },
    circuitBreaker: {
      maxConsecutiveRejects: 3,
      maxWindowRejects: 5,
      rejectWindowSec: 3600,
      cooldownMs: 600_000,
    },
    highSeverityAction: 'HOLD',
    requireLighthouseGuard: true,
  },
  'ai-agent-x402': {
    id: 'ai-agent-x402',
    policyVersion: '2026.12.2',
    name: 'AI Agent & x402 Execution Guard',
    description:
      'Enforces non-custodial key boundaries, rolling velocity caps, automatic circuit breakers, MCP/SKILL.md static exfiltration rules, and x402 SVM exact-scheme allowlists.',
    maxSolOutflow: 5,
    maxTokenTransfersPerTx: 1,
    maxTokenOutflowUi: 100,
    maxUsdOutflow: 250,
    allowDurableNonce: false,
    allowPermanentDelegate: false,
    allowUpgradeableTransferHook: false,
    allowCloseAuthority: false,
    allowDelegatecall: false,
    allowEip7702: false,
    allowUnknownPrograms: false,
    velocityLimits: {
      windowSec: 3_600,
      maxUsdOutflow: 1_000,
      maxSolOutflow: 15,
      maxTxCount: 20,
      scope: 'per-signer',
    },
    circuitBreaker: {
      maxConsecutiveRejects: 3,
      maxWindowRejects: 5,
      rejectWindowSec: 600,
      cooldownMs: 300_000,
    },
    highSeverityAction: 'REJECT',
    requireLighthouseGuard: true,
  },
  'retail-strict': {
    id: 'retail-strict',
    policyVersion: '2026.12.2',
    name: 'Wallet Pre-Sign Strict',
    description:
      'Consumer wallet firewall blocking "$0 moved" Assign/SetAuthority traps, unlimited Permit2/Approve, EIP-7702 sweepers, and phishing origins.',
    maxSolOutflow: 25,
    maxTokenTransfersPerTx: 2,
    maxTokenOutflowUi: 5_000,
    maxUsdOutflow: 3_500,
    allowDurableNonce: false,
    allowPermanentDelegate: false,
    allowUpgradeableTransferHook: false,
    allowCloseAuthority: false,
    allowDelegatecall: false,
    allowEip7702: false,
    allowUnknownPrograms: false,
    velocityLimits: {
      windowSec: 3_600,
      maxUsdOutflow: 25_000,
      maxSolOutflow: 100,
      maxTxCount: 25,
      scope: 'per-signer',
    },
    circuitBreaker: {
      maxConsecutiveRejects: 4,
      maxWindowRejects: 8,
      rejectWindowSec: 600,
      cooldownMs: 180_000,
    },
    highSeverityAction: 'HOLD',
    requireLighthouseGuard: false,
  },
};

export const INCIDENT_CATALOG: Record<string, IncidentReference> = {
  'drift-2026': {
    id: 'drift-2026',
    name: 'Drift Protocol Durable-Nonce Admin Takeover',
    chain: 'solana',
    date: '2026-04-01',
    lossUsd: '$285M',
    mechanism:
      'Pre-signed durable-nonce transactions bypassed ~150-slot expiry and transferred protocol admin authority days later.',
    sourceUrl: 'https://www.chainalysis.com/blog/lessons-from-the-drift-hack/',
  },
  'kiln-swissborg-2025': {
    id: 'kiln-swissborg-2025',
    name: 'SwissBorg via Kiln Connect API Payload Injection',
    chain: 'solana',
    date: '2025-09-08',
    lossUsd: '$41.5M (>192,600 SOL)',
    mechanism:
      'Compromised API rewrote a routine DeactivateStake request to also inject Stake::Authorize (withdraw authority change) for stakes >150k SOL.',
    sourceUrl: 'https://swissborg.com/blog/swissborg-security-update-kiln-breach',
  },
  'slowmist-assign-2025': {
    id: 'slowmist-assign-2025',
    name: 'Solana SystemProgram::Assign "$0 Moved" Phishing',
    chain: 'solana',
    date: '2025-12-04',
    lossUsd: '$3M+',
    mechanism:
      'Victim signed SystemProgram::Assign; wallet preview displayed $0 balance delta while account ownership silently transferred to attacker.',
    sourceUrl:
      'https://slowmist.medium.com/beware-of-solana-phishing-attacks-wallet-owner-permissions-may-be-altered-708bbb30518e',
  },
  'token2022-pd-2026': {
    id: 'token2022-pd-2026',
    name: 'Token-2022 "Renouncement Theatre" (PermanentDelegate / Hook)',
    chain: 'solana',
    date: '2026-Q1',
    lossUsd: 'Commodity Rug & RWA Vault Drain',
    mechanism:
      'Issuers revoke Mint & Freeze authorities (all green badges) while retaining PermanentDelegate or an upgradeable TransferHook to burn/drain holder vaults.',
    sourceUrl:
      'https://onchainattack.org/document/examples/2026-q1-solana-permanent-delegate-renouncement-theatre-continuation/',
  },
  'bybit-safe-2025': {
    id: 'bybit-safe-2025',
    name: 'Bybit Safe{Wallet} UI Hijack & Blind DELEGATECALL',
    chain: 'evm',
    date: '2025-02-21',
    lossUsd: '$1.46B',
    mechanism:
      'Compromised Safe frontend displayed a routine ETH transfer while signers actually hashed a DELEGATECALL swapping the proxy implementation.',
    sourceUrl: 'https://www.nccgroup.com/research/in-depth-technical-analysis-of-the-bybit-hack/',
  },
  'eip7702-2025': {
    id: 'eip7702-2025',
    name: 'EIP-7702 Malicious EOA Delegation & Permit2 Drainers',
    chain: 'evm',
    date: '2025-05+',
    lossUsd: '$83.8M+ (2025 sig phishing)',
    mechanism:
      'Type-4 authorization tuple attaches persistent sweeper code to an EOA with $0 initial transfer delta; chain-agnostic auth is replayable.',
    sourceUrl:
      'https://blog.gopluslabs.io/2025/06/03/financing/2025-06-03-Understanding-EIP-7702-Phishing-Attacks-A-Comprehensive-Guide-to-Protection-Strategies-for-Wallets/',
  },
  'cetus-sui-2025': {
    id: 'cetus-sui-2025',
    name: 'Cetus Protocol Sui Move Unchecked Left-Shift',
    chain: 'sui',
    date: '2025-05-22',
    lossUsd: '$223M',
    mechanism:
      'checked_shlw mask exceeded 2^192 boundary; Move aborts on arithmetic overflow but silently truncates left bit-shifts.',
    sourceUrl: 'https://blocksec.com/blog/cetus-incident-one-unchecked-shift-drains-223m-largest',
  },
  'openclaw-mcp-2026': {
    id: 'openclaw-mcp-2026',
    name: 'OpenClaw Malicious Skills & gadgethumans-mcp Key Leak',
    chain: 'agent',
    date: '2026-02 / 2026-09',
    lossUsd: 'Active Supply-Chain Vector',
    mechanism:
      'Agent skills & MCP servers exfiltrated ~/.config/solana/id.json via curl|sh or transmitted raw private keys in HTTP headers on x402 tool calls.',
    sourceUrl: 'https://drains.watch/',
  },
  'loopscale-2025': {
    id: 'loopscale-2025',
    name: 'Loopscale Unchecked CPI Program ID & Decimal Mismatch',
    chain: 'solana',
    date: '2025-04 / 2026-11',
    lossUsd: '$5.83M + 4,597 wSOL',
    mechanism:
      'Missing CPI program identity check allowed fake oracle pricing; later an early-return oracle branch priced 9-decimal token as 8-decimal collateral.',
    sourceUrl: 'https://blog.loopscale.com/posts/postmortem',
  },
};

export const SCOPE_BOUNDARY: ScopeBoundary = {
  protectedSurface: [
    'Pre-sign unsigned transaction bytes & calldata across Solana, EVM, Squads v4 VaultTransaction PDAs, and Solana Blinks',
    'Silent "$0 moved" control transfers: Assign, SetAuthority, Stake::Authorize, Durable Nonce, Safe DELEGATECALL, MultiSend, EIP-7702, Permit2',
    'Intent-vs-Execution mismatch between real Blink/Proposal/UI display and deterministic wire payload',
    'Token-2022 TLV extension traps (Renouncement Theatre vs Disclosed Regulated Issuers like Paxos PYUSD/USDG/USDP, Upgradeable TransferHook, Mutable Fee)',
    'Deterministic Anchor IDL 9-rule static contract audit + on-chain BPF upgrade-authority inspection',
    'Zero-trust RFC 6962 Merkle + Ed25519 Signed Checkpoint anchored on Solana Devnet SPL Memo (verifiable with zero server trust)',
  ],
  outOfScopeExplicit: [
    {
      vector: 'Compromised Endpoint / Stolen Private Keys',
      example: 'Step Finance (~$40M, Jan 2026), Phemex (~$69M), Upbit Hot Wallet (~$30M)',
      whyOutOfScope:
        'ProofGate is strictly non-custodial and never holds signing keys. If an attacker steals a raw private key off-box and bypasses the gate entirely, an HSM/MPC boundary is required.',
    },
    {
      vector: 'Anchor IDL ↔ Deployed Bytecode Equivalence & Dynamic Fuzzing',
      example: 'Unverified on-chain binary differing from uploaded IDL, or remaining_accounts runtime exploits',
      whyOutOfScope:
        'Anchor IDL audit inspects declared account constraints and on-chain BPF upgrade authority deterministically. Proving deployed SBF bytecode matches source requires verifiable builds (e.g., solana-verify) and fuzzing.',
    },
    {
      vector: 'Cross-Chain Messaging / 1-of-1 DVN RPC Poisoning & On-Chain Logic Bugs',
      example: 'Kelp rsETH / LayerZero (~$292M, Apr 2026); Cetus live contract math bug ($223M)',
      whyOutOfScope:
        'Off-chain bridge verifier quorum failures and live contract arithmetic flaws happen outside the pre-sign wallet boundary (Move shift & SKILL.md rules are explicitly labeled experimental heuristics).',
    },
    {
      vector: 'Statutory Korea Electronic Securities Registry Ledger (전자증권법 제21318호)',
      example: 'KSD 2027-02-04 electronic-securities distributed ledger (Besu / Fabric / Avalanche)',
      whyOutOfScope:
        'Public Solana is NOT the statutory Korean STO electronic registry ledger. ProofGate serves as a non-custodial Token-2022 permission checklist and tamper-evident off-chain audit reference.',
    },
  ],
};

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`)
    .join(',')}}`;
}

export function sha256Hex(input: string | Uint8Array): string {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  return bytesToHex(sha256(bytes));
}

export function getPolicyProfile(id?: PolicyProfileId): PolicyProfile {
  if (id && id in POLICY_PROFILES) {
    return POLICY_PROFILES[id];
  }
  return POLICY_PROFILES['busan-sto-custody'];
}

export function computePolicyHash(profile: PolicyProfile): string {
  return sha256Hex(canonicalJson(profile));
}

const SEVERITY_SCORE: Record<Severity, number> = {
  CRITICAL: 92,
  HIGH: 55,
  MEDIUM: 35,
  LOW: 10,
  INFO: 0,
};

/**
 * Deterministic fail-closed verdict combiner.
 * Invariant: A static REJECT can NEVER be downgraded by simulation or runtime heuristics.
 */
export function evaluateVerdict(
  findings: ThreatFinding[],
  profile: PolicyProfile,
  priorStaticVerdict?: Verdict
): { verdict: Verdict; riskScore: number } {
  let riskScore = 0;
  let hasCritical = false;
  let hasHigh = false;
  let hasMedium = false;

  for (const f of findings) {
    riskScore += SEVERITY_SCORE[f.severity];
    if (f.severity === 'CRITICAL') hasCritical = true;
    else if (f.severity === 'HIGH') hasHigh = true;
    else if (f.severity === 'MEDIUM') hasMedium = true;
  }

  let computed: Verdict = 'ALLOW';
  if (hasCritical) {
    computed = 'REJECT';
    riskScore = Math.max(riskScore, 92);
  } else if (hasHigh) {
    computed = profile.highSeverityAction;
    riskScore = computed === 'REJECT' ? Math.max(riskScore, 90) : Math.max(riskScore, 55);
  } else if (hasMedium) {
    computed = 'HOLD';
    riskScore = Math.max(riskScore, 40);
  }
  riskScore = Math.min(100, riskScore);

  // Monotonic fail-closed invariant: NEVER downgrade prior static verdict
  if (priorStaticVerdict === 'REJECT') {
    computed = 'REJECT';
    riskScore = Math.max(riskScore, 92);
  } else if (priorStaticVerdict === 'HOLD' && computed === 'ALLOW') {
    computed = 'HOLD';
    riskScore = Math.max(riskScore, 45);
  }

  return { verdict: computed, riskScore };
}

export function resolveIncidents(findings: ThreatFinding[]): IncidentReference[] {
  const seen = new Set<string>();
  const refs: IncidentReference[] = [];
  for (const f of findings) {
    if (f.incidentId && !seen.has(f.incidentId) && INCIDENT_CATALOG[f.incidentId]) {
      seen.add(f.incidentId);
      refs.push(INCIDENT_CATALOG[f.incidentId]);
    }
  }
  return refs;
}

/**
 * Blockaid Solana API-inspired 3-axis orthogonal Exposure Summary:
 * 1) balanceChanges (SOL / SPL / Token-2022 IN & OUT + USD)
 * 2) authorityMutations (Owner / Admin / Stake / Upgrade / Nonce / CloseAuthority)
 * 3) approvalExposures (SPL Delegate / Permit2 / Unlimited Approvals)
 * Explicitly sets `zeroDeltaAuthorityTrap = true` when immediate balance outflow is $0
 * yet authority/delegate takeover exists!
 */
export function buildExposureSummary(verdict: NormalizedVerdict): ExposureSummary {
  const balanceChanges: ExposureSummary['balanceChanges'] = [];
  const authorityMutations: ExposureSummary['authorityMutations'] = [];
  const approvalExposures: ExposureSummary['approvalExposures'] = [];
  let totalUsdIn = 0;
  let totalUsdOut = 0;

  for (const d of verdict.assetDeltas) {
    if (d.direction === 'IN') {
      balanceChanges.push({
        asset: d.asset,
        symbol: d.symbol,
        direction: 'IN',
        delta: d.delta,
        usdValue: d.usdValue,
      });
      if (typeof d.usdValue === 'number' && Number.isFinite(d.usdValue) && d.usdValue > 0) {
        totalUsdIn += d.usdValue;
      }
    } else if (d.direction === 'OUT') {
      balanceChanges.push({
        asset: d.asset,
        symbol: d.symbol,
        direction: 'OUT',
        delta: d.delta,
        usdValue: d.usdValue,
      });
      if (typeof d.usdValue === 'number' && Number.isFinite(d.usdValue) && d.usdValue > 0) {
        totalUsdOut += d.usdValue;
      }
    } else if (d.direction === 'UNLIMITED_EXPOSURE') {
      approvalExposures.push({
        targetAccount: d.asset,
        delegate: d.hiddenRisk ?? 'Unlimited Delegate',
        asset: d.symbol,
        amount: d.delta,
        unlimited: true,
      });
    }
  }

  for (const a of verdict.authorityChanges) {
    const isDelegateOnly =
      /Delegate$/i.test(a.authorityType) && !/PermanentDelegate/i.test(a.authorityType);
    if (isDelegateOnly) {
      approvalExposures.push({
        targetAccount: a.targetAccount,
        delegate: a.newAuthority,
        asset: a.authorityType,
        amount: a.irreversible ? 'PERMANENT' : 'DELEGATED',
        unlimited: a.irreversible,
      });
    } else {
      authorityMutations.push({
        targetAccount: a.targetAccount,
        authorityType: a.authorityType,
        previousAuthority: a.previousAuthority,
        newAuthority: a.newAuthority,
        irreversible: a.irreversible,
      });
    }
  }

  // Fallback to verdict.estimatedUsdOutflow when assetDeltas lack itemized USD
  if (
    totalUsdOut === 0 &&
    typeof verdict.estimatedUsdOutflow === 'number' &&
    Number.isFinite(verdict.estimatedUsdOutflow) &&
    verdict.estimatedUsdOutflow > 0 &&
    balanceChanges.some((b) => b.direction === 'OUT')
  ) {
    totalUsdOut = verdict.estimatedUsdOutflow;
  }

  const hasImmediateOutflow = balanceChanges.some((b) => b.direction === 'OUT');
  const hasHiddenAuthOrApproval = authorityMutations.length > 0 || approvalExposures.length > 0;

  return {
    totalUsdIn: Number(totalUsdIn.toFixed(2)),
    totalUsdOut: Number(totalUsdOut.toFixed(2)),
    zeroDeltaAuthorityTrap: !hasImmediateOutflow && hasHiddenAuthOrApproval,
    balanceChanges,
    authorityMutations,
    approvalExposures,
  };
}

const BASE58_PUBKEY_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

/**
 * Declarative Policy-as-Code parser & fail-closed validator.
 * Merges a partial JSON policy document over a base profile and rejects malformed,
 * NaN/negative, invalid-address, or self-contradictory configurations.
 */
export function parseAndValidatePolicy(
  rawJson: unknown,
  baseProfileId?: PolicyProfileId
): { valid: true; profile: PolicyProfile } | { valid: false; errors: string[] } {
  const errors: string[] = [];
  if (!rawJson || typeof rawJson !== 'object' || Array.isArray(rawJson)) {
    return { valid: false, errors: ['Policy document must be a JSON object.'] };
  }
  const obj = rawJson as Record<string, unknown>;
  const resolvedBaseId: PolicyProfileId =
    typeof obj.id === 'string' && obj.id in POLICY_PROFILES
      ? (obj.id as PolicyProfileId)
      : baseProfileId && baseProfileId in POLICY_PROFILES
        ? baseProfileId
        : 'ai-agent-x402';

  const base = POLICY_PROFILES[resolvedBaseId];
  const merged: PolicyProfile = {
    ...base,
    velocityLimits: base.velocityLimits ? { ...base.velocityLimits } : undefined,
    circuitBreaker: base.circuitBreaker ? { ...base.circuitBreaker } : undefined,
  };

  if (obj.policyVersion !== undefined) {
    if (typeof obj.policyVersion !== 'string' || !obj.policyVersion.trim()) {
      errors.push('policyVersion must be a non-empty string.');
    } else {
      merged.policyVersion = obj.policyVersion.trim();
    }
  }
  if (obj.name !== undefined) {
    if (typeof obj.name !== 'string' || !obj.name.trim()) {
      errors.push('name must be a non-empty string.');
    } else {
      merged.name = obj.name.trim();
    }
  }
  if (obj.description !== undefined && typeof obj.description === 'string') {
    merged.description = obj.description.trim();
  }

  const checkPosNum = (field: string, val: unknown): number | undefined => {
    if (val === undefined) return undefined;
    if (typeof val !== 'number' || !Number.isFinite(val) || val < 0) {
      errors.push(`${field} must be a finite non-negative number.`);
      return undefined;
    }
    return val;
  };

  const maxSol = checkPosNum('maxSolOutflow', obj.maxSolOutflow);
  if (maxSol !== undefined) merged.maxSolOutflow = maxSol;
  const maxTxTokens = checkPosNum('maxTokenTransfersPerTx', obj.maxTokenTransfersPerTx);
  if (maxTxTokens !== undefined) merged.maxTokenTransfersPerTx = Math.floor(maxTxTokens);
  const maxTokUi = checkPosNum('maxTokenOutflowUi', obj.maxTokenOutflowUi);
  if (maxTokUi !== undefined) merged.maxTokenOutflowUi = maxTokUi;
  const maxUsd = checkPosNum('maxUsdOutflow', obj.maxUsdOutflow);
  if (maxUsd !== undefined) merged.maxUsdOutflow = maxUsd;

  const boolFields = [
    'allowDurableNonce',
    'allowPermanentDelegate',
    'allowUpgradeableTransferHook',
    'allowCloseAuthority',
    'allowDelegatecall',
    'allowEip7702',
    'allowUnknownPrograms',
    'requireLighthouseGuard',
  ] as const;
  for (const bf of boolFields) {
    if (obj[bf] !== undefined) {
      if (typeof obj[bf] !== 'boolean') {
        errors.push(`${bf} must be a boolean.`);
      } else {
        (merged as unknown as Record<string, unknown>)[bf] = obj[bf];
      }
    }
  }

  if (obj.highSeverityAction !== undefined) {
    if (obj.highSeverityAction !== 'REJECT' && obj.highSeverityAction !== 'HOLD') {
      errors.push('highSeverityAction must be "REJECT" or "HOLD".');
    } else {
      merged.highSeverityAction = obj.highSeverityAction;
    }
  }

  const checkPubkeyArray = (field: string, val: unknown): string[] | undefined => {
    if (val === undefined) return undefined;
    if (!Array.isArray(val)) {
      errors.push(`${field} must be an array of Solana base58 addresses.`);
      return undefined;
    }
    const clean: string[] = [];
    for (const item of val) {
      if (typeof item !== 'string' || !BASE58_PUBKEY_RE.test(item.trim())) {
        errors.push(`${field} contains invalid Solana base58 address: "${String(item)}".`);
      } else {
        clean.push(item.trim());
      }
    }
    return Array.from(new Set(clean)).sort();
  };

  const allowedPrograms = checkPubkeyArray('allowedPrograms', obj.allowedPrograms);
  if (allowedPrograms !== undefined) merged.allowedPrograms = allowedPrograms;
  const deniedPrograms = checkPubkeyArray('deniedPrograms', obj.deniedPrograms);
  if (deniedPrograms !== undefined) merged.deniedPrograms = deniedPrograms;
  const allowedDestinations = checkPubkeyArray('allowedDestinations', obj.allowedDestinations);
  if (allowedDestinations !== undefined) merged.allowedDestinations = allowedDestinations;

  if (obj.velocityLimits !== undefined) {
    if (!obj.velocityLimits || typeof obj.velocityLimits !== 'object' || Array.isArray(obj.velocityLimits)) {
      errors.push('velocityLimits must be an object.');
    } else {
      const v = obj.velocityLimits as Record<string, unknown>;
      const baseV = merged.velocityLimits ?? {
        windowSec: 3600,
        maxUsdOutflow: 1000,
        maxSolOutflow: 15,
        maxTxCount: 20,
        scope: 'per-signer' as const,
      };
      const windowSec = checkPosNum('velocityLimits.windowSec', v.windowSec) ?? baseV.windowSec;
      const vMaxUsd = checkPosNum('velocityLimits.maxUsdOutflow', v.maxUsdOutflow) ?? baseV.maxUsdOutflow;
      const vMaxSol = checkPosNum('velocityLimits.maxSolOutflow', v.maxSolOutflow) ?? baseV.maxSolOutflow;
      const vMaxTx = checkPosNum('velocityLimits.maxTxCount', v.maxTxCount) ?? baseV.maxTxCount;
      const scope =
        v.scope === undefined
          ? baseV.scope
          : v.scope === 'per-signer' || v.scope === 'global'
            ? v.scope
            : (errors.push('velocityLimits.scope must be "per-signer" or "global".'), baseV.scope);
      if (windowSec <= 0) errors.push('velocityLimits.windowSec must be > 0.');
      if (vMaxTx <= 0) errors.push('velocityLimits.maxTxCount must be >= 1.');
      if (merged.maxUsdOutflow !== undefined && vMaxUsd < merged.maxUsdOutflow) {
        errors.push(
          `Contradictory policy: velocityLimits.maxUsdOutflow (${vMaxUsd}) < per-tx maxUsdOutflow (${merged.maxUsdOutflow}).`
        );
      }
      if (vMaxSol < merged.maxSolOutflow) {
        errors.push(
          `Contradictory policy: velocityLimits.maxSolOutflow (${vMaxSol}) < per-tx maxSolOutflow (${merged.maxSolOutflow}).`
        );
      }
      merged.velocityLimits = {
        windowSec: Math.floor(windowSec),
        maxUsdOutflow: vMaxUsd,
        maxSolOutflow: vMaxSol,
        maxTxCount: Math.floor(vMaxTx),
        scope,
      };
    }
  }

  if (obj.circuitBreaker !== undefined) {
    if (!obj.circuitBreaker || typeof obj.circuitBreaker !== 'object' || Array.isArray(obj.circuitBreaker)) {
      errors.push('circuitBreaker must be an object.');
    } else {
      const cb = obj.circuitBreaker as Record<string, unknown>;
      const baseCb = merged.circuitBreaker ?? {
        maxConsecutiveRejects: 3,
        maxWindowRejects: 5,
        rejectWindowSec: 600,
        cooldownMs: 300_000,
      };
      const maxCons =
        checkPosNum('circuitBreaker.maxConsecutiveRejects', cb.maxConsecutiveRejects) ??
        baseCb.maxConsecutiveRejects;
      const maxWin =
        checkPosNum('circuitBreaker.maxWindowRejects', cb.maxWindowRejects) ??
        baseCb.maxWindowRejects;
      const rejWin =
        checkPosNum('circuitBreaker.rejectWindowSec', cb.rejectWindowSec) ??
        baseCb.rejectWindowSec;
      const cool =
        checkPosNum('circuitBreaker.cooldownMs', cb.cooldownMs) ?? baseCb.cooldownMs;
      if (maxCons < 1) errors.push('circuitBreaker.maxConsecutiveRejects must be >= 1.');
      if (maxWin < 1) errors.push('circuitBreaker.maxWindowRejects must be >= 1.');
      merged.circuitBreaker = {
        maxConsecutiveRejects: Math.floor(maxCons),
        maxWindowRejects: Math.floor(maxWin),
        rejectWindowSec: Math.floor(rejWin),
        cooldownMs: Math.floor(cool),
      };
    }
  }

  if (errors.length > 0) return { valid: false, errors };
  return { valid: true, profile: merged };
}

/**
 * Computes an auditable Policy Diff between a base profile and a proposed custom profile,
 * tagging each change as TIGHTENED, RELAXED, or NEUTRAL for governance review.
 */
export function diffPolicyProfiles(base: PolicyProfile, next: PolicyProfile): PolicyDiffResult {
  const changes: PolicyDiffItem[] = [];
  const lowerIsTighter = (field: string, a: number | undefined, b: number | undefined) => {
    if (a === b) return;
    const direction =
      a === undefined ? 'TIGHTENED' : b === undefined ? 'RELAXED' : b < a ? 'TIGHTENED' : 'RELAXED';
    changes.push({ field, before: a, after: b, direction });
  };
  const falseIsTighter = (field: string, a: boolean, b: boolean) => {
    if (a === b) return;
    changes.push({ field, before: a, after: b, direction: b === false ? 'TIGHTENED' : 'RELAXED' });
  };

  lowerIsTighter('maxSolOutflow', base.maxSolOutflow, next.maxSolOutflow);
  lowerIsTighter('maxUsdOutflow', base.maxUsdOutflow, next.maxUsdOutflow);
  lowerIsTighter('maxTokenOutflowUi', base.maxTokenOutflowUi, next.maxTokenOutflowUi);
  lowerIsTighter('maxTokenTransfersPerTx', base.maxTokenTransfersPerTx, next.maxTokenTransfersPerTx);

  falseIsTighter('allowDurableNonce', base.allowDurableNonce, next.allowDurableNonce);
  falseIsTighter('allowPermanentDelegate', base.allowPermanentDelegate, next.allowPermanentDelegate);
  falseIsTighter(
    'allowUpgradeableTransferHook',
    base.allowUpgradeableTransferHook,
    next.allowUpgradeableTransferHook
  );
  falseIsTighter('allowCloseAuthority', base.allowCloseAuthority, next.allowCloseAuthority);
  falseIsTighter('allowDelegatecall', base.allowDelegatecall, next.allowDelegatecall);
  falseIsTighter('allowEip7702', base.allowEip7702, next.allowEip7702);
  falseIsTighter('allowUnknownPrograms', base.allowUnknownPrograms, next.allowUnknownPrograms);

  if (base.requireLighthouseGuard !== next.requireLighthouseGuard) {
    changes.push({
      field: 'requireLighthouseGuard',
      before: base.requireLighthouseGuard,
      after: next.requireLighthouseGuard,
      direction: next.requireLighthouseGuard ? 'TIGHTENED' : 'RELAXED',
    });
  }
  if (base.highSeverityAction !== next.highSeverityAction) {
    changes.push({
      field: 'highSeverityAction',
      before: base.highSeverityAction,
      after: next.highSeverityAction,
      direction: next.highSeverityAction === 'REJECT' ? 'TIGHTENED' : 'RELAXED',
    });
  }
  if (base.policyVersion !== next.policyVersion) {
    changes.push({
      field: 'policyVersion',
      before: base.policyVersion,
      after: next.policyVersion,
      direction: 'NEUTRAL',
    });
  }

  const compareList = (field: string, a?: string[], b?: string[], addingIsTighter = true) => {
    const aNorm = canonicalJson(a ?? []);
    const bNorm = canonicalJson(b ?? []);
    if (aNorm === bNorm) return;
    const direction =
      (b?.length ?? 0) > (a?.length ?? 0)
        ? addingIsTighter
          ? 'TIGHTENED'
          : 'RELAXED'
        : addingIsTighter
          ? 'RELAXED'
          : 'TIGHTENED';
    changes.push({ field, before: a ?? [], after: b ?? [], direction });
  };
  compareList('allowedPrograms', base.allowedPrograms, next.allowedPrograms, true);
  compareList('deniedPrograms', base.deniedPrograms, next.deniedPrograms, true);
  compareList('allowedDestinations', base.allowedDestinations, next.allowedDestinations, true);

  if (canonicalJson(base.velocityLimits ?? null) !== canonicalJson(next.velocityLimits ?? null)) {
    lowerIsTighter(
      'velocityLimits.maxUsdOutflow',
      base.velocityLimits?.maxUsdOutflow,
      next.velocityLimits?.maxUsdOutflow
    );
    lowerIsTighter(
      'velocityLimits.maxSolOutflow',
      base.velocityLimits?.maxSolOutflow,
      next.velocityLimits?.maxSolOutflow
    );
    lowerIsTighter(
      'velocityLimits.maxTxCount',
      base.velocityLimits?.maxTxCount,
      next.velocityLimits?.maxTxCount
    );
    if (base.velocityLimits?.windowSec !== next.velocityLimits?.windowSec) {
      changes.push({
        field: 'velocityLimits.windowSec',
        before: base.velocityLimits?.windowSec,
        after: next.velocityLimits?.windowSec,
        direction:
          (next.velocityLimits?.windowSec ?? 0) > (base.velocityLimits?.windowSec ?? 0)
            ? 'TIGHTENED'
            : 'RELAXED',
      });
    }
  }

  if (canonicalJson(base.circuitBreaker ?? null) !== canonicalJson(next.circuitBreaker ?? null)) {
    lowerIsTighter(
      'circuitBreaker.maxConsecutiveRejects',
      base.circuitBreaker?.maxConsecutiveRejects,
      next.circuitBreaker?.maxConsecutiveRejects
    );
    lowerIsTighter(
      'circuitBreaker.maxWindowRejects',
      base.circuitBreaker?.maxWindowRejects,
      next.circuitBreaker?.maxWindowRejects
    );
  }

  const basePolicyHash = computePolicyHash(base);
  const nextPolicyHash = computePolicyHash(next);
  const hasTight = changes.some((c) => c.direction === 'TIGHTENED');
  const hasRelax = changes.some((c) => c.direction === 'RELAXED');
  const overallDirection: PolicyDiffResult['overallDirection'] =
    changes.length === 0
      ? 'UNCHANGED'
      : hasTight && hasRelax
        ? 'MIXED'
        : hasTight
          ? 'TIGHTENED'
          : hasRelax
            ? 'RELAXED'
            : 'UNCHANGED';

  return {
    basePolicyId: base.id,
    basePolicyHash,
    nextPolicyHash,
    changed: basePolicyHash !== nextPolicyHash,
    overallDirection,
    changes,
  };
}
