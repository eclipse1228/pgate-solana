import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex } from '@noble/hashes/utils';
import type {
  IncidentReference,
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
    name: 'Busan STO & Institutional Custody',
    description:
      'Strict fail-closed policy for RWA/STO issuance, marine/carbon registries, and institutional vaults. Blocks PermanentDelegate, upgradeable hooks, durable-nonce authority changes, and blind delegatecall.',
    maxSolOutflow: 100,
    allowDurableNonce: false,
    allowPermanentDelegate: false,
    allowUpgradeableTransferHook: false,
    allowCloseAuthority: false,
    allowDelegatecall: false,
    allowEip7702: false,
    allowUnknownPrograms: false,
    highSeverityAction: 'REJECT',
    requireLighthouseGuard: true,
  },
  'institutional-multisig': {
    id: 'institutional-multisig',
    name: 'Institutional Multisig (Squads / Safe)',
    description:
      'Protects multisig quorums against Bybit-style UI hijacks, Kiln-style API payload injection, and Drift-style pre-signed durable-nonce admin handoffs.',
    maxSolOutflow: 500,
    allowDurableNonce: false,
    allowPermanentDelegate: false,
    allowUpgradeableTransferHook: false,
    allowCloseAuthority: false,
    allowDelegatecall: false,
    allowEip7702: false,
    allowUnknownPrograms: false,
    highSeverityAction: 'HOLD',
    requireLighthouseGuard: true,
  },
  'ai-agent-x402': {
    id: 'ai-agent-x402',
    name: 'AI Agent & x402 Execution Guard',
    description:
      'Enforces non-custodial key boundaries, MCP/SKILL.md static exfiltration rules, and x402 SVM exact-scheme fee-payer & recipient allowlists.',
    maxSolOutflow: 5,
    allowDurableNonce: false,
    allowPermanentDelegate: false,
    allowUpgradeableTransferHook: false,
    allowCloseAuthority: false,
    allowDelegatecall: false,
    allowEip7702: false,
    allowUnknownPrograms: false,
    highSeverityAction: 'REJECT',
    requireLighthouseGuard: true,
  },
  'retail-strict': {
    id: 'retail-strict',
    name: 'Wallet Pre-Sign Strict',
    description:
      'Consumer wallet firewall blocking "$0 moved" Assign/SetAuthority traps, unlimited Permit2/Approve, EIP-7702 sweepers, and phishing origins.',
    maxSolOutflow: 25,
    allowDurableNonce: false,
    allowPermanentDelegate: false,
    allowUpgradeableTransferHook: false,
    allowCloseAuthority: false,
    allowDelegatecall: false,
    allowEip7702: false,
    allowUnknownPrograms: true,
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
    'Pre-sign unsigned transaction bytes & calldata across Solana, EVM, Sui/Move, and AI Agent/x402 flows',
    'Silent "$0 moved" control transfers: Assign, SetAuthority, Stake::Authorize, Durable Nonce, Safe DELEGATECALL, EIP-7702, Permit2',
    'Intent-vs-Execution mismatch between UI/API display and deterministic wire payload',
    'Token-2022 TLV extension traps (PermanentDelegate, Upgradeable TransferHook, CloseAuthority, Frozen Default)',
    'Third-party verifiable hash-chained audit evidence of every ALLOW, HOLD, and REJECT decision (no trust in operator DB)',
  ],
  outOfScopeExplicit: [
    {
      vector: 'Compromised Endpoint / Stolen Private Keys',
      example: 'Step Finance (~$40M, Jan 2026), Phemex (~$69M), Upbit Hot Wallet (~$30M)',
      whyOutOfScope:
        'ProofGate is strictly non-custodial and never holds signing keys. If an attacker steals a raw private key off-box and bypasses the gate entirely, an HSM/MPC boundary is required.',
    },
    {
      vector: 'Cross-Chain Messaging / 1-of-1 DVN RPC Poisoning',
      example: 'Kelp rsETH / LayerZero (~$292M, Apr 2026)',
      whyOutOfScope:
        'Off-chain verifier quorum failure happens outside the user signing surface and requires bridge-level multi-DVN consensus.',
    },
    {
      vector: 'Mainnet Exploitation / Live Offensive Probing',
      example: 'Zero-day attacks on live third-party mainnet contracts',
      whyOutOfScope:
        'ProofGate strictly runs deterministic static verification, Devnet, or local Surfpool/LiteSVM forks only — never attacking live mainnet targets.',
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
  CRITICAL: 45,
  HIGH: 28,
  MEDIUM: 15,
  LOW: 5,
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
  riskScore = Math.min(100, riskScore);

  let computed: Verdict = 'ALLOW';
  if (hasCritical) {
    computed = 'REJECT';
  } else if (hasHigh) {
    computed = profile.highSeverityAction;
  } else if (hasMedium) {
    computed = 'HOLD';
  }

  // Monotonic fail-closed invariant: NEVER downgrade prior static verdict
  if (priorStaticVerdict === 'REJECT') {
    computed = 'REJECT';
    riskScore = Math.max(riskScore, 85);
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
