export type ChainId = 'solana' | 'evm' | 'sui' | 'agent';

export type Verdict = 'ALLOW' | 'HOLD' | 'REJECT';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type PolicyProfileId =
  | 'busan-sto-custody'
  | 'institutional-multisig'
  | 'ai-agent-x402'
  | 'retail-strict';

export interface PolicyProfile {
  id: PolicyProfileId;
  name: string;
  description: string;
  maxSolOutflow: number;
  allowDurableNonce: boolean;
  allowPermanentDelegate: boolean;
  allowUpgradeableTransferHook: boolean;
  allowCloseAuthority: boolean;
  allowDelegatecall: boolean;
  allowEip7702: boolean;
  allowUnknownPrograms: boolean;
  highSeverityAction: 'REJECT' | 'HOLD';
  requireLighthouseGuard: boolean;
}

export interface IncidentReference {
  id: string;
  name: string;
  chain: ChainId;
  date: string;
  lossUsd: string;
  mechanism: string;
  sourceUrl: string;
}

export interface ThreatFinding {
  id: string;
  ruleCode: string;
  severity: Severity;
  title: string;
  summary: string;
  technicalDetail: string;
  affectedAddress?: string;
  zeroDeltaMasking?: boolean;
  incidentId?: string;
  mitigation?: string;
}

export interface AuthorityChange {
  targetAccount: string;
  authorityType: string;
  previousAuthority?: string;
  newAuthority: string;
  irreversible: boolean;
  zeroBalanceDeltaMasking: boolean;
}

export interface AssetDelta {
  asset: string;
  symbol: string;
  delta: string;
  direction: 'IN' | 'OUT' | 'UNCHANGED' | 'UNLIMITED_EXPOSURE';
  hiddenRisk?: string;
}

export interface TraceNode {
  depth: number;
  program: string;
  programId?: string;
  action: string;
  target?: string;
  risk: 'SAFE' | 'WARN' | 'CRITICAL';
  detail: string;
}

export interface IntentDiff {
  displayedUiIntent: string;
  actualExecutedSummary: string;
  mismatchDetected: boolean;
  expectedActions: string[];
  actualActions: string[];
  hiddenActions: string[];
}

export interface Token2022ExtensionReport {
  mintAddress: string;
  cluster: 'mainnet-beta' | 'devnet' | 'surfpool-local' | 'offline-fixture';
  mintAuthority: string | null;
  freezeAuthority: string | null;
  decimals: number;
  supply: string;
  renouncementTheatreDetected: boolean;
  extensions: Array<{
    type: string;
    risk: 'SAFE' | 'WARN' | 'CRITICAL';
    detail: string;
    authority?: string | null;
    upgradeableHookProgram?: boolean;
  }>;
}

export interface LighthouseGuardSpec {
  recommended: boolean;
  programId: string;
  assertions: Array<{
    type: 'AccountDelta' | 'TokenAccountDelta' | 'AccountOwner' | 'MintSupply';
    target: string;
    condition: string;
    rationale: string;
  }>;
}

export interface SimulationSummary {
  executed: boolean;
  cluster?: string;
  unitsConsumed?: number;
  err?: string | null;
  logs: string[];
  simulatedBalanceDeltaZero: boolean;
  toctouWarning: boolean;
}

export interface EvidenceReceipt {
  version: 'proofgate-evidence-v1';
  seq: number;
  prevHash: string;
  timestampIso: string;
  chain: ChainId;
  policyProfileId: PolicyProfileId;
  policyHash: string;
  payloadHash: string;
  verdictDigest: string;
  verdict: Verdict;
  ruleCodes: string[];
  headline: string;
  signerPubKeyHex: string;
  receiptHash: string;
  signatureHex: string;
}

export interface EvidencePack {
  version: 'proofgate-evidence-v1';
  issuer: string;
  signerPubKeyHex: string;
  chainHeadHash: string;
  totalCount: number;
  rejectedCount: number;
  heldCount: number;
  allowedCount: number;
  receipts: EvidenceReceipt[];
}

export interface EvidenceFailure {
  seq: number;
  code:
    | 'SEQUENCE_GAP'
    | 'CHAIN_LINK_BROKEN'
    | 'HASH_MISMATCH'
    | 'SIGNATURE_INVALID'
    | 'SIGNER_UNTRUSTED'
    | 'ANCHOR_MISMATCH'
    | 'COUNT_MISMATCH'
    | 'TIMESTAMP_ROLLBACK'
    | 'VERSION_INVALID';
  detail: string;
}

export interface EvidenceVerificationResult {
  valid: boolean;
  verifiedCount: number;
  expectedAnchorHash?: string;
  actualHeadHash: string;
  failures: EvidenceFailure[];
}

export interface ScopeBoundary {
  protectedSurface: string[];
  outOfScopeExplicit: Array<{
    vector: string;
    example: string;
    whyOutOfScope: string;
  }>;
}

export interface NormalizedVerdict {
  verdict: Verdict;
  chain: ChainId;
  policyProfileId: PolicyProfileId;
  policyHash: string;
  payloadHash: string;
  headline: string;
  oneLineReason: string;
  riskScore: number; // 0..100 deterministic score
  offlineDeterministic: true;
  llmUsedInVerdict: false;
  failClosed: true;
  latencyMs: number;
  originDomain?: string;
  intentDiff: IntentDiff;
  assetDeltas: AssetDelta[];
  authorityChanges: AuthorityChange[];
  findings: ThreatFinding[];
  trace: TraceNode[];
  programIds: string[];
  incidentMatches: IncidentReference[];
  token2022Report?: Token2022ExtensionReport;
  simulation?: SimulationSummary;
  lighthouseGuard?: LighthouseGuardSpec;
  evidenceReceipt?: EvidenceReceipt;
  scopeBoundary: ScopeBoundary;
}

export interface InspectRequest {
  chain: ChainId;
  policyProfileId?: PolicyProfileId;
  originDomain?: string;
  displayedIntent?: string;
  expectedActions?: string[];
  // Solana inputs
  solanaTxBase64?: string;
  solanaBlinkUrl?: string;
  solanaToken2022Mint?: string;
  solanaMintFixture?: {
    mintAddress: string;
    mintAuthority: string | null;
    freezeAuthority: string | null;
    decimals: number;
    supply: string;
    permanentDelegate?: string | null;
    transferHookProgram?: string | null;
    transferHookAuthority?: string | null;
    transferHookUpgradeable?: boolean;
    transferFeeBps?: number;
    transferFeeAuthority?: string | null;
    mintCloseAuthority?: string | null;
    defaultAccountState?: 'Initialized' | 'Frozen';
    pausableAuthority?: string | null;
  };
  // EVM inputs
  evmTx?: {
    to: string;
    from?: string;
    valueWei?: string;
    data: string;
    chainId?: number;
    operation?: 0 | 1; // 0=CALL, 1=DELEGATECALL
    eip7702Authorization?: {
      chainId: number;
      address: string;
      nonce: number;
    };
    typedDataPrimaryType?: string;
    typedDataMessage?: Record<string, unknown>;
    rawMethod?: string;
  };
  // Sui / Move inputs
  moveInput?: {
    packageId?: string;
    moduleName?: string;
    functionName?: string;
    moveSource?: string;
    ptbCommands?: Array<{
      kind: 'MoveCall' | 'TransferObjects' | 'Upgrade' | 'MakeMoveVec';
      target?: string;
      objectType?: string;
      recipient?: string;
    }>;
  };
  // AI Agent / MCP / Skill / x402 inputs
  agentInput?: {
    artifactType: 'skill-md' | 'mcp-manifest' | 'package-json' | 'x402-payment';
    content?: string;
    x402?: {
      scheme: string;
      feePayer: string;
      agentSigner: string;
      computeUnitLimit: number;
      priorityFeeLamports: number;
      transferCount: number;
      amountUsdc: number;
      maxPolicyUsdc: number;
      recipient: string;
      allowlistedRecipients: string[];
      programIds: string[];
      lighthouseDiscriminator?: number;
      solanaTxBase64?: string;
    };
  };
}
