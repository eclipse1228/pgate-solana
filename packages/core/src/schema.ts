export type ChainId = 'solana' | 'evm' | 'sui' | 'agent';

export type Verdict = 'ALLOW' | 'HOLD' | 'REJECT';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type PolicyProfileId =
  | 'busan-sto-custody'
  | 'institutional-multisig'
  | 'ai-agent-x402'
  | 'retail-strict';

export interface VelocityLimitConfig {
  windowSec: number;
  maxUsdOutflow: number;
  maxSolOutflow: number;
  maxTxCount: number;
  scope: 'per-signer' | 'global';
}

export interface CircuitBreakerConfig {
  maxConsecutiveRejects: number;
  maxWindowRejects: number;
  rejectWindowSec: number;
  cooldownMs: number;
}

export type CircuitBreakerState = 'CLOSED' | 'OPEN';

export interface VelocitySnapshot {
  scope: 'per-signer' | 'global';
  windowSec: number;
  windowUsdUsed: number;
  windowUsdLimit: number;
  windowUsdRemaining: number;
  windowSolUsed: number;
  windowSolLimit: number;
  windowTxCount: number;
  windowTxLimit: number;
}

export interface PolicyProfile {
  id: PolicyProfileId;
  policyVersion?: string;
  name: string;
  description: string;
  maxSolOutflow: number;
  maxTokenTransfersPerTx?: number;
  maxTokenOutflowUi?: number;
  maxUsdOutflow?: number;
  allowDurableNonce: boolean;
  allowPermanentDelegate: boolean;
  allowUpgradeableTransferHook: boolean;
  allowCloseAuthority: boolean;
  allowDelegatecall: boolean;
  allowEip7702: boolean;
  allowUnknownPrograms: boolean;
  allowedPrograms?: string[];
  deniedPrograms?: string[];
  allowedDestinations?: string[];
  velocityLimits?: VelocityLimitConfig;
  circuitBreaker?: CircuitBreakerConfig;
  highSeverityAction: 'REJECT' | 'HOLD';
  requireLighthouseGuard: boolean;
}

export interface PolicyDiffItem {
  field: string;
  before: unknown;
  after: unknown;
  direction: 'TIGHTENED' | 'RELAXED' | 'NEUTRAL';
}

export interface PolicyDiffResult {
  basePolicyId: PolicyProfileId;
  basePolicyHash: string;
  nextPolicyHash: string;
  changed: boolean;
  overallDirection: 'TIGHTENED' | 'RELAXED' | 'MIXED' | 'UNCHANGED';
  changes: PolicyDiffItem[];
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
  usdValue?: number;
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
  cluster: 'mainnet-beta' | 'devnet' | 'surfpool-local' | 'offline-fixture' | 'litesvm-local';
  mintAuthority: string | null;
  freezeAuthority: string | null;
  decimals: number;
  supply: string;
  renouncementTheatreDetected: boolean;
  declaredIssuerMatch?: {
    issuer: string;
    symbol: string;
    publishedComplianceAuthority: string;
    keyMatchesPublished: boolean;
  };
  extensions: Array<{
    type: string;
    risk: 'SAFE' | 'WARN' | 'CRITICAL';
    detail: string;
    authority?: string | null;
    upgradeableHookProgram?: boolean;
  }>;
}

export interface StoIssuanceChecklist {
  mintAddress: string;
  cluster: string;
  decision: 'LIST' | 'HOLD' | 'DO_NOT_LIST';
  summaryKo: string;
  summaryEn: string;
  cliCommand: string;
  rows: Array<{
    key: string;
    labelKo: string;
    labelEn: string;
    status: 'PASS' | 'WARN' | 'FAIL';
    value: string;
    noteKo: string;
    noteEn: string;
  }>;
}

export interface AnchorIdlFindingDetail {
  ruleCode: string;
  severity: Severity;
  instruction?: string;
  account?: string;
  title: string;
  detail: string;
  mitigation: string;
}

export interface AnchorIdlAuditReport {
  programId?: string;
  programName: string;
  idlSpecVersion: '0.30' | 'legacy' | 'bpf-only' | 'malformed';
  upgradeAuthority?: string | null;
  instructionCount: number;
  accountStructCount: number;
  rulesEvaluated: number;
  findings: AnchorIdlFindingDetail[];
  scopeCaveat: string;
}

export interface SquadsProposalReport {
  multisigPda?: string;
  vaultTransactionPda?: string;
  transactionIndex?: string;
  vaultIndex?: number;
  creator?: string;
  decodedInnerInstructions: Array<{
    programId: string;
    programLabel: string;
    action: string;
    accounts: string[];
    risk: 'SAFE' | 'WARN' | 'CRITICAL';
    detail: string;
  }>;
  durableNonceDetected: boolean;
  timelockSeconds?: number;
  governancePostureRisk?: 'CRITICAL' | 'WARN' | 'HEALTHY';
  payloadRisk?: 'CRITICAL' | 'HIGH' | 'SAFE';
}

export interface ActionableSummary {
  refusalSentenceKo: string;
  refusalSentenceEn: string;
  cliCommand?: string;
  explorerUrl?: string;
}

export interface LighthouseGuardSpec {
  recommended: boolean;
  programId: string;
  binaryInstructionBase64?: string;
  guardedTxBase64?: string;
  assertions: Array<{
    type: 'AccountDelta' | 'TokenAccountDelta' | 'AccountOwner' | 'MintSupply' | 'AccountInfoOwner' | 'AccountInfoLamports';
    target: string;
    condition: string;
    rationale: string;
    instructionHex?: string;
  }>;
}

export interface SimulationStateDiff {
  account: string;
  kind: 'SOL' | 'SPL_TOKEN' | 'OWNER' | 'AUTHORITY';
  mint?: string;
  before: string;
  after: string;
  delta: string;
  suspicious: boolean;
}

export interface SimulationSummary {
  executed: boolean;
  engine?: 'rpc-simulateTransaction' | 'litesvm-mainnet-fork';
  cluster?: string;
  unitsConsumed?: number;
  err?: string | null;
  logs: string[];
  innerCpiCount?: number;
  stateDiffs?: SimulationStateDiff[];
  simulatedBalanceDeltaZero: boolean;
  toctouWarning: boolean;
}

export interface MerkleInclusionProof {
  leafIndex: number;
  treeSize: number;
  leafHash: string;
  auditPath: string[];
  rootHash: string;
}

export interface MerkleConsistencyProof {
  firstSize: number;
  secondSize: number;
  firstRootHash: string;
  secondRootHash: string;
  consistencyPath: string[];
}

export interface SignedCheckpoint {
  version: 'proofgate-checkpoint-v2';
  origin: string;
  treeSize: number;
  rootHash: string;
  chainHeadHash: string;
  rejectedCount: number;
  timestampIso: string;
  signerPubKeyHex: string;
  signatureHex: string;
  c2spCheckpointNote?: string;
  c2spVerifierKey?: string;
}

export interface ClearSignField {
  type: 'text_v2' | 'amount_v2' | 'address_v2';
  label: string;
  fallbackText: string;
  value?: string;
  abbreviation?: string;
  address?: string;
  badge?: string;
  severity?: 'SAFE' | 'WARN' | 'CRITICAL';
}

export interface ClearSignManifest {
  version: 'proofgate-clearsign-v1';
  title: string;
  subtitle: string;
  condensed: ClearSignField[];
  expanded: ClearSignField[];
  manifestHash: string;
}

export interface ExposureSummary {
  totalUsdIn: number;
  totalUsdOut: number;
  zeroDeltaAuthorityTrap: boolean;
  balanceChanges: Array<{
    asset: string;
    symbol: string;
    direction: 'IN' | 'OUT';
    delta: string;
    usdValue?: number;
  }>;
  authorityMutations: Array<{
    targetAccount: string;
    authorityType: string;
    previousAuthority?: string;
    newAuthority: string;
    irreversible: boolean;
  }>;
  approvalExposures: Array<{
    targetAccount: string;
    delegate: string;
    asset: string;
    amount: string;
    unlimited: boolean;
  }>;
}

export interface AuditContext {
  policyVersion: string;
  policyName: string;
  actor: {
    type: 'ai-agent' | 'rpc-client' | 'wallet-user' | 'multisig' | 'cli' | 'web';
    id: string;
    feePayer?: string;
    originDomain?: string;
  };
  financials: {
    estimatedUsdOutflow?: number;
    solOutflow?: number;
  };
  simulationEngine: 'litesvm-mainnet-fork' | 'rpc-simulateTransaction' | 'static-only';
  highestSeverity: Severity;
  velocitySnapshot?: VelocitySnapshot;
}

export interface OnChainAnchorRef {
  network: 'solana-devnet' | 'solana-mainnet';
  signature: string;
  slot?: number;
  memoText: string;
  explorerUrl: string;
  anchoredAtIso: string;
}

export interface SignedPolicyBundle {
  profile: PolicyProfile;
  policyHash: string;
  adminPubKeyHex: string;
  signatureHex: string;
  issuedAtIso: string;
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
  clearSignManifestHash?: string;
  auditContext?: AuditContext;
  receiptHash: string;
  signatureHex: string;
  merkleProof?: MerkleInclusionProof;
}

export interface ProofGateBundleV1 {
  mediaType: 'application/vnd.proofgate.bundle.v1+json';
  version: '1.0';
  issuer: string;
  signerPubKeyHex: string;
  c2spVerifierKey: string;
  receipt: EvidenceReceipt;
  merkleProof: MerkleInclusionProof;
  checkpoint: SignedCheckpoint;
  c2spCheckpointNote: string;
  signedPolicy?: SignedPolicyBundle;
  onChainAnchor?: OnChainAnchorRef;
  consistencyProof?: MerkleConsistencyProof;
}

export interface EvidencePack {
  version: 'proofgate-evidence-v1';
  issuer: string;
  signerPubKeyHex: string;
  c2spVerifierKey?: string;
  chainHeadHash: string;
  merkleRootHash?: string;
  checkpoint?: SignedCheckpoint;
  consistencyProof?: MerkleConsistencyProof;
  onChainAnchor?: OnChainAnchorRef;
  signedPolicy?: SignedPolicyBundle;
  signedPolicies?: SignedPolicyBundle[];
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
    | 'VERSION_INVALID'
    | 'MERKLE_PROOF_INVALID'
    | 'CHECKPOINT_INVALID'
    | 'POLICY_SIGNATURE_INVALID'
    | 'SIGNER_UNPINNED'
    | 'CONSISTENCY_BROKEN';
  detail: string;
}

export interface EvidenceVerificationResult {
  valid: boolean;
  verifiedCount: number;
  expectedAnchorHash?: string;
  actualHeadHash: string;
  merkleRootHash?: string;
  checkpointVerified?: boolean;
  policySignatureVerified?: boolean;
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
  estimatedUsdOutflow?: number;
  offlineDeterministic: true;
  llmUsedInVerdict: false;
  failClosed: true;
  engineClassification?: 'core-deterministic' | 'experimental-heuristic';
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
  stoIssuanceChecklist?: StoIssuanceChecklist;
  anchorIdlReport?: AnchorIdlAuditReport;
  squadsReport?: SquadsProposalReport;
  actionableSummary?: ActionableSummary;
  simulation?: SimulationSummary;
  lighthouseGuard?: LighthouseGuardSpec;
  clearSign?: ClearSignManifest;
  exposure?: ExposureSummary;
  evidenceReceipt?: EvidenceReceipt;
  scopeBoundary: ScopeBoundary;
}

export interface InspectRequest {
  chain: ChainId;
  policyProfileId?: PolicyProfileId;
  policyOverride?: PolicyProfile;
  originDomain?: string;
  displayedIntent?: string;
  allowedDestinations?: string[];
  tokenUsdPrices?: Record<string, { usdPrice: number; decimals?: number; symbol?: string }>;
  expectedActions?: string[];
  // Solana inputs
  solanaTxBase64?: string;
  solanaBlinkUrl?: string;
  solanaToken2022Mint?: string;
  solanaProgramId?: string;
  anchorIdl?: Record<string, unknown>;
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
    erc7730Context?: {
      chainId: number;
      address: string;
      selector?: string;
      verified: boolean;
    };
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
      asset?: string;
      payTo?: string;
      lighthouseDiscriminator?: number;
      solanaTxBase64?: string;
    };
  };
}
