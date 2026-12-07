import {
  detectAddressPoisoningFromHistory,
  inspectLiveAddressPoisoning,
  prefixSuffixSimilarity,
  type HistoricalTransferRecord,
  type PoisoningDetectionMatch,
} from './adapters/address-poisoning.js';
import { inspectAgentRequest } from './adapters/agent-boundary.js';
import { checkOriginPhishing, inspectEvmRequest } from './adapters/evm.js';
import { KNOWN_PHISHING_DOMAINS, PHISHING_DOMAIN_COUNT } from './adapters/phishing-db.js';
import {
  fetchSolanaTokenUsdPrices,
  formatUsdCompact,
  getOfflineReferencePrice,
  OFFLINE_REFERENCE_TOKEN_PRICES,
  SOL_NATIVE_MINT,
  type TokenPriceInfo,
} from './adapters/price-oracle.js';
import {
  appendLighthouseGuardsToLegacyTx,
  buildLighthouseAssertMinLamportsIx,
  buildLighthouseAssertOwnerIx,
  encodeLighthouseAssertMinLamportsData,
  encodeLighthouseAssertOwnerData,
} from './adapters/lighthouse.js';
import { inspectMoveRequest } from './adapters/move.js';
import { inspectAnchorIdl, inspectLiveSolanaProgram } from './adapters/solana-idl.js';
import {
  applySimulatedAccountDiffs,
  enrichWithSolanaSimulation,
  type AccountSnapshot,
  type SimulatedExecutionInput,
} from './adapters/solana-sim.js';
import {
  DECLARED_REGULATED_TOKEN2022_ISSUERS,
  inspectLiveToken2022Mint,
  inspectToken2022AccountBytes,
  inspectToken2022Fixture,
} from './adapters/solana-token2022.js';
import {
  ANCHOR_ADMIN_DISCRIMINATORS,
  applySolanaCompoundRules,
  decodeSolanaWireTransaction,
  inspectSolanaRequest,
  isValidSolanaAddress,
} from './adapters/solana.js';
import {
  decodeSquadsConfigTransactionCreateArgs,
  decodeSquadsVaultTransactionAccount,
  decodeVaultTransactionCreateArgs,
  decodeVaultTransactionMessage,
  inspectLiveSquadsVaultTransaction,
  inspectSquadsVaultTransactionBytes,
  SQUADS_V4_DISCRIMINATORS,
  VAULT_TRANSACTION_ACCOUNT_DISC_HEX,
  type SquadsConfigActionDecoded,
} from './adapters/squads-v4.js';
import {
  computeC2spKeyId,
  formatC2spVerifierKey,
  parseC2spVerifierKey,
  signC2spCheckpoint,
  verifyC2spCheckpoint,
  type C2spCheckpointVerification,
  type ParsedC2spVerifierKey,
} from './c2sp.js';
import { buildClearSignManifest } from './clear-sign.js';
import {
  buildMerkleConsistencyProof,
  buildMerkleInclusionProof,
  computeMerkleRoot,
  EvidenceLedger,
  formatAnchorMemo,
  GENESIS_PREV_HASH,
  parseAnchorMemo,
  rfc6962LeafHash,
  rfc6962NodeHash,
  signPolicyProfile,
  simulateTamperAttack,
  verifyConsistencyBetweenCheckpoints,
  verifyEvidencePack,
  verifyMerkleConsistencyProof,
  verifyMerkleInclusionProof,
  verifyProofGateBundle,
  verifySignedCheckpoint,
  verifySignedPolicy,
  type TamperAttackType,
  type TamperSimulationResult,
  type VerifyEvidenceOptions,
} from './evidence.js';
import {
  buildExposureSummary,
  canonicalJson,
  computePolicyHash,
  diffPolicyProfiles,
  evaluateVerdict,
  getPolicyProfile,
  INCIDENT_CATALOG,
  parseAndValidatePolicy,
  POLICY_PROFILES,
  resolveIncidents,
  SCOPE_BOUNDARY,
  sha256Hex,
} from './policy.js';
import {
  RuntimeFirewallGuard,
  type RuntimeGuardPersistedEvent,
  type RuntimeGuardStatus,
  type SpendRecord,
} from './runtime-guard.js';
import type { AuditContext, InspectRequest, NormalizedVerdict } from './schema.js';

export function attachClearSignAndExposure(verdict: NormalizedVerdict): NormalizedVerdict {
  const exposure = buildExposureSummary(verdict);
  const withExposure: NormalizedVerdict = { ...verdict, exposure };
  const clearSign = buildClearSignManifest(withExposure);
  return { ...withExposure, clearSign };
}

export function inspectRequest(
  req: InspectRequest,
  ledger?: EvidenceLedger,
  auditContext?: AuditContext
): NormalizedVerdict {
  const profile = req.policyOverride ?? getPolicyProfile(req.policyProfileId);
  let verdict: NormalizedVerdict;

  switch (req.chain) {
    case 'solana':
      if (req.anchorIdl) {
        verdict = inspectAnchorIdl(req.anchorIdl, profile, {
          programId: req.solanaProgramId,
        });
      } else {
        verdict = inspectSolanaRequest(req, profile);
      }
      break;
    case 'evm':
      verdict = inspectEvmRequest(req, profile);
      break;
    case 'sui':
      verdict = inspectMoveRequest(req, profile);
      break;
    case 'agent':
      verdict = inspectAgentRequest(req, profile);
      break;
    default:
      throw new Error(`Unsupported chain: ${String((req as InspectRequest).chain)}`);
  }

  verdict = attachClearSignAndExposure(verdict);

  if (ledger) {
    const receipt = ledger.issueReceipt(verdict, undefined, auditContext);
    verdict = { ...verdict, evidenceReceipt: receipt };
  }

  return verdict;
}

export * from './schema.js';
export * from './presets.js';
export * from './benchmark.js';
export {
  POLICY_PROFILES,
  INCIDENT_CATALOG,
  SCOPE_BOUNDARY,
  canonicalJson,
  sha256Hex,
  getPolicyProfile,
  computePolicyHash,
  evaluateVerdict,
  resolveIncidents,
  buildExposureSummary,
  parseAndValidatePolicy,
  diffPolicyProfiles,
  buildClearSignManifest,
  computeC2spKeyId,
  formatC2spVerifierKey,
  parseC2spVerifierKey,
  signC2spCheckpoint,
  verifyC2spCheckpoint,
  type C2spCheckpointVerification,
  type ParsedC2spVerifierKey,
  RuntimeFirewallGuard,
  type RuntimeGuardPersistedEvent,
  type RuntimeGuardStatus,
  type SpendRecord,
  EvidenceLedger,
  GENESIS_PREV_HASH,
  verifyEvidencePack,
  verifyProofGateBundle,
  verifyConsistencyBetweenCheckpoints,
  simulateTamperAttack,
  rfc6962LeafHash,
  rfc6962NodeHash,
  computeMerkleRoot,
  buildMerkleInclusionProof,
  verifyMerkleInclusionProof,
  buildMerkleConsistencyProof,
  verifyMerkleConsistencyProof,
  signPolicyProfile,
  verifySignedPolicy,
  verifySignedCheckpoint,
  formatAnchorMemo,
  parseAnchorMemo,
  type TamperAttackType,
  type TamperSimulationResult,
  type VerifyEvidenceOptions,
  ANCHOR_ADMIN_DISCRIMINATORS,
  applySolanaCompoundRules,
  inspectSolanaRequest,
  decodeSolanaWireTransaction,
  isValidSolanaAddress,
  DECLARED_REGULATED_TOKEN2022_ISSUERS,
  inspectToken2022Fixture,
  inspectToken2022AccountBytes,
  inspectLiveToken2022Mint,
  applySimulatedAccountDiffs,
  enrichWithSolanaSimulation,
  type AccountSnapshot,
  type SimulatedExecutionInput,
  inspectAnchorIdl,
  inspectLiveSolanaProgram,
  SQUADS_V4_DISCRIMINATORS,
  VAULT_TRANSACTION_ACCOUNT_DISC_HEX,
  decodeSquadsConfigTransactionCreateArgs,
  decodeVaultTransactionMessage,
  decodeSquadsVaultTransactionAccount,
  decodeVaultTransactionCreateArgs,
  inspectSquadsVaultTransactionBytes,
  inspectLiveSquadsVaultTransaction,
  type SquadsConfigActionDecoded,
  KNOWN_PHISHING_DOMAINS,
  PHISHING_DOMAIN_COUNT,
  fetchSolanaTokenUsdPrices,
  formatUsdCompact,
  getOfflineReferencePrice,
  OFFLINE_REFERENCE_TOKEN_PRICES,
  SOL_NATIVE_MINT,
  type TokenPriceInfo,
  encodeLighthouseAssertOwnerData,
  encodeLighthouseAssertMinLamportsData,
  buildLighthouseAssertOwnerIx,
  buildLighthouseAssertMinLamportsIx,
  appendLighthouseGuardsToLegacyTx,
  inspectEvmRequest,
  checkOriginPhishing,
  inspectMoveRequest,
  inspectAgentRequest,
  detectAddressPoisoningFromHistory,
  inspectLiveAddressPoisoning,
  prefixSuffixSimilarity,
  type HistoricalTransferRecord,
  type PoisoningDetectionMatch,
};
