import { inspectAgentRequest } from './adapters/agent-boundary.js';
import { checkOriginPhishing, inspectEvmRequest } from './adapters/evm.js';
import { inspectMoveRequest } from './adapters/move.js';
import { enrichWithSolanaSimulation } from './adapters/solana-sim.js';
import { inspectLiveToken2022Mint, inspectToken2022Fixture } from './adapters/solana-token2022.js';
import {
  decodeSolanaWireTransaction,
  inspectSolanaRequest,
  isValidSolanaAddress,
} from './adapters/solana.js';
import {
  DEFAULT_DEMO_SIGNER_PUBKEY_HEX,
  EvidenceLedger,
  GENESIS_PREV_HASH,
  simulateTamperAttack,
  verifyEvidencePack,
  type TamperAttackType,
  type VerifyEvidenceOptions,
} from './evidence.js';
import {
  canonicalJson,
  computePolicyHash,
  evaluateVerdict,
  getPolicyProfile,
  INCIDENT_CATALOG,
  POLICY_PROFILES,
  resolveIncidents,
  SCOPE_BOUNDARY,
  sha256Hex,
} from './policy.js';
import type { InspectRequest, NormalizedVerdict } from './schema.js';

export function inspectRequest(
  req: InspectRequest,
  ledger?: EvidenceLedger
): NormalizedVerdict {
  const profile = getPolicyProfile(req.policyProfileId);
  let verdict: NormalizedVerdict;

  switch (req.chain) {
    case 'solana':
      verdict = inspectSolanaRequest(req, profile);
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

  if (ledger) {
    const receipt = ledger.issueReceipt(verdict);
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
  DEFAULT_DEMO_SIGNER_PUBKEY_HEX,
  EvidenceLedger,
  GENESIS_PREV_HASH,
  verifyEvidencePack,
  simulateTamperAttack,
  type TamperAttackType,
  type VerifyEvidenceOptions,
  inspectSolanaRequest,
  decodeSolanaWireTransaction,
  isValidSolanaAddress,
  inspectToken2022Fixture,
  inspectLiveToken2022Mint,
  enrichWithSolanaSimulation,
  inspectEvmRequest,
  checkOriginPhishing,
  inspectMoveRequest,
  inspectAgentRequest,
};
