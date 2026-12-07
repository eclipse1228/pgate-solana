import { canonicalJson, sha256Hex } from './policy.js';
import type { ClearSignField, ClearSignManifest, NormalizedVerdict } from './schema.js';

/**
 * Anchorage Digital VisualSign-inspired Deterministic Clear-Signing Manifest (Zero external deps).
 * - Separates human-readable review into `condensed` (must-see summary) vs `expanded` (full raw parameters).
 * - Guarantees every field carries `label` + mandatory plain-text `fallbackText`.
 * - Computes canonical SHA-256 `manifestHash` bound directly into `ReceiptBody` (Verifiable WYSIWYS).
 */

function shortAddr(addr: string): string {
  if (!addr || addr.length <= 16) return addr;
  return `${addr.slice(0, 6)}…${addr.slice(-6)}`;
}

export function buildClearSignManifest(verdict: NormalizedVerdict): ClearSignManifest {
  const condensed: ClearSignField[] = [];
  const expanded: ClearSignField[] = [];

  // 1. Condensed: Verdict & Policy Gate Decision
  condensed.push({
    type: 'text_v2',
    label: 'Gate Decision',
    value: `${verdict.verdict} (${verdict.riskScore}/100)`,
    fallbackText: `${verdict.verdict} (${verdict.riskScore}/100) — ${verdict.headline}`,
    badge: verdict.verdict,
    severity: verdict.verdict === 'REJECT' ? 'CRITICAL' : verdict.verdict === 'HOLD' ? 'WARN' : 'SAFE',
  });

  // 2. Condensed: Net Estimated Outflow (USD / Assets)
  const usdOut = verdict.estimatedUsdOutflow ?? 0;
  const outDeltas = verdict.assetDeltas.filter(
    (d) => d.direction === 'OUT' || d.direction === 'UNLIMITED_EXPOSURE'
  );
  if (usdOut > 0) {
    const usdStr = `$${usdOut.toLocaleString('en-US', { maximumFractionDigits: 2 })}`;
    condensed.push({
      type: 'amount_v2',
      label: 'Estimated USD Outflow',
      value: usdStr,
      abbreviation: 'USD',
      fallbackText: `Estimated outflow ${usdStr}`,
      severity: verdict.verdict === 'REJECT' ? 'CRITICAL' : verdict.verdict === 'HOLD' ? 'WARN' : 'SAFE',
    });
  } else if (outDeltas.length > 0) {
    const first = outDeltas[0];
    condensed.push({
      type: 'amount_v2',
      label: 'Asset Movement',
      value: first.delta,
      abbreviation: first.symbol,
      fallbackText: `${first.symbol}: ${first.delta}`,
      severity: first.direction === 'UNLIMITED_EXPOSURE' ? 'CRITICAL' : 'WARN',
    });
  } else {
    condensed.push({
      type: 'amount_v2',
      label: 'Immediate Balance Delta',
      value: '$0.00',
      abbreviation: 'USD',
      fallbackText: verdict.authorityChanges.length > 0
        ? '$0.00 balance change (WARNING: authority mutation hidden behind $0 delta)'
        : '$0.00 immediate outflow',
      severity: verdict.authorityChanges.length > 0 ? 'CRITICAL' : 'SAFE',
    });
  }

  // 3. Condensed: Authority / Ownership / Delegate Mutations (Always surfaced!)
  for (const auth of verdict.authorityChanges.slice(0, 3)) {
    condensed.push({
      type: 'address_v2',
      label: auth.authorityType,
      address: auth.newAuthority,
      value: `${shortAddr(auth.targetAccount)} → ${shortAddr(auth.newAuthority)}`,
      badge: auth.irreversible ? 'IRREVERSIBLE' : 'DELEGATE',
      fallbackText: `${auth.authorityType}: ${auth.targetAccount} -> ${auth.newAuthority}${auth.zeroBalanceDeltaMasking ? ' ($0 delta masked)' : ''}`,
      severity: auth.irreversible ? 'CRITICAL' : 'WARN',
    });
  }

  // 4. Condensed: Intent vs Executed Payload Alignment
  condensed.push({
    type: 'text_v2',
    label: 'Intent Verification',
    value: verdict.intentDiff.mismatchDetected ? 'MISMATCH DETECTED' : 'ALIGNED',
    fallbackText: verdict.intentDiff.mismatchDetected
      ? `Mismatch: displayed "${verdict.intentDiff.displayedUiIntent}" vs executed "${verdict.intentDiff.actualExecutedSummary}"`
      : `Aligned: ${verdict.intentDiff.actualExecutedSummary}`,
    badge: verdict.intentDiff.mismatchDetected ? 'MISMATCH' : 'OK',
    severity: verdict.intentDiff.mismatchDetected ? 'CRITICAL' : 'SAFE',
  });

  // 5. Expanded: Policy Binding & Scope
  expanded.push({
    type: 'text_v2',
    label: 'Policy Profile',
    value: `${verdict.policyProfileId} (${verdict.policyHash.slice(0, 12)}…)`,
    fallbackText: `Policy ${verdict.policyProfileId} sha256:${verdict.policyHash}`,
    severity: 'SAFE',
  });

  // 6. Expanded: Programs Invoked
  for (const pid of verdict.programIds.slice(0, 8)) {
    expanded.push({
      type: 'address_v2',
      label: 'Program Invoked',
      address: pid,
      value: shortAddr(pid),
      fallbackText: `Program ${pid}`,
      severity: 'SAFE',
    });
  }

  // 7. Expanded: Squads v4 Governance Metadata (when present)
  if (verdict.squadsReport) {
    const sq = verdict.squadsReport;
    expanded.push({
      type: 'text_v2',
      label: 'Squads v4 Governance Posture',
      value: `time_lock=${sq.timelockSeconds ?? 0}s · payload=${sq.payloadRisk ?? 'UNKNOWN'}`,
      fallbackText: `Squads multisig ${sq.multisigPda ?? 'unknown'} time_lock=${sq.timelockSeconds ?? 0}s posture=${sq.governancePostureRisk ?? 'UNKNOWN'} payload=${sq.payloadRisk ?? 'UNKNOWN'}`,
      badge: sq.payloadRisk ?? 'REVIEW',
      severity: sq.payloadRisk === 'CRITICAL' ? 'CRITICAL' : sq.governancePostureRisk === 'CRITICAL' ? 'WARN' : 'SAFE',
    });
  }

  // 8. Expanded: Simulation Engine & State Diffs (when executed)
  if (verdict.simulation?.executed) {
    expanded.push({
      type: 'text_v2',
      label: 'Pre-Execution VM Simulation',
      value: `${verdict.simulation.engine ?? 'vm'} · ${verdict.simulation.stateDiffs?.length ?? 0} diff(s)`,
      fallbackText: `Simulated on ${verdict.simulation.engine ?? 'vm'} (${verdict.simulation.unitsConsumed ?? 0} CU), ${verdict.simulation.stateDiffs?.length ?? 0} state diff(s)`,
      severity: verdict.simulation.stateDiffs?.some((d) => d.suspicious) ? 'CRITICAL' : 'SAFE',
    });
  }

  // 9. Expanded: Deterministic Execution Trace
  for (const node of verdict.trace.slice(0, 10)) {
    expanded.push({
      type: 'text_v2',
      label: `${node.depth > 0 ? 'CPI ' : ''}${node.program}::${node.action}`,
      value: node.detail,
      fallbackText: `[${node.risk}] ${node.program}::${node.action} — ${node.detail}`,
      badge: node.risk,
      severity: node.risk,
    });
  }

  const version = 'proofgate-clearsign-v1' as const;
  const title = verdict.headline;
  const subtitle = verdict.oneLineReason;

  const manifestHash = sha256Hex(
    canonicalJson({
      version,
      title,
      subtitle,
      payloadHash: verdict.payloadHash,
      condensed,
      expanded,
    })
  );

  return {
    version,
    title,
    subtitle,
    condensed,
    expanded,
    manifestHash,
  };
}
