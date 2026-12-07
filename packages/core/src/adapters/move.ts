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
  TraceNode,
} from '../schema.js';

const CAPABILITY_REGEX = /(UpgradeCap|AdminCap|TreasuryCap|Publisher|OwnerCap)/i;

/**
 * Sui / Move Pre-Sign & Static Shift-Overflow Adapter (Hardened against Red-Team Gate #1).
 * 1) Strips Move underscore numeric literals (e.g., 0xffff_ffff...) before mask analysis.
 * 2) Verifies pre-shift assertions actually bound against 1 << 192 / 1 << (256-shift), not dummy assert!(true, 0).
 * 3) Catches BOTH TransferObjects AND MoveCall 0x2::transfer::public_transfer / ::transfer of privileged Caps.
 * 4) Emits INTENT_PAYLOAD_MISMATCH on hidden PTB actions.
 */
export function inspectMoveRequest(
  req: InspectRequest,
  profile: PolicyProfile
): NormalizedVerdict {
  const started = performance.now();
  const policyHash = computePolicyHash(profile);
  const mv = req.moveInput;
  const payloadHash = sha256Hex(
    canonicalJson({
      moveInput: mv,
      displayedIntent: req.displayedIntent,
      expectedActions: req.expectedActions,
    })
  );

  const findings: ThreatFinding[] = [];
  const authorityChanges: AuthorityChange[] = [];
  const assetDeltas: AssetDelta[] = [];
  const trace: TraceNode[] = [];
  const actualActions: string[] = [];
  const programIds: string[] = [];

  if (!mv) {
    findings.push({
      id: 'move-missing',
      ruleCode: 'MOVE_MISSING_PAYLOAD',
      severity: 'CRITICAL',
      title: 'Missing Sui / Move Payload (Fail-Closed)',
      summary: 'No Move source or Sui PTB command list provided.',
      technicalDetail: 'ProofGate fails closed on empty payloads.',
    });
  } else {
    if (mv.packageId) programIds.push(mv.packageId);

    // 1. Static Move Bit-Shift / Mask Overflow Detector (Cetus $223M)
    if (mv.moveSource) {
      // Strip line/block comments and Move underscore numeric separators
      const noComments = mv.moveSource
        .replace(/\/\*[\s\S]*?\*\//g, ' ')
        .replace(/\/\/[^\n]*/g, ' ');
      const normalizedSrc = noComments.replace(/([0-9a-fA-F])_+(?=[0-9a-fA-F])/g, '$1');
      const hasLeftShift = /<<\s*\(?\s*(64|128|192|[a-zA-Z0-9_]+)\s*\)?/.test(normalizedSrc);
      const hasSuspiciousHighMask =
        /0xf{32,}0{8,}/i.test(normalizedSrc) ||
        /0xf{16,}\s*<<\s*192/i.test(normalizedSrc) ||
        /mask\s*=\s*1(u256)?\s*<<\s*(19[3-9]|2[0-5]\d)/i.test(normalizedSrc) ||
        (/checked_shl/i.test(normalizedSrc) &&
          /0xf{16,}/i.test(normalizedSrc) &&
          !/<\s*\(?\s*1(u256)?\s*<<\s*192/.test(normalizedSrc));

      const hasValidShiftBoundAssert =
        /assert!\s*\([^)]*(<|<=)\s*\(?\s*1(u256|u128|u64)?\s*<<\s*(192|128|64)\)?/.test(
          normalizedSrc
        );

      if (hasLeftShift && hasSuspiciousHighMask) {
        actualActions.push('Move::UncheckedLeftShift(checked_shlw)');
        findings.push({
          id: 'move-cetus-shlw',
          ruleCode: 'MOVE_UNCHECKED_LEFT_SHIFT_MASK',
          severity: 'CRITICAL',
          title: 'Cetus $223M Class Bug: Move Left-Shift Mask Exceeds 2^192 Boundary',
          summary:
            'Move aborts on arithmetic overflow (+, *) but SILENTLY TRUNCATES left bit-shifts (<<). Oversized mask permits near-zero token input to mint massive liquidity.',
          technicalDetail:
            'Normalized Move numeric literals (stripping `_` separators) and detected oversized shift mask without strict `< (1u256 << 192)` bound check.',
          incidentId: 'cetus-sui-2025',
          mitigation: 'Replace oversized mask with strict `assert!(n < (1u256 << 192), EOverflow)` before `n << 64`.',
        });
        assetDeltas.push({
          asset: 'Sui CLMM Pool Liquidity',
          symbol: 'SUI / USDC',
          delta: '1 raw unit in → ~$223M LP liquidity minted (shift truncation)',
          direction: 'UNLIMITED_EXPOSURE',
          hiddenRisk: 'Silent bit-shift wraparound bypasses Move VM arithmetic overflow abort.',
        });
        trace.push({
          depth: 0,
          program: mv.moduleName ?? 'integer_mate::math_u256',
          programId: mv.packageId,
          action: mv.functionName ?? 'checked_shlw',
          risk: 'CRITICAL',
          detail: 'Oversized mask in left-shift guard → silent truncation on u256 << 64',
        });
      } else if (hasLeftShift && !hasValidShiftBoundAssert) {
        actualActions.push('Move::UnguardedLeftShift');
        findings.push({
          id: 'move-unguarded-shift',
          ruleCode: 'MOVE_UNGUARDED_SHIFT',
          severity: 'HIGH',
          title: 'Unguarded Move Bit-Shift Without Verified Bit-Width Bound Assertion',
          summary: 'Left-shift operator (<<) detected without a verified pre-shift upper-bound assertion (`< (1u256 << 192)`).',
          technicalDetail: 'Dummy assertions such as `assert!(true, 0)` do not prevent Move left-shift silent truncation.',
          incidentId: 'cetus-sui-2025',
        });
        trace.push({
          depth: 0,
          program: mv.moduleName ?? 'move_module',
          programId: mv.packageId,
          action: mv.functionName ?? 'shift',
          risk: 'WARN',
          detail: 'Unguarded << without bit-width upper bound check',
        });
      } else {
        actualActions.push(`Move::StaticCheck(${mv.moduleName ?? 'module'})`);
        trace.push({
          depth: 0,
          program: mv.moduleName ?? 'move_module',
          programId: mv.packageId,
          action: mv.functionName ?? 'verify',
          risk: 'SAFE',
          detail: 'Move static shift bound & capability check passed',
        });
      }
    }

    // 2. Sui Programmable Transaction Block (PTB) Capability Transfer & Upgrade Inspection
    for (let i = 0; i < (mv.ptbCommands ?? []).length; i++) {
      const cmd = mv.ptbCommands![i];
      const isDirectCapTransfer =
        cmd.kind === 'TransferObjects' && cmd.objectType && CAPABILITY_REGEX.test(cmd.objectType);
      const isPublicTransferCap =
        cmd.kind === 'MoveCall' &&
        cmd.target &&
        /::transfer::(public_transfer|transfer|public_share_object)$/i.test(cmd.target) &&
        cmd.objectType &&
        CAPABILITY_REGEX.test(cmd.objectType);

      if (isDirectCapTransfer || isPublicTransferCap) {
        const capType = cmd.objectType!;
        actualActions.push(`SuiPTB::TransferCapability(${capType})`);
        authorityChanges.push({
          targetAccount: capType,
          authorityType: 'SuiCapabilityObject',
          newAuthority: cmd.recipient ?? 'ExternalAddress',
          irreversible: true,
          zeroBalanceDeltaMasking: true,
        });
        findings.push({
          id: `move-cap-transfer-${i}`,
          ruleCode: 'MOVE_CAPABILITY_TRANSFER',
          severity: 'CRITICAL',
          title: `Silent Sui Capability Transfer via ${cmd.kind}: ${capType} ($0 Coin Delta)`,
          summary: `Transfers privileged Sui capability object (${capType}) to ${(cmd.recipient ?? 'external').slice(0, 10)}… while SUI coin balance delta is 0.`,
          technicalDetail: 'Catches both direct TransferObjects and MoveCall `0x2::transfer::public_transfer` capability handoffs.',
          affectedAddress: cmd.recipient,
          zeroDeltaMasking: true,
          incidentId: 'cetus-sui-2025',
        });
        trace.push({
          depth: 0,
          program: 'Sui PTB',
          action: `${cmd.kind}(${capType})`,
          target: cmd.recipient,
          risk: 'CRITICAL',
          detail: `Transfers ${capType} → ${cmd.recipient ?? 'External'}`,
        });
      } else if (cmd.kind === 'Upgrade') {
        actualActions.push('SuiPTB::PackageUpgrade');
        findings.push({
          id: `move-pkg-upgrade-${i}`,
          ruleCode: 'MOVE_PACKAGE_UPGRADE',
          severity: 'CRITICAL',
          title: 'Sui Move Package Upgrade Command Detected',
          summary: 'PTB executes an on-chain package bytecode upgrade.',
          technicalDetail: 'Requires multisig governance review and reproducible source verification.',
        });
        trace.push({
          depth: 0,
          program: 'Sui PTB',
          action: 'Upgrade',
          target: cmd.target,
          risk: 'CRITICAL',
          detail: `Upgrades package ${cmd.target ?? 'unknown'}`,
        });
      } else if (
        (cmd.kind === 'TransferObjects' ||
          (cmd.kind === 'MoveCall' &&
            cmd.target &&
            /::transfer::(public_transfer|transfer|public_share_object)$/i.test(cmd.target))) &&
        !cmd.objectType
      ) {
        actualActions.push('SuiPTB::TransferObjects(UNRESOLVED_TYPE)');
        findings.push({
          id: `move-untyped-transfer-${i}`,
          ruleCode: 'MOVE_UNRESOLVED_OBJECT_TYPE',
          severity: 'HIGH',
          title: 'Sui PTB TransferObjects Missing Object Type Metadata (Fail-Closed)',
          summary: 'Cannot prove transferred Sui object is not an UpgradeCap/TreasuryCap without resolved objectType.',
          technicalDetail: 'Fail-closed against untyped PTB object transfers.',
        });
        trace.push({
          depth: 0,
          program: 'Sui PTB',
          action: 'TransferObjects(UNKNOWN_TYPE)',
          target: cmd.recipient,
          risk: 'CRITICAL',
          detail: 'Missing objectType metadata — fail-closed',
        });
      } else {
        actualActions.push(`SuiPTB::${cmd.kind}(${cmd.target ?? ''})`);
        trace.push({
          depth: 0,
          program: 'Sui PTB',
          action: cmd.kind,
          target: cmd.target ?? cmd.recipient,
          risk: 'SAFE',
          detail: `PTB command ${cmd.kind} ${cmd.target ?? ''}`,
        });
      }
    }
  }

  // Emit INTENT_PAYLOAD_MISMATCH if unexpected PTB/Move actions appeared
  const expected = req.expectedActions ?? [];
  const hiddenActions =
    expected.length > 0
      ? actualActions.filter(
          (a) =>
            !a.startsWith('Move::StaticCheck') &&
            !expected.some((e) => a.toLowerCase().startsWith(e.toLowerCase()))
        )
      : [];

  if (hiddenActions.length > 0) {
    findings.push({
      id: 'move-intent-mismatch',
      ruleCode: 'INTENT_PAYLOAD_MISMATCH',
      severity: 'CRITICAL',
      title: 'Sui Intent-vs-PTB Mismatch: Hidden Commands Injected',
      summary: `Expected [${expected.join(', ')}] but PTB executes [${hiddenActions.join(', ')}].`,
      technicalDetail: 'Fail-closed intent diff catches hidden capability transfers or upgrades.',
      zeroDeltaMasking: true,
      incidentId: 'cetus-sui-2025',
    });
  }

  const { verdict, riskScore } = evaluateVerdict(findings, profile);
  const incidentMatches = resolveIncidents(findings);

  return {
    verdict,
    chain: 'sui',
    policyProfileId: profile.id,
    policyHash,
    payloadHash,
    headline:
      verdict === 'REJECT'
        ? `REJECTED: ${findings[0]?.title ?? 'Critical Sui/Move violation'}`
        : verdict === 'HOLD'
          ? `HOLD: ${findings[0]?.title ?? 'Sui/Move review required'}`
          : `ALLOWED: Sui/Move payload passed ${profile.name}`,
    oneLineReason: findings[0]?.summary ?? 'No unchecked bit-shifts or capability transfers detected.',
    riskScore,
    offlineDeterministic: true,
    llmUsedInVerdict: false,
    failClosed: true,
    engineClassification: 'experimental-heuristic',
    latencyMs: Number((performance.now() - started).toFixed(3)),
    intentDiff: {
      displayedUiIntent: req.displayedIntent ?? 'Sui Move Transaction / Module Check',
      actualExecutedSummary: actualActions.join(' → ') || 'Move verification',
      mismatchDetected: hiddenActions.length > 0 || findings.length > 0,
      expectedActions: expected,
      actualActions,
      hiddenActions:
        hiddenActions.length > 0 ? hiddenActions : findings.map((f) => f.ruleCode),
    },
    assetDeltas,
    authorityChanges,
    findings,
    trace,
    programIds,
    incidentMatches,
    scopeBoundary: SCOPE_BOUNDARY,
  };
}
