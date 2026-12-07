import { describe, expect, it } from 'vitest';
import {
  buildDemoPresets,
  EvidenceLedger,
  inspectRequest,
  runHoldoutBenchmark,
  simulateTamperAttack,
  verifyEvidencePack,
} from './index.js';

describe('@proofgate/core hardened deterministic multi-chain gate', () => {
  it('passes all 9 curated real-world incident presets with pinned Ed25519 verification', () => {
    const presets = buildDemoPresets();
    const ledger = new EvidenceLedger();

    for (const preset of presets) {
      const result = inspectRequest(preset.request, ledger);
      expect(result.verdict, `Preset ${preset.id} verdict mismatch`).toBe(
        preset.expectedVerdict
      );
      expect(result.offlineDeterministic).toBe(true);
      expect(result.llmUsedInVerdict).toBe(false);
      expect(result.evidenceReceipt?.signatureHex).toBeTruthy();
    }

    const pack = ledger.exportPack();
    const verification = verifyEvidencePack(pack, {
      expectedAnchorHash: pack.chainHeadHash,
      expectedSignerPubKeyHex: ledger.publicKeyHex,
      requireNonEmpty: true,
    });
    expect(verification.valid).toBe(true);
    expect(verification.verifiedCount).toBe(presets.length);
  });

  it('catches all 7 zero-trust Evidence Pack tamper attacks offline (including rogue-key & count spoof)', () => {
    const ledger = new EvidenceLedger();
    for (const preset of buildDemoPresets().slice(0, 5)) {
      inspectRequest(preset.request, ledger);
    }
    const cleanPack = ledger.exportPack();
    const opts = {
      expectedAnchorHash: cleanPack.chainHeadHash,
      expectedSignerPubKeyHex: ledger.publicKeyHex,
      requireNonEmpty: true,
    };
    expect(verifyEvidencePack(cleanPack, opts).valid).toBe(true);

    for (const attack of [
      'delete-rejection',
      'flip-verdict',
      'modify-reason',
      'truncate-tail',
      'rogue-key-rewrite',
      'spoof-counts',
      'rollback-timestamp',
    ] as const) {
      const { tamperedPack } = simulateTamperAttack(cleanPack, attack);
      const check = verifyEvidencePack(tamperedPack, opts);
      expect(check.valid, `Tamper attack ${attack} was NOT detected!`).toBe(false);
      expect(check.failures.length).toBeGreaterThan(0);
    }
  });

  it('passes independent adversarial holdout suite (zero preset leakage) + 7/7 tamper detection', () => {
    const report = runHoldoutBenchmark();
    expect(report.failures).toEqual([]);
    expect(report.incidentReplay.totalVectors).toBe(9);
    expect(report.independentHoldout.totalVectors).toBeGreaterThanOrEqual(45);
    expect(report.independentHoldout.tprPct).toBe(100);
    expect(report.independentHoldout.fprPct).toBe(0);
    expect(report.evidenceTamperSuite.attacksTested).toBe(7);
    expect(report.evidenceTamperSuite.detectionRatePct).toBe(100);
  });
});
