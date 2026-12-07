#!/usr/bin/env node
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  buildDemoPresets,
  DEFAULT_DEMO_SIGNER_PUBKEY_HEX,
  EvidenceLedger,
  inspectLiveToken2022Mint,
  inspectRequest,
  getPolicyProfile,
  runHoldoutBenchmark,
  simulateTamperAttack,
  verifyEvidencePack,
  type EvidencePack,
  type PolicyProfileId,
} from '@proofgate/core';

function printUsage(): void {
  console.log(`ProofGate Offline CLI — Multi-Chain Pre-Sign Control & Zero-Trust Evidence Verifier

Usage:
  proofgate benchmark [--out docs/benchmark-report.json]
  proofgate presets [--export-evidence evidence-pack.json]
  proofgate inspect-tx <base64_solana_tx> [--profile busan-sto-custody]
  proofgate inspect-mint <mint_pubkey> [--rpc https://api.devnet.solana.com] [--profile busan-sto-custody]
  proofgate verify-evidence <evidence-pack.json> [--anchor <expected_head_hash>]
  proofgate tamper-demo
`);
}

function getFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
  return undefined;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === '--help' || cmd === '-h') {
    printUsage();
    return;
  }

  if (cmd === 'benchmark') {
    const report = runHoldoutBenchmark();
    console.log(JSON.stringify(report, null, 2));
    const outPath = getFlag(args, '--out');
    if (outPath) {
      mkdirSync(dirname(outPath), { recursive: true });
      writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
      console.error(`\nSaved benchmark report to ${outPath}`);
    }
    if (report.failures.length > 0) process.exit(1);
    return;
  }

  if (cmd === 'presets') {
    const ledger = new EvidenceLedger();
    const presets = buildDemoPresets();
    const summary = presets.map((p) => {
      const res = inspectRequest(p.request, ledger);
      return {
        id: p.id,
        chain: res.chain,
        verdict: res.verdict,
        riskScore: res.riskScore,
        latencyMs: res.latencyMs,
        headline: res.headline,
        receiptHash: res.evidenceReceipt?.receiptHash.slice(0, 16),
      };
    });
    console.table(summary);
    const exportPath = getFlag(args, '--export-evidence');
    if (exportPath) {
      const pack = ledger.exportPack();
      mkdirSync(dirname(exportPath), { recursive: true });
      writeFileSync(exportPath, JSON.stringify(pack, null, 2) + '\n', 'utf8');
      console.log(`Exported signed EvidencePack (head=${pack.chainHeadHash}) to ${exportPath}`);
    }
    return;
  }

  if (cmd === 'inspect-tx') {
    const txBase64 = args[1];
    if (!txBase64) {
      console.error('Missing <base64_solana_tx>');
      process.exit(2);
    }
    const profileId = (getFlag(args, '--profile') ?? 'busan-sto-custody') as PolicyProfileId;
    const ledger = new EvidenceLedger();
    const verdict = inspectRequest(
      { chain: 'solana', policyProfileId: profileId, solanaTxBase64: txBase64 },
      ledger
    );
    console.log(JSON.stringify(verdict, null, 2));
    process.exit(verdict.verdict === 'ALLOW' ? 0 : 1);
  }

  if (cmd === 'inspect-mint') {
    const mint = args[1];
    if (!mint) {
      console.error('Missing <mint_pubkey>');
      process.exit(2);
    }
    const rpc = getFlag(args, '--rpc') ?? 'https://api.devnet.solana.com';
    const profileId = (getFlag(args, '--profile') ?? 'busan-sto-custody') as PolicyProfileId;
    const cluster = rpc.includes('mainnet')
      ? 'mainnet-beta'
      : rpc.includes('127.0.0.1') || rpc.includes('localhost')
        ? 'surfpool-local'
        : 'devnet';
    const verdict = await inspectLiveToken2022Mint(
      mint,
      rpc,
      getPolicyProfile(profileId),
      cluster
    );
    console.log(JSON.stringify(verdict, null, 2));
    process.exit(verdict.verdict === 'ALLOW' ? 0 : 1);
  }

  if (cmd === 'verify-evidence') {
    const file = args[1];
    if (!file) {
      console.error('Missing <evidence-pack.json>');
      process.exit(2);
    }
    const anchor = getFlag(args, '--anchor');
    const signer = getFlag(args, '--signer') ?? DEFAULT_DEMO_SIGNER_PUBKEY_HEX;
    const pack = JSON.parse(readFileSync(file, 'utf8')) as EvidencePack;
    const result = verifyEvidencePack(pack, {
      expectedAnchorHash: anchor,
      expectedSignerPubKeyHex: signer,
      requireNonEmpty: true,
    });
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  if (cmd === 'tamper-demo') {
    const ledger = new EvidenceLedger();
    for (const p of buildDemoPresets()) inspectRequest(p.request, ledger);
    const clean = ledger.exportPack();
    const opts = {
      expectedAnchorHash: clean.chainHeadHash,
      expectedAnchorCount: clean.totalCount,
      expectedSignerPubKeyHex: ledger.publicKeyHex,
      requireNonEmpty: true,
    };
    console.log('Clean verification:', verifyEvidencePack(clean, opts));
    for (const atk of [
      'delete-rejection',
      'flip-verdict',
      'modify-reason',
      'truncate-tail',
      'rogue-key-rewrite',
      'spoof-counts',
      'rollback-timestamp',
    ] as const) {
      const { tamperedPack, attackDescription } = simulateTamperAttack(clean, atk);
      const check = verifyEvidencePack(tamperedPack, opts);
      console.log(`\nAttack: ${atk} — ${attackDescription}`);
      console.log('Detected:', !check.valid, 'Failures:', check.failures);
    }
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  printUsage();
  process.exit(2);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
