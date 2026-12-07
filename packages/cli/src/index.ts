#!/usr/bin/env node
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { dirname, isAbsolute, resolve } from 'node:path';
import {
  buildDemoPresets,
  diffPolicyProfiles,
  EvidenceLedger,
  getPolicyProfile,
  inspectAnchorIdl,
  inspectLiveAddressPoisoning,
  inspectLiveSolanaProgram,
  inspectLiveSquadsVaultTransaction,
  inspectLiveToken2022Mint,
  inspectRequest,
  isValidSolanaAddress,
  parseAndValidatePolicy,
  parseC2spVerifierKey,
  runHoldoutBenchmark,
  simulateTamperAttack,
  verifyEvidencePack,
  verifyProofGateBundle,
  type EvidencePack,
  type PolicyProfile,
  type PolicyProfileId,
  type ProofGateBundleV1,
  type SignedCheckpoint,
} from '@proofgate/core';
import { enrichWithLiteSvmSimulation } from './litesvm-sim.js';
import { startRpcGuardServer, type VmMode } from './rpc-guard.js';
import { runWatchSquadsCli } from './squads-watchdog.js';

function printUsage(): void {
  console.log(`ProofGate CLI v2 — Solana Pre-Execution Firewall & RFC 6962 Evidence Verifier

Usage:
  proofgate rpc-guard [--port 8999] [--upstream https://api.devnet.solana.com] [--profile ai-agent-x402]
                      [--policy ./custom-policy.json] [--vm litesvm|rpc|off] [--fork-rpc <url|offline>]
                      [--allow-dest <addr1,addr2>] [--velocity-window-sec 3600] [--velocity-max-usd 1000]
                      [--velocity-max-txs 20] [--state-file ./velocity.jsonl]
  proofgate policy-diff <base_profile_id> <custom-policy.json>
  proofgate litesvm-sim <base64_solana_tx> [--rpc <url>|--cluster devnet|mainnet|offline] [--profile ai-agent-x402]
  proofgate inspect-sig <tx_signature> [--cluster devnet|mainnet] [--profile institutional-multisig]
  proofgate inspect-mint <mint_pubkey> [--cluster devnet|mainnet] [--rpc <url>] [--profile busan-sto-custody]
  proofgate inspect-squads <vault_tx_pda> [--cluster mainnet|devnet] [--profile institutional-multisig]
  proofgate watch-squads <multisig_or_vault_tx_pda> [--cluster mainnet|devnet] [--interval 15] [--once]
                         [--webhook <https_url>] [--format slack|discord|telegram|generic]
  proofgate audit-idl <idl.json> [--program <program_id>] [--cluster devnet|mainnet] [--profile busan-sto-custody]
  proofgate watch-program <program_id> [--expect-authority <pubkey|immutable>] [--cluster devnet|mainnet]
  proofgate check-poisoning <wallet_pubkey> [--recipient <addr>] [--cluster mainnet|devnet]
  proofgate inspect-tx <base64_solana_tx> [--profile busan-sto-custody]
  proofgate verify-evidence <pack.json|receipt.proofgate.bundle.json>
                            [--signer <pubkey_hex>|--vkey <c2sp_vkey>] [--policy-admin <pubkey_hex>]
                            [--prev-checkpoint <checkpoint.json>] [--anchor <head_hash>] [--merkle-root <hex>] [--json]
  proofgate benchmark [--out docs/benchmark-report.json]
  proofgate presets [--export-evidence evidence-pack.json]
  proofgate tamper-demo
`);
}

function getFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
  return undefined;
}

function resolveRpc(args: string[], defaultCluster: 'devnet' | 'mainnet' = 'devnet'): {
  rpcUrl: string;
  cluster: 'devnet' | 'mainnet-beta' | 'surfpool-local';
} {
  const explicitRpc = getFlag(args, '--rpc');
  if (explicitRpc) {
    const cluster = explicitRpc.includes('mainnet')
      ? 'mainnet-beta'
      : explicitRpc.includes('127.0.0.1') || explicitRpc.includes('localhost')
        ? 'surfpool-local'
        : 'devnet';
    return { rpcUrl: explicitRpc, cluster };
  }
  const clusterArg = (getFlag(args, '--cluster') ?? defaultCluster).toLowerCase();
  if (clusterArg.startsWith('main')) {
    return { rpcUrl: 'https://api.mainnet-beta.solana.com', cluster: 'mainnet-beta' };
  }
  if (clusterArg.startsWith('surf') || clusterArg.startsWith('local')) {
    return { rpcUrl: 'http://127.0.0.1:8899', cluster: 'surfpool-local' };
  }
  return { rpcUrl: 'https://api.devnet.solana.com', cluster: 'devnet' };
}

function resolveUserPath(p: string): string {
  if (isAbsolute(p)) return p;
  if (existsSync(p)) return p;
  const initCwd = process.env.INIT_CWD;
  if (initCwd) {
    const candidate = resolve(initCwd, p);
    if (existsSync(candidate)) return candidate;
  }
  return resolve(initCwd ?? process.cwd(), p);
}

async function main(): Promise<void> {
  const rawArgs = process.argv.slice(2);
  const args = rawArgs[0] === '--' ? rawArgs.slice(1) : rawArgs;
  const cmd = args[0];

  if (!cmd || cmd === '--help' || cmd === '-h') {
    printUsage();
    return;
  }

  if (cmd === 'rpc-guard') {
    const port = Number(getFlag(args, '--port') ?? '8999');
    const upstreamUrl = getFlag(args, '--upstream') ?? 'https://api.devnet.solana.com';
    const profileId = (getFlag(args, '--profile') ?? 'ai-agent-x402') as PolicyProfileId;
    const vmArg = (getFlag(args, '--vm') ?? (args.includes('--simulate') ? 'rpc' : 'litesvm')).toLowerCase();
    if (vmArg !== 'litesvm' && vmArg !== 'rpc' && vmArg !== 'off') {
      console.error(`Invalid --vm ${vmArg} (expected litesvm | rpc | off)`);
      process.exit(2);
    }
    const vmMode = vmArg as VmMode;
    const allowedDestinations = (getFlag(args, '--allow-dest') ?? '')
      .split(',')
      .map((a) => a.trim())
      .filter((a) => a.length > 0);
    for (const a of allowedDestinations) {
      if (!isValidSolanaAddress(a)) {
        console.error(`Invalid --allow-dest address: ${a}`);
        process.exit(2);
      }
    }
    const forkArg = getFlag(args, '--fork-rpc');
    const forkRpcUrl = forkArg === undefined ? upstreamUrl : forkArg === 'offline' ? null : forkArg;
    const policyPath = getFlag(args, '--policy');
    let policyOverride: PolicyProfile | undefined;
    if (policyPath) {
      const rawPol = JSON.parse(readFileSync(resolveUserPath(policyPath), 'utf8'));
      const parsed = parseAndValidatePolicy(rawPol, profileId);
      if (!parsed.valid) {
        console.error(`Invalid --policy file (${policyPath}):\n - ${parsed.errors.join('\n - ')}`);
        process.exit(2);
      }
      policyOverride = parsed.profile;
    }
    const velWinSec = getFlag(args, '--velocity-window-sec');
    const velMaxUsd = getFlag(args, '--velocity-max-usd');
    const velMaxTxs = getFlag(args, '--velocity-max-txs');
    const stateFilePath = getFlag(args, '--state-file');
    const velocityOverride =
      velWinSec || velMaxUsd || velMaxTxs
        ? {
            ...(velWinSec ? { windowSec: Number(velWinSec) } : {}),
            ...(velMaxUsd ? { maxUsdOutflow: Number(velMaxUsd) } : {}),
            ...(velMaxTxs ? { maxTxCount: Number(velMaxTxs) } : {}),
          }
        : undefined;

    const { ledger } = startRpcGuardServer({
      port,
      upstreamUrl,
      profileId,
      policyOverride,
      vmMode,
      forkRpcUrl,
      allowedDestinations,
      velocityOverride,
      stateFilePath: stateFilePath ? resolveUserPath(stateFilePath) : undefined,
      privateKeyHex: process.env.PROOFGATE_SIGNER_SEED_HEX,
    });
    console.log(
      `ProofGate Local RPC Pre-Execution Firewall listening on http://127.0.0.1:${port}\n` +
        `  Upstream : ${upstreamUrl}\n` +
        `  Profile  : ${policyOverride ? `${policyOverride.id} (custom --policy)` : profileId}\n` +
        `  VM       : ${vmMode}${vmMode === 'litesvm' ? ` (LiteSVM v1.6.3 fork of ${forkRpcUrl ?? 'offline state'})` : ''}\n` +
        `  AllowDest: ${allowedDestinations.length > 0 ? allowedDestinations.join(', ') : '(none)'}\n` +
        `  PubKey   : ${ledger.publicKeyHex}\n` +
        `  C2SP vkey: ${ledger.getC2spVerifierKey()}\n` +
        `  Evidence : http://127.0.0.1:${port}/evidence (?format=ndjson | ?seq=0)\n` +
        `  Velocity : http://127.0.0.1:${port}/velocity\n` +
        `  Inspect  : POST http://127.0.0.1:${port}/proofgate/inspect\n` +
        `  Usage    : SOLANA_RPC_URL=http://127.0.0.1:${port} <your-solana-agent-or-cli>`
    );
    return;
  }

  if (cmd === 'policy-diff') {
    const baseId = args[1] as PolicyProfileId | undefined;
    const customPath = args[2];
    if (!baseId || !customPath) {
      console.error('Usage: proofgate policy-diff <base_profile_id> <custom-policy.json>');
      process.exit(2);
    }
    const base = getPolicyProfile(baseId);
    const raw = JSON.parse(readFileSync(resolveUserPath(customPath), 'utf8'));
    const parsed = parseAndValidatePolicy(raw, base.id);
    if (!parsed.valid) {
      console.error(`Policy validation FAILED:\n - ${parsed.errors.join('\n - ')}`);
      process.exit(1);
    }
    const diff = diffPolicyProfiles(base, parsed.profile);
    console.log(JSON.stringify(diff, null, 2));
    process.exit(0);
  }

  if (cmd === 'litesvm-sim') {
    const txBase64 = args[1];
    if (!txBase64 || txBase64.startsWith('--')) {
      console.error('Missing <base64_solana_tx>');
      process.exit(2);
    }
    const profileId = (getFlag(args, '--profile') ?? 'ai-agent-x402') as PolicyProfileId;
    const offline = (getFlag(args, '--cluster') ?? '').toLowerCase() === 'offline' || getFlag(args, '--rpc') === 'offline';
    const { rpcUrl, cluster } = offline ? { rpcUrl: null, cluster: 'offline-local' } : resolveRpc(args, 'devnet');
    const profile = getPolicyProfile(profileId);
    const ledger = new EvidenceLedger(process.env.PROOFGATE_SIGNER_SEED_HEX);
    const staticVerdict = inspectRequest({
      chain: 'solana',
      policyProfileId: profileId,
      displayedIntent: getFlag(args, '--intent') ?? 'ProofGate LiteSVM fork simulation',
      solanaTxBase64: txBase64,
    });
    const simulated = await enrichWithLiteSvmSimulation(staticVerdict, txBase64, rpcUrl, profile, {
      clusterLabel: cluster,
    });
    const receipt = ledger.issueReceipt(simulated);
    console.log(
      JSON.stringify(
        { ...simulated, evidenceReceipt: receipt, merkleRoot: ledger.getMerkleRootHash() },
        (_k, v) => (typeof v === 'bigint' ? v.toString() : v),
        2
      )
    );
    process.exit(simulated.verdict === 'ALLOW' ? 0 : 1);
  }

  if (cmd === 'inspect-sig') {
    const sig = args[1];
    if (!sig) {
      console.error('Missing <tx_signature>');
      process.exit(2);
    }
    const { rpcUrl } = resolveRpc(args, 'devnet');
    const profileId = (getFlag(args, '--profile') ?? 'institutional-multisig') as PolicyProfileId;
    const rpcResp = await fetch(rpcUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'getTransaction',
        params: [sig, { encoding: 'base64', maxSupportedTransactionVersion: 0, commitment: 'confirmed' }],
      }),
    });
    const rpcJson = (await rpcResp.json()) as {
      result?: { transaction?: [string, string] } | null;
    };
    const txB64 = rpcJson.result?.transaction?.[0] ?? '';
    if (!txB64) {
      console.error(`Transaction ${sig} not found on ${rpcUrl}`);
      process.exit(2);
    }
    const ledger = new EvidenceLedger(process.env.PROOFGATE_SIGNER_SEED_HEX);
    const verdict = inspectRequest(
      {
        chain: 'solana',
        policyProfileId: profileId,
        displayedIntent: `On-Chain Transaction ${sig.slice(0, 12)}…`,
        solanaTxBase64: txB64,
      },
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
    const { rpcUrl, cluster } = resolveRpc(args, 'devnet');
    const profileId = (getFlag(args, '--profile') ?? 'busan-sto-custody') as PolicyProfileId;
    const verdict = await inspectLiveToken2022Mint(
      mint,
      rpcUrl,
      getPolicyProfile(profileId),
      cluster
    );
    console.log(JSON.stringify(verdict, null, 2));
    process.exit(verdict.verdict === 'ALLOW' ? 0 : 1);
  }

  if (cmd === 'inspect-squads') {
    const pda = args[1];
    if (!pda) {
      console.error('Missing <vault_tx_pda>');
      process.exit(2);
    }
    const { rpcUrl, cluster } = resolveRpc(args, 'mainnet');
    const profileId = (getFlag(args, '--profile') ?? 'institutional-multisig') as PolicyProfileId;
    const verdict = await inspectLiveSquadsVaultTransaction(
      pda,
      rpcUrl,
      getPolicyProfile(profileId),
      cluster === 'devnet' ? 'devnet' : 'mainnet-beta'
    );
    console.log(JSON.stringify(verdict, null, 2));
    process.exit(verdict.verdict === 'ALLOW' ? 0 : 1);
  }

  if (cmd === 'audit-idl') {
    const filePath = args[1];
    if (!filePath) {
      console.error('Missing <idl.json>');
      process.exit(2);
    }
    const idl = JSON.parse(readFileSync(resolveUserPath(filePath), 'utf8')) as Record<string, unknown>;
    const programId = getFlag(args, '--program');
    const profileId = (getFlag(args, '--profile') ?? 'busan-sto-custody') as PolicyProfileId;
    const profile = getPolicyProfile(profileId);
    const verdict = programId
      ? await inspectLiveSolanaProgram(
          programId,
          resolveRpc(args, 'devnet').rpcUrl,
          profile,
          idl,
          resolveRpc(args, 'devnet').cluster === 'mainnet-beta' ? 'mainnet-beta' : 'devnet'
        )
      : inspectAnchorIdl(idl, profile);

    const outPath = getFlag(args, '--out');
    if (outPath) {
      mkdirSync(dirname(outPath), { recursive: true });
      writeFileSync(outPath, JSON.stringify(verdict, null, 2) + '\n', 'utf8');
    }
    console.log(JSON.stringify(verdict, null, 2));
    process.exit(verdict.verdict === 'ALLOW' ? 0 : 1);
  }

  if (cmd === 'watch-program') {
    const programId = args[1];
    if (!programId) {
      console.error('Missing <program_id>');
      process.exit(2);
    }
    const expectAuth = getFlag(args, '--expect-authority');
    const { rpcUrl, cluster } = resolveRpc(args, 'devnet');
    const verdict = await inspectLiveSolanaProgram(
      programId,
      rpcUrl,
      getPolicyProfile('busan-sto-custody'),
      undefined,
      cluster === 'mainnet-beta' ? 'mainnet-beta' : 'devnet'
    );
    const actualAuth = verdict.anchorIdlReport?.upgradeAuthority ?? null;
    const mismatch =
      expectAuth === 'immutable'
        ? actualAuth !== null
        : expectAuth
          ? actualAuth !== expectAuth
          : false;
    console.log(
      JSON.stringify(
        {
          programId,
          cluster,
          upgradeAuthority: actualAuth,
          immutable: actualAuth === null,
          expected: expectAuth ?? 'any',
          driftDetected: mismatch,
          verdict: mismatch ? 'REJECT' : verdict.verdict,
        },
        null,
        2
      )
    );
    process.exit(mismatch || verdict.verdict === 'REJECT' ? 1 : 0);
  }

  if (cmd === 'check-poisoning') {
    const wallet = args[1];
    if (!wallet) {
      console.error('Missing <wallet_pubkey>');
      process.exit(2);
    }
    const recipient = getFlag(args, '--recipient');
    const { rpcUrl } = resolveRpc(args, 'mainnet');
    const res = await inspectLiveAddressPoisoning(
      wallet,
      recipient,
      rpcUrl,
      getPolicyProfile('retail-strict')
    );
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.verdict.verdict === 'ALLOW' ? 0 : 1);
  }

  if (cmd === 'watch-squads') {
    await runWatchSquadsCli(args.slice(1));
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
    const ledger = new EvidenceLedger(process.env.PROOFGATE_SIGNER_SEED_HEX);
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
      console.log(
        `Exported signed EvidencePack (signer=${pack.signerPubKeyHex}, merkleRoot=${pack.merkleRootHash}) to ${exportPath}`
      );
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
    const ledger = new EvidenceLedger(process.env.PROOFGATE_SIGNER_SEED_HEX);
    const verdict = inspectRequest(
      { chain: 'solana', policyProfileId: profileId, solanaTxBase64: txBase64 },
      ledger
    );
    console.log(JSON.stringify(verdict, null, 2));
    process.exit(verdict.verdict === 'ALLOW' ? 0 : 1);
  }

  if (cmd === 'verify-evidence') {
    const file = args[1];
    if (!file) {
      console.error('Missing <evidence-pack.json | receipt.proofgate.bundle.json>');
      process.exit(2);
    }
    const anchor = getFlag(args, '--anchor');
    const merkleRoot = getFlag(args, '--merkle-root');
    const vkeyFlag = getFlag(args, '--vkey');
    let signer = getFlag(args, '--signer');
    if (vkeyFlag) {
      const parsedVkey = parseC2spVerifierKey(vkeyFlag);
      if (!parsedVkey) {
        console.error('Invalid --vkey (failed C2SP Ed25519 verifier key check).');
        process.exit(2);
      }
      if (signer && signer.toLowerCase() !== parsedVkey.pubKeyHex.toLowerCase()) {
        console.error('Conflicting --signer and --vkey public keys.');
        process.exit(2);
      }
      signer = parsedVkey.pubKeyHex;
    }
    const policyAdmin = getFlag(args, '--policy-admin');
    const prevCpPath = getFlag(args, '--prev-checkpoint');
    let previousCheckpoint: SignedCheckpoint | undefined;
    if (prevCpPath) {
      const rawPrev = JSON.parse(readFileSync(resolveUserPath(prevCpPath), 'utf8')) as
        | SignedCheckpoint
        | EvidencePack;
      previousCheckpoint =
        'checkpoint' in rawPrev && rawPrev.checkpoint
          ? rawPrev.checkpoint
          : (rawPrev as SignedCheckpoint);
    }

    const parsedDoc = JSON.parse(readFileSync(resolveUserPath(file), 'utf8')) as
      | EvidencePack
      | ProofGateBundleV1;
    const isBundle =
      'mediaType' in parsedDoc &&
      parsedDoc.mediaType === 'application/vnd.proofgate.bundle.v1+json';

    const verifyOpts = {
      expectedAnchorHash: anchor,
      expectedMerkleRootHash: merkleRoot,
      expectedSignerPubKeyHex: signer,
      expectedPolicyAdminPubKeyHex: policyAdmin,
      previousCheckpoint,
      requireNonEmpty: true,
    };

    const result = isBundle
      ? verifyProofGateBundle(parsedDoc as ProofGateBundleV1, verifyOpts)
      : verifyEvidencePack(parsedDoc as EvidencePack, verifyOpts);

    if (args.includes('--json')) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      const mark = (ok: boolean | undefined) => (ok === true ? '[PASS]' : ok === false ? '[FAIL]' : '[SKIP]');
      console.log(`ProofGate Offline Evidence Verifier (${isBundle ? 'Single-Receipt Bundle v1' : 'EvidencePack v1'})`);
      console.log(`  ${mark(result.valid)} Overall Cryptographic Integrity (verified=${result.verifiedCount})`);
      console.log(`  ${mark(result.checkpointVerified)} Gate Ed25519 & C2SP tlog-checkpoint`);
      console.log(`  ${mark(result.policySignatureVerified)} Dual-Key Policy Admin Binding`);
      if (previousCheckpoint) {
        const consOk = !result.failures.some((f) => f.code === 'CONSISTENCY_BROKEN');
        console.log(`  ${mark(consOk)} RFC 9162 O(log N) Append-Only Consistency`);
      }
      console.log(`  Merkle Root : ${result.merkleRootHash ?? 'n/a'}`);
      console.log(`  Chain Head  : ${result.actualHeadHash}`);
      if (result.failures.length > 0) {
        console.log('  Failures:');
        for (const f of result.failures) {
          console.log(`    - [${f.code}] (seq=${f.seq}) ${f.detail}`);
        }
      }
    }
    process.exit(result.valid ? 0 : 1);
  }

  if (cmd === 'tamper-demo') {
    const ledger = new EvidenceLedger();
    for (const p of buildDemoPresets()) inspectRequest(p.request, ledger);
    const clean = ledger.exportPack();
    const opts = {
      expectedAnchorHash: clean.chainHeadHash,
      expectedMerkleRootHash: clean.merkleRootHash,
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
      'split-view-equivocation',
    ] as const) {
      const sim = simulateTamperAttack(clean, atk);
      const check =
        atk === 'split-view-equivocation'
          ? verifyEvidencePack(sim.tamperedPack, {
              expectedSignerPubKeyHex: sim.simulatedSignerPubKeyHex,
              previousCheckpoint: sim.anchoredCheckpoint,
              requireNonEmpty: true,
            })
          : verifyEvidencePack(sim.tamperedPack, opts);
      console.log(`\nAttack: ${atk} — ${sim.attackDescription}`);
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
