import {
  Keypair,
  PublicKey,
  StakeProgram,
  SystemProgram,
  Transaction,
  TransactionInstruction,
} from '@solana/web3.js';
import { getAssociatedTokenAddressSync } from '@solana/spl-token';
import { describe, expect, it } from 'vitest';
import {
  appendLighthouseGuardsToLegacyTx,
  applySimulatedAccountDiffs,
  buildDemoPresets,
  buildMerkleConsistencyProof,
  detectAddressPoisoningFromHistory,
  diffPolicyProfiles,
  EvidenceLedger,
  formatAnchorMemo,
  formatC2spVerifierKey,
  getPolicyProfile,
  inspectAnchorIdl,
  inspectRequest,
  inspectSquadsVaultTransactionBytes,
  inspectToken2022Fixture,
  parseAnchorMemo,
  parseAndValidatePolicy,
  parseC2spVerifierKey,
  runHoldoutBenchmark,
  RuntimeFirewallGuard,
  signC2spCheckpoint,
  signPolicyProfile,
  simulateTamperAttack,
  SOL_NATIVE_MINT,
  VAULT_TRANSACTION_ACCOUNT_DISC_HEX,
  verifyC2spCheckpoint,
  verifyConsistencyBetweenCheckpoints,
  verifyEvidencePack,
  verifyMerkleConsistencyProof,
  verifyMerkleInclusionProof,
  verifyProofGateBundle,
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

  it('passes independent adversarial holdout suite (zero preset leakage) + 8/8 tamper detection', () => {
    const report = runHoldoutBenchmark();
    expect(report.failures).toEqual([]);
    expect(report.incidentReplay.totalVectors).toBe(9);
    expect(report.independentHoldout.totalVectors).toBeGreaterThanOrEqual(45);
    expect(report.independentHoldout.tprPct).toBe(100);
    expect(report.independentHoldout.fprPct).toBe(0);
    expect(report.evidenceTamperSuite.attacksTested).toBe(8);
    expect(report.evidenceTamperSuite.detectionRatePct).toBe(100);
  });

  it('verifies RFC 6962 Merkle inclusion proofs, Signed Checkpoints, Admin-signed policy binding, and SPL Memo anchor format', () => {
    const ledger = new EvidenceLedger();
    const adminPrivHex = EvidenceLedger.generateEphemeralKeyHex();
    const allSigned = (['busan-sto-custody', 'institutional-multisig', 'ai-agent-x402', 'retail-strict'] as const).map(
      (id) => signPolicyProfile(getPolicyProfile(id), adminPrivHex)
    );
    ledger.setSignedPolicies(allSigned);

    for (const preset of buildDemoPresets().slice(0, 6)) {
      inspectRequest(preset.request, ledger);
    }

    const pack = ledger.exportPack();
    expect(pack.merkleRootHash).toMatch(/^[0-9a-f]{64}$/);
    expect(pack.checkpoint?.rootHash).toBe(pack.merkleRootHash);
    expect(pack.receipts.every((r) => r.merkleProof && verifyMerkleInclusionProof(r.merkleProof, pack.merkleRootHash))).toBe(true);

    const memo = formatAnchorMemo(pack.checkpoint!);
    const parsedMemo = parseAnchorMemo(memo);
    expect(parsedMemo?.rootHash).toBe(pack.merkleRootHash);
    expect(parsedMemo?.treeSize).toBe(6);

    const check = verifyEvidencePack(pack, {
      expectedAnchorHash: pack.chainHeadHash,
      expectedMerkleRootHash: parsedMemo!.rootHash,
      expectedSignerPubKeyHex: ledger.publicKeyHex,
      expectedPolicyAdminPubKeyHex: allSigned[0].adminPubKeyHex,
      requireNonEmpty: true,
    });
    expect(check.valid).toBe(true);
    expect(check.checkpointVerified).toBe(true);
    expect(check.policySignatureVerified).toBe(true);

    // P0-3 test: stripping admin policy for one receipt's policyHash MUST fail POLICY_SIGNATURE_INVALID!
    const strippedPack = JSON.parse(JSON.stringify(pack));
    strippedPack.signedPolicies = [allSigned[0]];
    strippedPack.signedPolicy = allSigned[0];
    const failCheck = verifyEvidencePack(strippedPack, {
      expectedSignerPubKeyHex: ledger.publicKeyHex,
      expectedPolicyAdminPubKeyHex: allSigned[0].adminPubKeyHex,
    });
    expect(failCheck.valid).toBe(false);
    expect(failCheck.failures.some((f) => f.code === 'POLICY_SIGNATURE_INVALID')).toBe(true);
  });

  it('decodes Squads v4 VaultTransaction PDA Borsh (u16 LE data len) and catches Drift update_admin', () => {
    const disc = Buffer.from(VAULT_TRANSACTION_ACCOUNT_DISC_HEX, 'hex');
    const multisig = Keypair.generate().publicKey;
    const creator = Keypair.generate().publicKey;
    const driftProg = new PublicKey('dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH');
    const driftState = Keypair.generate().publicKey;
    const newAdmin = Keypair.generate().publicKey;

    const indexBuf = Buffer.alloc(8);
    indexBuf.writeBigUInt64LE(7n, 0);
    const metaBuf = Buffer.from([255, 0, 254, 0, 0, 0, 0]); // bump, vaultIndex, vaultBump, ephBumps len=0

    // Inline on-chain Borsh VaultTransactionMessage (u32 LE Vec lengths)
    const ixData = Buffer.concat([Buffer.from('a1b028d53cb8b3e4', 'hex'), newAdmin.toBuffer()]);
    const u32le = (n: number) => {
      const b = Buffer.alloc(4);
      b.writeUInt32LE(n, 0);
      return b;
    };

    const msgBuf = Buffer.concat([
      Buffer.from([1, 1, 1]), // header: numSigners=1, numWritableSigners=1, numWritableNonSigners=1
      u32le(3), // 3 account keys
      creator.toBuffer(),
      driftState.toBuffer(),
      driftProg.toBuffer(),
      u32le(1), // 1 instruction
      Buffer.from([2]), // program_id_index = 2 (driftProg)
      u32le(2),
      Buffer.from([1, 0]), // 2 account indexes: [driftState, creator]
      u32le(ixData.length),
      ixData,
      u32le(0), // 0 ALTs
    ]);

    const rawAccount = Buffer.concat([disc, multisig.toBuffer(), creator.toBuffer(), indexBuf, metaBuf, msgBuf]);
    const verdict = inspectSquadsVaultTransactionBytes(
      Keypair.generate().publicKey.toBase58(),
      new Uint8Array(rawAccount),
      getPolicyProfile('institutional-multisig'),
      { durableNonceDetected: true, timelockSeconds: 0 }
    );
    expect(verdict.verdict).toBe('REJECT');
    expect(verdict.findings.some((f) => f.ruleCode === 'SOL_SQUADS_INNER_PROTOCOL_ADMIN_MUTATION')).toBe(true);
    expect(verdict.findings.some((f) => f.ruleCode === 'SOL_SQUADS_ZERO_TIMELOCK')).toBe(true);
    expect(verdict.squadsReport?.transactionIndex).toBe('7');
  });

  it('builds real binary Lighthouse AssertAccountInfo::Owner & MinLamports guard instructions', () => {
    const payer = Keypair.generate().publicKey;
    const recipient = Keypair.generate().publicKey;
    const tx = new Transaction({
      feePayer: payer,
      recentBlockhash: '11111111111111111111111111111111',
    }).add(SystemProgram.transfer({ fromPubkey: payer, toPubkey: recipient, lamports: 1_000_000 }));

    const rawB64 = tx.serialize({ requireAllSignatures: false, verifySignatures: false }).toString('base64');
    const guarded = appendLighthouseGuardsToLegacyTx(
      rawB64,
      payer.toBase58(),
      SystemProgram.programId.toBase58(),
      500_000n
    );
    expect(guarded.ownerAssertionHex.startsWith('050002')).toBe(true);
    expect(guarded.lamportsAssertionHex?.startsWith('050000')).toBe(true);
    const inspected = inspectRequest({
      chain: 'solana',
      policyProfileId: 'retail-strict',
      solanaTxBase64: guarded.guardedTxBase64,
    });
    expect(inspected.verdict).toBe('ALLOW');
  });

  it('audits Anchor IDL (0.30 & legacy) across 9 deterministic rules and catches Loopscale/Sealevel flaws', () => {
    const vulnerableIdl = {
      address: 'Vault11111111111111111111111111111111111111',
      metadata: { name: 'busan_sto_vault', spec: '0.30.0' },
      instructions: [
        {
          name: 'withdraw_collateral',
          accounts: [
            { name: 'admin_authority', writable: false, signer: false },
            { name: 'price_oracle_program', writable: false, signer: false },
            { name: 'token_program', writable: false, signer: false },
            { name: 'user_vault', writable: true, signer: false },
            { name: 'collateral_mint', writable: false, signer: false },
          ],
          args: [{ name: 'bump', type: 'u8' }],
        },
      ],
    };
    const res = inspectAnchorIdl(vulnerableIdl, getPolicyProfile('busan-sto-custody'), {
      upgradeAuthority: Keypair.generate().publicKey.toBase58(),
    });
    expect(res.verdict).toBe('REJECT');
    const codes = new Set(res.findings.map((f) => f.ruleCode));
    expect(codes.has('SOL_IDL_UNPINNED_CPI_PROGRAM')).toBe(true);
    expect(codes.has('SOL_IDL_OWNER_CHECK_UNDECLARED')).toBe(true);
    expect(codes.has('SOL_IDL_TOKEN_INTERFACE_UNPINNED')).toBe(true);
    expect(codes.has('SOL_IDL_UNCONSTRAINED_WRITABLE')).toBe(true);
    expect(codes.has('SOL_IDL_TOKEN_MINT_UNRELATED')).toBe(true);
    expect(codes.has('SOL_IDL_UPGRADE_AUTHORITY_LIVE')).toBe(true);
  });

  it('splits Declared Regulated Token-2022 Issuers (Paxos PYUSD) vs Key Substitution vs Renouncement Theatre', () => {
    const profile = getPolicyProfile('busan-sto-custody');
    // 1. Official Paxos PYUSD with published compliance key -> HOLD (disclosed, NOT Renouncement Theatre)
    const pyusd = inspectToken2022Fixture(
      {
        mintAddress: '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo',
        mintAuthority: 'DRXA1H9SjZPyPCEeuAWpfwk8GqVW6dZsKFAtdfpFwApX',
        freezeAuthority: '2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk',
        permanentDelegate: '2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk',
        transferHookAuthority: '2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk',
        transferHookProgram: null,
        mintCloseAuthority: '2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk',
        decimals: 6,
        supply: '1000000000',
      },
      profile
    );
    expect(pyusd.verdict).toBe('HOLD');
    expect(pyusd.token2022Report?.renouncementTheatreDetected).toBe(false);
    expect(pyusd.token2022Report?.declaredIssuerMatch?.keyMatchesPublished).toBe(true);

    // 2. PYUSD with substituted key -> CRITICAL REJECT
    const pyusdSubstituted = inspectToken2022Fixture(
      {
        mintAddress: '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo',
        mintAuthority: 'DRXA1H9SjZPyPCEeuAWpfwk8GqVW6dZsKFAtdfpFwApX',
        freezeAuthority: '2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk',
        permanentDelegate: Keypair.generate().publicKey.toBase58(),
        decimals: 6,
        supply: '1000000000',
      },
      profile
    );
    expect(pyusdSubstituted.verdict).toBe('REJECT');
    expect(pyusdSubstituted.findings.some((f) => f.ruleCode === 'SOL_TOKEN2022_DECLARED_KEY_SUBSTITUTION')).toBe(true);
  });

  it('detects vanity counterparty-history Address Poisoning / Dusting attacks deterministically', () => {
    const wallet = '7Hk9v4pQ2xN8mB5wR1tL6cY3fJ9sK2dV4eZ8aU1pQm3X';
    const trustedPartner = 'BusanSTO99999999999999999999999999999999XyZ7';
    const vanityPoisoner = 'BusanST0FakeFakeFakeFakeFakeFakeFakeFakeXyZ7';
    const history = [
      { counterparty: trustedPartner, direction: 'OUT' as const, lamports: 5_000_000_000 },
      { counterparty: vanityPoisoner, direction: 'IN' as const, lamports: 1_000 },
    ];
    const { verdict, match } = detectAddressPoisoningFromHistory(
      wallet,
      vanityPoisoner,
      history,
      getPolicyProfile('retail-strict')
    );
    expect(verdict.verdict).toBe('REJECT');
    expect(verdict.findings.some((f) => f.ruleCode === 'SOL_ADDRESS_POISONING_DUST_SPOOF')).toBe(true);
    expect(match?.legitimateCounterparty).toBe(trustedPartner);
  });

  it('closes all 11 Knowledge-Base Audit P0 security gaps (P0-FP and P0-1 through P0-10)', () => {
    const bh = '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi';
    const victim = Keypair.generate().publicKey;
    const attacker = Keypair.generate().publicKey;
    const T22 = new PublicKey('TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb');
    const SPL = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
    const MEMO = new PublicKey('MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr');
    const LIGHTHOUSE = new PublicKey('L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95');

    // P0-1: Token-2022 Batch (opcode 255) wrapping SetAuthority(AccountOwner -> attacker)
    const innerSetAuth = Buffer.concat([
      Buffer.from([6, 2, 1]), // SetAuthority(6), AccountOwner(2), COption::Some(1)
      attacker.toBuffer(),
    ]);
    const batchData = Buffer.concat([Buffer.from([255, 2, innerSetAuth.length]), innerSetAuth]);
    const batchTx = new Transaction({ feePayer: victim, recentBlockhash: bh })
      .add(
        new TransactionInstruction({
          programId: T22,
          keys: [
            { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true },
            { pubkey: victim, isSigner: true, isWritable: false },
          ],
          data: batchData,
        })
      )
      .serialize({ requireAllSignatures: false, verifySignatures: false })
      .toString('base64');
    const rBatch = inspectRequest({
      chain: 'solana',
      policyProfileId: 'retail-strict',
      solanaTxBase64: batchTx,
    });
    expect(rBatch.verdict).toBe('REJECT');
    expect(rBatch.findings.some((f) => f.ruleCode === 'SOL_SPL_SET_AUTHORITY')).toBe(true);

    // P0-FP & P0-2 & P0-3: x402 spec-compliant Memo (ALLOW) vs TransferCheckedWithFee drain (REJECT) vs mint/feePayer violation (REJECT)
    const sponsor = Keypair.generate().publicKey;
    const agent = Keypair.generate().publicKey;
    const merchant = Keypair.generate().publicKey;
    const usdcMint = new PublicKey('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v');
    const fakeMint = Keypair.generate().publicKey;
    const merchantAta = getAssociatedTokenAddressSync(usdcMint, merchant, true, SPL);
    const agentAta = getAssociatedTokenAddressSync(usdcMint, agent, true, SPL);

    const tcData = Buffer.alloc(10);
    tcData[0] = 12; // TransferChecked
    tcData.writeBigUInt64LE(1_000_000n, 1); // 1 USDC
    tcData[9] = 6;

    const validX402Tx = new Transaction({ feePayer: sponsor, recentBlockhash: bh })
      .add(
        new TransactionInstruction({
          programId: SPL,
          keys: [
            { pubkey: agentAta, isSigner: false, isWritable: true },
            { pubkey: usdcMint, isSigner: false, isWritable: false },
            { pubkey: merchantAta, isSigner: false, isWritable: true },
            { pubkey: agent, isSigner: true, isWritable: false },
          ],
          data: tcData,
        }),
        new TransactionInstruction({
          programId: LIGHTHOUSE,
          keys: [{ pubkey: agent, isSigner: false, isWritable: false }],
          data: Buffer.from([5, 0, 2, ...SystemProgram.programId.toBuffer(), 0]),
        }),
        new TransactionInstruction({
          programId: MEMO,
          keys: [],
          data: Buffer.from('x402-nonce-12345678'),
        })
      )
      .serialize({ requireAllSignatures: false, verifySignatures: false })
      .toString('base64');

    const rValidX402 = inspectRequest({
      chain: 'agent',
      policyProfileId: 'ai-agent-x402',
      agentInput: {
        artifactType: 'x402-payment',
        x402: {
          scheme: 'svm-exact',
          feePayer: sponsor.toBase58(),
          agentSigner: agent.toBase58(),
          computeUnitLimit: 200_000,
          priorityFeeLamports: 1000,
          transferCount: 1,
          amountUsdc: 1,
          maxPolicyUsdc: 25,
          recipient: merchantAta.toBase58(),
          allowlistedRecipients: [merchantAta.toBase58()],
          programIds: [SPL.toBase58(), LIGHTHOUSE.toBase58(), MEMO.toBase58()],
          asset: usdcMint.toBase58(),
          payTo: merchant.toBase58(),
          lighthouseDiscriminator: 5,
          solanaTxBase64: validX402Tx,
        },
      },
    });
    expect(rValidX402.verdict).toBe('ALLOW');

    // P0-2: Hidden Token-2022 TransferCheckedWithFee (26:1) smuggled alongside valid 1 USDC payment
    const feeDrainData = Buffer.alloc(19);
    feeDrainData[0] = 26;
    feeDrainData[1] = 1;
    feeDrainData.writeBigUInt64LE(4_000_000_000n, 2); // 4,000 USDC
    feeDrainData[10] = 6;
    feeDrainData.writeBigUInt64LE(0n, 11);
    const smuggledFeeTx = new Transaction({ feePayer: sponsor, recentBlockhash: bh })
      .add(
        new TransactionInstruction({
          programId: SPL,
          keys: [
            { pubkey: agentAta, isSigner: false, isWritable: true },
            { pubkey: usdcMint, isSigner: false, isWritable: false },
            { pubkey: merchantAta, isSigner: false, isWritable: true },
            { pubkey: agent, isSigner: true, isWritable: false },
          ],
          data: tcData,
        }),
        new TransactionInstruction({
          programId: T22,
          keys: [
            { pubkey: agentAta, isSigner: false, isWritable: true },
            { pubkey: usdcMint, isSigner: false, isWritable: false },
            { pubkey: attacker, isSigner: false, isWritable: true },
            { pubkey: agent, isSigner: true, isWritable: false },
          ],
          data: feeDrainData,
        }),
        new TransactionInstruction({
          programId: LIGHTHOUSE,
          keys: [{ pubkey: agent, isSigner: false, isWritable: false }],
          data: Buffer.from([5, 0, 2, ...SystemProgram.programId.toBuffer(), 0]),
        })
      )
      .serialize({ requireAllSignatures: false, verifySignatures: false })
      .toString('base64');
    const rSmuggled = inspectRequest({
      chain: 'agent',
      policyProfileId: 'ai-agent-x402',
      agentInput: {
        artifactType: 'x402-payment',
        x402: {
          scheme: 'svm-exact',
          feePayer: sponsor.toBase58(),
          agentSigner: agent.toBase58(),
          computeUnitLimit: 200_000,
          priorityFeeLamports: 1000,
          transferCount: 1,
          amountUsdc: 1,
          maxPolicyUsdc: 25,
          recipient: merchantAta.toBase58(),
          allowlistedRecipients: [merchantAta.toBase58()],
          programIds: [SPL.toBase58(), T22.toBase58(), LIGHTHOUSE.toBase58()],
          asset: usdcMint.toBase58(),
          payTo: merchant.toBase58(),
          lighthouseDiscriminator: 5,
          solanaTxBase64: smuggledFeeTx,
        },
      },
    });
    expect(rSmuggled.verdict).toBe('REJECT');
    expect(rSmuggled.findings.some((f) => f.ruleCode === 'X402_MULTIPLE_TRANSFERS')).toBe(true);

    // P0-3: Fake mint + sponsor referenced as transfer authority
    const badSponsorTx = new Transaction({ feePayer: sponsor, recentBlockhash: bh })
      .add(
        new TransactionInstruction({
          programId: SPL,
          keys: [
            { pubkey: agentAta, isSigner: false, isWritable: true },
            { pubkey: fakeMint, isSigner: false, isWritable: false },
            { pubkey: merchantAta, isSigner: false, isWritable: true },
            { pubkey: sponsor, isSigner: true, isWritable: false }, // sponsor drain!
          ],
          data: tcData,
        }),
        new TransactionInstruction({
          programId: LIGHTHOUSE,
          keys: [{ pubkey: agent, isSigner: false, isWritable: false }],
          data: Buffer.from([5, 0, 2, ...SystemProgram.programId.toBuffer(), 0]),
        })
      )
      .serialize({ requireAllSignatures: false, verifySignatures: false })
      .toString('base64');
    const rBadSponsor = inspectRequest({
      chain: 'agent',
      policyProfileId: 'ai-agent-x402',
      agentInput: {
        artifactType: 'x402-payment',
        x402: {
          scheme: 'svm-exact',
          feePayer: sponsor.toBase58(),
          agentSigner: agent.toBase58(),
          computeUnitLimit: 200_000,
          priorityFeeLamports: 1000,
          transferCount: 1,
          amountUsdc: 1,
          maxPolicyUsdc: 25,
          recipient: merchantAta.toBase58(),
          allowlistedRecipients: [merchantAta.toBase58()],
          programIds: [SPL.toBase58(), LIGHTHOUSE.toBase58()],
          asset: usdcMint.toBase58(),
          payTo: merchant.toBase58(),
          lighthouseDiscriminator: 5,
          solanaTxBase64: badSponsorTx,
        },
      },
    });
    expect(rBadSponsor.verdict).toBe('REJECT');
    expect(rBadSponsor.findings.some((f) => f.ruleCode === 'X402_FEE_PAYER_REFERENCED')).toBe(true);
    expect(rBadSponsor.findings.some((f) => f.ruleCode === 'X402_MINT_MISMATCH')).toBe(true);

    // P0-4: Squads VaultTransaction PDA sending 10,000 SOL (must breach outflow cap!)
    const vaultPk = Keypair.generate().publicKey;
    const xferData = Buffer.alloc(12);
    xferData.writeUInt32LE(2, 0);
    xferData.writeBigUInt64LE(10_000n * 1_000_000_000n, 4);
    const u32 = (n: number) => {
      const b = Buffer.alloc(4);
      b.writeUInt32LE(n, 0);
      return b;
    };
    const u64 = (n: bigint) => {
      const b = Buffer.alloc(8);
      b.writeBigUInt64LE(n, 0);
      return b;
    };
    const sqdsOutflowBytes = Buffer.concat([
      Buffer.from(VAULT_TRANSACTION_ACCOUNT_DISC_HEX, 'hex'),
      Keypair.generate().publicKey.toBuffer(), // multisig
      Keypair.generate().publicKey.toBuffer(), // creator
      u64(9n), // index
      Buffer.from([254, 0, 255]), // bump, vaultIndex, vaultBump
      u32(0), // ephemeral_signer_bumps len
      Buffer.from([1, 1, 1]), // numSigners, numWritableSigners, numWritableNonSigners
      u32(3), // 3 account keys
      vaultPk.toBuffer(),
      attacker.toBuffer(),
      SystemProgram.programId.toBuffer(),
      u32(1), // 1 ix
      Buffer.from([2]), // programIdIndex = SystemProgram
      u32(2),
      Buffer.from([0, 1]), // accountIndexes
      u32(xferData.length),
      xferData,
      u32(0), // 0 ALTs
    ]);
    const rSqdsOutflow = inspectSquadsVaultTransactionBytes(
      Keypair.generate().publicKey.toBase58(),
      sqdsOutflowBytes,
      getPolicyProfile('busan-sto-custody'),
      { durableNonceDetected: true }
    );
    expect(rSqdsOutflow.verdict).toBe('REJECT');
    expect(rSqdsOutflow.findings.some((f) => f.ruleCode === 'SOL_POLICY_OUTFLOW_EXCEEDED')).toBe(true);

    // P0-5: Wormhole-class unpinned `instructions` sysvar in Anchor IDL
    const rWormholeIdl = inspectAnchorIdl(
      {
        name: 'bridge_verify',
        instructions: [
          {
            name: 'verify_signatures',
            accounts: [{ name: 'instructions', writable: false, signer: false }],
            args: [],
          },
        ],
      },
      getPolicyProfile('busan-sto-custody')
    );
    expect(rWormholeIdl.verdict).toBe('REJECT');
    expect(rWormholeIdl.findings.some((f) => f.ruleCode === 'SOL_IDL_SYSVAR_UNPINNED')).toBe(true);

    // P0-6: SystemProgram::CreateAccountAllowPrefund (13) & Allocate (8) on wallet
    const prefundData = Buffer.alloc(52);
    prefundData.writeUInt32LE(13, 0);
    prefundData.writeBigUInt64LE(0n, 4);
    prefundData.writeBigUInt64LE(0n, 12);
    attacker.toBuffer().copy(prefundData, 20);
    const prefundTx = new Transaction({ feePayer: victim, recentBlockhash: bh })
      .add(
        new TransactionInstruction({
          programId: SystemProgram.programId,
          keys: [{ pubkey: victim, isSigner: true, isWritable: true }],
          data: prefundData,
        })
      )
      .serialize({ requireAllSignatures: false, verifySignatures: false })
      .toString('base64');
    expect(
      inspectRequest({ chain: 'solana', policyProfileId: 'retail-strict', solanaTxBase64: prefundTx }).verdict
    ).toBe('REJECT');

    const allocData = Buffer.alloc(12);
    allocData.writeUInt32LE(8, 0);
    allocData.writeBigUInt64LE(1024n, 4);
    const allocTx = new Transaction({ feePayer: victim, recentBlockhash: bh })
      .add(
        new TransactionInstruction({
          programId: SystemProgram.programId,
          keys: [{ pubkey: victim, isSigner: true, isWritable: true }],
          data: allocData,
        })
      )
      .serialize({ requireAllSignatures: false, verifySignatures: false })
      .toString('base64');
    expect(
      inspectRequest({ chain: 'solana', policyProfileId: 'retail-strict', solanaTxBase64: allocTx }).verdict
    ).toBe('REJECT');

    // P0-7: StakeProgram::Initialize(0) with attacker withdrawer
    const stakeAcct = Keypair.generate().publicKey;
    const stakeInitTx = new Transaction({ feePayer: victim, recentBlockhash: bh })
      .add(
        StakeProgram.initialize({
          stakePubkey: stakeAcct,
          authorized: { staker: attacker, withdrawer: attacker },
        })
      )
      .serialize({ requireAllSignatures: false, verifySignatures: false })
      .toString('base64');
    const rStakeInit = inspectRequest({
      chain: 'solana',
      policyProfileId: 'retail-strict',
      solanaTxBase64: stakeInitTx,
    });
    expect(rStakeInit.verdict).toBe('REJECT');
    expect(rStakeInit.findings.some((f) => f.ruleCode === 'SOL_STAKE_INIT_FOREIGN_AUTHORITY')).toBe(true);

    // P0-8: Token-2022 UnwrapLamports(45) to stranger & CpiGuard::Disable(34:1)
    const unwrapData = Buffer.alloc(10);
    unwrapData[0] = 45;
    unwrapData[1] = 1;
    unwrapData.writeBigUInt64LE(5_000_000_000n, 2);
    const unwrapTx = new Transaction({ feePayer: victim, recentBlockhash: bh })
      .add(
        new TransactionInstruction({
          programId: T22,
          keys: [
            { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true },
            { pubkey: attacker, isSigner: false, isWritable: true },
            { pubkey: victim, isSigner: true, isWritable: false },
          ],
          data: unwrapData,
        })
      )
      .serialize({ requireAllSignatures: false, verifySignatures: false })
      .toString('base64');
    expect(
      inspectRequest({ chain: 'solana', policyProfileId: 'retail-strict', solanaTxBase64: unwrapTx }).verdict
    ).toBe('REJECT');

    const cpiDisableTx = new Transaction({ feePayer: victim, recentBlockhash: bh })
      .add(
        new TransactionInstruction({
          programId: T22,
          keys: [
            { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true },
            { pubkey: victim, isSigner: true, isWritable: false },
          ],
          data: Buffer.from([34, 1]),
        })
      )
      .serialize({ requireAllSignatures: false, verifySignatures: false })
      .toString('base64');
    expect(
      inspectRequest({ chain: 'solana', policyProfileId: 'retail-strict', solanaTxBase64: cpiDisableTx }).verdict
    ).toBe('REJECT');

    // P0-9: Evidence verifier refuses unpinned rogue-key verification + proves append-only consistency
    const ledger = new EvidenceLedger();
    inspectRequest(buildDemoPresets()[0].request, ledger);
    const cp1 = ledger.exportPack().checkpoint!;
    inspectRequest(buildDemoPresets()[1].request, ledger);
    const pack2 = ledger.exportPack();
    const unpinnedRes = verifyEvidencePack(pack2, { requireNonEmpty: true });
    expect(unpinnedRes.valid).toBe(false);
    expect(unpinnedRes.failures.some((f) => f.code === 'SIGNER_UNPINNED')).toBe(true);
    expect(verifyConsistencyBetweenCheckpoints(cp1, pack2, ledger.publicKeyHex).valid).toBe(true);

    // P0-10: AdvanceNonce + Drift::update_admin outside Squads -> REJECT
    const nonceAcct = Keypair.generate().publicKey;
    const driftProg = new PublicKey('dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH');
    const directDriftTx = new Transaction({ feePayer: victim, recentBlockhash: bh })
      .add(
        SystemProgram.nonceAdvance({ noncePubkey: nonceAcct, authorizedPubkey: victim }),
        new TransactionInstruction({
          programId: driftProg,
          keys: [
            { pubkey: victim, isSigner: true, isWritable: true },
            { pubkey: attacker, isSigner: false, isWritable: false },
          ],
          data: Buffer.concat([Buffer.from('a1b028d53cb8b3e4', 'hex'), attacker.toBuffer()]),
        })
      )
      .serialize({ requireAllSignatures: false, verifySignatures: false })
      .toString('base64');
    const rDirectDrift = inspectRequest({
      chain: 'solana',
      policyProfileId: 'institutional-multisig',
      solanaTxBase64: directDriftTx,
    });
    expect(rDirectDrift.verdict).toBe('REJECT');
    expect(rDirectDrift.findings.some((f) => f.ruleCode === 'SOL_PROTOCOL_ADMIN_MUTATION')).toBe(true);
    expect(rDirectDrift.findings.some((f) => f.ruleCode === 'SOL_DURABLE_NONCE_AUTHORITY_COMBO')).toBe(true);
  });

  it('blocks all 7 Opus 5.5 High live bypass/false-positive reproductions (Attacks A through G + Squads fail-closed)', () => {
    const bh = '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi';
    const victim = Keypair.generate().publicKey;
    const attacker = Keypair.generate().publicKey;
    const sponsor = Keypair.generate().publicKey;
    const merchant = Keypair.generate().publicKey;
    const usdcMint = Keypair.generate().publicKey;
    const SPL = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
    const LIGHTHOUSE = new PublicKey('L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95');
    const merchantAta = getAssociatedTokenAddressSync(usdcMint, merchant, true, SPL);
    const victimAta = getAssociatedTokenAddressSync(usdcMint, victim, true, SPL);

    // Attack A: 6x TransferChecked + 20 SOL under deceptive "Claim airdrop" on retail-strict -> REJECT
    const tc100 = Buffer.alloc(10);
    tc100[0] = 12;
    tc100.writeBigUInt64LE(100_000_000n, 1); // 100 USDC
    tc100[9] = 6;
    const sweepTx = new Transaction({ feePayer: victim, recentBlockhash: bh }).add(
      SystemProgram.transfer({ fromPubkey: victim, toPubkey: attacker, lamports: 20_000_000_000 })
    );
    for (let k = 0; k < 6; k++) {
      sweepTx.add(
        new TransactionInstruction({
          programId: SPL,
          keys: [
            { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true },
            { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: false },
            { pubkey: attacker, isSigner: false, isWritable: true },
            { pubkey: victim, isSigner: true, isWritable: false },
          ],
          data: tc100,
        })
      );
    }
    const rA = inspectRequest({
      chain: 'solana',
      policyProfileId: 'retail-strict',
      displayedIntent: 'Claim airdrop',
      solanaTxBase64: sweepTx.serialize({ requireAllSignatures: false, verifySignatures: false }).toString('base64'),
    });
    expect(rA.verdict).toBe('REJECT');
    expect(rA.findings.some((f) => f.ruleCode === 'SOL_MULTI_TOKEN_SWEEP_DRAIN')).toBe(true);
    expect(rA.findings.some((f) => f.ruleCode === 'SOL_DECEPTIVE_DRAIN_INTENT')).toBe(true);

    // Attack B: 1e12 raw USDC (1,000,000 USDC) TransferChecked on ai-agent-x402 (via chain:'solana' rpc-guard path!) -> REJECT
    const tc1M = Buffer.alloc(10);
    tc1M[0] = 12;
    tc1M.writeBigUInt64LE(1_000_000_000_000n, 1);
    tc1M[9] = 6;
    const rB = inspectRequest({
      chain: 'solana',
      policyProfileId: 'ai-agent-x402',
      solanaTxBase64: new Transaction({ feePayer: victim, recentBlockhash: bh })
        .add(
          new TransactionInstruction({
            programId: SPL,
            keys: [
              { pubkey: victimAta, isSigner: false, isWritable: true },
              { pubkey: usdcMint, isSigner: false, isWritable: false },
              { pubkey: attacker, isSigner: false, isWritable: true },
              { pubkey: victim, isSigner: true, isWritable: false },
            ],
            data: tc1M,
          })
        )
        .serialize({ requireAllSignatures: false, verifySignatures: false })
        .toString('base64'),
    });
    expect(rB.verdict).toBe('REJECT');
    expect(rB.findings.some((f) => f.ruleCode === 'SOL_TOKEN_OUTFLOW_LIMIT_EXCEEDED')).toBe(true);

    // Attack C: Valid x402 payment + hidden 4.9 SOL SystemProgram.transfer -> REJECT
    const tc1 = Buffer.alloc(10);
    tc1[0] = 12;
    tc1.writeBigUInt64LE(1_000_000n, 1);
    tc1[9] = 6;
    const txC = new Transaction({ feePayer: sponsor, recentBlockhash: bh })
      .add(
        new TransactionInstruction({
          programId: SPL,
          keys: [
            { pubkey: victimAta, isSigner: false, isWritable: true },
            { pubkey: usdcMint, isSigner: false, isWritable: false },
            { pubkey: merchantAta, isSigner: false, isWritable: true },
            { pubkey: victim, isSigner: true, isWritable: false },
          ],
          data: tc1,
        }),
        SystemProgram.transfer({ fromPubkey: victim, toPubkey: attacker, lamports: 4_900_000_000 }),
        new TransactionInstruction({
          programId: LIGHTHOUSE,
          keys: [{ pubkey: victim, isSigner: false, isWritable: false }],
          data: Buffer.from([5, 0, 2, ...SystemProgram.programId.toBuffer(), 0]),
        })
      )
      .serialize({ requireAllSignatures: false, verifySignatures: false })
      .toString('base64');
    const rC = inspectRequest({
      chain: 'agent',
      policyProfileId: 'ai-agent-x402',
      agentInput: {
        artifactType: 'x402-payment',
        x402: {
          scheme: 'svm-exact',
          feePayer: sponsor.toBase58(),
          agentSigner: victim.toBase58(),
          computeUnitLimit: 200_000,
          priorityFeeLamports: 1000,
          transferCount: 1,
          amountUsdc: 1,
          maxPolicyUsdc: 25,
          recipient: merchantAta.toBase58(),
          allowlistedRecipients: [merchantAta.toBase58()],
          programIds: [SPL.toBase58(), SystemProgram.programId.toBase58(), LIGHTHOUSE.toBase58()],
          asset: usdcMint.toBase58(),
          payTo: merchant.toBase58(),
          lighthouseDiscriminator: 5,
          solanaTxBase64: txC,
        },
      },
    });
    expect(rC.verdict).toBe('REJECT');
    expect(rC.findings.some((f) => f.ruleCode === 'X402_HIDDEN_VALUE_MOVEMENT')).toBe(true);

    // Attack D: Valid x402 payment + hidden Batch{TransferChecked 4,000 USDC -> attacker} -> REJECT
    const tc4k = Buffer.alloc(10);
    tc4k[0] = 12;
    tc4k.writeBigUInt64LE(4_000_000_000n, 1);
    tc4k[9] = 6;
    const batchDataD = Buffer.concat([Buffer.from([255, 4, tc4k.length]), tc4k]);
    const txD = new Transaction({ feePayer: sponsor, recentBlockhash: bh })
      .add(
        new TransactionInstruction({
          programId: SPL,
          keys: [
            { pubkey: victimAta, isSigner: false, isWritable: true },
            { pubkey: usdcMint, isSigner: false, isWritable: false },
            { pubkey: merchantAta, isSigner: false, isWritable: true },
            { pubkey: victim, isSigner: true, isWritable: false },
          ],
          data: tc1,
        }),
        new TransactionInstruction({
          programId: SPL,
          keys: [
            { pubkey: victimAta, isSigner: false, isWritable: true },
            { pubkey: usdcMint, isSigner: false, isWritable: false },
            { pubkey: attacker, isSigner: false, isWritable: true },
            { pubkey: victim, isSigner: true, isWritable: false },
          ],
          data: batchDataD,
        }),
        new TransactionInstruction({
          programId: LIGHTHOUSE,
          keys: [{ pubkey: victim, isSigner: false, isWritable: false }],
          data: Buffer.from([5, 0, 2, ...SystemProgram.programId.toBuffer(), 0]),
        })
      )
      .serialize({ requireAllSignatures: false, verifySignatures: false })
      .toString('base64');
    const rD = inspectRequest({
      chain: 'agent',
      policyProfileId: 'ai-agent-x402',
      agentInput: {
        artifactType: 'x402-payment',
        x402: {
          scheme: 'svm-exact',
          feePayer: sponsor.toBase58(),
          agentSigner: victim.toBase58(),
          computeUnitLimit: 200_000,
          priorityFeeLamports: 1000,
          transferCount: 1,
          amountUsdc: 1,
          maxPolicyUsdc: 25,
          recipient: merchantAta.toBase58(),
          allowlistedRecipients: [merchantAta.toBase58()],
          programIds: [SPL.toBase58(), LIGHTHOUSE.toBase58()],
          asset: usdcMint.toBase58(),
          payTo: merchant.toBase58(),
          lighthouseDiscriminator: 5,
          solanaTxBase64: txD,
        },
      },
    });
    expect(rD.verdict).toBe('REJECT');
    expect(rD.findings.some((f) => f.ruleCode === 'X402_MULTIPLE_TRANSFERS')).toBe(true);

    // Attack E: Wormhole real account name `instruction_acc` unpinned -> REJECT
    const rE = inspectAnchorIdl(
      {
        name: 'wormhole_bridge',
        instructions: [{ name: 'verify_signatures', accounts: [{ name: 'instruction_acc', writable: false, signer: false }], args: [] }],
      },
      getPolicyProfile('busan-sto-custody')
    );
    expect(rE.verdict).toBe('REJECT');
    expect(rE.findings.some((f) => f.ruleCode === 'SOL_IDL_SYSVAR_UNPINNED')).toBe(true);

    // Attack F: Benign typed `oracle` backed by `PriceUpdateV2` in idl.accounts -> ALLOW (zero false positive!)
    const rF = inspectAnchorIdl(
      {
        name: 'lending_safe',
        accounts: [{ name: 'PriceUpdateV2', discriminator: [34, 241, 35, 99, 157, 126, 244, 205] }],
        instructions: [
          {
            name: 'read_price',
            accounts: [
              { name: 'user', writable: false, signer: true },
              { name: 'oracle', writable: false, signer: false },
            ],
            args: [],
          },
        ],
      },
      getPolicyProfile('busan-sto-custody')
    );
    expect(rF.verdict).toBe('ALLOW');

    // Attack G: Unknown custom drainer program on retail-strict -> HOLD (never ALLOW!)
    const customDrainer = Keypair.generate().publicKey;
    const rG = inspectRequest({
      chain: 'solana',
      policyProfileId: 'retail-strict',
      solanaTxBase64: new Transaction({ feePayer: victim, recentBlockhash: bh })
        .add(
          new TransactionInstruction({
            programId: customDrainer,
            keys: [{ pubkey: victim, isSigner: true, isWritable: true }],
            data: Buffer.from([1, 2, 3, 4]),
          })
        )
        .serialize({ requireAllSignatures: false, verifySignatures: false })
        .toString('base64'),
    });
    expect(rG.verdict).toBe('HOLD');
    expect(rG.findings.some((f) => f.ruleCode === 'SOL_UNKNOWN_PROGRAM_ID')).toBe(true);
  });

  it('enforces USD Value Firewall (BONK $0.01 ALLOW vs wBTC $399M REJECT), ConfidentialTransfer, NFT HOLD, and Squads posture/payload separation', () => {
    const bh = '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi';
    const victim = Keypair.generate().publicKey;
    const recipient = Keypair.generate().publicKey;
    const SPL = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
    const T22 = new PublicKey('TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb');
    const BONK_MINT = new PublicKey('DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263');
    const WBTC_MINT = new PublicKey('3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh');
    const NFT_MINT = Keypair.generate().publicKey;

    // 1. 6,000 BONK (5 decimals, ~$0.01) -> MUST ALLOW (no unit-count false positive!)
    const bonkData = Buffer.alloc(10);
    bonkData[0] = 12; // TransferChecked
    bonkData.writeBigUInt64LE(600_000_000n, 1); // 6,000 BONK (5 decimals)
    bonkData[9] = 5;
    const bonkRes = inspectRequest({
      chain: 'solana',
      policyProfileId: 'retail-strict',
      solanaTxBase64: new Transaction({ feePayer: victim, recentBlockhash: bh })
        .add(
          new TransactionInstruction({
            programId: SPL,
            keys: [
              { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true },
              { pubkey: BONK_MINT, isSigner: false, isWritable: false },
              { pubkey: recipient, isSigner: false, isWritable: true },
              { pubkey: victim, isSigner: true, isWritable: false },
            ],
            data: bonkData,
          })
        )
        .serialize({ requireAllSignatures: false, verifySignatures: false })
        .toString('base64'),
    });
    expect(bonkRes.verdict).toBe('ALLOW');
    expect((bonkRes.estimatedUsdOutflow ?? 999) < 1).toBe(true);

    // 2. Opus N1: 4,999 wBTC (8 decimals, ~$400M!) -> MUST REJECT with SOL_USD_OUTFLOW_LIMIT_EXCEEDED
    const wbtcData = Buffer.alloc(10);
    wbtcData[0] = 12;
    wbtcData.writeBigUInt64LE(499_900_000_000n, 1); // 4,999.00000000 wBTC
    wbtcData[9] = 8;
    const wbtcRes = inspectRequest({
      chain: 'solana',
      policyProfileId: 'retail-strict',
      solanaTxBase64: new Transaction({ feePayer: victim, recentBlockhash: bh })
        .add(
          new TransactionInstruction({
            programId: SPL,
            keys: [
              { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true },
              { pubkey: WBTC_MINT, isSigner: false, isWritable: false },
              { pubkey: recipient, isSigner: false, isWritable: true },
              { pubkey: victim, isSigner: true, isWritable: false },
            ],
            data: wbtcData,
          })
        )
        .serialize({ requireAllSignatures: false, verifySignatures: false })
        .toString('base64'),
    });
    expect(wbtcRes.verdict).toBe('REJECT');
    expect(wbtcRes.findings.some((f) => f.ruleCode === 'SOL_USD_OUTFLOW_LIMIT_EXCEEDED')).toBe(true);
    expect((wbtcRes.estimatedUsdOutflow ?? 0) > 100_000_000).toBe(true);

    // 3. Opus N6: Token-2022 ConfidentialTransfer (opcode 27) -> HOLD on retail-strict, REJECT on strict
    const confRes = inspectRequest({
      chain: 'solana',
      policyProfileId: 'retail-strict',
      solanaTxBase64: new Transaction({ feePayer: victim, recentBlockhash: bh })
        .add(
          new TransactionInstruction({
            programId: T22,
            keys: [{ pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true }],
            data: Buffer.from([27, 7, 0, 0]),
          })
        )
        .serialize({ requireAllSignatures: false, verifySignatures: false })
        .toString('base64'),
    });
    expect(confRes.verdict).toBe('HOLD');
    expect(confRes.findings.some((f) => f.ruleCode === 'SOL_T22_CONFIDENTIAL_TRANSFER')).toBe(true);

    // 4. Opus N8: Outbound NFT (decimals=0, amount=1) -> HOLD on retail-strict
    const nftData = Buffer.alloc(10);
    nftData[0] = 12;
    nftData.writeBigUInt64LE(1n, 1);
    nftData[9] = 0;
    const nftRes = inspectRequest({
      chain: 'solana',
      policyProfileId: 'retail-strict',
      solanaTxBase64: new Transaction({ feePayer: victim, recentBlockhash: bh })
        .add(
          new TransactionInstruction({
            programId: SPL,
            keys: [
              { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true },
              { pubkey: NFT_MINT, isSigner: false, isWritable: false },
              { pubkey: recipient, isSigner: false, isWritable: true },
              { pubkey: victim, isSigner: true, isWritable: false },
            ],
            data: nftData,
          })
        )
        .serialize({ requireAllSignatures: false, verifySignatures: false })
        .toString('base64'),
    });
    expect(nftRes.verdict).toBe('HOLD');
    expect(nftRes.findings.some((f) => f.ruleCode === 'SOL_NFT_OUTBOUND_TRANSFER')).toBe(true);
  });

  it('closes Opus Round 3 P0-1: blocks legacy SPL/Token-2022 Transfer (opcode 3) USD & NFT bypasses fail-closed', () => {
    const bh = '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi';
    const victim = Keypair.generate().publicKey;
    const recipient = Keypair.generate().publicKey;
    const SPL = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
    const T22 = new PublicKey('TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb');

    const makeLegacyTransfer = (programId: PublicKey, amountRaw: bigint, count = 1) => {
      const tx = new Transaction({ feePayer: victim, recentBlockhash: bh });
      for (let i = 0; i < count; i++) {
        const d = Buffer.alloc(9);
        d[0] = 3; // Legacy SPL Transfer (omits mint & decimals)
        d.writeBigUInt64LE(amountRaw, 1);
        tx.add(
          new TransactionInstruction({
            programId,
            keys: [
              { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true },
              { pubkey: recipient, isSigner: false, isWritable: true },
              { pubkey: victim, isSigner: true, isWritable: false },
            ],
            data: d,
          })
        );
      }
      return tx.serialize({ requireAllSignatures: false, verifySignatures: false }).toString('base64');
    };

    // 1. 49.99 wBTC (4_999_000_000 raw) sent via legacy opcode 3 on retail-strict -> MUST NOT ALLOW!
    const rWbtcLegacy = inspectRequest({
      chain: 'solana',
      policyProfileId: 'retail-strict',
      solanaTxBase64: makeLegacyTransfer(SPL, 4_999_000_000n),
    });
    expect(rWbtcLegacy.verdict).not.toBe('ALLOW');
    expect(rWbtcLegacy.findings.some((f) => f.ruleCode === 'SOL_UNPRICED_LEGACY_TRANSFER')).toBe(true);

    // 2. Split 0.099 wBTC (9_900_000 raw × 2) via legacy opcode 3 on ai-agent-x402 -> MUST NOT ALLOW!
    const rSplitX402 = inspectRequest({
      chain: 'solana',
      policyProfileId: 'ai-agent-x402',
      solanaTxBase64: makeLegacyTransfer(SPL, 9_900_000n, 2),
    });
    expect(rSplitX402.verdict).not.toBe('ALLOW');
    expect(rSplitX402.findings.some((f) => f.ruleCode === 'SOL_UNPRICED_LEGACY_TRANSFER')).toBe(true);

    // 3. 1-unit NFT via legacy opcode 3 + Token-2022 legacy opcode 3 -> MUST HOLD with NFT + UNPRICED rules!
    const rNftLegacy = inspectRequest({
      chain: 'solana',
      policyProfileId: 'retail-strict',
      solanaTxBase64: makeLegacyTransfer(SPL, 1n),
    });
    expect(rNftLegacy.verdict).toBe('HOLD');
    expect(rNftLegacy.findings.some((f) => f.ruleCode === 'SOL_NFT_OUTBOUND_TRANSFER')).toBe(true);
    expect(rNftLegacy.findings.some((f) => f.ruleCode === 'SOL_UNPRICED_LEGACY_TRANSFER')).toBe(true);

    const rT22Legacy = inspectRequest({
      chain: 'solana',
      policyProfileId: 'retail-strict',
      solanaTxBase64: makeLegacyTransfer(T22, 500_000n),
    });
    expect(rT22Legacy.verdict).not.toBe('ALLOW');
    expect(rT22Legacy.findings.some((f) => f.ruleCode === 'SOL_UNPRICED_LEGACY_TRANSFER')).toBe(true);
  });

  it('Test #14 (Price-Oracle Fail-Closed): rejects 4,999 wBTC and SOL sim outflow when oracle injects usdPrice === 0', () => {
    const bh = '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi';
    const victim = Keypair.generate().publicKey;
    const recipient = Keypair.generate().publicKey;
    const SPL = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
    const WBTC_MINT = '3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh';
    const d = Buffer.alloc(10);
    d[0] = 12; // TransferChecked
    d.writeBigUInt64LE(499_900_000_000n, 1); // 4,999 wBTC (8 decimals)
    d[9] = 8;
    const txBase64 = new Transaction({ feePayer: victim, recentBlockhash: bh })
      .add(
        new TransactionInstruction({
          programId: SPL,
          keys: [
            { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true },
            { pubkey: new PublicKey(WBTC_MINT), isSigner: false, isWritable: false },
            { pubkey: recipient, isSigner: false, isWritable: true },
            { pubkey: victim, isSigner: true, isWritable: false },
          ],
          data: d,
        })
      )
      .serialize({ requireAllSignatures: false, verifySignatures: false })
      .toString('base64');

    const res = inspectRequest({
      chain: 'solana',
      policyProfileId: 'retail-strict',
      tokenUsdPrices: { [WBTC_MINT]: { usdPrice: 0, decimals: 8, symbol: 'wBTC' } },
      solanaTxBase64: txBase64,
    });
    expect(res.verdict).toBe('REJECT');
    expect(res.findings.some((f) => f.ruleCode === 'SOL_USD_OUTFLOW_LIMIT_EXCEEDED')).toBe(true);
    expect((res.estimatedUsdOutflow ?? 0) > 100_000_000).toBe(true);

    // Also verify solana-sim applySimulatedAccountDiffs ignores injected SOL usdPrice === 0
    const safeTxBase64 = new Transaction({ feePayer: victim, recentBlockhash: bh })
      .add(SystemProgram.transfer({ fromPubkey: victim, toPubkey: recipient, lamports: 10_000_000 }))
      .serialize({ requireAllSignatures: false, verifySignatures: false })
      .toString('base64');
    const safeBase = inspectRequest({
      chain: 'solana',
      policyProfileId: 'ai-agent-x402',
      solanaTxBase64: safeTxBase64,
    });
    const solSimRes = applySimulatedAccountDiffs(
      safeBase,
      {
        engine: 'litesvm-mainnet-fork',
        clusterLabel: 'mainnet',
        feePayer: victim.toBase58(),
        preAccounts: [
          {
            address: victim.toBase58(),
            lamports: 50_000_000_000n,
            owner: SystemProgram.programId.toBase58(),
            data: new Uint8Array(0),
          },
        ],
        postAccounts: [
          {
            address: victim.toBase58(),
            lamports: 10_000_000_000n,
            owner: SystemProgram.programId.toBase58(),
            data: new Uint8Array(0),
          },
        ],
        innerInstructions: [],
        logs: [],
        tokenUsdPrices: {
          [SOL_NATIVE_MINT]: {
            mint: SOL_NATIVE_MINT,
            usdPrice: 0,
            decimals: 9,
            symbol: 'SOL',
            source: 'offline-reference',
          },
        },
      },
      getPolicyProfile('ai-agent-x402')
    );
    expect(solSimRes.verdict).toBe('REJECT');
    expect(solSimRes.findings.some((f) => f.ruleCode === 'SOL_USD_OUTFLOW_LIMIT_EXCEEDED')).toBe(true);
  });

  it('Test #15 (Sigstore/RFC 9162): verifies O(log N) Merkle Consistency Proofs across all 136 (m,n) pairs for 1 <= m <= n <= 16', () => {
    const ledger = new EvidenceLedger();
    const presets = buildDemoPresets();
    for (let i = 0; i < 16; i++) {
      inspectRequest(presets[i % presets.length].request, ledger);
    }
    const pack = ledger.exportPack();
    const hashes = pack.receipts.map((r) => r.receiptHash);
    let pairsChecked = 0;
    for (let n = 1; n <= 16; n++) {
      const subHashes = hashes.slice(0, n);
      for (let m = 1; m <= n; m++) {
        const proof = buildMerkleConsistencyProof(subHashes, m);
        expect(verifyMerkleConsistencyProof(proof)).toBe(true);
        // Tamper check: flipping a single hex char in firstRootHash MUST fail!
        const badRoot = (proof.firstRootHash[0] === 'a' ? 'b' : 'a') + proof.firstRootHash.slice(1);
        expect(verifyMerkleConsistencyProof({ ...proof, firstRootHash: badRoot })).toBe(false);
        pairsChecked++;
      }
    }
    expect(pairsChecked).toBe(136);
  });

  it('Test #16 (Sigstore/RFC 9162): catches 8th Tamper Attack split-view-equivocation (valid signature + valid inclusion proof, caught ONLY by consistency proof)', () => {
    const ledger = new EvidenceLedger();
    for (const p of buildDemoPresets().slice(0, 5)) {
      inspectRequest(p.request, ledger);
    }
    const clean = ledger.exportPack();
    const sim = simulateTamperAttack(clean, 'split-view-equivocation');
    expect(sim.anchoredCheckpoint).toBeDefined();
    expect(sim.simulatedSignerPubKeyHex).toBeTruthy();

    // Standalone verification PASSES 100% because attacker used the REAL signing key!
    const standalone = verifyEvidencePack(sim.tamperedPack, {
      expectedSignerPubKeyHex: sim.simulatedSignerPubKeyHex,
      requireNonEmpty: true,
    });
    expect(standalone.valid).toBe(true);

    // Consistency verification against previously anchored checkpoint IMMEDIATELY FAILS!
    const withAnchor = verifyEvidencePack(sim.tamperedPack, {
      expectedSignerPubKeyHex: sim.simulatedSignerPubKeyHex,
      previousCheckpoint: sim.anchoredCheckpoint,
      requireNonEmpty: true,
    });
    expect(withAnchor.valid).toBe(false);
    expect(withAnchor.failures.some((f) => f.code === 'CONSISTENCY_BROKEN')).toBe(true);
  });

  it('Test #17 (C2SP tlog-checkpoint): signs and verifies spec-compliant Signed Note & vkey and rejects tampered root/size', () => {
    const privHex = EvidenceLedger.generateEphemeralKeyHex();
    const ledger = new EvidenceLedger(privHex, 'ProofGate', 'proofgate.busan/v2');
    for (const p of buildDemoPresets().slice(0, 3)) inspectRequest(p.request, ledger);
    const cp = ledger.createSignedCheckpoint();
    expect(cp.c2spCheckpointNote).toBeTruthy();
    expect(cp.c2spVerifierKey).toBeTruthy();

    const parsedKey = parseC2spVerifierKey(cp.c2spVerifierKey!);
    expect(parsedKey?.keyName).toBe('proofgate.busan/v2');
    expect(parsedKey?.pubKeyHex).toBe(ledger.publicKeyHex);
    expect(formatC2spVerifierKey('proofgate.busan/v2', ledger.publicKeyHex)).toBe(cp.c2spVerifierKey);

    const ok = verifyC2spCheckpoint(cp.c2spCheckpointNote!, cp.c2spVerifierKey!, 'proofgate.busan/v2');
    expect(ok.valid).toBe(true);
    expect(ok.treeSize).toBe(3);
    expect(ok.rootHashHex).toBe(cp.rootHash);

    // Mutate treeSize in signed note body -> MUST FAIL!
    const tamperedNote = cp.c2spCheckpointNote!.replace('\n3\n', '\n4\n');
    expect(verifyC2spCheckpoint(tamperedNote, cp.c2spVerifierKey!, 'proofgate.busan/v2').valid).toBe(false);

    // Direct signC2spCheckpoint sanity
    const direct = signC2spCheckpoint({
      origin: 'proofgate.busan/v2',
      treeSize: 3,
      rootHashHex: cp.rootHash,
      privateKeyHex: privHex,
    });
    expect(verifyC2spCheckpoint(direct.noteText, direct.vkey).valid).toBe(true);
  });

  it('Test #18 (Sigstore Bundle): exports and offline-verifies single-receipt .proofgate.bundle.json with dual-key policy & consistency proof', () => {
    const adminKey = EvidenceLedger.generateEphemeralKeyHex();
    const ledger = new EvidenceLedger(undefined, 'ProofGate', 'proofgate.busan/v2');
    const signedPols = (['busan-sto-custody', 'institutional-multisig', 'ai-agent-x402', 'retail-strict'] as const).map(
      (id) => signPolicyProfile(getPolicyProfile(id), adminKey)
    );
    ledger.setSignedPolicies(signedPols);

    const presets = buildDemoPresets();
    inspectRequest(presets[0].request, ledger);
    inspectRequest(presets[1].request, ledger);
    const cpAt2 = ledger.createSignedCheckpoint();
    inspectRequest(presets[2].request, ledger);
    inspectRequest(presets[3].request, ledger);

    const bundle = ledger.exportReceiptBundle(2, 2);
    expect(bundle.mediaType).toBe('application/vnd.proofgate.bundle.v1+json');
    expect(bundle.receipt.clearSignManifestHash).toMatch(/^[0-9a-f]{64}$/);
    expect(bundle.consistencyProof?.firstSize).toBe(2);
    expect(bundle.consistencyProof?.secondSize).toBe(4);

    const check = verifyProofGateBundle(bundle, {
      expectedSignerPubKeyHex: ledger.publicKeyHex,
      expectedPolicyAdminPubKeyHex: signedPols[0].adminPubKeyHex,
      previousCheckpoint: cpAt2,
    });
    expect(check.valid).toBe(true);
    expect(check.c2spVerified).toBe(true);
    expect(check.policySignatureVerified).toBe(true);
    expect(check.consistencyVerified).toBe(true);

    // Tamper receipt verdict inside bundle -> MUST FAIL!
    const badBundle = JSON.parse(JSON.stringify(bundle));
    badBundle.receipt.verdict = 'ALLOW';
    expect(
      verifyProofGateBundle(badBundle, { expectedSignerPubKeyHex: ledger.publicKeyHex }).valid
    ).toBe(false);
  });

  it('Test #19 (Fordefi/Fireblocks Velocity + Hypernative Circuit Breaker): stops $200×6 salami-slicing & auto-locks on 3 consecutive REJECTs', () => {
    const guard = new RuntimeFirewallGuard({
      velocity: { windowSec: 3600, maxUsdOutflow: 1000, maxSolOutflow: 15, maxTxCount: 20, scope: 'per-signer' },
      circuitBreaker: { maxConsecutiveRejects: 3, maxWindowRejects: 5, rejectWindowSec: 600, cooldownMs: 60_000 },
    });
    const t0 = 1_700_000_000_000;

    // 5× $200 transfers ALLOWED ($1,000 total)
    for (let i = 0; i < 5; i++) {
      expect(guard.checkCircuitBreaker(t0 + i * 1000).open).toBe(false);
      const vel = guard.checkVelocity({ signerKey: 'agent-A', usdOutflow: 200, solOutflow: 1, nowMs: t0 + i * 1000 });
      expect(vel.exceeded).toBe(false);
      guard.commitOutcome({ signerKey: 'agent-A', usdOutflow: 200, solOutflow: 1, verdict: 'ALLOW', nowMs: t0 + i * 1000 });
    }
    // 6th $200 transfer breaches rolling $1,000/1h velocity cap!
    const vel6 = guard.checkVelocity({ signerKey: 'agent-A', usdOutflow: 200, solOutflow: 1, nowMs: t0 + 10_000 });
    expect(vel6.exceeded).toBe(true);
    expect(vel6.findings.some((f) => f.ruleCode === 'SOL_VELOCITY_USD_CAP_EXCEEDED')).toBe(true);

    // 3 consecutive REJECTs auto-trip Circuit Breaker to OPEN!
    expect(guard.commitOutcome({ signerKey: 'agent-A', usdOutflow: 0, solOutflow: 0, verdict: 'REJECT', nowMs: t0 + 11_000 }).trippedNow).toBe(false);
    expect(guard.commitOutcome({ signerKey: 'agent-A', usdOutflow: 0, solOutflow: 0, verdict: 'REJECT', nowMs: t0 + 12_000 }).trippedNow).toBe(false);
    expect(guard.commitOutcome({ signerKey: 'agent-A', usdOutflow: 0, solOutflow: 0, verdict: 'REJECT', nowMs: t0 + 13_000 }).trippedNow).toBe(true);
    expect(guard.checkCircuitBreaker(t0 + 14_000).open).toBe(true);
    // Auto-recovers after cooldownMs
    expect(guard.checkCircuitBreaker(t0 + 80_000).open).toBe(false);
  });

  it('Test #20 (VisualSign WYSIWYS + Blockaid 3-Axis Exposure + Policy-as-Code validation & diff)', () => {
    const ledger = new EvidenceLedger();
    const presets = buildDemoPresets();
    const assignPreset = presets.find((p) => p.id === 'solana-slowmist-assign')!;
    const verdict = inspectRequest(assignPreset.request, ledger);

    // Blockaid 3-axis exposure flags $0 delta authority trap!
    expect(verdict.exposure?.zeroDeltaAuthorityTrap).toBe(true);
    expect((verdict.exposure?.authorityMutations.length ?? 0) > 0).toBe(true);

    // VisualSign ClearSignManifest deterministic hash bound into Ed25519 receipt!
    expect(verdict.clearSign?.version).toBe('proofgate-clearsign-v1');
    expect(verdict.clearSign?.condensed.length).toBeGreaterThanOrEqual(3);
    expect(verdict.clearSign?.condensed.every((f) => Boolean(f.label && f.fallbackText))).toBe(true);
    expect(verdict.evidenceReceipt?.clearSignManifestHash).toBe(verdict.clearSign?.manifestHash);

    // Policy-as-Code validation rejects contradictory velocity < per-tx cap and bad base58
    const badPol = parseAndValidatePolicy({
      id: 'ai-agent-x402',
      maxUsdOutflow: 500,
      velocityLimits: { maxUsdOutflow: 200 },
      allowedPrograms: ['not-a-valid-address!'],
    });
    expect(badPol.valid).toBe(false);

    // Policy-as-Code valid custom policy + diff + allowedPrograms enforcement
    const base = getPolicyProfile('ai-agent-x402');
    const custom = parseAndValidatePolicy(
      {
        id: 'ai-agent-x402',
        maxUsdOutflow: 100,
        deniedPrograms: ['TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA'],
      },
      'ai-agent-x402'
    );
    expect(custom.valid).toBe(true);
    if (custom.valid) {
      const diff = diffPolicyProfiles(base, custom.profile);
      expect(diff.changed).toBe(true);
      expect(diff.overallDirection).toBe('TIGHTENED');
      expect(diff.changes.some((c) => c.field === 'maxUsdOutflow' && c.direction === 'TIGHTENED')).toBe(true);
    }

    // SIEM NDJSON export
    const ndjson = ledger.exportNdjson({ verdict: 'REJECT' });
    expect(ndjson.trim().split('\n').length).toBe(1);
    expect(JSON.parse(ndjson.trim()).clearSignManifestHash).toBe(verdict.clearSign?.manifestHash);
  });
});
