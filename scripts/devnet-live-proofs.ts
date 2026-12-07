import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import {
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  sendAndConfirmTransaction,
  SystemProgram,
  Transaction,
  TransactionInstruction,
} from '@solana/web3.js';
import {
  AuthorityType,
  createInitializeMint2Instruction,
  createInitializePermanentDelegateInstruction,
  createSetAuthorityInstruction,
  ExtensionType,
  getMintLen,
  TOKEN_2022_PROGRAM_ID,
} from '@solana/spl-token';
import {
  buildDemoPresets,
  EvidenceLedger,
  formatAnchorMemo,
  getPolicyProfile,
  inspectLiveToken2022Mint,
  inspectRequest,
  signPolicyProfile,
  verifyEvidencePack,
} from '@proofgate/core';

const MEMO_PROGRAM_ID = new PublicKey('MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr');
const DEVNET_RPCS = [
  process.env.SOLANA_DEVNET_RPC,
  'https://api.devnet.solana.com',
].filter(Boolean) as string[];

async function fundDevnetKeypair(conn: Connection, payer: Keypair): Promise<boolean> {
  for (const amount of [1 * LAMPORTS_PER_SOL, 0.5 * LAMPORTS_PER_SOL, 0.2 * LAMPORTS_PER_SOL]) {
    try {
      const sig = await conn.requestAirdrop(payer.publicKey, amount);
      const latest = await conn.getLatestBlockhash('confirmed');
      await conn.confirmTransaction({ signature: sig, ...latest }, 'confirmed');
      const bal = await conn.getBalance(payer.publicKey);
      if (bal > 0) {
        console.log(`Airdropped ${(bal / LAMPORTS_PER_SOL).toFixed(3)} SOL to ${payer.publicKey.toBase58()}`);
        return true;
      }
    } catch (e) {
      console.warn(`Airdrop attempt failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  return false;
}

async function main() {
  const rpcUrl = DEVNET_RPCS[0];
  const conn = new Connection(rpcUrl, 'confirmed');
  const keyPath = join(homedir(), '.proofgate-devnet-deployer.json');
  const payer = existsSync(keyPath)
    ? Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(keyPath, 'utf8')) as number[]))
    : Keypair.generate();

  console.log(`Using Devnet RPC: ${rpcUrl}`);
  console.log(`Devnet deployer: ${payer.publicKey.toBase58()}`);

  const existingBal = await conn.getBalance(payer.publicKey);
  if (existingBal > 50_000_000) {
    console.log(`Existing Devnet balance: ${(existingBal / LAMPORTS_PER_SOL).toFixed(4)} SOL ✓`);
  } else {
    const funded = await fundDevnetKeypair(conn, payer);
    if (!funded) {
      console.error('Devnet wallet needs test SOL from https://faucet.solana.com');
      process.exit(2);
    }
  }

  // 1. Deploy REAL Devnet Token-2022 "Busan Marine STO" Renouncement-Theatre Mint
  //    MintAuthority = NULL (revoked!), FreezeAuthority = NULL (revoked!), PermanentDelegate = ACTIVE!
  const stoMint = Keypair.generate();
  const permanentDelegate = Keypair.generate();
  const mintLen = getMintLen([ExtensionType.PermanentDelegate]);
  const rent = await conn.getMinimumBalanceForRentExemption(mintLen);

  const createMintTx = new Transaction().add(
    SystemProgram.createAccount({
      fromPubkey: payer.publicKey,
      newAccountPubkey: stoMint.publicKey,
      space: mintLen,
      lamports: rent,
      programId: TOKEN_2022_PROGRAM_ID,
    }),
    createInitializePermanentDelegateInstruction(
      stoMint.publicKey,
      permanentDelegate.publicKey,
      TOKEN_2022_PROGRAM_ID
    ),
    createInitializeMint2Instruction(
      stoMint.publicKey,
      6,
      payer.publicKey,
      null, // FreezeAuthority = revoked
      TOKEN_2022_PROGRAM_ID
    ),
    createSetAuthorityInstruction(
      stoMint.publicKey,
      payer.publicKey,
      AuthorityType.MintTokens,
      null, // MintAuthority = revoked (Renouncement Theatre!)
      [],
      TOKEN_2022_PROGRAM_ID
    )
  );

  const mintTxSig = await sendAndConfirmTransaction(conn, createMintTx, [payer, stoMint], {
    commitment: 'confirmed',
  });
  console.log(`[LIVE DEVNET 1] Deployed Token-2022 Renouncement-Theatre Mint:`);
  console.log(`  Mint    : ${stoMint.publicKey.toBase58()}`);
  console.log(`  PermDel : ${permanentDelegate.publicKey.toBase58()}`);
  console.log(`  Solscan : https://solscan.io/token/${stoMint.publicKey.toBase58()}?cluster=devnet`);
  console.log(`  Tx      : https://solscan.io/tx/${mintTxSig}?cluster=devnet`);

  // Verify live via inspectLiveToken2022Mint
  const liveMintVerdict = await inspectLiveToken2022Mint(
    stoMint.publicKey.toBase58(),
    rpcUrl,
    getPolicyProfile('busan-sto-custody'),
    'devnet'
  );
  console.log(
    `  Live ProofGate Verdict: ${liveMintVerdict.verdict} | RenouncementTheatre=${liveMintVerdict.token2022Report?.renouncementTheatreDetected}`
  );

  // 2. Build a signed RFC 6962 EvidencePack and anchor its Merkle Root on Solana Devnet via SPL Memo!
  const gateSeedHex = process.env.PROOFGATE_SIGNER_SEED_HEX ?? EvidenceLedger.generateEphemeralKeyHex();
  const adminSeedHex = process.env.PROOFGATE_POLICY_ADMIN_SEED_HEX ?? EvidenceLedger.generateEphemeralKeyHex();
  const ledger = new EvidenceLedger(gateSeedHex, 'ProofGate Pre-Sign Control Gate', 'proofgate.busan/devnet-v2');
  const signedPolicy = signPolicyProfile(getPolicyProfile('busan-sto-custody'), adminSeedHex);
  ledger.setSignedPolicy(signedPolicy);

  // Record the live Devnet mint verdict + core presets
  ledger.issueReceipt(liveMintVerdict);
  for (const p of buildDemoPresets().slice(0, 5)) {
    inspectRequest(p.request, ledger);
  }

  const checkpoint = ledger.createSignedCheckpoint();
  const memoText = formatAnchorMemo(checkpoint);
  const memoTx = new Transaction().add(
    new TransactionInstruction({
      programId: MEMO_PROGRAM_ID,
      keys: [{ pubkey: payer.publicKey, isSigner: true, isWritable: false }],
      data: Buffer.from(memoText, 'utf8'),
    })
  );

  const memoTxSig = await sendAndConfirmTransaction(conn, memoTx, [payer], {
    commitment: 'confirmed',
  });
  const memoSlot = await conn.getSlot('confirmed');
  const explorerUrl = `https://solscan.io/tx/${memoTxSig}?cluster=devnet`;

  ledger.setOnChainAnchor({
    network: 'solana-devnet',
    signature: memoTxSig,
    slot: memoSlot,
    memoText,
    explorerUrl,
    anchoredAtIso: new Date().toISOString(),
  });

  const finalPack = ledger.exportPack();
  const verify = verifyEvidencePack(finalPack, {
    expectedAnchorHash: finalPack.chainHeadHash,
    expectedMerkleRootHash: finalPack.merkleRootHash,
    expectedSignerPubKeyHex: ledger.publicKeyHex,
    expectedPolicyAdminPubKeyHex: signedPolicy.adminPubKeyHex,
    requireNonEmpty: true,
  });

  console.log(`\n[LIVE DEVNET 2] Anchored RFC 6962 Merkle Checkpoint via SPL Memo:`);
  console.log(`  Memo    : ${memoText}`);
  console.log(`  Slot    : ${memoSlot}`);
  console.log(`  Solscan : ${explorerUrl}`);
  console.log(`  Verified: ${verify.valid} (checkpoint=${verify.checkpointVerified}, policyAdmin=${verify.policySignatureVerified})`);

  // 3. Build a funded Devnet sample unsigned SystemProgram::Assign tx (for live /api/simulate demo!)
  const latestBh = await conn.getLatestBlockhash('confirmed');
  const attacker = Keypair.generate();
  const sampleAssignTx = new Transaction({
    feePayer: payer.publicKey,
    recentBlockhash: latestBh.blockhash,
  }).add(
    SystemProgram.assign({
      accountPubkey: payer.publicKey,
      programId: attacker.publicKey,
    })
  );
  const sampleFundedAssignTxBase64 = sampleAssignTx
    .serialize({ requireAllSignatures: false, verifySignatures: false })
    .toString('base64');

  const proofArtifact = {
    generatedAtIso: new Date().toISOString(),
    network: 'solana-devnet',
    rpcUrl,
    fundedPayerPubkey: payer.publicKey.toBase58(),
    devnetRenouncementTheatreMint: {
      mintAddress: stoMint.publicKey.toBase58(),
      permanentDelegate: permanentDelegate.publicKey.toBase58(),
      deployTxSignature: mintTxSig,
      tokenExplorerUrl: `https://solscan.io/token/${stoMint.publicKey.toBase58()}?cluster=devnet`,
      txExplorerUrl: `https://solscan.io/tx/${mintTxSig}?cluster=devnet`,
      liveVerdict: liveMintVerdict.verdict,
      renouncementTheatreDetected: liveMintVerdict.token2022Report?.renouncementTheatreDetected,
    },
    devnetMerkleMemoAnchor: {
      signature: memoTxSig,
      slot: memoSlot,
      memoText,
      explorerUrl,
      gateSignerPubKeyHex: ledger.publicKeyHex,
      policyAdminPubKeyHex: signedPolicy.adminPubKeyHex,
      merkleRootHash: finalPack.merkleRootHash,
      chainHeadHash: finalPack.chainHeadHash,
      totalReceipts: finalPack.totalCount,
      rejectedCount: finalPack.rejectedCount,
    },
    sampleFundedAssignTxBase64,
    anchoredEvidencePack: finalPack,
  };

  writeFileSync('docs/devnet-live-proofs.json', JSON.stringify(proofArtifact, null, 2) + '\n', 'utf8');
  console.log('\nSaved public Devnet live proofs (ZERO private keys) to docs/devnet-live-proofs.json');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
