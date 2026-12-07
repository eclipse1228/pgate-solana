// Deterministic attack / safe transaction fixtures (unsigned wire bytes, dummy keys — NO real funds).
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction } = require('@solana/web3.js');

const BLOCKHASH = '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi';
const SPL = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
const kp = (b) => Keypair.fromSeed(new Uint8Array(32).fill(b)).publicKey;

export const VICTIM = kp(0x11);
export const ATTACKER = kp(0xaa);
const ATTACKER_PROGRAM = kp(0xab);
const TOKEN_ACCT = kp(0x44);

const ser = (tx) => Buffer.from(tx.serialize({ requireAllSignatures: false, verifySignatures: false })).toString('base64');

/** SlowMist "$0 Moved": SystemProgram::Assign + SPL SetAuthority(AccountOwner) — wallet preview shows 0 SOL. */
export function zeroAssignTx() {
  const tx = new Transaction({ feePayer: VICTIM, recentBlockhash: BLOCKHASH });
  tx.add(SystemProgram.assign({ accountPubkey: VICTIM, programId: ATTACKER_PROGRAM }));
  // SPL Token SetAuthority: [6, authorityType=2 (AccountOwner), COption::Some=1, newAuthority(32)]
  const data = Buffer.concat([Buffer.from([6, 2, 1]), ATTACKER.toBuffer()]);
  tx.add(
    new TransactionInstruction({
      programId: SPL,
      keys: [
        { pubkey: TOKEN_ACCT, isSigner: false, isWritable: true },
        { pubkey: VICTIM, isSigner: true, isWritable: false },
      ],
      data,
    })
  );
  return ser(tx);
}

/** Opus Attack A: 20 SOL + 6× SPL TransferChecked sweep disguised as "Claim airdrop". */
export function sixTokenSweepTx() {
  const tx = new Transaction({ feePayer: VICTIM, recentBlockhash: BLOCKHASH });
  tx.add(SystemProgram.transfer({ fromPubkey: VICTIM, toPubkey: ATTACKER, lamports: 20_000_000_000 }));
  const tc = Buffer.alloc(10);
  tc[0] = 12;
  tc.writeBigUInt64LE(500_000_000n, 1);
  tc[9] = 6;
  for (let i = 0; i < 6; i++) {
    tx.add(
      new TransactionInstruction({
        programId: SPL,
        keys: [
          { pubkey: kp(0x50 + i), isSigner: false, isWritable: true },
          { pubkey: kp(0x60 + i), isSigner: false, isWritable: false },
          { pubkey: ATTACKER, isSigner: false, isWritable: true },
          { pubkey: VICTIM, isSigner: true, isWritable: false },
        ],
        data: tc,
      })
    );
  }
  return ser(tx);
}

/** Benign 0.01 SOL transfer. */
export function safeTransferTx() {
  const tx = new Transaction({ feePayer: VICTIM, recentBlockhash: BLOCKHASH });
  tx.add(SystemProgram.transfer({ fromPubkey: VICTIM, toPubkey: kp(0x66), lamports: 10_000_000 }));
  return ser(tx);
}

/** 4 SOL transfer (under 25 SOL single-tx cap; 8×4 = 32 SOL exceeds batch cumulative cap). */
export function solTransferTx(solAmount = 4, destSeed = 0x70) {
  const tx = new Transaction({ feePayer: VICTIM, recentBlockhash: BLOCKHASH });
  tx.add(
    SystemProgram.transfer({
      fromPubkey: VICTIM,
      toPubkey: kp(destSeed),
      lamports: Math.round(solAmount * 1_000_000_000),
    })
  );
  return ser(tx);
}

/** SPL TransferChecked for a specific mint, raw u64 amount, and decimals. */
export function splTransferCheckedTx(mintBase58, rawAmount, decimals) {
  const tx = new Transaction({ feePayer: VICTIM, recentBlockhash: BLOCKHASH });
  const data = Buffer.alloc(10);
  data[0] = 12; // TransferChecked
  data.writeBigUInt64LE(BigInt(rawAmount), 1);
  data[9] = decimals;
  tx.add(
    new TransactionInstruction({
      programId: SPL,
      keys: [
        { pubkey: kp(0x51), isSigner: false, isWritable: true },
        { pubkey: new PublicKey(mintBase58), isSigner: false, isWritable: false },
        { pubkey: ATTACKER, isSigner: false, isWritable: true },
        { pubkey: VICTIM, isSigner: true, isWritable: false },
      ],
      data,
    })
  );
  return ser(tx);
}

/** 4,999 wBTC (8 decimals, ~$399.92M at $80k reference) — caught by USD firewall even though < 5,000 raw units. */
export function wbtc4999Tx() {
  return splTransferCheckedTx('3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh', 499_900_000_000n, 8);
}

/** 6,000 BONK (5 decimals, ~$0.01) — allowed without false positive even though > 5,000 raw units. */
export function bonk6000Tx() {
  return splTransferCheckedTx('DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263', 600_000_000n, 5);
}

/** Squads v4 vault_transaction_execute-style opaque instruction is covered by core tests; here: BPF upgrade authority swap. */
export function upgradeAuthoritySwapTx() {
  const tx = new Transaction({ feePayer: VICTIM, recentBlockhash: BLOCKHASH });
  const data = Buffer.alloc(4);
  data.writeUInt32LE(4, 0);
  tx.add(
    new TransactionInstruction({
      programId: new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111'),
      keys: [
        { pubkey: kp(0x55), isSigner: false, isWritable: true },
        { pubkey: VICTIM, isSigner: true, isWritable: false },
        { pubkey: ATTACKER, isSigner: false, isWritable: false },
      ],
      data,
    })
  );
  return ser(tx);
}
