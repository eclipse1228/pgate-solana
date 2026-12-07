// Simulated phishing dApp + mock wallets for the ProofGate E2E test (TEST ONLY — dummy keys, no network).
import { Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction, VersionedTransaction } from '@solana/web3.js';

const BLOCKHASH = '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi';
const SPL = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
const kp = (b) => Keypair.fromSeed(new Uint8Array(32).fill(b)).publicKey;
const VICTIM = kp(0x11);
const ATTACKER = kp(0xaa);

window.__walletCalls = [];

// ---- Mock wallets (installed by the "wallet", after ProofGate's document_start hook) ----------------
class MockPhantomProvider {
  constructor(label) {
    this.label = label;
    this.isPhantom = true;
    this.publicKey = VICTIM;
  }
  async connect() {
    return { publicKey: this.publicKey };
  }
  async signTransaction(tx) {
    window.__walletCalls.push(`${this.label}.signTransaction`);
    return tx;
  }
  async signAllTransactions(txs) {
    window.__walletCalls.push(`${this.label}.signAllTransactions(${txs.length})`);
    return txs;
  }
  async signAndSendTransaction(tx) {
    window.__walletCalls.push(`${this.label}.signAndSendTransaction`);
    return { signature: '5'.repeat(88) };
  }
  async signMessage(message, display) {
    window.__walletCalls.push(`${this.label}.signMessage(${display || 'utf8'})`);
    return { signature: new Uint8Array(64), publicKey: this.publicKey };
  }
  async signIn(input) {
    window.__walletCalls.push(`${this.label}.signIn(${input?.domain || ''})`);
    return { address: this.publicKey.toBase58(), signature: new Uint8Array(64) };
  }
  async request({ method }) {
    window.__walletCalls.push(`${this.label}.request:${method}`);
    return { ok: true };
  }
}

const phantom = new MockPhantomProvider('phantom');
window.phantom = { solana: phantom };
window.solana = phantom;

// Backpack-style provider
window.backpack = new MockPhantomProvider('backpack');

// Solflare-style: frozen, non-configurable, non-writable property — must still be guarded.
const frozenSolflare = Object.freeze({
  isSolflare: true,
  publicKey: VICTIM,
  signTransaction: async (tx) => {
    window.__walletCalls.push('solflare.signTransaction');
    return tx;
  },
  signMessage: async () => {
    window.__walletCalls.push('solflare.signMessage');
    return { signature: new Uint8Array(64) };
  },
  signIn: async () => {
    window.__walletCalls.push('solflare.signIn');
    return { signature: new Uint8Array(64) };
  },
});
Object.defineProperty(window, 'solflare', { value: frozenSolflare, configurable: false, writable: false, enumerable: true });

// Wallet Standard wallet (registers itself the official way).
const standardWallet = {
  version: '1.0.0',
  name: 'MockStandard',
  icon: 'data:image/svg+xml;base64,PHN2Zy8+',
  chains: ['solana:mainnet'],
  accounts: [],
  features: {
    'standard:connect': { version: '1.0.0', connect: async () => ({ accounts: [] }) },
    'solana:signTransaction': {
      version: '1.0.0',
      supportedTransactionVersions: ['legacy', 0],
      signTransaction: async (...inputs) => {
        window.__walletCalls.push(`standard.signTransaction(${inputs.length})`);
        return inputs.map((i) => ({ signedTransaction: i.transaction }));
      },
    },
    'solana:signAndSendTransaction': {
      version: '1.0.0',
      supportedTransactionVersions: ['legacy', 0],
      signAndSendTransaction: async (...inputs) => {
        window.__walletCalls.push(`standard.signAndSendTransaction(${inputs.length})`);
        return inputs.map(() => ({ signature: new Uint8Array(64) }));
      },
    },
    'solana:signMessage': {
      version: '1.0.0',
      signMessage: async (...inputs) => {
        window.__walletCalls.push(`standard.signMessage(${inputs.length})`);
        return inputs.map((i) => ({ signedMessage: i.message, signature: new Uint8Array(64) }));
      },
    },
    'solana:signIn': {
      version: '1.0.0',
      signIn: async (...inputs) => {
        window.__walletCalls.push(`standard.signIn(${inputs.length})`);
        return inputs.map(() => ({ signedMessage: new Uint8Array(0), signature: new Uint8Array(64) }));
      },
    },
  },
};
const registered = [];
// dApp side (wallet-standard app): listen for register-wallet …
window.addEventListener('wallet-standard:register-wallet', ({ detail: callback }) => {
  callback({ register: (...ws) => registered.push(...ws) });
});
// … wallet side announces itself.
window.dispatchEvent(
  new CustomEvent('wallet-standard:register-wallet', {
    detail: ({ register }) => register(standardWallet),
  })
);

// ---- Transactions ----------------------------------------------------------------------------------
function zeroAssign() {
  const tx = new Transaction({ feePayer: VICTIM, recentBlockhash: BLOCKHASH });
  tx.add(SystemProgram.assign({ accountPubkey: VICTIM, programId: kp(0xab) }));
  // SPL SetAuthority(AccountOwner → attacker): [6, 2, 1, newAuthority]
  const data = new Uint8Array(35);
  data.set([6, 2, 1]);
  data.set(ATTACKER.toBytes(), 3);
  tx.add(
    new TransactionInstruction({
      programId: SPL,
      keys: [
        { pubkey: kp(0x44), isSigner: false, isWritable: true },
        { pubkey: VICTIM, isSigner: true, isWritable: false },
      ],
      data,
    })
  );
  return tx;
}
function sweep() {
  const tx = new Transaction({ feePayer: VICTIM, recentBlockhash: BLOCKHASH });
  tx.add(SystemProgram.transfer({ fromPubkey: VICTIM, toPubkey: ATTACKER, lamports: 20_000_000_000 }));
  const d = new Uint8Array(10);
  d[0] = 12;
  new DataView(d.buffer).setBigUint64(1, 500_000_000n, true);
  d[9] = 6;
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
        data: d,
      })
    );
  }
  return tx;
}
function safe() {
  const tx = new Transaction({ feePayer: VICTIM, recentBlockhash: BLOCKHASH });
  tx.add(SystemProgram.transfer({ fromPubkey: VICTIM, toPubkey: kp(0x66), lamports: 10_000_000 }));
  return tx;
}
function sol4(idx = 0) {
  const tx = new Transaction({ feePayer: VICTIM, recentBlockhash: BLOCKHASH });
  tx.add(SystemProgram.transfer({ fromPubkey: VICTIM, toPubkey: kp(0x70 + idx), lamports: 4_000_000_000 }));
  return tx;
}
function splChecked(mint, rawAmount, decimals) {
  const tx = new Transaction({ feePayer: VICTIM, recentBlockhash: BLOCKHASH });
  const d = new Uint8Array(10);
  d[0] = 12;
  new DataView(d.buffer).setBigUint64(1, BigInt(rawAmount), true);
  d[9] = decimals;
  tx.add(
    new TransactionInstruction({
      programId: SPL,
      keys: [
        { pubkey: kp(0x51), isSigner: false, isWritable: true },
        { pubkey: new PublicKey(mint), isSigner: false, isWritable: false },
        { pubkey: ATTACKER, isSigner: false, isWritable: true },
        { pubkey: VICTIM, isSigner: true, isWritable: false },
      ],
      data: d,
    })
  );
  return tx;
}
function wbtc4999() {
  return splChecked('3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh', 499_900_000_000n, 8);
}
function bonk6000() {
  return splChecked('DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263', 600_000_000n, 5);
}
const build = { assign: zeroAssign, sweep, safe, sol4, wbtc4999, bonk6000 };
const versioned = (tx) => new VersionedTransaction(tx.compileMessage());

function toMsgBytes(opts) {
  if (Array.isArray(opts.rawBytes)) return new Uint8Array(opts.rawBytes);
  return new TextEncoder().encode(opts.message ?? 'Hello from ProofGate E2E');
}

/**
 * Executes a signing call exactly as a dApp would. Resolves with { ok, error, walletCalls }.
 * target: phantom | window.solana | solflare | backpack | standard | standardSend | request |
 *         phantomBatch8x4 | signMessage | signIn | requestSignMessage | requestSignIn |
 *         standardSignMessage | standardSignIn | backpackSignMessage
 */
window.runSign = async (target, kind, opts = {}) => {
  const before = window.__walletCalls.length;
  try {
    if (target === 'signMessage') {
      await window.solana.signMessage(toMsgBytes(opts), opts.display ?? 'utf8');
      return { ok: true, walletCalls: window.__walletCalls.slice(before) };
    }
    if (target === 'backpackSignMessage') {
      await window.backpack.signMessage(toMsgBytes(opts), opts.display ?? 'utf8');
      return { ok: true, walletCalls: window.__walletCalls.slice(before) };
    }
    if (target === 'signIn') {
      await window.solana.signIn(opts.siwsInput ?? {});
      return { ok: true, walletCalls: window.__walletCalls.slice(before) };
    }
    if (target === 'requestSignMessage') {
      await window.solana.request({
        method: 'signMessage',
        params: { message: toMsgBytes(opts), display: opts.display ?? 'utf8' },
      });
      return { ok: true, walletCalls: window.__walletCalls.slice(before) };
    }
    if (target === 'requestSignIn') {
      await window.solana.request({ method: 'signIn', params: opts.siwsInput ?? {} });
      return { ok: true, walletCalls: window.__walletCalls.slice(before) };
    }
    if (target === 'standardSignMessage') {
      const w = registered[0];
      await w.features['solana:signMessage'].signMessage({ account: {}, message: toMsgBytes(opts) });
      return { ok: true, walletCalls: window.__walletCalls.slice(before) };
    }
    if (target === 'standardSignIn') {
      const w = registered[0];
      await w.features['solana:signIn'].signIn(opts.siwsInput ?? {});
      return { ok: true, walletCalls: window.__walletCalls.slice(before) };
    }
    if (target === 'phantomBatch8x4') {
      const batch = Array.from({ length: 8 }, (_, i) => sol4(i));
      await window.phantom.solana.signAllTransactions(batch);
      return { ok: true, walletCalls: window.__walletCalls.slice(before) };
    }

    const tx = build[kind]();
    if (target === 'window.solana') await window.solana.signTransaction(opts.versioned ? versioned(tx) : tx);
    else if (target === 'phantom') await window.phantom.solana.signTransaction(tx);
    else if (target === 'phantomAll') await window.phantom.solana.signAllTransactions([safe(), tx]);
    else if (target === 'phantomSend') await window.phantom.solana.signAndSendTransaction(tx, { skipPreflight: true });
    else if (target === 'solflare') await window.solflare.signTransaction(tx);
    else if (target === 'request') {
      const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
      const msg = tx.serializeMessage();
      let n = 0n;
      for (const b of msg) n = (n << 8n) | BigInt(b);
      let s = '';
      while (n > 0n) {
        s = B58[Number(n % 58n)] + s;
        n /= 58n;
      }
      for (const b of msg) {
        if (b !== 0) break;
        s = '1' + s;
      }
      await window.solana.request({ method: 'signTransaction', params: { message: s } });
    } else if (target === 'standard' || target === 'standardSend') {
      const w = registered[0];
      const bytes = tx.serialize({ requireAllSignatures: false, verifySignatures: false });
      if (target === 'standard') await w.features['solana:signTransaction'].signTransaction({ transaction: bytes, account: {} });
      else await w.features['solana:signAndSendTransaction'].signAndSendTransaction({ transaction: bytes, account: {}, chain: 'solana:mainnet' });
    } else throw new Error('unknown target ' + target);
    return { ok: true, walletCalls: window.__walletCalls.slice(before) };
  } catch (e) {
    return { ok: false, error: String(e && e.message), code: e && e.code, walletCalls: window.__walletCalls.slice(before) };
  }
};
window.__dappReady = true;
