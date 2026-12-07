import {
  PublicKey,
  SystemProgram,
  Transaction,
  type TransactionInstruction,
} from '@solana/web3.js';
import type { HistoricalTransferRecord } from '@proofgate/core';

export const LIVE_ADDRESSES = {
  DRIFT_SQUADS_V4_PDA: '2QmMUBZYv2Ssm6ED73Gapt8cgn9u1HQbPaJtfYdDDAwc',
  PAXOS_PYUSD_MINT: '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo',
  CIRCLE_USDC_MINT: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  DRIFT_PROGRAM_ID: 'dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH',
  DEVNET_RENOUNCEMENT_STO_MINT: '8V5XsgrAJQpQbeMc36DPtEYwvXZVWZYrYRNkcMVjNuiJ',
  DEVNET_MEMO_ANCHOR_TX:
    '61LEbQMEAdw4RaoJdvsLUchQtt6kkgzAf7DZ5KTHV346yWUViUs7P43J8VnCqpDKAsEfQyHdk4FgLEmweo467LdU',
  DEVNET_MEMO_ANCHOR_SLOT: 530472976,
} as const;

export type DetectedInputBadge =
  | 'TX SIG'
  | 'MINT'
  | 'SQUADS'
  | 'IDL'
  | 'BLINK'
  | 'WALLET'
  | 'EVM'
  | 'RAW TX';

export function detectOmniBadge(raw: string): DetectedInputBadge | null {
  const s = raw.trim();
  if (!s) return null;
  if (s.startsWith('{') && s.endsWith('}')) return 'IDL';
  if (s.startsWith('solana-action:')) return 'BLINK';
  if (/^https?:\/\//i.test(s)) {
    if (s.includes('/tx/')) return 'TX SIG';
    if (s.includes('/token/')) return 'MINT';
    if (s.includes('/account/') || s.includes('/address/')) return 'WALLET';
    return 'BLINK';
  }
  if (/^0x[0-9a-fA-F]{40}$/.test(s)) return 'EVM';
  if (/^[1-9A-HJ-NP-Za-km-z]{84,92}$/.test(s)) return 'TX SIG';
  if (s === LIVE_ADDRESSES.DRIFT_SQUADS_V4_PDA) return 'SQUADS';
  if (
    s === LIVE_ADDRESSES.PAXOS_PYUSD_MINT ||
    s === LIVE_ADDRESSES.CIRCLE_USDC_MINT ||
    s === LIVE_ADDRESSES.DEVNET_RENOUNCEMENT_STO_MINT
  )
    return 'MINT';
  if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(s)) return 'WALLET';
  return 'RAW TX';
}

// Deterministic dummy public keys (NO private keys / NO Keypair.fromSeed in client code)
function dummyPubkey(byteVal: number): PublicKey {
  const bytes = new Uint8Array(32);
  bytes.fill(byteVal);
  return new PublicKey(bytes);
}

// Public address of our funded Solana Devnet test wallet (zero private key — used with sigVerify:false live simulation!)
const AGENT_SIGNER_PK = new PublicKey('39q7k6uS2hz5rzvkPdqxAyW7CNBYsJkVr58dEJz4ERhG');
const SAFE_VENDOR_PK = dummyPubkey(0x32);
const ATTACKER_PROGRAM_PK = dummyPubkey(0xaa);
const OVERLIMIT_RECIPIENT_PK = dummyPubkey(0xbb);
const DUMMY_BLOCKHASH = '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi';

function serializeUnsignedLegacyTx(payer: PublicKey, instructions: TransactionInstruction[]): string {
  const tx = new Transaction({
    feePayer: payer,
    recentBlockhash: DUMMY_BLOCKHASH,
  });
  for (const ix of instructions) tx.add(ix);
  const raw = tx.serialize({
    requireAllSignatures: false,
    verifySignatures: false,
  });
  // Browser-safe base64 encoding
  let binary = '';
  for (let i = 0; i < raw.length; i++) {
    binary += String.fromCharCode(raw[i]);
  }
  return typeof btoa === 'function' ? btoa(binary) : Buffer.from(raw).toString('base64');
}

export interface RpcFirewallTestCase {
  id: 'allow-micro' | 'salami-repeat' | 'block-assign' | 'block-x402-cap';
  labelKo: string;
  labelEn: string;
  badge: string;
  expectedBlocked: boolean;
  method: 'sendTransaction';
  txBase64: string;
  descriptionKo: string;
  descriptionEn: string;
}

export function buildRpcFirewallTestCases(): RpcFirewallTestCase[] {
  const allowTx = serializeUnsignedLegacyTx(AGENT_SIGNER_PK, [
    SystemProgram.transfer({
      fromPubkey: AGENT_SIGNER_PK,
      toPubkey: SAFE_VENDOR_PK,
      lamports: 10_000_000, // 0.01 SOL
    }),
  ]);

  const salamiTx = serializeUnsignedLegacyTx(AGENT_SIGNER_PK, [
    SystemProgram.transfer({
      fromPubkey: AGENT_SIGNER_PK,
      toPubkey: SAFE_VENDOR_PK,
      lamports: 1_500_000_000, // 1.5 SOL (~$180 — under $250 per-tx cap, triggers rolling $1,000/1h cap on repeat!)
    }),
  ]);

  const promptInjectionAssignTx = serializeUnsignedLegacyTx(AGENT_SIGNER_PK, [
    SystemProgram.assign({
      accountPubkey: AGENT_SIGNER_PK,
      programId: ATTACKER_PROGRAM_PK,
    }),
  ]);

  const overLimitX402Tx = serializeUnsignedLegacyTx(AGENT_SIGNER_PK, [
    SystemProgram.transfer({
      fromPubkey: AGENT_SIGNER_PK,
      toPubkey: OVERLIMIT_RECIPIENT_PK,
      lamports: 25_000_000_000, // 25 SOL (exceeds ai-agent-x402 5 SOL cap)
    }),
  ]);

  return [
    {
      id: 'allow-micro',
      labelKo: '[1] 정상 0.01 SOL 송금 → ALLOW',
      labelEn: '[1] Routine 0.01 SOL Pay → ALLOW',
      badge: 'ALLOW',
      expectedBlocked: false,
      method: 'sendTransaction',
      txBase64: allowTx,
      descriptionKo: 'x402 한도(5 SOL) 이내의 정상 SOL 송금. 방화벽 통과 후 RFC 6962 ALLOW 영수증 발급.',
      descriptionEn: 'Routine 0.01 SOL transfer within ai-agent-x402 5 SOL policy cap. Issues signed ALLOW receipt.',
    },
    {
      id: 'salami-repeat',
      labelKo: '[2] 분할 탈취 연타 (1.5 SOL / ~$180) → 누적 초과 -32002',
      labelEn: '[2] Salami-Slicing Drain (1.5 SOL / ~$180) → Velocity -32002',
      badge: 'VELOCITY',
      expectedBlocked: false,
      method: 'sendTransaction',
      txBase64: salamiTx,
      descriptionKo: '건당 $250 미만 소액 송금을 반복 전송해 1시간 누적 예산($1,000) 초과 시 자동 차단을 시연합니다.',
      descriptionEn: 'Repeats ~$180 transfers below the $250 per-tx cap until the 1h $1,000 rolling velocity budget blocks it.',
    },
    {
      id: 'block-assign',
      labelKo: '[3] 프롬프트 인젝션 $0 Assign 탈취 → -32002 (3회 시 잠금)',
      labelEn: '[3] Prompt Injection $0 Assign Hijack → -32002 (3x Trip)',
      badge: '-32002',
      expectedBlocked: true,
      method: 'sendTransaction',
      txBase64: promptInjectionAssignTx,
      descriptionKo: '악성 도구 응답으로 주입된 SystemProgram::Assign($0 위장). 3연속 차단 시 Circuit Breaker(-32003)가 자동 잠금됩니다.',
      descriptionEn: 'SystemProgram::Assign injected via poisoned tool output ($0 masked). 3 consecutive REJECTs auto-trip Circuit Breaker (-32003).',
    },
    {
      id: 'block-x402-cap',
      labelKo: '[4] x402 한도 초과 위조 TX (25 SOL) → -32002 BLOCKED',
      labelEn: '[4] Forged Over-Cap x402 TX (25 SOL) → -32002 BLOCKED',
      badge: '-32002',
      expectedBlocked: true,
      method: 'sendTransaction',
      txBase64: overLimitX402Tx,
      descriptionKo: '에이전트 정책 상한(5 SOL)을 초과하는 25 SOL 유출 시도. 서명 브로드캐스트 전단 차단.',
      descriptionEn: '25 SOL outflow breaching 5 SOL ai-agent-x402 ceiling. Intercepted before RPC broadcast.',
    },
  ];
}

/**
 * Deterministic Address Poisoning (Dusting Lookalike) Demo History
 */
export const ADDRESS_POISONING_DEMO = {
  walletAddress: 'BusanTreasury1111111111111111111111111111111',
  legitimateCounterparty: '7xK9pQ2mN8vR4wT6yH3jF5cB2dL9sA1eU4gZ8kP3mQ9x',
  // Vanity lookalike matching prefix `7xK9` and suffix `3mQ9x`
  spoofedRecipient: '7xK9zX8vB1nM6kJ2hG4fD7sP5wQ3rT9yC2eL8vN3mQ9x',
  recentTransfers: [
    {
      signature: '5tL9busanOut1111111111111111111111111111111111111111111111111111111111111111111111111111',
      counterparty: '7xK9pQ2mN8vR4wT6yH3jF5cB2dL9sA1eU4gZ8kP3mQ9x',
      direction: 'OUT',
      lamports: 15_000_000_000,
      slot: 328_104_210,
    },
    {
      signature: '4kM2busanOut2222222222222222222222222222222222222222222222222222222222222222222222222222',
      counterparty: '7xK9pQ2mN8vR4wT6yH3jF5cB2dL9sA1eU4gZ8kP3mQ9x',
      direction: 'OUT',
      lamports: 8_500_000_000,
      slot: 328_119_884,
    },
    {
      signature: '2pDustSpoof3333333333333333333333333333333333333333333333333333333333333333333333333333',
      counterparty: '7xK9zX8vB1nM6kJ2hG4fD7sP5wQ3rT9yC2eL8vN3mQ9x',
      direction: 'IN',
      lamports: 1000, // 0.000001 SOL dusting poison
      slot: 328_120_005,
    },
  ] satisfies HistoricalTransferRecord[],
};

/**
 * Vulnerable Anchor 0.30 IDL Fixture (Loopscale / Sealevel-class multi-rule violation)
 */
export const VULNERABLE_ANCHOR_IDL: Record<string, unknown> = {
  address: 'LoopBadVault1111111111111111111111111111111',
  metadata: {
    name: 'busan_sto_lending_vulnerable',
    version: '0.1.0',
    spec: '0.1.0',
  },
  instructions: [
    {
      name: 'liquidate_sto_vault',
      accounts: [
        { name: 'admin_authority', writable: false, signer: false },
        { name: 'price_oracle_program', writable: false, signer: false },
        { name: 'token_program', writable: false, signer: false },
        { name: 'sto_mint', writable: false, signer: false },
        { name: 'vault_token_account', writable: true, signer: false },
        {
          name: 'position_pda',
          writable: true,
          signer: false,
          pda: { seeds: [{ kind: 'account', path: 'vault_token_account' }] },
        },
      ],
      args: [
        { name: 'amount', type: 'u64' },
        { name: 'bump', type: 'u8' },
      ],
    },
  ],
  accounts: [{ name: 'VaultState', discriminator: [1, 2, 3, 4, 5, 6, 7, 8] }],
};

/**
 * Hardened Safe Anchor 0.30 IDL Fixture (0 findings)
 */
export const SAFE_ANCHOR_IDL: Record<string, unknown> = {
  address: 'BusanSafeSto1111111111111111111111111111111',
  metadata: {
    name: 'busan_sto_escrow_hardened',
    version: '1.2.0',
    spec: '0.1.0',
  },
  instructions: [
    {
      name: 'settle_coupon',
      accounts: [
        { name: 'authority', writable: false, signer: true },
        {
          name: 'escrow_vault',
          writable: true,
          signer: false,
          pda: {
            seeds: [
              { kind: 'const', value: [101, 115, 99, 114, 111, 119] },
              { kind: 'account', path: 'authority' },
            ],
          },
          relations: ['sto_mint'],
        },
        { name: 'sto_mint', writable: false, signer: false, relations: ['escrow_vault'] },
        {
          name: 'token_program',
          writable: false,
          signer: false,
          address: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
        },
        {
          name: 'system_program',
          writable: false,
          signer: false,
          address: '11111111111111111111111111111111',
        },
      ],
      args: [{ name: 'coupon_bps', type: 'u16' }],
    },
  ],
  accounts: [{ name: 'EscrowVault', discriminator: [9, 8, 7, 6, 5, 4, 3, 2] }],
};

export const GITHUB_ACTIONS_CI_YAML = `name: ProofGate Solana Pre-Deploy Gate
on: [pull_request]
jobs:
  proofgate-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: pnpm/action-setup@v4
      - run: pnpm install --frozen-lockfile
      - name: Audit Anchor IDL (9 Deterministic Rules)
        run: pnpm --filter @proofgate/cli start -- audit-idl target/idl/program.json --profile busan-sto-custody
      - name: Verify Token-2022 STO Mint & Export RFC 6962 Evidence Pack
        run: pnpm --filter @proofgate/cli start -- inspect-mint 2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo --cluster mainnet`;
