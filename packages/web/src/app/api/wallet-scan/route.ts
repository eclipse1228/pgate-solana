import { NextRequest, NextResponse } from 'next/server';
import { Connection, PublicKey } from '@solana/web3.js';
import {
  attachClearSignAndExposure,
  canonicalJson,
  computePolicyHash,
  evaluateVerdict,
  fetchSolanaTokenUsdPrices,
  formatUsdCompact,
  getPolicyProfile,
  inspectToken2022AccountBytes,
  isValidSolanaAddress,
  SCOPE_BOUNDARY,
  sha256Hex,
  SOL_NATIVE_MINT,
  type AuthorityChange,
  type NormalizedVerdict,
  type PolicyProfileId,
  type ThreatFinding,
  type TraceNode,
} from '@proofgate/core';
import { exportServerEvidencePack, getServerPublicKeys, getServerState } from '@/lib/server-ledger';

const TOKEN_PROGRAM_ID = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
const TOKEN_2022_PROGRAM_ID = new PublicKey('TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb');
const ASSOCIATED_TOKEN_PROGRAM_ID = new PublicKey('ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL');

const TOKEN_PROGRAM_ID_STR = TOKEN_PROGRAM_ID.toBase58();
const TOKEN_2022_PROGRAM_ID_STR = TOKEN_2022_PROGRAM_ID.toBase58();

const MAX_TOKEN_ACCOUNTS = 100;
const MAX_TOKEN_2022_MINTS = 25;
const U64_MAX_HALF = (1n << 63n) - 1n;

// Canonical mints used ONLY when explicit `demoWithDelegates: true` is passed by the caller
const DEMO_USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const DEMO_PYUSD_MINT = '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo';
const DEMO_DELEGATE_A = '7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU';
const DEMO_DELEGATE_B = '9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin';

const MAINNET_RPCS = [
  process.env.SOLANA_MAINNET_RPC,
  'https://api.mainnet-beta.solana.com',
  'https://solana-rpc.publicnode.com',
].filter(Boolean) as string[];

const DEVNET_RPCS = [
  process.env.SOLANA_DEVNET_RPC,
  'https://api.devnet.solana.com',
].filter(Boolean) as string[];

async function withFallback<T>(
  cluster: 'mainnet-beta' | 'devnet',
  fn: (conn: Connection) => Promise<T>
): Promise<T> {
  const urls = cluster === 'devnet' ? DEVNET_RPCS : MAINNET_RPCS;
  let lastErr: unknown = new Error('No RPC endpoints configured');
  for (const url of urls) {
    try {
      return await fn(new Connection(url, 'confirmed'));
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

export interface WalletActiveDelegate {
  tokenAccount: string;
  mint: string;
  symbol?: string;
  programId: string;
  isToken2022: boolean;
  delegate: string;
  delegatedAmountUi: number;
  balanceUi: number;
  usdExposure?: number;
  risk: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  reasonKo: string;
  reasonEn: string;
  isDemoSimulated?: boolean;
}

export interface WalletForeignCloseAuthority {
  tokenAccount: string;
  mint: string;
  programId: string;
  closeAuthority: string;
}

export interface WalletScanSummary {
  walletAddress: string;
  cluster: 'mainnet-beta' | 'devnet';
  solBalance: number;
  accountOwner: string;
  ownerReassigned: boolean;
  recentSignatureCount: number;
  token2022AccountsCount: number;
  scannedToken2022Mints: Array<{
    mint: string;
    verdict: 'ALLOW' | 'HOLD' | 'REJECT';
    renouncementTheatre: boolean;
    permanentDelegate?: string | null;
    transferHook?: string | null;
    declaredIssuer?: string | null;
  }>;
  totalTokenAccountsCount: number;
  activeDelegates: WalletActiveDelegate[];
  foreignCloseAuthorities: WalletForeignCloseAuthority[];
  totalAtRiskUsd: number;
  rpcIncomplete?: boolean;
  rpcErrors?: string[];
}

interface ParsedTokenAmount {
  amount?: string;
  decimals?: number;
  uiAmount?: number | null;
  uiAmountString?: string;
}

interface ParsedTokenInfo {
  mint?: string;
  owner?: string;
  tokenAmount?: ParsedTokenAmount;
  delegate?: string;
  delegatedAmount?: ParsedTokenAmount;
  closeAuthority?: string;
}

interface NormalizedTokenAccount {
  tokenAccount: string;
  mint: string;
  programId: string;
  isToken2022: boolean;
  uiAmount: number;
  decimals: number;
  delegate: string | null;
  delegatedAmountUi: number;
  delegatedRaw: bigint;
  closeAuthority: string | null;
}

function parseTokenAmount(amt?: ParsedTokenAmount): { ui: number; decimals: number; raw: bigint } {
  const decimals = typeof amt?.decimals === 'number' && Number.isFinite(amt.decimals) ? amt.decimals : 0;
  let raw = 0n;
  if (typeof amt?.amount === 'string' && /^\d+$/.test(amt.amount)) {
    try {
      raw = BigInt(amt.amount);
    } catch {
      raw = 0n;
    }
  }
  const ui =
    typeof amt?.uiAmount === 'number' && Number.isFinite(amt.uiAmount)
      ? amt.uiAmount
      : Number(amt?.uiAmountString ?? '0') || 0;
  return { ui, decimals, raw };
}

function extractNormalizedAccounts(
  rawAccounts: Array<{ pubkey: PublicKey; account: { data: unknown } }>,
  programId: string,
  isToken2022: boolean
): NormalizedTokenAccount[] {
  const out: NormalizedTokenAccount[] = [];
  for (const item of rawAccounts) {
    const parsed = (item.account.data as { parsed?: { info?: ParsedTokenInfo } })?.parsed;
    const info = parsed?.info;
    if (!info?.mint) continue;
    const balance = parseTokenAmount(info.tokenAmount);
    const delegated = parseTokenAmount(info.delegatedAmount);
    out.push({
      tokenAccount: item.pubkey.toBase58(),
      mint: info.mint,
      programId,
      isToken2022,
      uiAmount: balance.ui,
      decimals: balance.decimals,
      delegate: typeof info.delegate === 'string' && info.delegate.length > 0 ? info.delegate : null,
      delegatedAmountUi: delegated.ui,
      delegatedRaw: delegated.raw,
      closeAuthority:
        typeof info.closeAuthority === 'string' && info.closeAuthority.length > 0
          ? info.closeAuthority
          : null,
    });
  }
  return out;
}

function deriveAtaAddress(owner: PublicKey, mint: PublicKey, tokenProgramId: PublicKey): string {
  const [ata] = PublicKey.findProgramAddressSync(
    [owner.toBuffer(), tokenProgramId.toBuffer(), mint.toBuffer()],
    ASSOCIATED_TOKEN_PROGRAM_ID
  );
  return ata.toBase58();
}

function formatUnitsCompact(v: number): string {
  if (!Number.isFinite(v)) return '0';
  if (v >= 1e12) return 'UNLIMITED';
  return v.toLocaleString('en-US', { maximumFractionDigits: 4 });
}

/**
 * Real-User Connected Wallet Health, SPL/Token-2022 Delegate Inventory & Security Posture Scan
 * (100% Non-Custodial, Read-Only).
 * Checks:
 * 1) Account owner integrity (detects live SystemProgram::Assign wallet lockout)
 * 2) Full SPL Token + Token-2022 token account scan (up to 100 accounts) for active delegates & foreign closeAuthorities
 * 3) Real-time USD valuation & exposure calculation via Jupiter v3 / Raydium v3 / canonical reference oracle
 * 4) Held Token-2022 mints (up to 25 mints, raw on-chain TLV for PermanentDelegate / Renouncement Theatre)
 * 5) Issues a server-signed RFC 6962 receipt on the live EvidenceLedger.
 */
export async function POST(req: NextRequest) {
  const t0 = performance.now();
  try {
    const body = (await req.json()) as {
      walletAddress?: string;
      cluster?: 'mainnet-beta' | 'devnet';
      policyProfileId?: PolicyProfileId;
      demoWithDelegates?: boolean;
    };

    const walletAddress = (body.walletAddress ?? '').trim();
    if (!walletAddress || !isValidSolanaAddress(walletAddress)) {
      return NextResponse.json(
        { error: 'Valid Solana base58 wallet address is required.' },
        { status: 400 }
      );
    }

    const cluster: 'mainnet-beta' | 'devnet' =
      body.cluster === 'devnet' ? 'devnet' : 'mainnet-beta';
    const profileId: PolicyProfileId = body.policyProfileId ?? 'retail-strict';
    const profile = getPolicyProfile(profileId);
    const demoWithDelegates = body.demoWithDelegates === true;
    const pubkey = new PublicKey(walletAddress);

    const { accountInfo, balanceLamports, splAccounts, t22Accounts, sigs, rpcErrors } = await withFallback(
      cluster,
      async (conn) => {
        const errors: string[] = [];
        const [accInfo, bal, spl, t22, recentSigs] = await Promise.all([
          conn.getAccountInfo(pubkey, 'confirmed'),
          conn.getBalance(pubkey, 'confirmed'),
          conn
            .getParsedTokenAccountsByOwner(pubkey, { programId: TOKEN_PROGRAM_ID }, 'confirmed')
            .catch((e: unknown) => {
              errors.push(`SPL token scan RPC failed: ${e instanceof Error ? e.message : String(e)}`);
              return { value: [] };
            }),
          conn
            .getParsedTokenAccountsByOwner(pubkey, { programId: TOKEN_2022_PROGRAM_ID }, 'confirmed')
            .catch((e: unknown) => {
              errors.push(`Token-2022 scan RPC failed: ${e instanceof Error ? e.message : String(e)}`);
              return { value: [] };
            }),
          conn.getSignaturesForAddress(pubkey, { limit: 10 }, 'confirmed').catch(() => []),
        ]);
        return {
          accountInfo: accInfo,
          balanceLamports: bal,
          splAccounts: spl.value,
          t22Accounts: t22.value,
          sigs: recentSigs,
          rpcErrors: errors,
        };
      }
    );
    const rpcIncomplete = rpcErrors.length > 0;

    const solBalance = Number((balanceLamports / 1e9).toFixed(4));
    const accountOwner = accountInfo?.owner.toBase58() ?? '11111111111111111111111111111111';
    const ownerReassigned =
      Boolean(accountInfo) && accountOwner !== '11111111111111111111111111111111';

    // Combine SPL Token + Token-2022 accounts, prioritize risk-bearing accounts, cap at 100
    const allParsedAccounts = [
      ...extractNormalizedAccounts(splAccounts, TOKEN_PROGRAM_ID_STR, false),
      ...extractNormalizedAccounts(t22Accounts, TOKEN_2022_PROGRAM_ID_STR, true),
    ];
    allParsedAccounts.sort((a, b) => {
      const score = (x: NormalizedTokenAccount) =>
        (x.delegate && x.delegate !== walletAddress ? 1000 : 0) +
        (x.closeAuthority && x.closeAuthority !== walletAddress ? 500 : 0) +
        (x.isToken2022 ? 100 : 0) +
        (x.uiAmount > 0 ? 10 : 0);
      return score(b) - score(a);
    });
    const inspectedAccounts = allParsedAccounts.slice(0, MAX_TOKEN_ACCOUNTS);

    // Collect unique mints (prioritizing delegated / positive-balance accounts & demo mints) for live USD pricing
    const prioritizedMints: string[] = [];
    const seenMints = new Set<string>();
    const addMint = (m: string) => {
      if (m && !seenMints.has(m)) {
        seenMints.add(m);
        prioritizedMints.push(m);
      }
    };
    if (demoWithDelegates) {
      addMint(DEMO_USDC_MINT);
      addMint(DEMO_PYUSD_MINT);
    }
    for (const acc of inspectedAccounts) {
      if (acc.delegate && acc.delegate !== walletAddress) addMint(acc.mint);
    }
    for (const acc of inspectedAccounts) {
      if (acc.uiAmount > 0) addMint(acc.mint);
    }
    for (const acc of inspectedAccounts) {
      addMint(acc.mint);
    }

    const priceMap = await fetchSolanaTokenUsdPrices(prioritizedMints);
    const solUsdPrice = priceMap[SOL_NATIVE_MINT]?.usdPrice;
    const solUsdVal =
      typeof solUsdPrice === 'number' ? Number((solBalance * solUsdPrice).toFixed(2)) : undefined;

    const findings: ThreatFinding[] = [];
    const authorityChanges: AuthorityChange[] = [];
    const trace: TraceNode[] = [
      {
        depth: 0,
        program: 'Connected Wallet Posture',
        programId: accountOwner,
        action: `SOL Balance: ${solBalance} SOL · ${inspectedAccounts.length} Token Accounts (${sigs.length} recent tx)`,
        target: walletAddress,
        risk: ownerReassigned ? 'CRITICAL' : 'SAFE',
        detail: ownerReassigned
          ? `ALERT: Wallet owner reassigned to ${accountOwner} (SystemProgram::Assign lockout!)`
          : `Wallet owner verified as SystemProgram (1111…1111) on ${cluster}; scanned ${splAccounts.length} SPL + ${t22Accounts.length} Token-2022 accounts`,
      },
    ];

    if (ownerReassigned) {
      authorityChanges.push({
        targetAccount: walletAddress,
        authorityType: 'SystemAccountOwner',
        previousAuthority: '11111111111111111111111111111111',
        newAuthority: accountOwner,
        irreversible: true,
        zeroBalanceDeltaMasking: true,
      });
      findings.push({
        id: 'wallet-owner-reassigned',
        ruleCode: 'SOL_SYSTEM_ASSIGN',
        severity: 'CRITICAL',
        title: 'Connected Wallet Account Owner Is NOT SystemProgram (Assign Lockout)',
        summary: `Wallet ${walletAddress.slice(0, 8)}… is currently owned by ${accountOwner.slice(0, 10)}… instead of SystemProgram.`,
        technicalDetail:
          'When a user wallet is reassigned away from SystemProgram via Assign/AssignWithSeed, funds are permanently locked from standard wallet signing.',
        affectedAddress: walletAddress,
        zeroDeltaMasking: true,
        incidentId: 'slowmist-assign-2025',
      });
    }

    // 1. Audit all inspected SPL & Token-2022 accounts for active delegates & foreign closeAuthorities
    const activeDelegates: WalletActiveDelegate[] = [];
    const foreignCloseAuthorities: WalletForeignCloseAuthority[] = [];

    for (const acc of inspectedAccounts) {
      const priceInfo = priceMap[acc.mint];
      const symbol = priceInfo?.symbol;
      const symLabel = symbol ?? `${acc.mint.slice(0, 4)}…${acc.mint.slice(-4)}`;

      if (acc.delegate && acc.delegate !== walletAddress) {
        const isUnlimited = acc.delegatedRaw >= U64_MAX_HALF || acc.delegatedAmountUi >= 1e12;
        const atRiskTokens =
          acc.uiAmount > 0 && acc.delegatedAmountUi > 0
            ? Math.min(acc.uiAmount, acc.delegatedAmountUi)
            : 0;
        const usdExposure =
          priceInfo !== undefined
            ? Number((atRiskTokens * priceInfo.usdPrice).toFixed(2))
            : undefined;

        let risk: WalletActiveDelegate['risk'] = 'MEDIUM';
        if (
          (isUnlimited && acc.uiAmount > 0) ||
          (usdExposure !== undefined && usdExposure >= 1_000) ||
          (acc.uiAmount > 0 && acc.delegatedAmountUi >= acc.uiAmount)
        ) {
          risk = 'CRITICAL';
        } else if ((acc.uiAmount > 0 && acc.delegatedAmountUi > 0) || isUnlimited) {
          risk = 'HIGH';
        }

        const usdSuffix =
          usdExposure !== undefined && usdExposure > 0 ? ` (${formatUsdCompact(usdExposure)})` : '';

        let reasonKo: string;
        let reasonEn: string;
        if (isUnlimited && acc.uiAmount > 0) {
          reasonKo = `무제한 위임 승인(u64::MAX) — 위임 주소가 추가 서명 없이 전체 잔액 ${formatUnitsCompact(acc.uiAmount)} ${symLabel}${usdSuffix}을 즉시 출금할 수 있습니다.`;
          reasonEn = `Unlimited delegate approval (u64::MAX) — delegate can drain full balance of ${formatUnitsCompact(acc.uiAmount)} ${symLabel}${usdSuffix} without another signature.`;
        } else if (atRiskTokens > 0) {
          reasonKo = `활성 토큰 위임 — 위임 주소가 추가 서명 없이 최대 ${formatUnitsCompact(atRiskTokens)} ${symLabel}${usdSuffix}를 즉시 이동할 수 있습니다.`;
          reasonEn = `Active token delegate — delegate can move up to ${formatUnitsCompact(atRiskTokens)} ${symLabel}${usdSuffix} without further user signature.`;
        } else if (isUnlimited) {
          reasonKo = `잔액 0 계정에 무제한 위임(u64::MAX)이 잔존 — 향후 입금되는 ${symLabel} 자산이 즉시 탈취될 수 있습니다.`;
          reasonEn = `Unlimited delegate (u64::MAX) lingering on empty account — future ${symLabel} deposits can be drained immediately.`;
        } else {
          reasonKo = `현재 잔액은 0이나 활성 위임(${formatUnitsCompact(acc.delegatedAmountUi)} ${symLabel})이 남아 있어 향후 입금 시 노출됩니다.`;
          reasonEn = `Current balance is 0, but delegate (${formatUnitsCompact(acc.delegatedAmountUi)} ${symLabel}) remains active for future deposits.`;
        }

        activeDelegates.push({
          tokenAccount: acc.tokenAccount,
          mint: acc.mint,
          symbol,
          programId: acc.programId,
          isToken2022: acc.isToken2022,
          delegate: acc.delegate,
          delegatedAmountUi: acc.delegatedAmountUi,
          balanceUi: acc.uiAmount,
          usdExposure,
          risk,
          reasonKo,
          reasonEn,
        });
      }

      if (acc.closeAuthority && acc.closeAuthority !== walletAddress) {
        foreignCloseAuthorities.push({
          tokenAccount: acc.tokenAccount,
          mint: acc.mint,
          programId: acc.programId,
          closeAuthority: acc.closeAuthority,
        });
      }
    }

    // Optional explicit demo mode ONLY when caller passes `demoWithDelegates: true`
    let addedDemoAccounts = 0;
    if (demoWithDelegates) {
      const existingTokenAccts = new Set(inspectedAccounts.map((a) => a.tokenAccount));
      const demoUsdcAta = deriveAtaAddress(pubkey, new PublicKey(DEMO_USDC_MINT), TOKEN_PROGRAM_ID);
      const demoPyusdAta = deriveAtaAddress(
        pubkey,
        new PublicKey(DEMO_PYUSD_MINT),
        TOKEN_2022_PROGRAM_ID
      );
      const usdcPrice = priceMap[DEMO_USDC_MINT]?.usdPrice ?? 1;
      const pyusdPrice = priceMap[DEMO_PYUSD_MINT]?.usdPrice ?? 1;

      const demoItems: WalletActiveDelegate[] = [
        {
          tokenAccount: demoUsdcAta,
          mint: DEMO_USDC_MINT,
          symbol: priceMap[DEMO_USDC_MINT]?.symbol ?? 'USDC',
          programId: TOKEN_PROGRAM_ID_STR,
          isToken2022: false,
          delegate: DEMO_DELEGATE_A,
          delegatedAmountUi: 18_446_744_073_709.55,
          balanceUi: 14_250,
          usdExposure: Number((14_250 * usdcPrice).toFixed(2)),
          risk: 'CRITICAL',
          reasonKo: `[데모 시뮬레이션] 무제한 SPL USDC 위임(u64::MAX) — 원클릭 Revoke TX 생성 및 ProofGate 자체검증 체험용 항목입니다.`,
          reasonEn: `[Demo Simulated] Unlimited SPL USDC delegate (u64::MAX) — simulated item for testing 1-click Revoke TX builder & ProofGate self-verification.`,
          isDemoSimulated: true,
        },
        {
          tokenAccount: demoPyusdAta,
          mint: DEMO_PYUSD_MINT,
          symbol: priceMap[DEMO_PYUSD_MINT]?.symbol ?? 'PYUSD',
          programId: TOKEN_2022_PROGRAM_ID_STR,
          isToken2022: true,
          delegate: DEMO_DELEGATE_B,
          delegatedAmountUi: 650,
          balanceUi: 1_200,
          usdExposure: Number((650 * pyusdPrice).toFixed(2)),
          risk: 'HIGH',
          reasonKo: `[데모 시뮬레이션] Token-2022 PYUSD 활성 위임(650 PYUSD) — SPL + Token-2022 일괄 취소(Batch Revoke) 체험용 항목입니다.`,
          reasonEn: `[Demo Simulated] Token-2022 PYUSD active delegate (650 PYUSD) — simulated item for testing SPL + Token-2022 batch revoke.`,
          isDemoSimulated: true,
        },
      ];

      for (const item of demoItems) {
        if (!activeDelegates.some((d) => d.tokenAccount === item.tokenAccount)) {
          activeDelegates.push(item);
          if (!existingTokenAccts.has(item.tokenAccount)) {
            addedDemoAccounts += 1;
          }
        }
      }
    }

    // Sort active delegates by severity & USD exposure descending
    const riskRank: Record<WalletActiveDelegate['risk'], number> = {
      CRITICAL: 3,
      HIGH: 2,
      MEDIUM: 1,
    };
    activeDelegates.sort(
      (a, b) => riskRank[b.risk] - riskRank[a.risk] || (b.usdExposure ?? 0) - (a.usdExposure ?? 0)
    );

    if (rpcIncomplete) {
      findings.push({
        id: 'wallet-rpc-incomplete',
        ruleCode: 'SOL_WALLET_SCAN_RPC_INCOMPLETE',
        severity: 'HIGH',
        title: 'Wallet Token Scan Incomplete (Fail-Closed HOLD)',
        summary: `Upstream Solana RPC failed while listing SPL or Token-2022 accounts (${rpcErrors.join(' ; ')}). Refusing to certify zero active delegates.`,
        technicalDetail: rpcErrors.join(' | '),
        affectedAddress: walletAddress,
        mitigation: 'Retry scan with a dedicated RPC endpoint before assuming the wallet has no active delegates.',
      });
    }

    const totalAtRiskUsd = Number(
      activeDelegates.reduce((sum, d) => sum + (d.usdExposure ?? 0), 0).toFixed(2)
    );

    // Emit structured ThreatFindings, AuthorityChanges & TraceNodes for active delegates
    activeDelegates.forEach((d, idx) => {
      const symLabel = d.symbol ?? `${d.mint.slice(0, 6)}…`;
      const demoTag = d.isDemoSimulated ? '[Demo Simulated] ' : '';
      const exposureStr =
        d.usdExposure !== undefined && d.usdExposure > 0
          ? ` (${formatUsdCompact(d.usdExposure)} at risk)`
          : '';
      findings.push({
        id: `wallet-delegate-${idx}`,
        ruleCode: 'SOL_WALLET_ACTIVE_DELEGATE',
        severity: d.risk,
        title: `${demoTag}Active ${d.isToken2022 ? 'Token-2022' : 'SPL Token'} Delegate on ${symLabel}${exposureStr}`,
        summary: `Token account ${d.tokenAccount.slice(0, 8)}… has active delegate ${d.delegate.slice(0, 8)}… (${formatUnitsCompact(d.delegatedAmountUi)} ${symLabel} delegated; balance ${formatUnitsCompact(d.balanceUi)}).`,
        technicalDetail: d.reasonEn,
        affectedAddress: d.tokenAccount,
        zeroDeltaMasking: true,
        incidentId: 'slowmist-assign-2025',
        mitigation: `Revoke delegate using non-custodial ${d.isToken2022 ? 'Token-2022' : 'SPL Token'} Revoke (opcode 5) transaction.`,
      });
      authorityChanges.push({
        targetAccount: d.tokenAccount,
        authorityType: d.isToken2022 ? 'Token2022:ActiveDelegate' : 'SPLToken:ActiveDelegate',
        previousAuthority: walletAddress,
        newAuthority: d.delegate,
        irreversible: false,
        zeroBalanceDeltaMasking: true,
      });
      trace.push({
        depth: 1,
        program: d.isToken2022 ? 'Token-2022 Delegate' : 'SPL Token Delegate',
        programId: d.programId,
        action: `${demoTag}${symLabel} Delegate → ${d.delegate.slice(0, 6)}…${d.delegate.slice(-4)}`,
        target: d.delegate,
        risk: d.risk === 'CRITICAL' ? 'CRITICAL' : 'WARN',
        detail: d.reasonEn,
      });
    });

    // Emit structured ThreatFindings for foreign close authorities
    foreignCloseAuthorities.forEach((fc, idx) => {
      const isT22 = fc.programId === TOKEN_2022_PROGRAM_ID_STR;
      findings.push({
        id: `wallet-close-auth-${idx}`,
        ruleCode: 'SOL_WALLET_FOREIGN_CLOSE_AUTHORITY',
        severity: 'HIGH',
        title: `Foreign CloseAuthority Detected on ${isT22 ? 'Token-2022' : 'SPL Token'} Account`,
        summary: `External address ${fc.closeAuthority.slice(0, 8)}… holds CloseAuthority over token account ${fc.tokenAccount.slice(0, 8)}… (mint ${fc.mint.slice(0, 8)}…).`,
        technicalDetail:
          'A non-owner CloseAuthority can close the token account once emptied and claim its rent SOL, or manipulate account lifecycle.',
        affectedAddress: fc.tokenAccount,
        zeroDeltaMasking: true,
        mitigation:
          'Avoid relying on token accounts whose CloseAuthority is controlled by a third party; move assets to a clean owner-controlled ATA.',
      });
      authorityChanges.push({
        targetAccount: fc.tokenAccount,
        authorityType: isT22 ? 'Token2022:CloseAuthority' : 'SPLToken:CloseAuthority',
        previousAuthority: walletAddress,
        newAuthority: fc.closeAuthority,
        irreversible: false,
        zeroBalanceDeltaMasking: true,
      });
      trace.push({
        depth: 1,
        program: isT22 ? 'Token-2022 CloseAuthority' : 'SPL Token CloseAuthority',
        programId: fc.programId,
        action: `Foreign CloseAuthority → ${fc.closeAuthority.slice(0, 6)}…${fc.closeAuthority.slice(-4)}`,
        target: fc.closeAuthority,
        risk: 'WARN',
        detail: `Account ${fc.tokenAccount.slice(0, 8)}… (mint ${fc.mint.slice(0, 8)}…) has external CloseAuthority ${fc.closeAuthority}.`,
      });
    });

    // 2. Deduplicate up to 25 held Token-2022 mints and inspect their raw TLV on-chain
    const mintSet = new Set<string>();
    for (const item of t22Accounts) {
      const parsed = (item.account.data as { parsed?: { info?: { mint?: string } } })?.parsed;
      const m = parsed?.info?.mint;
      if (m) mintSet.add(m);
      if (mintSet.size >= MAX_TOKEN_2022_MINTS) break;
    }
    const mintList = Array.from(mintSet);
    const scannedToken2022Mints: WalletScanSummary['scannedToken2022Mints'] = [];

    if (mintList.length > 0) {
      const mintInfos = await withFallback(cluster, (conn) =>
        conn.getMultipleAccountsInfo(
          mintList.map((m) => new PublicKey(m)),
          'confirmed'
        )
      );
      mintList.forEach((mintAddr, idx) => {
        const info = mintInfos[idx];
        if (!info?.data) return;
        const mintVerdict = inspectToken2022AccountBytes(
          mintAddr,
          new Uint8Array(info.data),
          info.owner,
          profile,
          cluster
        );
        const rep = mintVerdict.token2022Report;
        const pdExt = rep?.extensions.find((e) => e.type.includes('PermanentDelegate'));
        const hookExt = rep?.extensions.find((e) => e.type.includes('TransferHook'));
        scannedToken2022Mints.push({
          mint: mintAddr,
          verdict: mintVerdict.verdict,
          renouncementTheatre: Boolean(rep?.renouncementTheatreDetected),
          permanentDelegate: pdExt?.authority ?? null,
          transferHook: hookExt?.authority ?? null,
          declaredIssuer: rep?.declaredIssuerMatch
            ? `${rep.declaredIssuerMatch.issuer} (${rep.declaredIssuerMatch.symbol})`
            : null,
        });
        trace.push({
          depth: 1,
          program: 'Token-2022 Held Mint',
          programId: TOKEN_2022_PROGRAM_ID_STR,
          action: `${mintAddr.slice(0, 6)}…${mintAddr.slice(-4)} → ${mintVerdict.verdict}`,
          target: mintAddr,
          risk:
            mintVerdict.verdict === 'REJECT'
              ? 'CRITICAL'
              : mintVerdict.verdict === 'HOLD'
                ? 'WARN'
                : 'SAFE',
          detail: rep?.declaredIssuerMatch
            ? `Regulated Issuer (${rep.declaredIssuerMatch.issuer} ${rep.declaredIssuerMatch.symbol}) — key verified`
            : rep?.renouncementTheatreDetected
              ? 'Renouncement Theatre: Mint/Freeze revoked but PermanentDelegate/Hook active!'
              : mintVerdict.oneLineReason,
        });
        for (const f of mintVerdict.findings) {
          findings.push({ ...f, id: `held-${idx}-${f.id}` });
        }
        for (const ac of mintVerdict.authorityChanges) {
          authorityChanges.push(ac);
        }
      });
    }

    const totalTokenAccountsCount = inspectedAccounts.length + addedDemoAccounts;
    const { verdict: decision, riskScore } = evaluateVerdict(findings, profile);
    const policyHash = computePolicyHash(profile);
    const payloadHash = sha256Hex(
      canonicalJson({
        walletAddress,
        cluster,
        solBalance,
        accountOwner,
        totalTokenAccountsCount,
        activeDelegateAccounts: activeDelegates.map((d) => ({
          tokenAccount: d.tokenAccount,
          delegate: d.delegate,
          programId: d.programId,
          isDemoSimulated: Boolean(d.isDemoSimulated),
        })),
        foreignCloseAuthorities: foreignCloseAuthorities.map((fc) => fc.tokenAccount),
        heldToken2022Mints: mintList,
        totalAtRiskUsd,
        recentSignatureCount: sigs.length,
      })
    );
    const latencyMs = Number((performance.now() - t0).toFixed(2));
    const explorerSuffix = cluster === 'devnet' ? '?cluster=devnet' : '';

    const assetDeltas: NormalizedVerdict['assetDeltas'] = [
      {
        asset: 'SOL (Current Balance)',
        symbol: 'SOL',
        delta:
          solUsdVal !== undefined
            ? `${solBalance} SOL (${formatUsdCompact(solUsdVal)})`
            : `${solBalance} SOL`,
        usdValue: solUsdVal,
        direction: 'UNCHANGED',
      },
    ];

    if (activeDelegates.length > 0) {
      assetDeltas.push({
        asset: `Active Delegate Exposure (${activeDelegates.length} account${activeDelegates.length > 1 ? 's' : ''})`,
        symbol: 'USD',
        delta:
          totalAtRiskUsd > 0
            ? `${formatUsdCompact(totalAtRiskUsd)} exposed`
            : `${activeDelegates.length} active delegate(s)`,
        usdValue: totalAtRiskUsd,
        direction: 'UNLIMITED_EXPOSURE',
        hiddenRisk:
          'Third-party delegate(s) can transfer tokens without an additional owner signature until revoked.',
      });
    }

    const headline =
      decision === 'REJECT'
        ? activeDelegates.length > 0
          ? `WALLET ALERT: ${activeDelegates.length} Active Delegate(s) Exposed (${formatUsdCompact(totalAtRiskUsd)})`
          : `WALLET ALERT: Critical Risk Detected on ${walletAddress.slice(0, 6)}…${walletAddress.slice(-4)}`
        : decision === 'HOLD'
          ? activeDelegates.length > 0 || foreignCloseAuthorities.length > 0
            ? `WALLET REVIEW: ${activeDelegates.length} Delegate(s) · ${foreignCloseAuthorities.length} Foreign CloseAuthority`
            : `WALLET REVIEW: ${scannedToken2022Mints.length} Regulated Token-2022 Asset(s) Held`
          : `WALLET HEALTHY: ${walletAddress.slice(0, 6)}…${walletAddress.slice(-4)} (${solBalance} SOL · ${totalTokenAccountsCount} token accts)`;

    const baseVerdict: NormalizedVerdict = {
      verdict: decision,
      chain: 'solana',
      policyProfileId: profile.id,
      policyHash,
      payloadHash,
      headline,
      oneLineReason:
        findings[0]?.summary ??
        `Owner verified as SystemProgram; scanned ${totalTokenAccountsCount} SPL/Token-2022 account(s) (0 active delegates), ${scannedToken2022Mints.length} Token-2022 mint(s) & ${sigs.length} recent tx(s) on ${cluster}.`,
      riskScore,
      estimatedUsdOutflow: totalAtRiskUsd > 0 ? totalAtRiskUsd : undefined,
      offlineDeterministic: true,
      llmUsedInVerdict: false,
      failClosed: true,
      latencyMs,
      intentDiff: {
        displayedUiIntent: `Connected Wallet Posture & Delegate Audit (${walletAddress.slice(0, 8)}… on ${cluster})`,
        actualExecutedSummary: `SOL=${solBalance} | Owner=${ownerReassigned ? 'HIJACKED' : 'SystemProgram'} | Accounts=${totalTokenAccountsCount} | Delegates=${activeDelegates.length} (${formatUsdCompact(totalAtRiskUsd)}) | CloseAuth=${foreignCloseAuthorities.length} | T22Mints=${scannedToken2022Mints.length}`,
        mismatchDetected: decision === 'REJECT',
        expectedActions: [
          'Wallet::OwnerCheck(SystemProgram)',
          'Wallet::SplAndToken2022DelegateAudit',
          'Wallet::Token2022HoldingsAudit',
        ],
        actualActions: [
          ownerReassigned ? `OwnerReassigned(${accountOwner.slice(0, 8)}…)` : 'Owner=SystemProgram',
          `TokenAccountsScanned(${totalTokenAccountsCount})`,
          `ActiveDelegates(${activeDelegates.length})`,
          `ForeignCloseAuthorities(${foreignCloseAuthorities.length})`,
          `Token2022MintsScanned(${scannedToken2022Mints.length})`,
        ],
        hiddenActions: findings.filter((f) => f.severity === 'CRITICAL').map((f) => f.ruleCode),
      },
      assetDeltas,
      authorityChanges,
      findings,
      trace,
      programIds: Array.from(
        new Set([accountOwner, TOKEN_PROGRAM_ID_STR, TOKEN_2022_PROGRAM_ID_STR])
      ),
      incidentMatches: [],
      scopeBoundary: SCOPE_BOUNDARY,
      actionableSummary: {
        refusalSentenceKo:
          decision === 'REJECT'
            ? activeDelegates.length > 0
              ? `경고. 지갑(${walletAddress.slice(0, 8)}…)에서 활성 토큰 위임 ${activeDelegates.length}건(위험 노출 ${formatUsdCompact(totalAtRiskUsd)})이 탐지되었습니다. 아래 원클릭 Revoke(opcode 5)로 즉시 권한을 회수하세요.`
              : `경고. 연결된 지갑(${walletAddress.slice(0, 8)}…)에서 치명적 권한 위험(${findings[0]?.ruleCode})이 탐지되었습니다.`
            : decision === 'HOLD'
              ? `주의. 지갑에서 검토가 필요한 권한(활성 위임 ${activeDelegates.length}건 · 외부 CloseAuthority ${foreignCloseAuthorities.length}건 · Token-2022 민트 ${scannedToken2022Mints.length}건)이 발견되었습니다.`
              : `정상. 연결된 지갑(${walletAddress.slice(0, 8)}…, ${solBalance} SOL)의 소유권과 ${totalTokenAccountsCount}개 SPL/Token-2022 계정에 활성 위임 및 위험 요소가 없습니다.`,
        refusalSentenceEn:
          decision === 'REJECT'
            ? activeDelegates.length > 0
              ? `ALERT: ${activeDelegates.length} active token delegate(s) (${formatUsdCompact(totalAtRiskUsd)} at risk) found on ${walletAddress.slice(0, 8)}…. Use 1-click non-custodial Revoke (opcode 5) below.`
              : `ALERT: Critical authority risk (${findings[0]?.ruleCode}) detected on connected wallet ${walletAddress.slice(0, 8)}….`
            : decision === 'HOLD'
              ? `REVIEW: Wallet audit flagged ${activeDelegates.length} delegate(s), ${foreignCloseAuthorities.length} foreign close authority(ies), and ${scannedToken2022Mints.length} Token-2022 mint(s).`
              : `CLEAN: Wallet ${walletAddress.slice(0, 8)}… (${solBalance} SOL) passed SystemProgram owner, ${totalTokenAccountsCount}-account delegate inventory, and Token-2022 TLV checks.`,
        explorerUrl: `https://solscan.io/account/${walletAddress}${explorerSuffix}`,
      },
    };

    const { ledger } = getServerState();
    const enrichedVerdict = attachClearSignAndExposure(baseVerdict);
    const receipt = ledger.issueReceipt(enrichedVerdict);
    const signedVerdict = { ...enrichedVerdict, evidenceReceipt: receipt };

    const summary: WalletScanSummary = {
      walletAddress,
      cluster,
      solBalance,
      accountOwner,
      ownerReassigned,
      recentSignatureCount: sigs.length,
      token2022AccountsCount: t22Accounts.length,
      scannedToken2022Mints,
      totalTokenAccountsCount,
      activeDelegates,
      foreignCloseAuthorities,
      totalAtRiskUsd,
      rpcIncomplete: rpcIncomplete || undefined,
      rpcErrors: rpcIncomplete ? rpcErrors : undefined,
    };

    return NextResponse.json({
      summary,
      verdict: signedVerdict,
      evidencePack: exportServerEvidencePack(profileId),
      serverPubKeys: getServerPublicKeys(),
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : String(err) },
      { status: 500 }
    );
  }
}
