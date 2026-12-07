/**
 * Zero-LLM Real-Time Solana Token USD Price Oracle (MIT-clean).
 * Primary: Jupiter Lite Price API v3 (https://lite-api.jup.ag/price/v3) — ~120ms, zero API key.
 * Fallback: Raydium v3 Mint Price API (https://api-v3.raydium.io/mint/price) — ~190ms, zero API key.
 * Offline deterministic floor map: major canonical Solana mints (SOL, USDC, USDT, PYUSD, wBTC, wETH, BONK)
 * so offline Chrome Extension / CLI engines still catch $450M wBTC drains and allow $0.01 BONK transfers!
 */

export interface TokenPriceInfo {
  mint: string;
  usdPrice: number;
  decimals?: number;
  symbol?: string;
  source: 'jupiter-v3' | 'raydium-v3' | 'offline-reference';
  fetchedAtMs?: number;
}

export const SOL_NATIVE_MINT = 'So11111111111111111111111111111111111111112';

/**
 * Offline reference prices for well-known canonical Solana Mainnet mints ONLY.
 * Used when offline (browser extension without network) or if both live price APIs time out.
 * Live callers should call `fetchSolanaTokenUsdPrices(mints)` to inject real-time prices.
 */
export const OFFLINE_REFERENCE_TOKEN_PRICES: Record<string, Omit<TokenPriceInfo, 'mint' | 'source'>> = {
  // Wrapped SOL
  So11111111111111111111111111111111111111112: { usdPrice: 120, decimals: 9, symbol: 'SOL' },
  // USDC
  EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v: { usdPrice: 1, decimals: 6, symbol: 'USDC' },
  // USDT
  Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB: { usdPrice: 1, decimals: 6, symbol: 'USDT' },
  // PayPal USD (Token-2022)
  '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo': { usdPrice: 1, decimals: 6, symbol: 'PYUSD' },
  // Wormhole Wrapped BTC (8 decimals)
  '3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh': { usdPrice: 80_000, decimals: 8, symbol: 'wBTC' },
  // Coinbase cbBTC (8 decimals)
  cbbtcf3aa214zXHbiAZQwf4122FBYbraNdFqgw4iMij: { usdPrice: 80_000, decimals: 8, symbol: 'cbBTC' },
  // Wormhole Wrapped ETH (8 decimals)
  '7vfCXTUXx5WJV5JADk17DUJ4ksgau7utNKj4b963voxs': { usdPrice: 2_800, decimals: 8, symbol: 'wETH' },
  // JitoSOL
  J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn: { usdPrice: 145, decimals: 9, symbol: 'JitoSOL' },
  // mSOL
  mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So: { usdPrice: 150, decimals: 9, symbol: 'mSOL' },
  // BONK (5 decimals — prevents false positives on 6,000 BONK ~$0.01 transfers!)
  DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263: { usdPrice: 0.000002, decimals: 5, symbol: 'BONK' },
  // JUP (6 decimals)
  JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN: { usdPrice: 0.65, decimals: 6, symbol: 'JUP' },
  // WIF (6 decimals)
  EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm: { usdPrice: 1.0, decimals: 6, symbol: 'WIF' },
  // PYTH (6 decimals)
  HZ1JovNiVvGrGNiiYvEozEVgZ58xaU3RKwX8eACQBCt3: { usdPrice: 0.25, decimals: 6, symbol: 'PYTH' },
  // DRIFT (6 decimals)
  DriFtupJYLTosbwoN8koMbEYSx54aFAVLddWsbksjwg7: { usdPrice: 0.5, decimals: 6, symbol: 'DRIFT' },
};

const PRICE_CACHE_TTL_MS = 60_000;
const priceCache = new Map<string, TokenPriceInfo>();

function getCachedPrice(mint: string, now: number): TokenPriceInfo | null {
  const hit = priceCache.get(mint);
  if (!hit || !hit.fetchedAtMs || now - hit.fetchedAtMs > PRICE_CACHE_TTL_MS) return null;
  return hit;
}

export function getOfflineReferencePrice(mint: string): TokenPriceInfo | null {
  const ref = OFFLINE_REFERENCE_TOKEN_PRICES[mint];
  if (!ref) return null;
  return { mint, ...ref, source: 'offline-reference' };
}

/**
 * Fetches live USD token prices for a list of Solana SPL / Token-2022 mints.
 * Uses 60-second in-memory cache + Jupiter Lite v3 -> Raydium v3 fallback -> offline canonical reference.
 * Never throws: always returns best-effort price map so fail-closed inspection never crashes on oracle outage.
 */
export async function fetchSolanaTokenUsdPrices(
  mints: string[],
  opts?: { timeoutMs?: number; includeSol?: boolean }
): Promise<Record<string, TokenPriceInfo>> {
  const timeoutMs = opts?.timeoutMs ?? 2500;
  const now = Date.now();
  const unique = Array.from(
    new Set([
      ...(opts?.includeSol !== false ? [SOL_NATIVE_MINT] : []),
      ...mints.filter((m) => typeof m === 'string' && m.length >= 32 && m.length <= 48),
    ])
  ).slice(0, 50);

  const result: Record<string, TokenPriceInfo> = {};
  const missing: string[] = [];

  for (const m of unique) {
    const cached = getCachedPrice(m, now);
    if (cached) {
      result[m] = cached;
    } else {
      missing.push(m);
    }
  }

  if (missing.length > 0 && typeof fetch === 'function') {
    // 1. Primary: Jupiter Lite Price API v3
    try {
      const url = `https://lite-api.jup.ag/price/v3?ids=${encodeURIComponent(missing.join(','))}`;
      const resp = await fetch(url, {
        headers: { Accept: 'application/json', 'User-Agent': 'ProofGate/2.0' },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (resp.ok) {
        const json = (await resp.json()) as Record<
          string,
          { usdPrice?: number; decimals?: number } | undefined
        >;
        for (const m of missing) {
          const entry = json?.[m];
          if (entry && typeof entry.usdPrice === 'number' && Number.isFinite(entry.usdPrice) && entry.usdPrice > 0) {
            const ref = OFFLINE_REFERENCE_TOKEN_PRICES[m];
            const info: TokenPriceInfo = {
              mint: m,
              usdPrice: entry.usdPrice,
              decimals: typeof entry.decimals === 'number' ? entry.decimals : ref?.decimals,
              symbol: ref?.symbol,
              source: 'jupiter-v3',
              fetchedAtMs: now,
            };
            priceCache.set(m, info);
            result[m] = info;
          }
        }
      }
    } catch {
      // Fall through to Raydium v3
    }

    // 2. Fallback: Raydium v3 Mint Price API for any mints Jupiter didn't price
    const stillMissing = missing.filter((m) => !result[m]);
    if (stillMissing.length > 0) {
      try {
        const url = `https://api-v3.raydium.io/mint/price?mints=${encodeURIComponent(stillMissing.join(','))}`;
        const resp = await fetch(url, {
          headers: { Accept: 'application/json', 'User-Agent': 'ProofGate/2.0' },
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (resp.ok) {
          const json = (await resp.json()) as {
            success?: boolean;
            data?: Record<string, string | number | null>;
          };
          const map = json?.data ?? {};
          for (const m of stillMissing) {
            const raw = map[m];
            const num = typeof raw === 'number' ? raw : typeof raw === 'string' ? Number(raw) : NaN;
            if (Number.isFinite(num) && num > 0) {
              const ref = OFFLINE_REFERENCE_TOKEN_PRICES[m];
              const info: TokenPriceInfo = {
                mint: m,
                usdPrice: num,
                decimals: ref?.decimals,
                symbol: ref?.symbol,
                source: 'raydium-v3',
                fetchedAtMs: now,
              };
              priceCache.set(m, info);
              result[m] = info;
            }
          }
        }
      } catch {
        // Fall through to offline reference
      }
    }
  }

  // 3. Offline deterministic fallback for canonical well-known mints
  for (const m of unique) {
    if (!result[m]) {
      const ref = getOfflineReferencePrice(m);
      if (ref) result[m] = ref;
    }
  }

  return result;
}

/**
 * Formats a USD dollar value compactly for human-readable pre-sign warnings.
 */
export function formatUsdCompact(usd: number): string {
  if (!Number.isFinite(usd) || usd < 0) return '$0.00';
  if (usd >= 1_000_000) return `$${(usd / 1_000_000).toFixed(2)}M`;
  if (usd >= 1_000) return `$${usd.toLocaleString('en-US', { maximumFractionDigits: 2 })}`;
  if (usd >= 0.01) return `$${usd.toFixed(2)}`;
  if (usd > 0) return `$${usd.toFixed(6)}`;
  return '$0.00';
}
