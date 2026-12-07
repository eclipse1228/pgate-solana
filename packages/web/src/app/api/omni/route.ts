import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { NextRequest, NextResponse } from 'next/server';
import { Connection, PublicKey } from '@solana/web3.js';
import { createPublicClient, http, parseAbi } from 'viem';
import { mainnet } from 'viem/chains';
import {
  attachClearSignAndExposure,
  decodeSolanaWireTransaction,
  enrichWithSolanaSimulation,
  fetchSolanaTokenUsdPrices,
  getPolicyProfile,
  inspectAnchorIdl,
  inspectLiveAddressPoisoning,
  inspectLiveSolanaProgram,
  inspectLiveSquadsVaultTransaction,
  inspectLiveToken2022Mint,
  inspectRequest,
  isValidSolanaAddress,
  type NormalizedVerdict,
  type PolicyProfileId,
} from '@proofgate/core';
import { exportServerEvidencePack, getServerPublicKeys, getServerState } from '@/lib/server-ledger';

const SPL_TOKEN_ID = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const TOKEN_2022_ID = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';
const SQUADS_V4_ID = 'SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf';
const BPF_UPGRADEABLE_ID = 'BPFLoaderUpgradeab1e11111111111111111111111';

const MAINNET_RPCS = [
  process.env.SOLANA_MAINNET_RPC,
  'https://api.mainnet-beta.solana.com',
  'https://solana-rpc.publicnode.com',
].filter(Boolean) as string[];

const DEVNET_RPCS = [
  process.env.SOLANA_DEVNET_RPC,
  'https://api.devnet.solana.com',
].filter(Boolean) as string[];

function isPrivateOrReservedIp(ip: string): boolean {
  if (ip.includes(':')) {
    const lower = ip.toLowerCase();
    return (
      lower === '::1' ||
      lower === '::' ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('fe80') ||
      lower.startsWith('::ffff:127.') ||
      lower.startsWith('::ffff:10.') ||
      lower.startsWith('::ffff:169.254.') ||
      lower.startsWith('::ffff:192.168.')
    );
  }
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

async function assertSafePublicHttpsUrl(rawUrl: string): Promise<URL> {
  const u = new URL(rawUrl);
  if (u.protocol !== 'https:') {
    throw new Error('SSRF Guard: Only https:// Blink URLs are permitted.');
  }
  const host = u.hostname.toLowerCase();
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost') ||
    isIP(host) !== 0
  ) {
    throw new Error(`SSRF Guard: Blocked private, local, or raw-IP host '${host}'.`);
  }
  const records = await lookup(host, { all: true });
  if (records.length === 0) {
    throw new Error(`SSRF Guard: DNS resolution returned no addresses for '${host}'.`);
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error(`SSRF Guard: Host '${host}' resolved to private/reserved IP (${rec.address}).`);
    }
  }
  return u;
}

async function withSolanaFallback<T>(
  cluster: 'mainnet-beta' | 'devnet',
  fn: (rpcUrl: string) => Promise<T>
): Promise<T> {
  const rpcs = cluster === 'mainnet-beta' ? MAINNET_RPCS : DEVNET_RPCS;
  let lastErr: unknown;
  for (const url of rpcs) {
    try {
      return await fn(url);
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error('All Solana RPC endpoints failed');
}

function normalizeUserInput(raw: string): {
  cleaned: string;
  inferredCluster?: 'mainnet-beta' | 'devnet';
  hintKind?: 'tx-sig' | 'account' | 'blink' | 'idl-json' | 'evm-address' | 'base64-tx';
} {
  const trimmed = raw.trim();
  if (!trimmed) return { cleaned: '' };

  // JSON Anchor IDL
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    return { cleaned: trimmed, hintKind: 'idl-json' };
  }

  // Solana Blink / Action URL
  if (trimmed.startsWith('solana-action:')) {
    return { cleaned: trimmed.slice('solana-action:'.length), hintKind: 'blink' };
  }

  // Solscan / Solana Explorer URL
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      const inferredCluster =
        u.searchParams.get('cluster') === 'devnet' ? 'devnet' : 'mainnet-beta';
      if (u.hostname.includes('solscan.io') || u.hostname.includes('explorer.solana.com')) {
        const parts = u.pathname.split('/').filter(Boolean);
        if (parts[0] === 'tx' && parts[1]) {
          return { cleaned: parts[1], inferredCluster, hintKind: 'tx-sig' };
        }
        if ((parts[0] === 'token' || parts[0] === 'account' || parts[0] === 'address') && parts[1]) {
          return { cleaned: parts[1], inferredCluster, hintKind: 'account' };
        }
      }
      return { cleaned: trimmed, hintKind: 'blink' };
    } catch {
      return { cleaned: trimmed };
    }
  }

  // EVM 0x address
  if (/^0x[0-9a-fA-F]{40}$/.test(trimmed)) {
    return { cleaned: trimmed, hintKind: 'evm-address' };
  }

  // Solana Tx signature (86..90 base58 chars)
  if (/^[1-9A-HJ-NP-Za-km-z]{84,92}$/.test(trimmed)) {
    return { cleaned: trimmed, hintKind: 'tx-sig' };
  }

  // Solana Pubkey (32..44 base58 chars)
  if (isValidSolanaAddress(trimmed)) {
    return { cleaned: trimmed, hintKind: 'account' };
  }

  // Raw Base64 Solana wire tx
  return { cleaned: trimmed, hintKind: 'base64-tx' };
}

async function inspectLiveEvmAddress(
  address: `0x${string}`,
  profileId: PolicyProfileId
): Promise<NormalizedVerdict> {
  const client = createPublicClient({
    chain: mainnet,
    transport: http(process.env.EVM_MAINNET_RPC ?? 'https://ethereum-rpc.publicnode.com'),
  });
  const code = (await client.getCode({ address })) ?? '0x';
  const isEip7702Delegated = code.toLowerCase().startsWith('0xef0100') && code.length >= 48;
  const delegatedTarget = isEip7702Delegated ? `0x${code.slice(8, 48)}` : undefined;

  // Check EIP-1967 implementation slot (0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc)
  let implAddr: string | undefined;
  let safeInfo: { owners?: string[]; threshold?: number } | undefined;
  if (code !== '0x' && !isEip7702Delegated) {
    try {
      const slotVal = await client.getStorageAt({
        address,
        slot: '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc',
      });
      if (slotVal && !/^0x0+$/.test(slotVal)) {
        implAddr = `0x${slotVal.slice(-40)}`;
      }
    } catch {
      // ignore
    }
    try {
      const safeAbi = parseAbi([
        'function getOwners() view returns (address[])',
        'function getThreshold() view returns (uint256)',
      ]);
      const [owners, threshold] = await Promise.all([
        client.readContract({ address, abi: safeAbi, functionName: 'getOwners' }),
        client.readContract({ address, abi: safeAbi, functionName: 'getThreshold' }),
      ]);
      safeInfo = { owners: [...owners], threshold: Number(threshold) };
    } catch {
      // Not a Safe contract
    }
  }

  return inspectRequest({
    chain: 'evm',
    policyProfileId: profileId,
    displayedIntent: `Live EVM On-Chain State Inspection (${address.slice(0, 10)}…${safeInfo ? ` · Safe ${safeInfo.threshold}/${safeInfo.owners?.length}` : ''}${implAddr ? ` · ERC-1967 Impl ${implAddr.slice(0, 10)}…` : ''})`,
    evmTx: {
      to: address,
      from: address,
      data: '0x',
      chainId: 1,
      eip7702Authorization: isEip7702Delegated
        ? { chainId: 1, address: delegatedTarget!, nonce: 0 }
        : undefined,
    },
  });
}

export async function POST(req: NextRequest) {
  try {
    const body = (await req.json()) as {
      input?: string;
      cluster?: 'mainnet-beta' | 'devnet';
      policyProfileId?: PolicyProfileId;
      recipient?: string;
      originDomain?: string;
      displayedIntent?: string;
      allowedDestinations?: string[];
      simulate?: boolean;
      idlJson?: Record<string, unknown>;
    };

    const rawInput = body.input?.trim() ?? '';
    const profileId: PolicyProfileId = body.policyProfileId ?? 'busan-sto-custody';
    const profile = getPolicyProfile(profileId);
    const { ledger } = getServerState();

    // Direct IDL JSON object override
    if (body.idlJson) {
      const base = attachClearSignAndExposure(inspectAnchorIdl(body.idlJson, profile));
      const receipt = ledger.issueReceipt(base);
      const verdict = { ...base, evidenceReceipt: receipt };
      return NextResponse.json({
        detectedKind: 'anchor-idl',
        verdict,
        evidencePack: exportServerEvidencePack(profileId),
        serverPubKeys: getServerPublicKeys(),
      });
    }

    if (!rawInput) {
      return NextResponse.json({ error: 'Input is required' }, { status: 400 });
    }

    const parsed = normalizeUserInput(rawInput);
    const cluster: 'mainnet-beta' | 'devnet' =
      parsed.inferredCluster ?? body.cluster ?? 'mainnet-beta';

    let detectedKind = parsed.hintKind ?? 'unknown';
    let verdict: NormalizedVerdict;

    if (parsed.hintKind === 'idl-json') {
      const idlObj = JSON.parse(parsed.cleaned) as Record<string, unknown>;
      detectedKind = 'anchor-idl';
      verdict = inspectAnchorIdl(idlObj, profile);
    } else if (parsed.hintKind === 'blink') {
      detectedKind = 'solana-blink';
      const safeGetUrl = await assertSafePublicHttpsUrl(parsed.cleaned);
      const getResp = await fetch(safeGetUrl.toString(), {
        headers: { Accept: 'application/json' },
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });
      if (!getResp.ok) {
        throw new Error(`Blink GET failed (${getResp.status}) for ${safeGetUrl.hostname}`);
      }
      const meta = (await getResp.json()) as {
        title?: string;
        label?: string;
        description?: string;
        links?: { actions?: Array<{ href: string; label: string }> };
      };
      const claimedTitle = [meta.title, meta.label].filter(Boolean).join(' — ') || safeGetUrl.hostname;
      const actionHref = meta.links?.actions?.[0]?.href;
      const rawPostUrl = actionHref
        ? actionHref.startsWith('http')
          ? actionHref
          : new URL(actionHref, safeGetUrl.toString()).toString()
        : safeGetUrl.toString();
      const safePostUrl = await assertSafePublicHttpsUrl(rawPostUrl);

      const postResp = await fetch(safePostUrl.toString(), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ account: '11111111111111111111111111111111' }),
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });
      const postJson = (await postResp.json().catch(() => ({}))) as {
        transaction?: string;
        message?: string;
      };
      if (!postJson.transaction) {
        throw new Error(
          `Blink server at ${safePostUrl.hostname} did not return a base64 transaction (HTTP ${postResp.status}).`
        );
      }
      verdict = inspectRequest({
        chain: 'solana',
        policyProfileId: profileId,
        originDomain: safeGetUrl.hostname,
        displayedIntent: `Solana Blink UI Claims: "${claimedTitle}"`,
        solanaTxBase64: postJson.transaction,
      });
    } else if (parsed.hintKind === 'evm-address') {
      detectedKind = 'evm-address';
      verdict = await inspectLiveEvmAddress(parsed.cleaned as `0x${string}`, profileId);
    } else if (parsed.hintKind === 'tx-sig') {
      detectedKind = 'solana-tx-sig';
      const txB64 = await withSolanaFallback(cluster, async (rpcUrl) => {
        const resp = await fetch(rpcUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'getTransaction',
            params: [
              parsed.cleaned,
              { encoding: 'base64', maxSupportedTransactionVersion: 0, commitment: 'confirmed' },
            ],
          }),
        });
        const j = (await resp.json()) as { result?: { transaction?: [string, string] } | null };
        const b64 = j.result?.transaction?.[0];
        if (!b64) throw new Error(`Transaction ${parsed.cleaned} not found on ${cluster}`);
        return b64;
      });
      verdict = inspectRequest({
        chain: 'solana',
        policyProfileId: profileId,
        displayedIntent: `Live ${cluster} Transaction ${parsed.cleaned.slice(0, 14)}… (No Claimed UI Intent — Showing Every Instruction)`,
        solanaTxBase64: txB64,
      });
      verdict = {
        ...verdict,
        actionableSummary: {
          refusalSentenceKo:
            verdict.verdict === 'REJECT'
              ? `서명/승인 금지. 트랜잭션(${parsed.cleaned.slice(0, 10)}…)에서 ${verdict.findings[0]?.ruleCode ?? '치명적 권한 변경'}이 적발되었습니다.`
              : `트랜잭션(${parsed.cleaned.slice(0, 10)}…) 결정론적 검사 완료 (${verdict.verdict}).`,
          refusalSentenceEn:
            verdict.verdict === 'REJECT'
              ? `DO NOT SIGN. Transaction ${parsed.cleaned.slice(0, 10)}… triggers ${verdict.findings[0]?.ruleCode ?? 'critical authority mutation'}.`
              : `Transaction ${parsed.cleaned.slice(0, 10)}… audited (${verdict.verdict}).`,
          cliCommand: `pnpm --filter @proofgate/cli start -- inspect-sig ${parsed.cleaned} --cluster ${cluster === 'devnet' ? 'devnet' : 'mainnet'}`,
          explorerUrl: `https://solscan.io/tx/${parsed.cleaned}${cluster === 'devnet' ? '?cluster=devnet' : ''}`,
        },
      };
    } else if (parsed.hintKind === 'account') {
      verdict = await withSolanaFallback(cluster, async (rpcUrl) => {
        const conn = new Connection(rpcUrl, 'confirmed');
        const pk = new PublicKey(parsed.cleaned);
        const info = await conn.getAccountInfo(pk);
        if (!info) {
          throw new Error(`Account ${parsed.cleaned} not found on Solana ${cluster}.`);
        }
        const owner = info.owner.toBase58();
        if (owner === TOKEN_2022_ID || owner === SPL_TOKEN_ID) {
          detectedKind = 'token2022-mint';
          return inspectLiveToken2022Mint(parsed.cleaned, rpcUrl, profile, cluster);
        }
        if (owner === SQUADS_V4_ID) {
          detectedKind = 'squads-v4-pda';
          return inspectLiveSquadsVaultTransaction(parsed.cleaned, rpcUrl, profile, cluster);
        }
        if (owner === BPF_UPGRADEABLE_ID) {
          detectedKind = 'anchor-program';
          return inspectLiveSolanaProgram(parsed.cleaned, rpcUrl, profile, undefined, cluster);
        }
        detectedKind = 'wallet-poisoning';
        const res = await inspectLiveAddressPoisoning(
          parsed.cleaned,
          body.recipient,
          rpcUrl,
          profile
        );
        return res.verdict;
      });
    } else {
      detectedKind = 'solana-raw-base64';
      let tokenUsdPrices: Record<string, { usdPrice: number; decimals?: number; symbol?: string }> | undefined;
      try {
        const dec = decodeSolanaWireTransaction(parsed.cleaned);
        const mints = Array.from(
          new Set(dec.instructions.filter((ix) => ix.accounts.length >= 2).map((ix) => ix.accounts[1]))
        );
        tokenUsdPrices = await fetchSolanaTokenUsdPrices(mints, { timeoutMs: 1200 });
      } catch {
        tokenUsdPrices = undefined;
      }
      verdict = inspectRequest({
        chain: 'solana',
        policyProfileId: profileId,
        originDomain: body.originDomain,
        displayedIntent:
          body.displayedIntent ??
          'Raw Pre-Sign Solana Wire Transaction (No Claimed UI Intent — Showing Every Instruction)',
        allowedDestinations: body.allowedDestinations,
        tokenUsdPrices,
        solanaTxBase64: parsed.cleaned,
      });
      if (body.simulate !== false) {
        try {
          verdict = await withSolanaFallback(cluster, (rpcUrl) =>
            enrichWithSolanaSimulation(verdict, parsed.cleaned, rpcUrl, profile, cluster)
          );
        } catch {
          // Monotonic fail-closed: keep static verdict if simulation RPC errors
        }
      }
    }

    verdict = attachClearSignAndExposure(verdict);
    const receipt = ledger.issueReceipt(verdict);
    const signedVerdict = { ...verdict, evidenceReceipt: receipt };

    return NextResponse.json({
      detectedKind,
      cluster,
      verdict: signedVerdict,
      evidencePack: exportServerEvidencePack(profileId),
      serverPubKeys: getServerPublicKeys(),
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const status = msg.startsWith('SSRF Guard:') ? 400 : 500;
    return NextResponse.json({ error: msg }, { status });
  }
}
