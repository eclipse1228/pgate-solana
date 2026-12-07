'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { Transaction } from '@solana/web3.js';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  FileKey2,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  Wallet,
  X,
} from 'lucide-react';
import { toast } from 'sonner';
import { formatUsdCompact } from '@proofgate/core';
import type {
  WalletActiveDelegate,
  WalletScanSummary,
} from '@/app/api/wallet-scan/route';
import type { RevokeTxResponse } from '@/app/api/revoke-tx/route';
import { cn, truncateMiddle } from '@/lib/cn';
import { useLang } from './i18n';

export interface WalletRevokePanelProps {
  scan: WalletScanSummary;
  onRevoked?: () => void;
  lang?: 'ko' | 'en';
}

interface InjectedSolanaProvider {
  isPhantom?: boolean;
  isSolflare?: boolean;
  isBackpack?: boolean;
  publicKey?: { toBase58(): string } | null;
  connect?: (opts?: { onlyIfTrusted?: boolean }) => Promise<{ publicKey?: { toBase58(): string } } | void>;
  signAndSendTransaction?: (
    tx: Transaction
  ) => Promise<string | { signature: string }>;
}

interface RevokeExecutionResult {
  response: RevokeTxResponse;
  targets: WalletActiveDelegate[];
  mode: 'signed-broadcast' | 'unsigned-demo' | 'unsigned-watch-only' | 'unsigned-wallet-declined';
  txSignature?: string;
  walletNotice?: string;
}

const MAX_BATCH_SIZE = 15;
const TOKEN_2022_PROGRAM_ID_STR = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';

function getInjectedSolanaProvider(): InjectedSolanaProvider | null {
  if (typeof window === 'undefined') return null;
  const w = window as unknown as {
    solana?: InjectedSolanaProvider;
    phantom?: { solana?: InjectedSolanaProvider };
    solflare?: InjectedSolanaProvider;
    backpack?: { solana?: InjectedSolanaProvider };
  };
  return w.solana ?? w.phantom?.solana ?? w.solflare ?? w.backpack?.solana ?? null;
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function formatTokenQty(val: number): string {
  if (!Number.isFinite(val)) return '0';
  if (val >= 1e12) return 'UNLIMITED';
  if (val >= 1_000_000) return `${(val / 1_000_000).toFixed(2)}M`;
  return val.toLocaleString('en-US', { maximumFractionDigits: 4 });
}

export function WalletRevokePanel({ scan, onRevoked, lang }: WalletRevokePanelProps) {
  const langCtx = useLang();
  const activeLang: 'ko' | 'en' = lang ?? langCtx.lang;
  const tr = (ko: string, en: string) => (activeLang === 'ko' ? ko : en);

  const [selectedMap, setSelectedMap] = useState<Record<string, boolean>>({});
  const [revokedMap, setRevokedMap] = useState<Record<string, string>>({});
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [result, setResult] = useState<RevokeExecutionResult | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Reset selections whenever scan refreshes; reset result when switching wallets
  useEffect(() => {
    setSelectedMap({});
  }, [scan]);

  useEffect(() => {
    setRevokedMap({});
    setResult(null);
  }, [scan.walletAddress, scan.cluster]);

  const explorerSuffix = scan.cluster === 'devnet' ? '?cluster=devnet' : '';
  const activeDelegates = scan.activeDelegates ?? [];
  const foreignCloseAuthorities = scan.foreignCloseAuthorities ?? [];
  const scannedToken2022Mints = scan.scannedToken2022Mints ?? [];

  const riskyToken2022Mints = useMemo(
    () => scannedToken2022Mints.filter((m) => m.verdict !== 'ALLOW'),
    [scannedToken2022Mints]
  );

  const remainingDelegates = useMemo(
    () => activeDelegates.filter((d) => !revokedMap[d.tokenAccount]),
    [activeDelegates, revokedMap]
  );

  const remainingAtRiskUsd = useMemo(
    () =>
      Number(
        remainingDelegates.reduce((acc, d) => acc + (d.usdExposure ?? 0), 0).toFixed(2)
      ),
    [remainingDelegates]
  );

  const selectedDelegates = useMemo(
    () => remainingDelegates.filter((d) => Boolean(selectedMap[d.tokenAccount])),
    [remainingDelegates, selectedMap]
  );

  const selectedUsdTotal = useMemo(
    () =>
      Number(
        selectedDelegates.reduce((acc, d) => acc + (d.usdExposure ?? 0), 0).toFixed(2)
      ),
    [selectedDelegates]
  );

  const allRemainingSelected =
    remainingDelegates.length > 0 &&
    remainingDelegates
      .slice(0, MAX_BATCH_SIZE)
      .every((d) => Boolean(selectedMap[d.tokenAccount]));

  const splAccountsCount = Math.max(
    0,
    (scan.totalTokenAccountsCount ?? 0) - (scan.token2022AccountsCount ?? 0)
  );

  function copyText(id: string, value: string, label: string) {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(value);
    }
    setCopiedId(id);
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1500);
    toast.success(label);
  }

  function toggleOne(tokenAccount: string) {
    setSelectedMap((prev) => {
      const nextVal = !prev[tokenAccount];
      if (nextVal) {
        const currentCount = Object.values(prev).filter(Boolean).length;
        if (currentCount >= MAX_BATCH_SIZE) {
          toast.error(
            tr(
              `단일 트랜잭션당 최대 ${MAX_BATCH_SIZE}개 계정까지 일괄 취소할 수 있습니다.`,
              `Up to ${MAX_BATCH_SIZE} accounts can be revoked in a single transaction.`
            )
          );
          return prev;
        }
      }
      return { ...prev, [tokenAccount]: nextVal };
    });
  }

  function toggleSelectAll() {
    if (allRemainingSelected) {
      setSelectedMap({});
      return;
    }
    const next: Record<string, boolean> = {};
    remainingDelegates.slice(0, MAX_BATCH_SIZE).forEach((d) => {
      next[d.tokenAccount] = true;
    });
    if (remainingDelegates.length > MAX_BATCH_SIZE) {
      toast.info(
        tr(
          `트랜잭션 크기 제한으로 상위 ${MAX_BATCH_SIZE}개 위험 위임이 선택되었습니다.`,
          `Selected top ${MAX_BATCH_SIZE} highest-risk delegates (single-TX batch limit).`
        )
      );
    }
    setSelectedMap(next);
  }

  async function executeRevoke(targets: WalletActiveDelegate[], actionKey: string) {
    if (targets.length === 0) return;
    const bounded = targets.slice(0, MAX_BATCH_SIZE);
    setBusyKey(actionKey);

    try {
      const resp = await fetch('/api/revoke-tx', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          walletAddress: scan.walletAddress,
          cluster: scan.cluster,
          accounts: bounded.map((t) => ({
            tokenAccount: t.tokenAccount,
            programId: t.programId,
          })),
        }),
      });
      const data = (await resp.json()) as RevokeTxResponse & { error?: string };
      if (!resp.ok || !data.ok) {
        throw new Error(data.error ?? `HTTP ${resp.status}`);
      }

      const hasDemoItem = bounded.some((t) => Boolean(t.isDemoSimulated));
      if (hasDemoItem) {
        setResult({
          response: data,
          targets: bounded,
          mode: 'unsigned-demo',
        });
        toast.success(
          tr(
            `데모용 미서명 Revoke TX(${data.instructionCount}건) 생성 및 ProofGate ALLOW 자체검증 완료`,
            `Unsigned Demo Revoke TX (${data.instructionCount} ix) built & ProofGate ALLOW verified`
          )
        );
        return;
      }

      // Check injected non-custodial wallet for instant signing
      const provider = getInjectedSolanaProvider();
      const connectedPk = provider?.publicKey?.toBase58();
      if (
        provider?.signAndSendTransaction &&
        connectedPk &&
        connectedPk === scan.walletAddress &&
        data.blockhashSource === 'live-rpc'
      ) {
        try {
          const tx = Transaction.from(base64ToBytes(data.txBase64));
          const sent = await provider.signAndSendTransaction(tx);
          const signature = typeof sent === 'string' ? sent : sent.signature;

          setRevokedMap((prev) => {
            const next = { ...prev };
            bounded.forEach((t) => {
              next[t.tokenAccount] = signature;
            });
            return next;
          });
          setSelectedMap((prev) => {
            const next = { ...prev };
            bounded.forEach((t) => {
              delete next[t.tokenAccount];
            });
            return next;
          });
          setResult({
            response: data,
            targets: bounded,
            mode: 'signed-broadcast',
            txSignature: signature,
          });
          toast.success(
            tr(
              `권한 취소(Revoke) ${bounded.length}건 온체인 서명 전송 완료!`,
              `Revoked ${bounded.length} delegate(s) on-chain!`
            )
          );
          onRevoked?.();
          return;
        } catch (walletErr) {
          const msg = walletErr instanceof Error ? walletErr.message : String(walletErr);
          setResult({
            response: data,
            targets: bounded,
            mode: 'unsigned-wallet-declined',
            walletNotice: msg,
          });
          toast.info(
            tr(
              '지갑 서명이 취소되어 검증된 미서명 Revoke TX를 표시했습니다.',
              'Wallet signing cancelled — showing verified unsigned Revoke TX.'
            )
          );
          return;
        }
      }

      // Watch-Only / Disconnected / Offline-fallback path: show verified unsigned TX card
      setResult({
        response: data,
        targets: bounded,
        mode: 'unsigned-watch-only',
        walletNotice:
          data.blockhashSource === 'offline-fallback'
            ? data.blockhashNotice
            : connectedPk && connectedPk !== scan.walletAddress
              ? tr(
                  `현재 연결된 지갑(${truncateMiddle(connectedPk, 4, 4)})이 스캔 대상 지갑과 달라 미서명 TX로 출력했습니다.`,
                  `Connected wallet (${truncateMiddle(connectedPk, 4, 4)}) differs from scanned wallet — showing unsigned TX.`
                )
              : undefined,
      });
      toast.success(
        tr(
          `비수탁 미서명 Revoke TX(${data.instructionCount}건) 생성 · ProofGate ALLOW 검증 통과`,
          `Non-custodial unsigned Revoke TX (${data.instructionCount} ix) built · ProofGate ALLOW verified`
        )
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  }

  async function signExistingResultWithWallet() {
    if (!result) return;
    const provider = getInjectedSolanaProvider();
    if (!provider?.signAndSendTransaction) {
      toast.error(
        tr(
          '브라우저에 Phantom / Solflare 지갑 확장이 감지되지 않았습니다.',
          'No Phantom / Solflare browser wallet detected.'
        )
      );
      return;
    }
    setBusyKey('sign-existing');
    try {
      if (!provider.publicKey && provider.connect) {
        await provider.connect();
      }
      const pk = provider.publicKey?.toBase58();
      if (pk && pk !== scan.walletAddress) {
        toast.error(
          tr(
            `지갑 주소 불일치: ${truncateMiddle(scan.walletAddress, 6, 4)} 계정으로 전환해 주세요.`,
            `Wallet mismatch: switch wallet to ${truncateMiddle(scan.walletAddress, 6, 4)}.`
          )
        );
        return;
      }
      const tx = Transaction.from(base64ToBytes(result.response.txBase64));
      const sent = await provider.signAndSendTransaction(tx);
      const signature = typeof sent === 'string' ? sent : sent.signature;

      setRevokedMap((prev) => {
        const next = { ...prev };
        result.targets.forEach((t) => {
          next[t.tokenAccount] = signature;
        });
        return next;
      });
      setSelectedMap({});
      setResult({
        ...result,
        mode: 'signed-broadcast',
        txSignature: signature,
        walletNotice: undefined,
      });
      toast.success(
        tr('지갑 서명 및 Revoke 트랜잭션 전송 완료!', 'Signed & broadcast Revoke transaction!')
      );
      onRevoked?.();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  }

  return (
    <section
      className="break-keep rounded-xl border border-white/[0.08] bg-[#0E121A] p-5 text-slate-100"
      style={{ wordBreak: 'keep-all' }}
    >
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-white/[0.08] pb-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-0.5 font-mono-tight text-[10px] font-bold uppercase tracking-wider text-cyan-300">
              <FileKey2 className="h-3 w-3" />
              Non-Custodial Revoke · Opcode 5
            </span>
            <span className="rounded-full border border-white/[0.1] bg-[#151B26] px-2 py-0.5 font-mono-tight text-[10px] text-slate-300">
              {scan.cluster === 'devnet' ? 'DEVNET' : 'MAINNET-BETA'}
            </span>
            {activeDelegates.some((d) => d.isDemoSimulated) && (
              <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/35 bg-amber-500/12 px-2 py-0.5 font-mono-tight text-[10px] font-semibold text-amber-300">
                <Sparkles className="h-3 w-3" />
                {tr('데모 시뮬레이션 포함', 'Includes Demo Simulated')}
              </span>
            )}
          </div>
          <h3 className="mt-2 text-[15px] font-bold tracking-tight text-white">
            {tr(
              '지갑 SPL / Token-2022 위임(Delegate) 인벤토리 & 원클릭 비수탁 치료',
              'Wallet SPL / Token-2022 Delegate Inventory & 1-Click Non-Custodial Revoke'
            )}
          </h3>
          <p className="mt-1 text-xs leading-relaxed text-slate-400">
            {tr(
              'SPL Token과 Token-2022 양쪽 계정을 전수 조회하여 제3자 출금 위임과 달러 노출액을 산출하고, 공식 Revoke(opcode 5) 트랜잭션을 ProofGate 자체검증(ALLOW) 후 발급합니다.',
              'Audits both SPL Token and Token-2022 accounts for third-party spending delegates & live USD exposure, and builds ProofGate-verified (ALLOW) official Revoke (opcode 5) transactions.'
            )}
          </p>
        </div>
        <a
          href={`https://solscan.io/account/${scan.walletAddress}${explorerSuffix}`}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#151B26] px-3 py-1.5 font-mono-tight text-[11px] text-slate-300 transition hover:border-cyan-400/40 hover:text-white"
        >
          <span>{truncateMiddle(scan.walletAddress, 6, 4)}</span>
          <ExternalLink className="h-3 w-3 text-slate-400" />
        </a>
      </div>

      {/* 5-Tile Top KPI Summary Bar */}
      {scan.rpcIncomplete && (
        <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <div>
            <div className="font-bold text-amber-100">
              {tr(
                '일부 Solana RPC 조회 실패 — Fail-Closed 보류(HOLD)',
                'Partial Solana RPC Failure — Fail-Closed HOLD'
              )}
            </div>
            <p className="mt-0.5 text-[11px] text-amber-200/85">
              {tr(
                'SPL 또는 Token-2022 계정 목록 조회 중 RPC 오류가 발생해 "활성 위임 0건"으로 단정하지 않습니다. 잠시 후 다시 스캔해 주세요.',
                'SPL or Token-2022 RPC enumeration failed; ProofGate refuses to certify 0 active delegates. Retry scan shortly.'
              )}
            </p>
          </div>
        </div>
      )}
      <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-5">
        <div className="rounded-xl border border-white/[0.07] bg-[#07090E] p-3">
          <div className="text-[11px] font-medium text-slate-400">
            {tr('총 토큰 계정', 'Total Token Accounts')}
          </div>
          <div className="pg-tabular font-mono-tight mt-1.5 text-lg font-bold text-white">
            {(scan.totalTokenAccountsCount ?? 0).toLocaleString()}
          </div>
          <div className="pg-tabular font-mono-tight mt-0.5 text-[10px] text-slate-500">
            SPL {splAccountsCount} · T22 {scan.token2022AccountsCount ?? 0}
          </div>
        </div>

        <div
          className={cn(
            'rounded-xl border p-3',
            remainingDelegates.length > 0
              ? 'border-red-500/30 bg-red-500/[0.06]'
              : 'border-emerald-500/25 bg-emerald-500/[0.05]'
          )}
        >
          <div className="text-[11px] font-medium text-slate-400">
            {tr('활성 위임(Delegate)', 'Active Delegates')}
          </div>
          <div
            className={cn(
              'pg-tabular font-mono-tight mt-1.5 text-lg font-bold',
              remainingDelegates.length > 0 ? 'text-red-300' : 'text-emerald-300'
            )}
          >
            {remainingDelegates.length}
            {Object.keys(revokedMap).length > 0 && (
              <span className="ml-1.5 text-[11px] font-semibold text-emerald-400">
                (-{Object.keys(revokedMap).length})
              </span>
            )}
          </div>
          <div className="mt-0.5 text-[10px] text-slate-500">
            {remainingDelegates.length > 0
              ? tr('즉시 회수 권장', 'Revoke recommended')
              : tr('위임 노출 없음', 'Zero exposure')}
          </div>
        </div>

        <div
          className={cn(
            'rounded-xl border p-3',
            remainingAtRiskUsd > 0
              ? 'border-red-500/30 bg-red-500/[0.06]'
              : 'border-white/[0.07] bg-[#07090E]'
          )}
        >
          <div className="text-[11px] font-medium text-slate-400">
            {tr('위험 노출($ USD)', 'At-Risk Exposure ($ USD)')}
          </div>
          <div
            className={cn(
              'pg-tabular font-mono-tight mt-1.5 text-lg font-bold',
              remainingAtRiskUsd > 0 ? 'text-red-300' : 'text-emerald-300'
            )}
          >
            {formatUsdCompact(remainingAtRiskUsd)}
          </div>
          <div className="mt-0.5 text-[10px] text-slate-500">
            {tr('실시간 가격 오라클 기준', 'Live price oracle')}
          </div>
        </div>

        <div
          className={cn(
            'rounded-xl border p-3',
            foreignCloseAuthorities.length > 0
              ? 'border-amber-500/30 bg-amber-500/[0.06]'
              : 'border-white/[0.07] bg-[#07090E]'
          )}
        >
          <div className="text-[11px] font-medium text-slate-400">
            {tr('외부 CloseAuthority', 'Foreign CloseAuthority')}
          </div>
          <div
            className={cn(
              'pg-tabular font-mono-tight mt-1.5 text-lg font-bold',
              foreignCloseAuthorities.length > 0 ? 'text-amber-300' : 'text-emerald-300'
            )}
          >
            {foreignCloseAuthorities.length}
          </div>
          <div className="mt-0.5 text-[10px] text-slate-500">
            {foreignCloseAuthorities.length > 0
              ? tr('계정 강제 종료 주의', 'External close rights')
              : tr('본인 외 권한 없음', 'Owner-only control')}
          </div>
        </div>

        <div
          className={cn(
            'col-span-2 rounded-xl border p-3 sm:col-span-1',
            riskyToken2022Mints.length > 0
              ? 'border-amber-500/30 bg-amber-500/[0.06]'
              : 'border-white/[0.07] bg-[#07090E]'
          )}
        >
          <div className="text-[11px] font-medium text-slate-400">
            {tr('Token-2022 위험 민트', 'Risky Token-2022 Mints')}
          </div>
          <div
            className={cn(
              'pg-tabular font-mono-tight mt-1.5 text-lg font-bold',
              riskyToken2022Mints.length > 0 ? 'text-amber-300' : 'text-emerald-300'
            )}
          >
            {riskyToken2022Mints.length}
            <span className="ml-1 text-xs font-medium text-slate-500">
              / {scannedToken2022Mints.length}
            </span>
          </div>
          <div className="mt-0.5 text-[10px] leading-snug text-slate-500">
            {tr(
              '최대 25개 TLV · PermanentDelegate는 회수 불가(보유 회피)',
              'Up to 25 TLVs · Mint PermanentDelegate is non-revocable'
            )}
          </div>
        </div>
      </div>

      {/* Active Delegates Section */}
      <div className="mt-5">
        {activeDelegates.length === 0 ? (
          <div className="flex flex-col gap-3 rounded-xl border border-emerald-500/25 bg-emerald-500/[0.06] p-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/15">
                <ShieldCheck className="h-5 w-5 text-emerald-400" />
              </div>
              <div>
                <div className="text-sm font-bold text-emerald-200">
                  {tr(
                    '활성 토큰 위임(Delegate) 0건 — 안심 상태',
                    '0 Active Token Delegates — Wallet Clean'
                  )}
                </div>
                <p className="mt-1 text-xs leading-relaxed text-emerald-100/75">
                  {tr(
                    `스캔된 SPL Token 및 Token-2022 계정 ${scan.totalTokenAccountsCount ?? 0}건 모두 제3자 출금 위임 권한이 설정되어 있지 않습니다.`,
                    `None of the ${scan.totalTokenAccountsCount ?? 0} scanned SPL Token & Token-2022 accounts have an active third-party spending delegate.`
                  )}
                </p>
              </div>
            </div>
            <span className="inline-flex shrink-0 items-center gap-1.5 self-start rounded-full border border-emerald-500/35 bg-emerald-500/15 px-3 py-1 font-mono-tight text-[11px] font-bold text-emerald-300 sm:self-center">
              <CheckCircle2 className="h-3.5 w-3.5" />
              {tr('위임 노출 $0.00', '$0.00 EXPOSED')}
            </span>
          </div>
        ) : (
          <div className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#07090E]">
            {/* Bulk Action Toolbar */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.08] bg-[#151B26]/70 px-4 py-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-semibold text-slate-200">
                  <input
                    type="checkbox"
                    checked={allRemainingSelected}
                    disabled={remainingDelegates.length === 0 || busyKey !== null}
                    onChange={toggleSelectAll}
                    className="h-4 w-4 rounded border-white/25 bg-[#07090E] accent-cyan-400"
                  />
                  <span>
                    {tr(
                      `활성 위임 목록 (${remainingDelegates.length}건 미취소)`,
                      `Active Delegates (${remainingDelegates.length} active)`
                    )}
                  </span>
                </label>
                {selectedDelegates.length > 0 && (
                  <span className="pg-tabular font-mono-tight rounded-md border border-cyan-500/30 bg-cyan-500/12 px-2 py-0.5 text-[11px] font-semibold text-cyan-200">
                    {tr(
                      `${selectedDelegates.length}건 선택 · ${formatUsdCompact(selectedUsdTotal)}`,
                      `${selectedDelegates.length} selected · ${formatUsdCompact(selectedUsdTotal)}`
                    )}
                  </span>
                )}
              </div>

              <button
                type="button"
                disabled={selectedDelegates.length === 0 || busyKey !== null}
                onClick={() => void executeRevoke(selectedDelegates, 'batch')}
                className={cn(
                  'inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-bold transition',
                  selectedDelegates.length > 0 && busyKey === null
                    ? 'bg-red-500 text-white shadow-[0_0_16px_rgba(239,68,68,0.28)] hover:bg-red-400'
                    : 'cursor-not-allowed border border-white/[0.08] bg-[#151B26] text-slate-500'
                )}
              >
                {busyKey === 'batch' ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Trash2 className="h-3.5 w-3.5" />
                )}
                {tr(
                  `선택 일괄 취소 (${selectedDelegates.length})`,
                  `Batch Revoke Selected (${selectedDelegates.length})`
                )}
              </button>
            </div>

            {/* Responsive Table */}
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-white/[0.07] bg-[#0E121A]/80 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    <th className="w-10 px-4 py-2.5 text-center">#</th>
                    <th className="px-3 py-2.5">{tr('토큰 / 계정', 'Token / Account')}</th>
                    <th className="px-3 py-2.5">{tr('위임 대상 주소 & 사유', 'Delegate & Risk Reason')}</th>
                    <th className="px-3 py-2.5 text-right">
                      {tr('위임 수량 · 달러 노출액', 'Delegated · USD Exposure')}
                    </th>
                    <th className="px-3 py-2.5 text-center">{tr('위험도', 'Risk')}</th>
                    <th className="px-4 py-2.5 text-right">{tr('치료 액션', 'Remediation')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]">
                  {activeDelegates.map((item) => {
                    const isRevoked = Boolean(revokedMap[item.tokenAccount]);
                    const isSelected = Boolean(selectedMap[item.tokenAccount]);
                    const isRowBusy = busyKey === item.tokenAccount;
                    const isUnlimited = item.delegatedAmountUi >= 1e12;
                    const symLabel = item.symbol ?? truncateMiddle(item.mint, 4, 4);

                    const riskClasses =
                      item.risk === 'CRITICAL'
                        ? 'border-red-500/35 bg-red-500/15 text-red-300'
                        : item.risk === 'HIGH'
                          ? 'border-amber-500/35 bg-amber-500/15 text-amber-300'
                          : 'border-slate-500/35 bg-slate-500/15 text-slate-300';

                    return (
                      <tr
                        key={`${item.tokenAccount}-${item.programId}`}
                        className={cn(
                          'transition-colors',
                          isRevoked
                            ? 'bg-emerald-500/[0.04] opacity-75'
                            : isSelected
                              ? 'bg-cyan-500/[0.06]'
                              : 'hover:bg-[#151B26]/50'
                        )}
                      >
                        <td className="px-4 py-3.5 text-center align-top">
                          <input
                            type="checkbox"
                            checked={isSelected}
                            disabled={isRevoked || busyKey !== null}
                            onChange={() => toggleOne(item.tokenAccount)}
                            aria-label={`Select ${symLabel}`}
                            className="mt-0.5 h-4 w-4 rounded border-white/25 bg-[#07090E] accent-cyan-400"
                          />
                        </td>

                        {/* Token / Symbol / Program */}
                        <td className="px-3 py-3.5 align-top">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-bold text-white">{symLabel}</span>
                            <span
                              className={cn(
                                'rounded px-1.5 py-0.5 font-mono-tight text-[9px] font-bold uppercase',
                                item.isToken2022
                                  ? 'border border-purple-500/35 bg-purple-500/15 text-purple-200'
                                  : 'border border-cyan-500/30 bg-cyan-500/12 text-cyan-200'
                              )}
                            >
                              {item.isToken2022 ? 'Token-2022' : 'SPL'}
                            </span>
                            {item.isDemoSimulated && (
                              <span className="rounded border border-amber-500/35 bg-amber-500/12 px-1.5 py-0.5 font-mono-tight text-[9px] font-bold text-amber-300">
                                DEMO
                              </span>
                            )}
                          </div>
                          <div className="mt-1 flex items-center gap-1.5 font-mono-tight text-[11px] text-slate-400">
                            <span>{truncateMiddle(item.tokenAccount, 6, 4)}</span>
                            <button
                              type="button"
                              onClick={() =>
                                copyText(
                                  `ata-${item.tokenAccount}`,
                                  item.tokenAccount,
                                  tr('토큰 계정 주소 복사됨', 'Token account copied')
                                )
                              }
                              className="rounded p-0.5 text-slate-500 transition hover:bg-white/[0.08] hover:text-white"
                              title={tr('토큰 계정 주소 복사', 'Copy token account')}
                            >
                              {copiedId === `ata-${item.tokenAccount}` ? (
                                <Check className="h-3 w-3 text-emerald-400" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                            </button>
                            <a
                              href={`https://solscan.io/account/${item.tokenAccount}${explorerSuffix}`}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="rounded p-0.5 text-slate-500 transition hover:bg-white/[0.08] hover:text-cyan-300"
                              title="Solscan"
                            >
                              <ExternalLink className="h-3 w-3" />
                            </a>
                          </div>
                        </td>

                        {/* Delegate & Reason */}
                        <td className="max-w-[300px] px-3 py-3.5 align-top">
                          <div className="flex items-center gap-1.5 font-mono-tight text-[11px] font-semibold text-red-200">
                            <span>{truncateMiddle(item.delegate, 6, 6)}</span>
                            <button
                              type="button"
                              onClick={() =>
                                copyText(
                                  `del-${item.tokenAccount}`,
                                  item.delegate,
                                  tr('위임 주소 복사됨', 'Delegate address copied')
                                )
                              }
                              className="rounded p-0.5 text-slate-500 transition hover:bg-white/[0.08] hover:text-white"
                              title={tr('위임 주소 복사', 'Copy delegate')}
                            >
                              {copiedId === `del-${item.tokenAccount}` ? (
                                <Check className="h-3 w-3 text-emerald-400" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                            </button>
                            <a
                              href={`https://solscan.io/account/${item.delegate}${explorerSuffix}`}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="rounded p-0.5 text-slate-500 transition hover:bg-white/[0.08] hover:text-cyan-300"
                              title="Solscan"
                            >
                              <ExternalLink className="h-3 w-3" />
                            </a>
                          </div>
                          <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
                            {activeLang === 'ko' ? item.reasonKo : item.reasonEn}
                          </p>
                        </td>

                        {/* Delegated Qty & USD Exposure */}
                        <td className="pg-tabular px-3 py-3.5 text-right align-top">
                          <div
                            className={cn(
                              'font-mono-tight text-xs font-bold',
                              isUnlimited ? 'text-red-300' : 'text-slate-100'
                            )}
                          >
                            {isUnlimited
                              ? tr('무제한 (u64::MAX)', 'UNLIMITED (u64::MAX)')
                              : `${formatTokenQty(item.delegatedAmountUi)} ${symLabel}`}
                          </div>
                          <div
                            className={cn(
                              'font-mono-tight mt-0.5 text-xs font-bold',
                              (item.usdExposure ?? 0) > 0 ? 'text-red-400' : 'text-slate-500'
                            )}
                          >
                            {item.usdExposure !== undefined
                              ? formatUsdCompact(item.usdExposure)
                              : tr('가격 미확인', 'Unpriced')}
                          </div>
                          <div className="font-mono-tight mt-0.5 text-[10px] text-slate-500">
                            {tr('보유 잔액', 'Bal')}: {formatTokenQty(item.balanceUi)} {symLabel}
                          </div>
                        </td>

                        {/* Risk Badge */}
                        <td className="px-3 py-3.5 text-center align-top">
                          <span
                            className={cn(
                              'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono-tight text-[10px] font-bold',
                              riskClasses
                            )}
                          >
                            {item.risk === 'CRITICAL' && <ShieldAlert className="h-3 w-3" />}
                            {item.risk}
                          </span>
                        </td>

                        {/* Individual Revoke CTA */}
                        <td className="px-4 py-3.5 text-right align-top">
                          {isRevoked ? (
                            <a
                              href={`https://solscan.io/tx/${revokedMap[item.tokenAccount]}${explorerSuffix}`}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-1.5 font-mono-tight text-[11px] font-bold text-emerald-300 transition hover:bg-emerald-500/25"
                            >
                              <CheckCircle2 className="h-3.5 w-3.5" />
                              {tr('취소 완료', 'Revoked')}
                            </a>
                          ) : (
                            <button
                              type="button"
                              disabled={busyKey !== null}
                              onClick={() => void executeRevoke([item], item.tokenAccount)}
                              className={cn(
                                'inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-[11px] font-bold transition',
                                item.risk === 'CRITICAL'
                                  ? 'border-red-500/45 bg-red-500/15 text-red-200 hover:bg-red-500/25 hover:text-white'
                                  : 'border-white/[0.14] bg-[#151B26] text-slate-100 hover:border-cyan-400/50 hover:text-white',
                                busyKey !== null && 'cursor-not-allowed opacity-60'
                              )}
                            >
                              {isRowBusy ? (
                                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                              ) : (
                                <ShieldCheck className="h-3.5 w-3.5 text-cyan-300" />
                              )}
                              {tr('권한 취소 (Revoke)', 'Revoke')}
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* Revoke Result Card (On-Chain Broadcast OR Non-Custodial Unsigned TX + ProofGate ALLOW Verification) */}
      {result && (
        <div
          className={cn(
            'mt-4 rounded-xl border p-4',
            result.mode === 'signed-broadcast'
              ? 'border-emerald-500/35 bg-emerald-500/[0.06]'
              : 'border-cyan-500/35 bg-[#151B26]/85'
          )}
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 font-mono-tight text-[10px] font-bold text-emerald-300">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  {tr(
                    `ProofGate 자체검증: ${result.response.selfVerification.verdict} (Risk ${result.response.selfVerification.riskScore}/100)`,
                    `ProofGate Self-Check: ${result.response.selfVerification.verdict} (Risk ${result.response.selfVerification.riskScore}/100)`
                  )}
                </span>
                <span className="rounded-full border border-white/[0.12] bg-[#07090E] px-2.5 py-0.5 font-mono-tight text-[10px] font-semibold text-cyan-300">
                  SPL/T22 opcode={result.response.opcode} (Revoke) · {result.response.instructionCount} ix
                </span>
                <span className="rounded-full border border-white/[0.1] bg-[#07090E] px-2 py-0.5 font-mono-tight text-[10px] text-slate-400">
                  {result.response.selfVerification.latencyMs}ms
                </span>
              </div>

              <h4 className="text-sm font-bold text-white">
                {result.mode === 'signed-broadcast'
                  ? tr(
                      `온체인 권한 취소(Revoke) ${result.response.instructionCount}건 서명·전송 완료`,
                      `Signed & Broadcast ${result.response.instructionCount} Revoke Instruction(s)`
                    )
                  : result.mode === 'unsigned-demo'
                    ? tr(
                        `데모 모드 미서명 Revoke TX 생성 완료 (100% 비수탁 · 검증 통과)`,
                        `Demo Unsigned Revoke TX Ready (100% Non-Custodial · Self-Verified)`
                      )
                    : tr(
                        `비수탁 미서명 Revoke TX 생성 완료 (지갑 서명 대기)`,
                        `Non-Custodial Unsigned Revoke TX Ready`
                      )}
              </h4>

              {result.walletNotice && (
                <p className="text-xs leading-relaxed text-amber-200/90">{result.walletNotice}</p>
              )}
              {result.mode === 'unsigned-demo' && (
                <p className="text-xs leading-relaxed text-slate-300">
                  {tr(
                    '데모 시뮬레이션 위임 항목이므로 온체인 전송 없이 실제 SPL/Token-2022 Revoke(opcode 5) 바이너리 트랜잭션 생성 및 ProofGate ALLOW 자체검증과 RFC 6962 영수증 발급까지 완료했습니다.',
                    'Simulated demo delegate item — built real binary SPL/Token-2022 Revoke (opcode 5) wire bytes and verified ALLOW + RFC 6962 receipt without broadcasting.'
                  )}
                </p>
              )}
            </div>

            <button
              type="button"
              onClick={() => setResult(null)}
              className="rounded-lg border border-white/[0.1] bg-[#07090E] p-1 text-slate-400 transition hover:border-white/25 hover:text-white"
              aria-label="Close revoke result"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>

          {/* Live TX Signature Link when signed */}
          {result.txSignature && (
            <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-500/30 bg-[#07090E] px-3 py-2">
              <div className="min-w-0">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-emerald-400">
                  {tr('온체인 트랜잭션 서명 (Signature)', 'On-Chain TX Signature')}
                </div>
                <div className="font-mono-tight mt-0.5 truncate text-xs text-white">
                  {result.txSignature}
                </div>
              </div>
              <a
                href={`https://solscan.io/tx/${result.txSignature}${explorerSuffix}`}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-emerald-500 px-3 py-1.5 text-[11px] font-bold text-[#07090E] transition hover:bg-emerald-400"
              >
                <span>Solscan</span>
                <ExternalLink className="h-3 w-3" />
              </a>
            </div>
          )}

          {/* Unsigned Revoke TX Base64 Box + Copy + Optional Connect & Sign */}
          <div className="mt-3 rounded-lg border border-white/[0.08] bg-[#07090E] p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono-tight text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {tr(
                  '미서명 Revoke TX (Base64 · 비수탁 원문 바이트)',
                  'Unsigned Revoke TX (Base64 · Non-Custodial Wire Bytes)'
                )}
              </span>
              <div className="flex flex-wrap items-center gap-2">
                {result.mode !== 'signed-broadcast' &&
                  result.mode !== 'unsigned-demo' &&
                  result.response.blockhashSource === 'live-rpc' && (
                    <button
                      type="button"
                      disabled={busyKey !== null}
                      onClick={() => void signExistingResultWithWallet()}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 text-[11px] font-bold text-cyan-200 transition hover:bg-cyan-500/25"
                    >
                      {busyKey === 'sign-existing' ? (
                        <Loader2 className="h-3 w-3 animate-spin" />
                      ) : (
                        <Wallet className="h-3 w-3" />
                      )}
                      {tr('지갑 연결 후 서명 전송', 'Sign & Send via Wallet')}
                    </button>
                  )}
                <button
                  type="button"
                  onClick={() =>
                    copyText(
                      'tx-base64',
                      result.response.txBase64,
                      tr('미서명 Revoke TX Base64 복사됨', 'Copied unsigned Revoke TX Base64')
                    )
                  }
                  className="inline-flex items-center gap-1 rounded-lg border border-white/[0.12] bg-[#151B26] px-2.5 py-1 font-mono-tight text-[11px] font-semibold text-slate-200 transition hover:border-white/30 hover:text-white"
                >
                  {copiedId === 'tx-base64' ? (
                    <Check className="h-3 w-3 text-emerald-400" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  {copiedId === 'tx-base64' ? tr('복사됨', 'Copied') : tr('Base64 복사', 'Copy Base64')}
                </button>
              </div>
            </div>

            <div className="font-mono-tight mt-2 max-h-24 overflow-y-auto break-all rounded-md border border-white/[0.06] bg-[#0E121A] p-2.5 text-[11px] leading-relaxed text-emerald-200/90">
              {result.response.txBase64}
            </div>

            {/* Cryptographic Verification & RFC 6962 Receipt Footer */}
            <div className="pg-tabular font-mono-tight mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-slate-400">
              <span>
                Blockhash:{' '}
                <strong className="text-slate-200">
                  {truncateMiddle(result.response.recentBlockhash, 8, 6)}
                </strong>{' '}
                ({result.response.blockhashSource})
              </span>
              {result.response.selfVerification.receipt && (
                <>
                  <span>
                    RFC 6962 Receipt:{' '}
                    <strong className="text-emerald-300">
                      #{result.response.selfVerification.receipt.seq}
                    </strong>
                  </span>
                  <span>
                    ReceiptHash:{' '}
                    <strong className="text-slate-200">
                      {truncateMiddle(result.response.selfVerification.receipt.receiptHash, 8, 6)}
                    </strong>
                  </span>
                </>
              )}
              <span>
                PayloadHash:{' '}
                <strong className="text-slate-200">
                  {truncateMiddle(result.response.selfVerification.payloadHash, 8, 6)}
                </strong>
              </span>
            </div>
          </div>
        </div>
      )}


      {/* Foreign CloseAuthority Warning List (when present) */}
      {foreignCloseAuthorities.length > 0 && (
        <div className="mt-4 rounded-xl border border-amber-500/30 bg-amber-500/[0.05] p-4">
          <div className="flex items-center gap-2 text-xs font-bold text-amber-200">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
            <span>
              {tr(
                `외부 CloseAuthority 감지 (${foreignCloseAuthorities.length}건) — 제3자 계정 종료 권한 주의`,
                `Foreign CloseAuthority Detected (${foreignCloseAuthorities.length}) — External Close Control`
              )}
            </span>
          </div>
          <div className="mt-2.5 space-y-1.5">
            {foreignCloseAuthorities.map((fc) => {
              const isT22 = fc.programId === TOKEN_2022_PROGRAM_ID_STR;
              return (
                <div
                  key={`fc-${fc.tokenAccount}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/[0.07] bg-[#07090E] px-3 py-2 font-mono-tight text-[11px]"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[9px] font-bold text-amber-300">
                      {isT22 ? 'Token-2022' : 'SPL'}
                    </span>
                    <span className="text-slate-300">
                      ATA {truncateMiddle(fc.tokenAccount, 6, 4)}
                    </span>
                    <span className="text-slate-500">·</span>
                    <span className="text-slate-400">Mint {truncateMiddle(fc.mint, 6, 4)}</span>
                  </div>
                  <a
                    href={`https://solscan.io/account/${fc.closeAuthority}${explorerSuffix}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-amber-300 hover:underline"
                  >
                    <span>CloseAuth: {truncateMiddle(fc.closeAuthority, 6, 4)}</span>
                    <ExternalLink className="h-3 w-3" />
                  </a>
                </div>
              );
            })}
          </div>
        </div>
      )}


      {/* Risky Token-2022 Mints Summary (when present) */}
      {riskyToken2022Mints.length > 0 && (
        <div className="mt-4 rounded-xl border border-white/[0.08] bg-[#07090E] p-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-bold text-slate-200">
              <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
              <span>
                {tr(
                  `보유 Token-2022 TLV 위험 민트 (${riskyToken2022Mints.length}건)`,
                  `Flagged Held Token-2022 Mints (${riskyToken2022Mints.length})`
                )}
              </span>
            </div>
            <span className="font-mono-tight text-[10px] text-slate-500">
              {tr('민트 레벨 권한은 발행사 설정 (Revoke 불가)', 'Mint-level authority (issuer controlled)')}
            </span>
          </div>
          <div className="mt-2.5 grid grid-cols-1 gap-2 sm:grid-cols-2">
            {riskyToken2022Mints.map((m) => (
              <div
                key={m.mint}
                className="flex items-center justify-between gap-2 rounded-lg border border-white/[0.07] bg-[#0E121A] px-3 py-2 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <a
                      href={`https://solscan.io/token/${m.mint}${explorerSuffix}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="font-mono-tight font-semibold text-white hover:text-cyan-300"
                    >
                      {truncateMiddle(m.mint, 6, 4)}
                    </a>
                    {m.renouncementTheatre && (
                      <span className="rounded bg-red-500/15 px-1.5 py-0.5 font-mono-tight text-[9px] font-bold text-red-300">
                        Renouncement Theatre
                      </span>
                    )}
                    {m.declaredIssuer && (
                      <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono-tight text-[9px] font-semibold text-cyan-200">
                        {m.declaredIssuer}
                      </span>
                    )}
                  </div>
                  <div className="font-mono-tight mt-0.5 text-[10px] text-slate-400">
                    {m.permanentDelegate
                      ? `PermanentDelegate: ${truncateMiddle(m.permanentDelegate, 4, 4)}`
                      : m.transferHook
                        ? `TransferHook: ${truncateMiddle(m.transferHook, 4, 4)}`
                        : tr('Token-2022 확장 검토 필요', 'Token-2022 extension review')}
                  </div>
                </div>
                <span
                  className={cn(
                    'shrink-0 rounded-full border px-2 py-0.5 font-mono-tight text-[10px] font-bold',
                    m.verdict === 'REJECT'
                      ? 'border-red-500/35 bg-red-500/15 text-red-300'
                      : 'border-amber-500/35 bg-amber-500/15 text-amber-300'
                  )}
                >
                  {m.verdict}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

    </section>
  );
}

export default WalletRevokePanel;
