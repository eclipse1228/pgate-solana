'use client';

import React, { useState } from 'react';
import { Activity, Loader2, Radio, Search, ShieldCheck, Terminal } from 'lucide-react';
import type { NormalizedVerdict, PolicyProfileId } from '@proofgate/core';
import { useLang } from './i18n';
import { SpotlightCard } from './ObsidianPrimitives';
import { VerdictPanel } from './VerdictPanel';

interface LiveSolanaPanelProps {
  policyProfileId: PolicyProfileId;
  onNewVerdict: (verdict: NormalizedVerdict) => void;
  sampleSolanaTxs: Array<{ label: string; base64: string; intent: string; expected: string[] }>;
}

const LIVE_MINT_PRESETS = [
  {
    labelKo: 'PYUSD (메인넷 Token-2022 · PermanentDelegate)',
    labelEn: 'PYUSD (Mainnet Token-2022 · PermanentDelegate)',
    address: '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo',
    cluster: 'mainnet-beta' as const,
  },
  {
    labelKo: 'USDC (메인넷 SPL · 정상 기준선)',
    labelEn: 'USDC (Mainnet SPL · Clean Baseline)',
    address: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    cluster: 'mainnet-beta' as const,
  },
  {
    labelKo: 'JUP (메인넷 SPL · 정상 기준선)',
    labelEn: 'JUP (Mainnet SPL · Clean Baseline)',
    address: 'JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN',
    cluster: 'mainnet-beta' as const,
  },
];

export function LiveSolanaPanel({
  policyProfileId,
  onNewVerdict,
  sampleSolanaTxs,
}: LiveSolanaPanelProps) {
  const { t } = useLang();
  const [mintAddress, setMintAddress] = useState(LIVE_MINT_PRESETS[0].address);
  const [mintCluster, setMintCluster] = useState<'mainnet-beta' | 'devnet' | 'surfpool-local'>('mainnet-beta');
  const [mintLoading, setMintLoading] = useState(false);
  const [mintError, setMintError] = useState<string | null>(null);
  const [mintVerdict, setMintVerdict] = useState<NormalizedVerdict | null>(null);

  const [txBase64, setTxBase64] = useState(sampleSolanaTxs[0]?.base64 ?? '');
  const [txIntent, setTxIntent] = useState(sampleSolanaTxs[0]?.intent ?? 'Live Devnet Pre-Sign Check');
  const [txExpected, setTxExpected] = useState<string[]>(sampleSolanaTxs[0]?.expected ?? []);
  const [simCluster, setSimCluster] = useState<'devnet' | 'mainnet-beta' | 'surfpool-local'>('devnet');
  const [simLoading, setSimLoading] = useState(false);
  const [simError, setSimError] = useState<string | null>(null);
  const [simVerdict, setSimVerdict] = useState<NormalizedVerdict | null>(null);

  async function inspectLiveMint(addr = mintAddress, cluster = mintCluster) {
    setMintLoading(true);
    setMintError(null);
    try {
      const res = await fetch('/api/token2022', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mintAddress: addr, cluster, policyProfileId }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error ?? 'RPC lookup failed');
      setMintVerdict(json.verdict);
      onNewVerdict(json.verdict);
    } catch (e) {
      setMintError(e instanceof Error ? e.message : String(e));
    } finally {
      setMintLoading(false);
    }
  }

  async function runLiveSimulation() {
    setSimLoading(true);
    setSimError(null);
    try {
      const res = await fetch('/api/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          solanaTxBase64: txBase64,
          cluster: simCluster,
          policyProfileId,
          displayedIntent: txIntent,
          expectedActions: txExpected,
        }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error ?? 'Simulation failed');
      setSimVerdict(json.verdict);
      onNewVerdict(json.verdict);
    } catch (e) {
      setSimError(e instanceof Error ? e.message : String(e));
    } finally {
      setSimLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* 1. Live On-Chain Token-2022 Mint Inspector */}
      <SpotlightCard className="p-6">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold tracking-tight text-white">
              <Radio className="h-4 w-4 text-emerald-400" />
              {t(
                '실시간 온체인 Solana Token-2022 TLV & 2nd-Hop BPF Hook 검사기',
                'Live On-Chain Solana Token-2022 TLV & 2nd-Hop BPF Hook Inspector'
              )}
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
              {t(
                '솔라나 Mainnet-Beta · Devnet · Surfpool 로컬 포크에서 실제 온체인 민트 바이트를 조회하여 PermanentDelegate, TransferHook 업그레이드 권한, 가변 TransferFee, MintCloseAuthority를 실시간 검증합니다.',
                'Fetches live mint account bytes from Solana Mainnet-Beta, Devnet, or local Surfpool to audit PermanentDelegate, upgradeable TransferHook, mutable TransferFee, and MintCloseAuthority in real time.'
              )}
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 font-mono-tight text-[10px] font-medium text-emerald-300">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.9)]" />
            LIVE SOLANA RPC
          </span>
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          {LIVE_MINT_PRESETS.map((p) => {
            const isSelected = mintAddress === p.address;
            return (
              <button
                key={p.address}
                onClick={() => {
                  setMintAddress(p.address);
                  setMintCluster(p.cluster);
                  void inspectLiveMint(p.address, p.cluster);
                }}
                className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                  isSelected
                    ? 'border-white/25 bg-white/[0.09] text-white'
                    : 'border-white/[0.08] bg-white/[0.03] text-zinc-300 hover:border-white/20 hover:bg-white/[0.06] hover:text-white'
                }`}
              >
                {t(p.labelKo, p.labelEn)}
              </button>
            );
          })}
        </div>

        <div className="mt-3.5 flex flex-col gap-2.5 sm:flex-row">
          <input
            value={mintAddress}
            onChange={(e) => setMintAddress(e.target.value)}
            placeholder={t(
              '솔라나 Mainnet/Devnet 민트 주소 입력 (예: 부산 RWA/STO 민트)...',
              'Enter any Solana Mainnet/Devnet mint address...'
            )}
            className="obsidian-inset flex-1 rounded-xl px-3.5 py-2.5 font-mono-tight text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-white/25 focus:outline-none"
          />
          <select
            value={mintCluster}
            onChange={(e) => setMintCluster(e.target.value as 'mainnet-beta' | 'devnet' | 'surfpool-local')}
            className="obsidian-inset rounded-xl px-3 py-2.5 text-xs text-zinc-200 focus:border-white/25 focus:outline-none"
          >
            <option value="mainnet-beta" className="bg-[#111114]">Solana Mainnet-Beta</option>
            <option value="devnet" className="bg-[#111114]">Solana Devnet</option>
            <option value="surfpool-local" className="bg-[#111114]">Surfpool Local (127.0.0.1:8899)</option>
          </select>
          <button
            onClick={() => void inspectLiveMint()}
            disabled={mintLoading}
            className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-white px-4 py-2.5 text-xs font-semibold text-zinc-950 transition hover:bg-zinc-200 disabled:opacity-50"
          >
            {mintLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
            {t('실시간 민트 검사', 'Inspect Live Mint')}
          </button>
        </div>

        {mintError && (
          <div className="mt-3.5 rounded-xl border border-red-500/35 bg-red-950/30 p-3 font-mono-tight text-xs text-red-200">
            {mintError}
          </div>
        )}

        {mintVerdict && (
          <div className="mt-6 border-t border-white/[0.07] pt-6">
            <VerdictPanel verdict={mintVerdict} />
          </div>
        )}
      </SpotlightCard>

      {/* 2. Live Solana Devnet / Surfpool Pre-Sign Simulation */}
      <SpotlightCard className="p-6">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold tracking-tight text-white">
              <Activity className="h-4 w-4 text-zinc-300" />
              {t('실시간 Solana Devnet / Surfpool', 'Live Solana Devnet / Surfpool')}{' '}
              <code className="font-mono-tight text-zinc-200">simulateTransaction</code> +{' '}
              {t('CPI 감사', 'CPI Audit')}
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
              {t(
                '1단계 정적 바이트 디코딩을 먼저 실행한 뒤 라이브 RPC 시뮬레이션(innerInstructions, 전후 소유자·SPL 스냅샷)을 결합합니다. 단조 Fail-Closed 불변식으로 시뮬레이션이 정적 REJECT를 절대 하향할 수 없습니다.',
                'Runs Stage-1 static wire decode first, then combines live RPC simulation (innerInstructions, pre/post owner & SPL snapshots). Monotonic Fail-Closed invariant guarantees simulation can never downgrade a static REJECT.'
              )}
            </p>
          </div>
          <span className="rounded-full border border-white/[0.1] bg-white/[0.04] px-2.5 py-1 font-mono-tight text-[10px] text-zinc-300">
            MONOTONIC FAIL-CLOSED
          </span>
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          {sampleSolanaTxs.map((s) => (
            <button
              key={s.label}
              onClick={() => {
                setTxBase64(s.base64);
                setTxIntent(s.intent);
                setTxExpected(s.expected);
              }}
              className="rounded-lg border border-white/[0.08] bg-white/[0.03] px-2.5 py-1.5 text-xs text-zinc-300 transition hover:border-white/25 hover:bg-white/[0.07] hover:text-white"
            >
              {t('불러오기:', 'Load:')} {s.label}
            </button>
          ))}
        </div>

        <div className="mt-3.5 space-y-2.5">
          <input
            value={txIntent}
            onChange={(e) => setTxIntent(e.target.value)}
            placeholder={t('지갑 UI 표시 의도...', 'Displayed Wallet UI intent...')}
            className="obsidian-inset w-full rounded-xl px-3.5 py-2.5 text-xs text-zinc-200 placeholder:text-zinc-600 focus:border-white/25 focus:outline-none"
          />
          <textarea
            rows={3}
            value={txBase64}
            onChange={(e) => setTxBase64(e.target.value)}
            placeholder={t(
              '서명 전 Base64 Solana Legacy 또는 Versioned v0 트랜잭션 붙여넣기...',
              'Paste raw base64 Solana legacy or v0 pre-sign transaction...'
            )}
            className="obsidian-inset w-full rounded-xl p-3.5 font-mono-tight text-xs text-zinc-200 placeholder:text-zinc-600 focus:border-white/25 focus:outline-none"
          />
          <div className="flex flex-wrap items-center justify-between gap-2">
            <select
              value={simCluster}
              onChange={(e) => setSimCluster(e.target.value as 'devnet' | 'mainnet-beta' | 'surfpool-local')}
              className="obsidian-inset rounded-xl px-3 py-2.5 text-xs text-zinc-200 focus:border-white/25 focus:outline-none"
            >
              <option value="devnet" className="bg-[#111114]">Solana Devnet RPC</option>
              <option value="mainnet-beta" className="bg-[#111114]">Solana Mainnet-Beta RPC</option>
              <option value="surfpool-local" className="bg-[#111114]">Surfpool Local Mainnet Fork (127.0.0.1:8899)</option>
            </select>
            <button
              onClick={() => void runLiveSimulation()}
              disabled={simLoading}
              className="inline-flex items-center gap-1.5 rounded-xl bg-white px-4 py-2.5 text-xs font-semibold text-zinc-950 transition hover:bg-zinc-200 disabled:opacity-50"
            >
              {simLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
              {t('정적 게이트 + 라이브 RPC 시뮬레이션 실행', 'Run Static Gate + Live RPC Simulation')}
            </button>
          </div>
        </div>

        {simError && (
          <div className="mt-3.5 rounded-xl border border-red-500/35 bg-red-950/30 p-3 font-mono-tight text-xs text-red-200">
            {simError}
          </div>
        )}

        {simVerdict && (
          <div className="mt-6 space-y-5 border-t border-white/[0.07] pt-6">
            {simVerdict.simulation && (
              <div className="obsidian-inset rounded-xl p-4 space-y-3">
                <div className="flex items-center gap-2 font-mono-tight text-[10px] uppercase tracking-wider text-zinc-400">
                  <Terminal className="h-3.5 w-3.5 text-zinc-500" />
                  {t('라이브 RPC 시뮬레이션 텔레메트리', 'Live RPC Simulation Telemetry')}
                </div>
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 font-mono-tight">
                  <div className="rounded-lg border border-white/[0.06] bg-[#111114] p-2.5">
                    <div className="text-[10px] text-zinc-500">CLUSTER</div>
                    <div className="mt-1 text-xs font-semibold text-zinc-100">
                      {simVerdict.simulation.cluster}
                    </div>
                  </div>
                  <div className="rounded-lg border border-white/[0.06] bg-[#111114] p-2.5">
                    <div className="text-[10px] text-zinc-500">CU CONSUMED</div>
                    <div className="mt-1 text-xs font-semibold text-zinc-100">
                      {simVerdict.simulation.unitsConsumed ?? 0}
                    </div>
                  </div>
                  <div className="rounded-lg border border-white/[0.06] bg-[#111114] p-2.5">
                    <div className="text-[10px] text-zinc-500">ZERO-DELTA MASK</div>
                    <div
                      className={`mt-1 text-xs font-semibold ${
                        simVerdict.simulation.simulatedBalanceDeltaZero
                          ? 'text-amber-300'
                          : 'text-zinc-200'
                      }`}
                    >
                      {String(simVerdict.simulation.simulatedBalanceDeltaZero)}
                    </div>
                  </div>
                  <div className="rounded-lg border border-white/[0.06] bg-[#111114] p-2.5">
                    <div className="text-[10px] text-zinc-500">TOCTOU WARNING</div>
                    <div
                      className={`mt-1 text-xs font-semibold ${
                        simVerdict.simulation.toctouWarning
                          ? 'text-red-300'
                          : 'text-emerald-300'
                      }`}
                    >
                      {String(simVerdict.simulation.toctouWarning)}
                    </div>
                  </div>
                </div>
                {simVerdict.simulation.logs.length > 0 && (
                  <pre className="max-h-36 overflow-auto rounded-lg border border-white/[0.06] bg-[#09090b] p-3 font-mono-tight text-[10px] leading-relaxed text-zinc-400">
                    {simVerdict.simulation.logs.join('\n')}
                  </pre>
                )}
              </div>
            )}
            <VerdictPanel verdict={simVerdict} />
          </div>
        )}
      </SpotlightCard>
    </div>
  );
}
