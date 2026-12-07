'use client';

import React, { useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  Check,
  Copy,
  Cpu,
  Gauge,
  OctagonAlert,
  Play,
  Radio,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { toast } from 'sonner';
import type {
  EvidencePack,
  NormalizedVerdict,
  RuntimeGuardStatus,
  SimulationStateDiff,
} from '@proofgate/core';
import { cn, truncateMiddle } from '@/lib/cn';
import { buildRpcFirewallTestCases, type RpcFirewallTestCase } from '@/lib/soc-fixtures';
import type { ServerPubKeys } from './CryptographicRail';
import { useLang } from './i18n';

interface RpcStreamEntry {
  id: number;
  timestamp: string;
  label: string;
  blocked: boolean;
  verdict: NormalizedVerdict;
  requestPayload: Record<string, unknown>;
  responsePayload: Record<string, unknown>;
}

interface RpcFirewallPaneProps {
  onFirewallResult: (payload: {
    verdict: NormalizedVerdict;
    evidencePack: EvidencePack;
    serverPubKeys: ServerPubKeys;
    latencyMs: number;
  }) => void;
}

const DROPIN_CLI_CMD =
  'npx proofgate rpc-guard --vm litesvm --profile ai-agent-x402 --port 8999';
const DROPIN_ENV_CMD =
  'SOLANA_RPC_URL=http://127.0.0.1:8999  # ' + DROPIN_CLI_CMD;

export function RpcFirewallPane({ onFirewallResult }: RpcFirewallPaneProps) {
  const { lang, t } = useLang();
  const testCases = useMemo(() => buildRpcFirewallTestCases(), []);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [stream, setStream] = useState<RpcStreamEntry[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [copiedCli, setCopiedCli] = useState(false);
  const [guardStatus, setGuardStatus] = useState<RuntimeGuardStatus | null>(null);
  const sessionIdRef = useRef<string>(`pg-sess-${Math.random().toString(36).slice(2, 10)}`);

  const selectedEntry = useMemo(
    () => stream.find((s) => s.id === selectedId) ?? stream[0] ?? null,
    [stream, selectedId]
  );

  async function controlCircuitBreaker(action: 'pause' | 'reset') {
    try {
      const resp = await fetch('/api/rpc-guard', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-ProofGate-Session': sessionIdRef.current,
        },
        body: JSON.stringify({ action, clearVelocity: action === 'reset', policyProfileId: 'ai-agent-x402' }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error ?? `HTTP ${resp.status}`);
      if (data.runtimeGuard) setGuardStatus(data.runtimeGuard);
      toast.success(
        action === 'pause'
          ? t('비상 Circuit Breaker 수동 잠금(-32003) 활성화됨', 'Emergency Circuit Breaker manually PAUSED (-32003)')
          : t('Circuit Breaker 해제 및 롤링 예산 초기화됨', 'Circuit Breaker RESET & rolling budget cleared')
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    }
  }

  async function fireRpcTest(tc: RpcFirewallTestCase) {
    setBusyId(tc.id);
    const reqId = Date.now() % 100000;
    const rpcReq = {
      jsonrpc: '2.0',
      id: reqId,
      method: tc.method,
      params: [tc.txBase64, { encoding: 'base64', preflightCommitment: 'confirmed' }],
      policyProfileId: 'ai-agent-x402',
      cluster: 'devnet',
    };

    const t0 = performance.now();
    try {
      const resp = await fetch('/api/rpc-guard', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-ProofGate-Session': sessionIdRef.current,
          'X-ProofGate-Agent-Id': 'demo-x402-agent',
        },
        body: JSON.stringify(rpcReq),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error ?? `HTTP ${resp.status}`);
      const elapsed = Number((performance.now() - t0).toFixed(2));
      if (data.runtimeGuard) setGuardStatus(data.runtimeGuard);

      const entry: RpcStreamEntry = {
        id: reqId,
        timestamp: new Date().toLocaleTimeString(),
        label: lang === 'ko' ? tc.labelKo : tc.labelEn,
        blocked: Boolean(data.blocked),
        verdict: data.verdict,
        requestPayload: {
          jsonrpc: '2.0',
          id: reqId,
          method: tc.method,
          params: [
            `${tc.txBase64.slice(0, 36)}… (${tc.txBase64.length} chars)`,
            { encoding: 'base64' },
          ],
        },
        responsePayload: data.rpcResponse,
      };

      setStream((prev) => [entry, ...prev].slice(0, 20));
      setSelectedId(reqId);

      onFirewallResult({
        verdict: data.verdict,
        evidencePack: data.evidencePack,
        serverPubKeys: data.serverPubKeys,
        latencyMs: elapsed,
      });

      if (data.blocked) {
        const errCode = data.rpcResponse?.error?.code ?? -32002;
        toast.error(
          errCode === -32003
            ? t(
                'Circuit Breaker OPEN (-32003) — 비상 잠금으로 모든 브로드캐스트 차단됨',
                'Circuit Breaker OPEN (-32003) — Emergency lockdown blocked broadcast'
              )
            : t(
                `JSON-RPC ${errCode} 차단 완료 (${data.verdict.verdict}) · RFC 6962 영수증 기록됨`,
                `Blocked with JSON-RPC ${errCode} (${data.verdict.verdict}) · Receipt recorded`
              )
        );
      } else {
        toast.success(
          t('방화벽 통과 (ALLOW) · 서명 영수증 발급됨', 'Firewall ALLOW · Signed receipt appended')
        );
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  function copyQuickstart() {
    navigator.clipboard?.writeText(DROPIN_ENV_CMD);
    setCopiedCli(true);
    setTimeout(() => setCopiedCli(false), 1500);
    toast.success(t('LiteSVM RPC 방화벽 CLI 명령어 복사됨', 'Copied LiteSVM RPC Firewall CLI command'));
  }

  const activeStateDiffs: SimulationStateDiff[] = selectedEntry?.verdict.simulation?.stateDiffs ?? [];
  const activeSimEngine =
    selectedEntry?.verdict.simulation?.engine === 'litesvm-mainnet-fork'
      ? 'LiteSVM v1.6.3 Mainnet-Fork'
      : selectedEntry?.verdict.simulation?.engine === 'rpc-simulateTransaction'
        ? 'RPC simulateTransaction'
        : t('정적 결정론 바이트 검사', 'Deterministic Wire Audit');

  return (
    <div className="flex h-full min-h-0 flex-col gap-4">
      {/* LiteSVM v1.6.3 Default Fork Badge + 1-Line Drop-In CLI Command */}
      <div className="rounded-xl border border-white/[0.08] bg-[#07090E] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 font-mono-tight text-[11px] font-semibold text-emerald-300">
              <Cpu className="h-3 w-3" />
              LiteSVM v1.6.3
            </span>
            <span className="text-xs font-bold text-white">
              {t(
                '기본 로컬 메인넷 포크 시뮬레이션 · AI 에이전트 JSON-RPC 방화벽',
                'Default In-Process Mainnet-Fork Simulation · AI Agent JSON-RPC Firewall'
              )}
            </span>
          </div>
          <span className="font-mono-tight text-[10px] text-slate-400">
            {t('프록시 차단 코드: -32002', 'Fail-Closed Code: -32002')}
          </span>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/[0.07] bg-[#0E121A] px-3 py-2">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <Terminal className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
            <code className="font-mono-tight text-[11px] font-semibold text-emerald-300">
              SOLANA_RPC_URL=http://127.0.0.1:8999
            </code>
            <span className="hidden sm:inline text-slate-600">|</span>
            <code className="truncate font-mono-tight text-[11px] text-slate-300">
              {DROPIN_CLI_CMD}
            </code>
          </div>
          <button
            type="button"
            onClick={copyQuickstart}
            className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-white/[0.1] bg-[#151B26] px-2.5 py-1 font-mono-tight text-[10px] font-semibold text-slate-200 transition hover:border-white/25 hover:text-white"
          >
            {copiedCli ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
            {copiedCli ? t('복사됨', 'Copied') : t('CLI 복사', 'Copy CLI')}
          </button>
        </div>

        {/* Live Fordefi/Fireblocks Velocity Budget + Hypernative Circuit Breaker Telemetry Bar */}
        <div className="grid grid-cols-1 gap-2.5 pt-1 sm:grid-cols-2">
          <div className="rounded-lg border border-white/[0.07] bg-[#0E121A] px-3 py-2.5">
            <div className="flex items-center justify-between gap-2 text-[11px]">
              <span className="inline-flex items-center gap-1.5 font-semibold text-slate-200">
                <Gauge className="h-3.5 w-3.5 text-cyan-400" />
                {t('롤링 1시간 누적 예산 (Velocity)', 'Rolling 1h Velocity Budget')}
              </span>
              <span className="font-mono-tight font-bold text-cyan-300">
                ${(guardStatus?.velocity.windowUsdUsed ?? 0).toLocaleString()} / $
                {(guardStatus?.velocity.windowUsdLimit ?? 1000).toLocaleString()}
              </span>
            </div>
            <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]">
              <div
                style={{
                  width: `${Math.min(
                    100,
                    ((guardStatus?.velocity.windowUsdUsed ?? 0) /
                      Math.max(1, guardStatus?.velocity.windowUsdLimit ?? 1000)) *
                      100
                  )}%`,
                }}
                className={cn(
                  'h-full transition-all',
                  (guardStatus?.velocity.windowUsdUsed ?? 0) >=
                    (guardStatus?.velocity.windowUsdLimit ?? 1000) * 0.8
                    ? 'bg-red-500'
                    : 'bg-cyan-400'
                )}
              />
            </div>
            <div className="mt-1 flex items-center justify-between font-mono-tight text-[10px] text-slate-500">
              <span>
                {t('누적 전송', 'Window TXs')}: {guardStatus?.velocity.windowTxCount ?? 0}/
                {guardStatus?.velocity.windowTxLimit ?? 20}
              </span>
              <span>
                SOL: {(guardStatus?.velocity.windowSolUsed ?? 0).toFixed(2)}/
                {guardStatus?.velocity.windowSolLimit ?? 15}
              </span>
            </div>
          </div>

          <div
            className={cn(
              'flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2.5',
              guardStatus?.circuitBreaker.state === 'OPEN'
                ? 'border-red-500/45 bg-red-500/[0.08]'
                : 'border-white/[0.07] bg-[#0E121A]'
            )}
          >
            <div>
              <div className="flex items-center gap-1.5 text-[11px] font-semibold text-white">
                <OctagonAlert
                  className={cn(
                    'h-3.5 w-3.5',
                    guardStatus?.circuitBreaker.state === 'OPEN' ? 'text-red-400' : 'text-emerald-400'
                  )}
                />
                <span>Circuit Breaker</span>
                <span
                  className={cn(
                    'rounded px-1.5 py-0.5 font-mono-tight text-[9px] font-bold',
                    guardStatus?.circuitBreaker.state === 'OPEN'
                      ? 'bg-red-500/20 text-red-200'
                      : 'bg-emerald-500/15 text-emerald-300'
                  )}
                >
                  {guardStatus?.circuitBreaker.state === 'OPEN' ? 'TRIPPED · -32003' : 'ARMED · CLOSED'}
                </span>
              </div>
              <div className="mt-1 font-mono-tight text-[10px] text-slate-400">
                {t('연속 차단', 'Consecutive REJECT')}: {guardStatus?.circuitBreaker.consecutiveRejects ?? 0}/
                {guardStatus?.circuitBreaker.maxConsecutiveRejects ?? 3}
              </div>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => void controlCircuitBreaker('pause')}
                className="rounded-md border border-red-500/35 bg-red-500/12 px-2 py-1 font-mono-tight text-[10px] font-semibold text-red-200 transition hover:bg-red-500/20"
              >
                {t('비상 정지', 'Pause')}
              </button>
              <button
                type="button"
                onClick={() => void controlCircuitBreaker('reset')}
                className="inline-flex items-center gap-1 rounded-md border border-white/[0.12] bg-[#151B26] px-2 py-1 font-mono-tight text-[10px] font-semibold text-slate-200 transition hover:border-white/25 hover:text-white"
              >
                <RotateCcw className="h-2.5 w-2.5" />
                {t('해제/초기화', 'Reset')}
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* 4 Clickable Live Agent Payloads */}
      <div className="grid shrink-0 grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
        {testCases.map((tc) => {
          const isBusy = busyId === tc.id;
          return (
            <button
              key={tc.id}
              type="button"
              disabled={busyId !== null}
              onClick={() => fireRpcTest(tc)}
              className={cn(
                'group flex flex-col justify-between rounded-xl border bg-[#07090E] p-3.5 text-left transition disabled:opacity-50',
                tc.expectedBlocked
                  ? 'border-white/[0.08] hover:border-red-500/45 hover:bg-[#151B26]'
                  : 'border-white/[0.08] hover:border-emerald-500/45 hover:bg-[#151B26]'
              )}
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={cn(
                      'rounded-md border px-2 py-0.5 font-mono-tight text-[10px] font-bold',
                      tc.expectedBlocked
                        ? 'border-red-500/35 bg-red-500/12 text-red-300'
                        : 'border-emerald-500/35 bg-emerald-500/12 text-emerald-300'
                    )}
                  >
                    {tc.badge}
                  </span>
                  <span className="inline-flex items-center gap-1 font-mono-tight text-[10px] text-slate-400 group-hover:text-white">
                    <Play className="h-3 w-3" />
                    {isBusy ? t('전송 중…', 'Sending…') : t('테스트 실행', 'Fire RPC')}
                  </span>
                </div>
                <div className="mt-2.5 text-xs font-bold text-white leading-snug">
                  {lang === 'ko' ? tc.labelKo : tc.labelEn}
                </div>
                <div className="mt-1 text-[11px] text-slate-400 leading-relaxed">
                  {lang === 'ko' ? tc.descriptionKo : tc.descriptionEn}
                </div>
              </div>
            </button>
          );
        })}
      </div>

      {/* Live VM Pre/Post State Diff Panel (when a test entry is selected) */}
      {selectedEntry && (
        <div className="rounded-xl border border-white/[0.08] bg-[#07090E] p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-bold text-white">
              <Cpu className="h-3.5 w-3.5 text-cyan-400" />
              {t('VM 사전 실행 State Diff 출력', 'Pre-Execution VM State Diffs')}
            </div>
            <span className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono-tight text-[10px] font-semibold text-cyan-300">
              {activeSimEngine}
            </span>
          </div>

          {activeStateDiffs.length > 0 ? (
            <div className="mt-2.5 divide-y divide-white/[0.06] overflow-hidden rounded-lg border border-white/[0.07] bg-[#0E121A]">
              {activeStateDiffs.map((d, i) => (
                <div
                  key={`${d.account}-${i}`}
                  className={cn(
                    'grid grid-cols-1 gap-2 px-3 py-2 font-mono-tight text-[11px] sm:grid-cols-12 sm:items-center',
                    d.suspicious && 'bg-red-500/[0.06]'
                  )}
                >
                  <div className="flex items-center gap-2 sm:col-span-4">
                    <span
                      className={cn(
                        'rounded px-1.5 py-0.5 text-[10px] font-bold',
                        d.suspicious
                          ? 'bg-red-500/20 text-red-300'
                          : 'bg-[#151B26] text-slate-300'
                      )}
                    >
                      {d.kind}
                    </span>
                    <span className="truncate text-slate-200">{truncateMiddle(d.account, 6, 4)}</span>
                  </div>
                  <div className="flex items-center gap-1.5 sm:col-span-5 text-slate-400">
                    <span>{d.before}</span>
                    <ArrowRight className="h-3 w-3 shrink-0 text-slate-600" />
                    <span className={d.suspicious ? 'text-red-300 font-semibold' : 'text-white'}>
                      {d.after}
                    </span>
                  </div>
                  <div className="sm:col-span-3 sm:text-right">
                    <span
                      className={cn(
                        'rounded px-2 py-0.5 font-bold',
                        d.suspicious || d.delta.startsWith('-')
                          ? 'bg-red-500/15 text-red-300'
                          : 'bg-emerald-500/15 text-emerald-300'
                      )}
                    >
                      {d.delta}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="mt-2 rounded-lg border border-white/[0.06] bg-[#0E121A] px-3 py-2 text-[11px] text-slate-400">
              {selectedEntry.verdict.authorityChanges.length > 0
                ? t(
                    `정적 권한 변경 탐지: ${selectedEntry.verdict.authorityChanges[0].authorityType} → ${truncateMiddle(selectedEntry.verdict.authorityChanges[0].newAuthority, 6, 5)} (실제 LiteSVM 로컬 데몬에서는 포크 계정의 Owner/Lamports Pre/Post Diff가 추가 기록됩니다)`,
                    `Static authority mutation caught: ${selectedEntry.verdict.authorityChanges[0].authorityType} → ${truncateMiddle(selectedEntry.verdict.authorityChanges[0].newAuthority, 6, 5)} (local LiteSVM fork daemon records full Pre/Post Owner & Lamports diffs)`
                  )
                : t(
                    '실행 전 결정론 바이트 검증 완료 · 로컬 CLI(npx proofgate rpc-guard --vm litesvm) 실행 시 전체 메인넷 포크 stateDiffs를 실시간 산출합니다.',
                    'Deterministic pre-broadcast check complete · Run local CLI (npx proofgate rpc-guard --vm litesvm) for live mainnet-fork stateDiffs.'
                  )}
            </div>
          )}
        </div>
      )}

      {/* Live JSON-RPC Firewall Stream Split View */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
        {/* Left: Intercepted Call Log */}
        <div className="lg:col-span-5 flex flex-col rounded-xl border border-white/[0.08] bg-[#07090E] overflow-hidden min-h-[260px]">
          <div className="flex shrink-0 items-center justify-between border-b border-white/[0.07] bg-[#0E121A] px-3.5 py-2">
            <span className="inline-flex items-center gap-1.5 font-mono-tight text-[10px] font-semibold uppercase tracking-wider text-slate-300">
              <Radio className="h-3 w-3 text-emerald-400" />
              {t('JSON-RPC 인터셉트 로그', 'LIVE JSON-RPC STREAM')}
            </span>
            <span className="font-mono-tight text-[10px] text-slate-500">{stream.length} calls</span>
          </div>
          <div className="flex-1 max-h-[320px] overflow-y-auto divide-y divide-white/[0.06]">
            {stream.length === 0 ? (
              <div className="flex h-full min-h-[200px] items-center justify-center p-5 text-center text-xs leading-relaxed text-slate-500">
                {t(
                  '위 3개 에이전트 페이로드 중 하나를 눌러 실시간 JSON-RPC -32002 차단과 RFC 6962 영수증을 확인하세요.',
                  'Click any agent payload above to fire a live POST /api/rpc-guard interception.'
                )}
              </div>
            ) : (
              stream.map((entry) => {
                const active = selectedEntry?.id === entry.id;
                return (
                  <button
                    key={entry.id}
                    type="button"
                    onClick={() => setSelectedId(entry.id)}
                    className={cn(
                      'w-full px-3.5 py-2.5 text-left transition',
                      active ? 'bg-[#151B26]' : 'hover:bg-white/[0.025]'
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={cn(
                          'inline-flex items-center gap-1 font-mono-tight text-[10px] font-bold',
                          entry.blocked ? 'text-red-400' : 'text-emerald-400'
                        )}
                      >
                        {entry.blocked ? (
                          <ShieldAlert className="h-3 w-3" />
                        ) : (
                          <ShieldCheck className="h-3 w-3" />
                        )}
                        {entry.blocked ? '-32002 BLOCKED' : '200 ALLOW'}
                      </span>
                      <span className="font-mono-tight text-[10px] text-slate-500">
                        {entry.timestamp}
                      </span>
                    </div>
                    <div className="mt-1 truncate text-xs font-medium text-slate-100">
                      {entry.label}
                    </div>
                    {entry.verdict.evidenceReceipt && (
                      <div className="mt-0.5 font-mono-tight text-[10px] text-cyan-400">
                        RFC6962 #{entry.verdict.evidenceReceipt.seq} ·{' '}
                        {entry.verdict.evidenceReceipt.receiptHash.slice(0, 14)}…
                      </div>
                    )}
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Right: JSON-RPC Request & -32002 Response Wire Inspector */}
        <div className="lg:col-span-7 flex flex-col rounded-xl border border-white/[0.08] bg-[#07090E] overflow-hidden min-h-[260px]">
          <div className="flex shrink-0 items-center justify-between border-b border-white/[0.07] bg-[#0E121A] px-3.5 py-2">
            <span className="font-mono-tight text-[10px] font-semibold uppercase tracking-wider text-slate-300">
              {t('JSON-RPC 요청 ⇄ 방화벽 응답 페이로드', 'JSON-RPC REQUEST ⇄ FIREWALL RESPONSE')}
            </span>
            {selectedEntry && (
              <span
                className={cn(
                  'rounded-md px-2 py-0.5 font-mono-tight text-[10px] font-bold',
                  selectedEntry.blocked
                    ? 'bg-red-500/15 text-red-300'
                    : 'bg-emerald-500/15 text-emerald-300'
                )}
              >
                {selectedEntry.blocked ? 'ERROR -32002' : 'FORWARD_PERMITTED'}
              </span>
            )}
          </div>
          <div className="flex-1 p-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="flex flex-col min-h-0">
              <div className="font-mono-tight text-[10px] font-medium uppercase text-slate-500 mb-1.5">
                AGENT → PROOFGATE RPC-GUARD
              </div>
              <pre className="flex-1 max-h-[270px] overflow-auto rounded-lg border border-white/[0.07] bg-[#0E121A] p-2.5 font-mono-tight text-[10px] text-slate-300 leading-relaxed">
                {selectedEntry
                  ? JSON.stringify(selectedEntry.requestPayload, null, 2)
                  : '// Click a test payload above to send JSON-RPC sendTransaction'}
              </pre>
            </div>
            <div className="flex flex-col min-h-0">
              <div className="font-mono-tight text-[10px] font-medium uppercase text-slate-500 mb-1.5">
                PROOFGATE → AGENT RESPONSE
              </div>
              <pre
                className={cn(
                  'flex-1 max-h-[270px] overflow-auto rounded-lg border bg-[#0E121A] p-2.5 font-mono-tight text-[10px] leading-relaxed',
                  selectedEntry?.blocked
                    ? 'border-red-500/35 text-red-200'
                    : selectedEntry
                      ? 'border-emerald-500/35 text-emerald-200'
                      : 'border-white/[0.07] text-slate-500'
                )}
              >
                {selectedEntry
                  ? JSON.stringify(selectedEntry.responsePayload, null, 2)
                  : '// -32002 BLOCKED response with stateDiffs, receiptHash & merkleRootHash'}
              </pre>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
