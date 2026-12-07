'use client';

import React from 'react';
import { motion } from 'framer-motion';
import {
  AlertOctagon,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  ExternalLink,
  Eye,
  Fingerprint,
  GitBranch,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type { NormalizedVerdict } from '@proofgate/core';
import { useLang } from './i18n';
import { SpotlightCard } from './ObsidianPrimitives';

interface VerdictPanelProps {
  verdict: NormalizedVerdict;
  koreanStory?: string;
}

export function VerdictPanel({ verdict, koreanStory }: VerdictPanelProps) {
  const { lang, t } = useLang();
  const isReject = verdict.verdict === 'REJECT';
  const isHold = verdict.verdict === 'HOLD';
  const accent = isReject ? 'crimson' : isHold ? 'amber' : 'emerald';

  const statusPill = isReject
    ? 'bg-red-500/15 text-red-300 border-red-500/35'
    : isHold
      ? 'bg-amber-500/15 text-amber-300 border-amber-500/35'
      : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35';

  const verdictLabel = isReject
    ? t('서명 차단 (REJECT)', 'BLOCKED (REJECT)')
    : isHold
      ? t('추가 승인 보류 (HOLD)', 'HELD FOR REVIEW (HOLD)')
      : t('서명 허용 (ALLOW)', 'VERIFIED (ALLOW)');

  return (
    <motion.div
      key={verdict.payloadHash + verdict.policyHash}
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}
      className="space-y-6"
    >
      {/* ===================================================================
          TIER 1 (ABOVE THE FOLD — 3-SECOND JUDGE COMPREHENSION)
          1. Clear Verdict Header
          2. 4 Clean Monochrome KPI Stats
          3. 2-Column Split-Screen Diff ("지갑/UI 화면 표시" vs "실제 체인 실행 바이트")
         =================================================================== */}
      <div className="space-y-5">
        {/* 1. Verdict Header */}
        <SpotlightCard accent={accent} className="p-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-2 min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-mono-tight text-xs font-semibold ${statusPill}`}
                >
                  {isReject ? (
                    <AlertOctagon className="h-3.5 w-3.5" />
                  ) : isHold ? (
                    <AlertTriangle className="h-3.5 w-3.5" />
                  ) : (
                    <CheckCircle2 className="h-3.5 w-3.5" />
                  )}
                  {verdictLabel}
                </span>
                <span className="rounded-md border border-white/[0.09] bg-white/[0.04] px-2 py-0.5 font-mono-tight text-[10px] uppercase tracking-wider text-zinc-300">
                  {verdict.chain}
                </span>
                <span className="font-mono-tight text-[11px] text-zinc-500">
                  policy: {verdict.policyHash.slice(0, 12)}…
                </span>
              </div>

              <h2 className="text-lg font-semibold tracking-tight text-white sm:text-xl">
                {verdict.headline}
              </h2>
              <p className="text-sm text-zinc-300">{verdict.oneLineReason}</p>
              {koreanStory && lang === 'ko' && (
                <p className="pt-0.5 text-xs leading-relaxed text-zinc-400">
                  {koreanStory}
                </p>
              )}
            </div>
          </div>

          {verdict.incidentMatches.length > 0 && (
            <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-white/[0.07] pt-3.5">
              <span className="font-mono-tight text-[10px] uppercase tracking-wider text-zinc-500">
                {t('유사 실사고 패턴', 'Incident Pattern Match')}
              </span>
              {verdict.incidentMatches.map((inc) => (
                <a
                  key={inc.id}
                  href={inc.sourceUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-full border border-red-500/25 bg-red-500/10 px-2.5 py-0.5 text-xs text-red-200 transition hover:border-red-400/50 hover:bg-red-500/20"
                >
                  <span className="font-medium">{inc.name}</span>
                  <span className="font-mono-tight text-[11px] text-red-300">({inc.lossUsd})</span>
                  <ExternalLink className="h-3 w-3 opacity-70" />
                </a>
              ))}
            </div>
          )}
        </SpotlightCard>

        {/* 2. 4 Clean Monochrome KPI Stats */}
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <SpotlightCard className="p-4">
            <div className="text-[11px] font-medium text-zinc-500">
              {t('게이트 판정', 'Gate Verdict')}
            </div>
            <div
              className={`mt-2 font-mono-tight text-xl font-semibold tracking-tight ${
                isReject ? 'text-red-400' : isHold ? 'text-amber-300' : 'text-emerald-400'
              }`}
            >
              {verdict.verdict}
            </div>
            <div className="mt-1.5 font-mono-tight text-[10px] text-zinc-500">
              Fail-Closed · 0 LLM
            </div>
          </SpotlightCard>

          <SpotlightCard className="p-4">
            <div className="text-[11px] font-medium text-zinc-500">
              {t('리스크 점수', 'Risk Score')}
            </div>
            <div className="mt-2 flex items-baseline gap-1 font-mono-tight">
              <span
                className={`text-xl font-semibold tracking-tight ${
                  isReject ? 'text-red-400' : isHold ? 'text-amber-300' : 'text-emerald-400'
                }`}
              >
                {verdict.riskScore}
              </span>
              <span className="text-xs text-zinc-500">/ 100</span>
            </div>
            <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
              <motion.div
                initial={{ width: 0 }}
                animate={{ width: `${verdict.riskScore}%` }}
                transition={{ duration: 0.45, ease: 'easeOut' }}
                className={`h-full rounded-full ${
                  isReject ? 'bg-red-500' : isHold ? 'bg-amber-400' : 'bg-emerald-500'
                }`}
              />
            </div>
          </SpotlightCard>

          <SpotlightCard className="p-4">
            <div className="text-[11px] font-medium text-zinc-500">
              {t('판정 지연', 'Latency')}
            </div>
            <div className="mt-2 flex items-baseline gap-1 font-mono-tight">
              <span className="text-xl font-semibold tracking-tight text-zinc-100">
                {verdict.latencyMs.toFixed(2)}
              </span>
              <span className="text-xs text-zinc-500">ms</span>
            </div>
            <div className="mt-1.5 font-mono-tight text-[10px] text-emerald-400/90">
              Offline Deterministic
            </div>
          </SpotlightCard>

          <SpotlightCard className="p-4">
            <div className="text-[11px] font-medium text-zinc-500">
              {t('권한 변경', 'Authority Diff')}
            </div>
            <div className="mt-2 flex items-baseline gap-1.5 font-mono-tight">
              <span
                className={`text-xl font-semibold tracking-tight ${
                  verdict.authorityChanges.length > 0 ? 'text-red-400' : 'text-zinc-100'
                }`}
              >
                {verdict.authorityChanges.length}
              </span>
              <span className="text-xs text-zinc-500">{t('건 감지', 'detected')}</span>
            </div>
            <div className="mt-1.5 font-mono-tight text-[10px] text-zinc-500">
              {t(`정책 위반 ${verdict.findings.length}건`, `${verdict.findings.length} policy finding(s)`)}
            </div>
          </SpotlightCard>
        </div>

        {/* 3. Hero 2-Column Split-Screen Diff */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <SpotlightCard className="p-5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
                <Eye className="h-4 w-4 text-zinc-500" />
                {t('지갑 / UI 화면 표시', 'What the Wallet / UI Claims')}
                <span className="font-mono-tight text-[10px] font-normal text-zinc-500">
                  Wallet Preview
                </span>
              </div>
              {verdict.originDomain && (
                <span className="rounded-md border border-white/[0.08] bg-white/[0.03] px-2 py-0.5 font-mono-tight text-[10px] text-zinc-400">
                  {verdict.originDomain}
                </span>
              )}
            </div>
            <div className="obsidian-inset mt-3.5 rounded-xl p-4 text-sm leading-relaxed text-zinc-100">
              {verdict.intentDiff.displayedUiIntent}
            </div>
            {verdict.intentDiff.expectedActions.length > 0 && (
              <div className="mt-3 flex flex-wrap items-center gap-1.5">
                <span className="font-mono-tight text-[10px] uppercase text-zinc-500">
                  {t('선언된 동작:', 'Expected:')}
                </span>
                {verdict.intentDiff.expectedActions.map((act, idx) => (
                  <span
                    key={idx}
                    className="rounded-md border border-white/[0.07] bg-white/[0.03] px-2 py-0.5 font-mono-tight text-[11px] text-zinc-300"
                  >
                    {act}
                  </span>
                ))}
              </div>
            )}
          </SpotlightCard>

          <SpotlightCard
            accent={verdict.intentDiff.mismatchDetected ? 'crimson' : 'emerald'}
            className="p-5"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-white">
                <Terminal className="h-4 w-4 text-zinc-400" />
                {t('실제 체인 실행 바이트', 'What the Chain Actually Executes')}
                <span className="font-mono-tight text-[10px] font-normal text-zinc-500">
                  Chain Execution
                </span>
              </div>
              <span
                className={`rounded-full border px-2.5 py-0.5 font-mono-tight text-[10px] font-semibold ${
                  verdict.intentDiff.mismatchDetected
                    ? 'border-red-500/35 bg-red-500/15 text-red-300'
                    : 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
                }`}
              >
                {verdict.intentDiff.mismatchDetected
                  ? t('불일치 적발 · MISMATCH', 'MISMATCH DETECTED')
                  : t('일치 · EXACT MATCH', 'EXACT MATCH')}
              </span>
            </div>
            <div className="obsidian-inset mt-3.5 rounded-xl p-4 font-mono-tight text-xs leading-relaxed text-zinc-100 break-all">
              {verdict.intentDiff.actualExecutedSummary}
            </div>
            {verdict.intentDiff.hiddenActions.length > 0 && (
              <div className="mt-3 flex flex-wrap items-center gap-1.5">
                <span className="font-mono-tight text-[10px] uppercase text-red-400">
                  {t('숨겨진 동작 차단:', 'Hidden actions blocked:')}
                </span>
                {verdict.intentDiff.hiddenActions.map((act, idx) => (
                  <span
                    key={idx}
                    className="rounded-md border border-red-500/30 bg-red-500/10 px-2 py-0.5 font-mono-tight text-[11px] text-red-200"
                  >
                    {act}
                  </span>
                ))}
              </div>
            )}
          </SpotlightCard>
        </div>
      </div>

      {/* ===================================================================
          TIER 2 (STRUCTURED DEEP INSPECTION — CLEANLY SEPARATED)
          Asset & Authority Table + Token-2022 TLV + Trace/Findings + Receipt
         =================================================================== */}
      <div className="space-y-5 border-t border-white/[0.07] pt-6">
        <div className="flex items-center justify-between">
          <div className="font-mono-tight text-[11px] uppercase tracking-wider text-zinc-500">
            {t('세부 실행 및 암호학 검증 내역', 'Execution & Cryptographic Evidence')}
          </div>
          <div className="font-mono-tight text-[10px] text-zinc-600">
            payloadHash: {verdict.payloadHash.slice(0, 14)}…
          </div>
        </div>

        {/* Asset Exposure & Authority Mutations */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <SpotlightCard className="p-5">
            <h3 className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
              <Cpu className="h-3.5 w-3.5 text-zinc-500" />
              {t('자산 노출 변화', 'Asset Exposure')}
            </h3>
            <div className="mt-3.5 divide-y divide-white/[0.06]">
              {verdict.assetDeltas.length === 0 ? (
                <div className="py-3 text-xs text-zinc-500">
                  {t(
                    '정적 디코드 기준 직접적인 잔액 이동이 감지되지 않았습니다.',
                    'No direct balance movement decoded statically.'
                  )}
                </div>
              ) : (
                verdict.assetDeltas.map((d, i) => (
                  <div key={i} className="py-3 first:pt-0 last:pb-0 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-zinc-200">{d.asset}</span>
                      <span
                        className={`font-mono-tight font-semibold ${
                          d.direction === 'UNLIMITED_EXPOSURE'
                            ? 'text-red-300'
                            : d.direction === 'OUT'
                              ? 'text-amber-300'
                              : 'text-emerald-300'
                        }`}
                      >
                        {d.delta}
                      </span>
                    </div>
                    {d.hiddenRisk && (
                      <p className="mt-1 text-[11px] leading-relaxed text-red-300/90">
                        {d.hiddenRisk}
                      </p>
                    )}
                  </div>
                ))
              )}
            </div>
          </SpotlightCard>

          <SpotlightCard className="p-5">
            <h3 className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
              <ShieldAlert className="h-3.5 w-3.5 text-zinc-500" />
              {t(
                `권한 및 통제권 변경 (${verdict.authorityChanges.length})`,
                `Authority & Ownership Mutations (${verdict.authorityChanges.length})`
              )}
            </h3>
            <div className="mt-3.5 space-y-2.5">
              {verdict.authorityChanges.length === 0 ? (
                <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/[0.06] p-3.5 text-xs text-emerald-300">
                  {t(
                    '✓ 계정 소유자, 위임자, 멀티시그 또는 업그레이드 권한 변경 없음.',
                    '✓ No account owner, delegate, multisig, or upgrade authority mutations.'
                  )}
                </div>
              ) : (
                verdict.authorityChanges.map((ac, i) => (
                  <div
                    key={i}
                    className="rounded-xl border border-red-500/25 bg-red-950/20 p-3.5 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                      <span className="font-mono-tight font-semibold text-red-200">
                        {ac.authorityType}
                      </span>
                      <div className="flex items-center gap-1.5">
                        {ac.zeroBalanceDeltaMasking && (
                          <span className="rounded-full bg-red-500/20 px-2 py-0.5 font-mono-tight text-[10px] font-semibold text-red-200">
                            {t('$0 변화 위장', '$0 DELTA MASKING')}
                          </span>
                        )}
                        {ac.irreversible && (
                          <span className="rounded-full bg-amber-500/15 px-2 py-0.5 font-mono-tight text-[10px] text-amber-200">
                            {t('비가역적', 'IRREVERSIBLE')}
                          </span>
                        )}
                      </div>
                    </div>
                    <div className="mt-1.5 flex items-center gap-1.5 font-mono-tight text-[11px] text-zinc-300 break-all">
                      <span className="text-zinc-500">{ac.targetAccount.slice(0, 14)}…</span>
                      <ArrowRight className="h-3 w-3 shrink-0 text-red-400" />
                      <span className="text-red-300">{ac.newAuthority}</span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </SpotlightCard>
        </div>

        {/* Token-2022 TLV Extension Allowlist Table */}
        {verdict.token2022Report && (
          <SpotlightCard className="p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-zinc-200">
                {t(
                  `Token-2022 TLV 확장 검사 리포트 (${verdict.token2022Report.cluster})`,
                  `Token-2022 TLV Extension Audit (${verdict.token2022Report.cluster})`
                )}
              </h3>
              <div className="flex flex-wrap gap-2 font-mono-tight text-[11px]">
                <span className="rounded-md border border-white/[0.08] bg-white/[0.03] px-2 py-0.5 text-zinc-300">
                  MintAuth: {verdict.token2022Report.mintAuthority ? 'ACTIVE' : 'REVOKED ✓'}
                </span>
                <span className="rounded-md border border-white/[0.08] bg-white/[0.03] px-2 py-0.5 text-zinc-300">
                  FreezeAuth: {verdict.token2022Report.freezeAuthority ? 'ACTIVE' : 'REVOKED ✓'}
                </span>
                {verdict.token2022Report.renouncementTheatreDetected && (
                  <span className="rounded-md bg-red-500 px-2 py-0.5 font-semibold text-white">
                    {t('위장 포기 감지 · RENOUNCEMENT THEATRE', 'RENOUNCEMENT THEATRE DETECTED')}
                  </span>
                )}
              </div>
            </div>
            <div className="mt-3.5 space-y-2">
              {verdict.token2022Report.extensions.length === 0 ? (
                <p className="text-xs text-emerald-300">
                  {t(
                    '✓ 표준 민트 확인 — 위험한 Token-2022 압류·후크·가변 수수료 확장이 발견되지 않았습니다.',
                    '✓ Standard Mint verified — zero risky Token-2022 confiscation/hook/fee extensions.'
                  )}
                </p>
              ) : (
                verdict.token2022Report.extensions.map((ext, i) => (
                  <div
                    key={i}
                    className={`rounded-xl border p-3.5 text-xs ${
                      ext.risk === 'CRITICAL'
                        ? 'border-red-500/30 bg-red-950/20'
                        : 'border-amber-500/25 bg-amber-950/15'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono-tight font-semibold text-zinc-100">{ext.type}</span>
                      <span
                        className={`rounded-full px-2 py-0.5 font-mono-tight text-[10px] font-semibold ${
                          ext.risk === 'CRITICAL'
                            ? 'bg-red-500/20 text-red-200'
                            : 'bg-amber-500/20 text-amber-200'
                        }`}
                      >
                        {ext.risk}
                      </span>
                    </div>
                    <p className="mt-1 text-zinc-300">{ext.detail}</p>
                  </div>
                ))
              )}
            </div>
          </SpotlightCard>
        )}

        {/* Call / CPI Trace + Policy Findings */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <SpotlightCard className="p-5">
            <h3 className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
              <GitBranch className="h-3.5 w-3.5 text-zinc-500" />
              {t(
                `디코딩된 명령어 / CPI 호출 트리 (${verdict.trace.length})`,
                `Decoded Instruction / CPI Call Trace (${verdict.trace.length})`
              )}
            </h3>
            <div className="mt-3.5 space-y-2 font-mono-tight text-xs">
              {verdict.trace.map((node, i) => (
                <div
                  key={i}
                  style={{ marginLeft: `${node.depth * 14}px` }}
                  className={`rounded-lg border px-3 py-2.5 ${
                    node.risk === 'CRITICAL'
                      ? 'border-red-500/30 bg-red-950/20 text-red-100'
                      : node.risk === 'WARN'
                        ? 'border-amber-500/25 bg-amber-950/15 text-amber-100'
                        : 'border-white/[0.06] bg-white/[0.02] text-zinc-300'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold">
                      {node.depth > 0 ? '↳ ' : ''}
                      {node.program}::{node.action}
                    </span>
                    <span className="text-[10px] uppercase opacity-75">{node.risk}</span>
                  </div>
                  <p className="mt-0.5 text-[11px] opacity-75 break-all">{node.detail}</p>
                </div>
              ))}
            </div>
          </SpotlightCard>

          <SpotlightCard className="p-5">
            <h3 className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
              <ShieldCheck className="h-3.5 w-3.5 text-zinc-500" />
              {t(
                `결정론적 정책 위반 항목 (${verdict.findings.length})`,
                `Deterministic Policy Findings (${verdict.findings.length})`
              )}
            </h3>
            <div className="mt-3.5 space-y-2.5">
              {verdict.findings.length === 0 ? (
                <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/[0.06] p-3.5 text-xs text-emerald-300">
                  {t(
                    '✓ 모든 결정론적 정적·정책 검증 규칙을 위반 없이 통과했습니다.',
                    '✓ Passed all deterministic static and policy checks with zero violations.'
                  )}
                </div>
              ) : (
                verdict.findings.map((f) => (
                  <div
                    key={f.id}
                    className="obsidian-inset rounded-xl p-3.5 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                      <span className="font-mono-tight font-semibold text-red-300">{f.ruleCode}</span>
                      <span className="rounded-full bg-red-500/15 px-2 py-0.5 font-mono-tight text-[10px] text-red-200">
                        {f.severity}
                      </span>
                    </div>
                    <p className="mt-1 font-medium text-zinc-100">{f.title}</p>
                    <p className="mt-1 leading-relaxed text-zinc-400">{f.technicalDetail}</p>
                    {f.mitigation && (
                      <p className="mt-1.5 text-[11px] text-zinc-300">
                        <span className="text-zinc-500">{t('대응 조치:', 'Mitigation:')}</span> {f.mitigation}
                      </p>
                    )}
                  </div>
                ))
              )}
            </div>
          </SpotlightCard>
        </div>

        {/* Lighthouse Spec & Signed Cryptographic Receipt */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          {verdict.lighthouseGuard && (
            <SpotlightCard className="p-5">
              <h3 className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
                <Lock className="h-3.5 w-3.5 text-zinc-400" />
                {t(
                  'Anti-TOCTOU Lighthouse 온체인 어설션 명세',
                  'Anti-TOCTOU Lighthouse On-Chain Assertions'
                )}
              </h3>
              <p className="mt-1 text-[11px] text-zinc-500">
                Program <code className="font-mono-tight text-zinc-300">{verdict.lighthouseGuard.programId}</code>
              </p>
              <div className="mt-3 space-y-2 font-mono-tight text-[11px]">
                {verdict.lighthouseGuard.assertions.map((a, idx) => (
                  <div key={idx} className="obsidian-inset rounded-lg p-3">
                    <span className="text-zinc-100">{a.type}</span>:{' '}
                    <span className="text-zinc-300">{a.condition}</span>
                    <div className="mt-0.5 text-[10px] text-zinc-500">{a.rationale}</div>
                  </div>
                ))}
              </div>
            </SpotlightCard>
          )}

          {verdict.evidenceReceipt && (
            <SpotlightCard accent="emerald" className="p-5">
              <h3 className="flex items-center gap-2 text-xs font-semibold text-emerald-300">
                <Fingerprint className="h-3.5 w-3.5" />
                {t(
                  `Ed25519 서명 암호학 영수증 (Seq #${verdict.evidenceReceipt.seq})`,
                  `Signed Ed25519 Cryptographic Receipt (Seq #${verdict.evidenceReceipt.seq})`
                )}
              </h3>
              <div className="obsidian-inset mt-3 space-y-1.5 rounded-lg p-3.5 font-mono-tight text-[11px] text-zinc-300 break-all">
                <div>
                  <span className="text-zinc-500">receiptHash  : </span>
                  {verdict.evidenceReceipt.receiptHash}
                </div>
                <div>
                  <span className="text-zinc-500">prevHash     : </span>
                  {verdict.evidenceReceipt.prevHash}
                </div>
                <div>
                  <span className="text-zinc-500">verdictDigest: </span>
                  {verdict.evidenceReceipt.verdictDigest}
                </div>
                <div>
                  <span className="text-zinc-500">ed25519Sig   : </span>
                  {verdict.evidenceReceipt.signatureHex.slice(0, 60)}…
                </div>
              </div>
            </SpotlightCard>
          )}
        </div>
      </div>
    </motion.div>
  );
}
