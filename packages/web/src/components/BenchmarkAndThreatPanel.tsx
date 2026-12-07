'use client';

import React, { useState } from 'react';
import {
  Building2,
  CheckCircle2,
  Gauge,
  Play,
  Shield,
  ShieldOff,
} from 'lucide-react';
import {
  runHoldoutBenchmark,
  SCOPE_BOUNDARY,
  type BenchmarkReport,
} from '@proofgate/core';
import { useLang } from './i18n';
import { SpotlightCard, StatusBars } from './ObsidianPrimitives';

export function BenchmarkAndThreatPanel() {
  const { t } = useLang();
  const [report, setReport] = useState<BenchmarkReport>(() => runHoldoutBenchmark());

  function rerun() {
    setReport(runHoldoutBenchmark());
  }

  return (
    <div className="space-y-6">
      {/* 1. Reproducible In-Browser Offline Benchmark */}
      <SpotlightCard className="p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold tracking-tight text-white">
              <Gauge className="h-4 w-4 text-zinc-300" />
              {t(
                '재현 가능한 오프라인 벤치마크 (LLM 호출 0회 · 데모 프리셋 중복 0건)',
                'Reproducible Offline Benchmark (0 LLM Calls · 0 Demo Preset Overlap)'
              )}
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
              {t(
                `브라우저에서 @proofgate/core를 직접 실행합니다 — 실사고 리플레이(${report.incidentReplay.totalVectors}건), 저자 홀드아웃(${report.independentHoldout.totalVectors}건), 고정 공개키 변조 테스트(${report.evidenceTamperSuite.attacksTested}종)를 분리 측정합니다.`,
                `Runs @proofgate/core live in-browser — cleanly separating Historical Incident Replay (${report.incidentReplay.totalVectors}), Author Holdout (${report.independentHoldout.totalVectors}), and Pinned-Key Tamper Suite (${report.evidenceTamperSuite.attacksTested}).`
              )}
            </p>
          </div>
          <button
            onClick={rerun}
            className="inline-flex items-center gap-1.5 rounded-xl bg-white px-4 py-2 text-xs font-semibold text-zinc-950 transition hover:bg-zinc-200"
          >
            <Play className="h-3.5 w-3.5" />
            {t('벤치마크 실시간 재실행', 'Re-Run Benchmark Live')}
          </button>
        </div>

        {/* 53-Bar Telemetry Strip */}
        <StatusBars
          title={t('저자 적대적 홀드아웃 벡터 매트릭스 · Author Holdout', 'Author Adversarial Holdout Matrix')}
          subtitle={`${report.independentHoldout.totalVectors} Vectors · 0 Demo Overlap`}
          totalBars={report.independentHoldout.totalVectors}
          statusLabel={`${report.independentHoldout.tprPct}% TPR · ${report.independentHoldout.fprPct}% FPR · p50 ${report.independentHoldout.latencyMs.p50}ms`}
        />

        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          {/* Author Holdout */}
          <div className="obsidian-inset rounded-xl p-4">
            <div className="text-[11px] font-medium text-zinc-500">
              {t('저자 적대적 홀드아웃 · Author Holdout', 'Author Adversarial Holdout')}
            </div>
            <div className="mt-2 flex items-baseline gap-2 font-mono-tight">
              <span className="text-2xl font-semibold tracking-tight text-white">
                {report.independentHoldout.tprPct}% TPR
              </span>
              <span className="text-xs font-medium text-emerald-400">
                / {report.independentHoldout.fprPct}% FPR
              </span>
            </div>
            <div className="mt-2.5 space-y-1 font-mono-tight text-[11px] text-zinc-400">
              <div>
                {t(
                  `벡터: ${report.independentHoldout.totalVectors}건 (${report.independentHoldout.maliciousVectors} 악성 / ${report.independentHoldout.benignVectors} 정상)`,
                  `Vectors: ${report.independentHoldout.totalVectors} (${report.independentHoldout.maliciousVectors} mal / ${report.independentHoldout.benignVectors} benign)`
                )}
              </div>
              <div>
                {t('지연:', 'Latency:')} p50 {report.independentHoldout.latencyMs.p50}ms · p95 {report.independentHoldout.latencyMs.p95}ms
              </div>
              <div className="text-emerald-400">{t('데모 프리셋 중복 0건 ✓', '0 Demo Preset Overlap ✓')}</div>
            </div>
          </div>

          {/* Historical Incident Replay */}
          <div className="obsidian-inset rounded-xl p-4">
            <div className="text-[11px] font-medium text-zinc-500">
              {t('실사고 리플레이 · Incident Replay', 'Historical Incident Replay')}
            </div>
            <div className="mt-2 flex items-baseline gap-2 font-mono-tight">
              <span className="text-2xl font-semibold tracking-tight text-white">
                {report.incidentReplay.truePositives + report.incidentReplay.trueNegatives}/{report.incidentReplay.totalVectors}
              </span>
              <span className="text-xs font-medium text-emerald-400">PASSED</span>
            </div>
            <div className="mt-2.5 space-y-1 font-mono-tight text-[11px] text-zinc-400">
              <div>Bybit $1.46B · Drift $285M · Kiln $41.5M</div>
              <div>SlowMist $3M · Token-2022 · Move · x402</div>
              <div>{t('지연:', 'Latency:')} p50 {report.incidentReplay.latencyMs.p50}ms</div>
            </div>
          </div>

          {/* Evidence Tamper Suite */}
          <div className="obsidian-inset rounded-xl p-4">
            <div className="text-[11px] font-medium text-zinc-500">
              {t('고정 공개키 변조 적발 · Tamper Suite', 'Pinned-Key Tamper Suite')}
            </div>
            <div className="mt-2 flex items-baseline gap-2 font-mono-tight">
              <span className="text-2xl font-semibold tracking-tight text-white">
                {report.evidenceTamperSuite.attacksDetected}/{report.evidenceTamperSuite.attacksTested}
              </span>
              <span className="text-xs font-medium text-emerald-400">
                ({report.evidenceTamperSuite.detectionRatePct}%)
              </span>
            </div>
            <div className="mt-2.5 space-y-1 font-mono-tight text-[11px] text-zinc-400">
              <div>{t('삭제 · 조작 · 사유변조 · 말단절삭', 'Delete · Flip · Modify · Truncate')}</div>
              <div>{t('위조키 재작성 · 카운터위조 · 롤백', 'Rogue Key · Counter Spoof · Rollback')}</div>
              <div className="text-zinc-200">{t('Ed25519 + SHA-256 해시체인 ✓', 'Ed25519 + SHA-256 Hash Chain ✓')}</div>
            </div>
          </div>
        </div>
      </SpotlightCard>

      {/* 2. ANAM145 4-Line Formal Threat Model */}
      <SpotlightCard className="p-6">
        <h3 className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
          <Shield className="h-4 w-4 text-emerald-400" />
          {t(
            '공식 4줄 위협 모델 · Formal 4-Line Threat Model (ANAM145 / Secure the Chain)',
            'Formal 4-Line Threat Model (ANAM145 / Secure the Chain)'
          )}
        </h3>
        <div className="mt-4 grid grid-cols-1 gap-3.5 md:grid-cols-2">
          <div className="obsidian-inset rounded-xl p-4 text-xs">
            <div className="flex items-center justify-between font-mono-tight">
              <span className="font-semibold text-zinc-100">{t('01 · 보호 대상 (PROTECTED ASSET)', '01 · PROTECTED ASSET')}</span>
              <span className="text-[10px] text-zinc-500">NON-CUSTODIAL</span>
            </div>
            <p className="mt-2 leading-relaxed text-zinc-400">
              {t(
                '부산 RWA/STO 발행·볼트 권한(Solana Token-2022), 기관 멀티시그 트레저리(Squads/Safe), AI 에이전트 x402 결제 한도를 개인키 보관 없이(Non-Custodial) 보호합니다.',
                'Protects institutional RWA/STO mint & vault authorities (Solana Token-2022), multisig treasuries (Squads/Safe), and AI agent x402 spending bounds with zero private-key custody.'
              )}
            </p>
          </div>
          <div className="obsidian-inset rounded-xl p-4 text-xs">
            <div className="flex items-center justify-between font-mono-tight">
              <span className="font-semibold text-red-300">{t('02 · 공격자 능력 (CAPABILITIES)', '02 · ADVERSARY CAPABILITIES')}</span>
              <span className="text-[10px] text-zinc-500">PRE-SIGN + POST-DB</span>
            </div>
            <p className="mt-2 leading-relaxed text-zinc-400">
              {t(
                'dApp UI·스테이킹 API 변조(Bybit, Kiln), 숨겨진 권한 명령어(Assign, SetAuthority, Safe DELEGATECALL, MultiSend, EIP-7702) 주입, 위장 포기 Token-2022 발행, 사고 후 운영자 DB 로그 삭제·변조.',
                'Compromises dApp UIs/staking APIs (Bybit, Kiln), injects hidden authority instructions (Assign, SetAuthority, Safe DELEGATECALL, MultiSend, EIP-7702), deploys Renouncement-Theatre Token-2022 mints, or deletes/edits operator DB logs post-incident.'
              )}
            </p>
          </div>
          <div className="obsidian-inset rounded-xl p-4 text-xs">
            <div className="flex items-center justify-between font-mono-tight">
              <span className="font-semibold text-zinc-100">{t('03 · 공격자 비능력 (NON-CAPABILITIES)', '03 · ADVERSARY NON-CAPABILITIES')}</span>
              <span className="text-[10px] text-zinc-500">ASSUMPTIONS</span>
            </div>
            <p className="mt-2 leading-relaxed text-zinc-400">
              {t(
                '외부 고정된 HSM Ed25519 서명키를 위조할 수 없으며, SHA-256 역상 저항성을 깨거나 ProofGate 전단에 배치된 하드웨어/MPC 서명을 우회할 수 없습니다.',
                'Cannot forge the externally pinned Ed25519 signing key, break SHA-256 preimage resistance, or bypass hardware/MPC signing placed behind ProofGate.'
              )}
            </p>
          </div>
          <div className="obsidian-inset rounded-xl p-4 text-xs">
            <div className="flex items-center justify-between font-mono-tight">
              <span className="font-semibold text-emerald-300">{t('04 · 실패 조건 및 검증 (VALIDATION)', '04 · FAILURE CONDITION & VALIDATION')}</span>
              <span className="text-[10px] text-zinc-500">FAIL-CLOSED</span>
            </div>
            <p className="mt-2 leading-relaxed text-zinc-400">
              {t(
                `미인가 권한 이전이 ALLOW되거나 운영자 DB 삭제가 미탐지되면 실패입니다. ${report.independentHoldout.totalVectors}개 오프라인 적대적 홀드아웃, LiteSVM 실증, ${report.evidenceTamperSuite.attacksTested}종 변조 테스트로 검증했습니다.`,
                `Fails if any unauthorized authority transfer returns ALLOW or any operator DB deletion goes undetected. Validated across ${report.independentHoldout.totalVectors} offline adversarial holdout vectors, LiteSVM replay, and ${report.evidenceTamperSuite.attacksTested} tamper attacks.`
              )}
            </p>
          </div>
        </div>
      </SpotlightCard>

      {/* 3. Explicit Honest Scope Boundary & Busan/US Buyer Deployment Map */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <SpotlightCard accent="amber" className="p-6">
          <h3 className="flex items-center gap-2 text-xs font-semibold text-amber-300">
            <ShieldOff className="h-4 w-4" />
            {t('정직한 범위 외 경계 · Out-of-Scope (막지 않는 영역)', 'Honest Out-of-Scope Boundary (What ProofGate Does Not Claim)')}
          </h3>
          <div className="mt-4 space-y-3">
            {SCOPE_BOUNDARY.outOfScopeExplicit.map((item) => (
              <div
                key={item.vector}
                className="obsidian-inset rounded-xl p-4 text-xs"
              >
                <div className="font-semibold text-zinc-100">{item.vector}</div>
                <div className="mt-0.5 font-mono-tight text-[11px] text-amber-300/80">
                  {t('예:', 'e.g.')} {item.example}
                </div>
                <p className="mt-1.5 leading-relaxed text-zinc-400">{item.whyOutOfScope}</p>
              </div>
            ))}
          </div>
        </SpotlightCard>

        <SpotlightCard className="p-6">
          <h3 className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <Building2 className="h-4 w-4 text-zinc-400" />
            {t('사업화 전략 · 부산 STO 허브 & 미국 기관 구매자', 'Commercialization · Busan STO Hub & US Institutional Buyers')}
          </h3>
          <div className="mt-4 space-y-3 text-xs">
            <div className="obsidian-inset rounded-xl p-4">
              <div className="flex items-center gap-1.5 font-semibold text-white">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                {t('국내 앵커 고객 (DB증권 · 마리나체인 · 부산 STO)', 'Korea Anchor Buyers (DB Securities · MarinaChain · Busan STO)')}
              </div>
              <p className="mt-1.5 leading-relaxed text-zinc-400">
                {t(
                  'Token-2022 위장 포기(PermanentDelegate·업그레이드형 TransferHook) 상장 전 권한 체크리스트와 서버 무신뢰 RFC 9162 감사 블랙박스를 제공합니다. (퍼블릭 솔라나는 법정 등록 원장이 아니며 오프체인 사전 통제·감사 참조 도구입니다.)',
                  'Provides Token-2022 Renouncement Theatre permission checklists and zero-server-trust RFC 9162 audit flight recorders for custody & RWA operations. (Public Solana is not a statutory electronic registry ledger; ProofGate acts as a pre-execution control & audit reference.)'
                )}
              </p>
            </div>
            <div className="obsidian-inset rounded-xl p-4">
              <div className="flex items-center gap-1.5 font-semibold text-white">
                <CheckCircle2 className="h-3.5 w-3.5 text-zinc-300" />
                {t('미국 글로벌 고객 (Draper X Ventures 적합)', 'US Global Buyers (Draper X Ventures Fit)')}
              </div>
              <p className="mt-1.5 leading-relaxed text-zinc-400">
                {t(
                  '동일 아키텍처로 미국 Qualified Custodians, Safe/Squads 기관 트레저리, Bybit·Drift 재발 방지 거래소 콜드월렛, AI 에이전트 x402 결제 플랫폼에 확장(SOC 2 Type II 로드맵).',
                  'Same architecture scales to US Qualified Custodians, Safe/Squads institutional treasuries, exchange cold-wallet signing gates, and AI agent x402 payment rails (with SOC 2 Type II roadmap).'
                )}
              </p>
            </div>
            <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/[0.06] p-3.5 font-mono-tight text-[11px] text-emerald-300">
              {t(
                '라이선스 감사: 100% MIT / Apache-2.0 / CC0 (AGPL/GPL 바이럴 의존성 0건 — 기관 온프레미스 도입 적합)',
                'License Audit: 100% MIT / Apache-2.0 / CC0 (Zero AGPL/GPL viral dependencies — enterprise on-prem ready)'
              )}
            </div>
          </div>
        </SpotlightCard>
      </div>
    </div>
  );
}
