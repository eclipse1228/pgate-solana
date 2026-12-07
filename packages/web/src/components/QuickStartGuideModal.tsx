'use client';

import React, { useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import {
  ArrowRight,
  BookOpen,
  Bot,
  Building2,
  Check,
  Copy,
  Fingerprint,
  Play,
  Radio,
  Shield,
  ShieldAlert,
  Terminal,
  UserCheck,
  Wallet,
  X,
} from 'lucide-react';
import { cn } from '@/lib/cn';
import { useLang } from './i18n';

export type GuidedCourseId =
  | 'course-drift-squads'
  | 'course-busan-sto'
  | 'course-idl-and-rpc'
  | 'course-merkle-tamper';

export type UserRoleId = 'wallet' | 'sto' | 'rpc';

interface QuickStartGuideModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  guideVideoUrl?: string;
  onRunCourse: (courseId: GuidedCourseId) => void;
  onSelectRole?: (role: UserRoleId, openWalletConnect?: boolean) => void;
}

export function QuickStartGuideModal({
  open,
  onOpenChange,
  guideVideoUrl,
  onRunCourse,
  onSelectRole,
}: QuickStartGuideModalProps) {
  const { t } = useLang();
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  function copySample(key: string, value: string) {
    void navigator.clipboard.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  }

  const courses: Array<{
    id: GuidedCourseId;
    step: string;
    badge: string;
    accent: string;
    icon: React.ComponentType<{ className?: string }>;
    titleKo: string;
    titleEn: string;
    descKo: string;
    descEn: string;
    checkKo: string;
    checkEn: string;
  }> = [
    {
      id: 'course-drift-squads',
      step: '01',
      badge: 'LIVE MAINNET',
      accent: 'border-red-500/35 hover:border-red-400/60 bg-red-950/15',
      icon: ShieldAlert,
      titleKo: '실제 메인넷 Drift $285M Squads v4 PDA 해부',
      titleEn: 'Live Mainnet: Drift $285M Squads v4 PDA',
      descKo: '실제 솔라나 메인넷 계정(2QmMUB…DDAwc)을 실시간 Borsh 디코딩해 $0 잔액 변화 뒤에 숨은 Drift::update_admin 탈취를 1ms 만에 적발합니다.',
      descEn: 'Live Borsh-decodes the real Mainnet PDA (2QmMUB…DDAwc) to expose hidden Drift::update_admin takeover behind $0 balance delta in ~1ms.',
      checkKo: '확인 포인트: 좌측 스플릿 Diff + 중앙 CPI 그래프 + Lighthouse 가드 생성',
      checkEn: 'Check: Left Split Diff + Center CPI Graph + Binary Lighthouse Guard',
    },
    {
      id: 'course-busan-sto',
      step: '02',
      badge: 'BUSAN STO · 0% FPR',
      accent: 'border-amber-500/35 hover:border-amber-400/60 bg-amber-950/15',
      icon: Shield,
      titleKo: '부산 STO 상장 심사: 규제 공시(PYUSD) vs 위장 포기',
      titleEn: 'Busan STO Gate: Regulated PYUSD vs Renouncement Theatre',
      descKo: '메인넷 Paxos PYUSD는 공식 규제 키를 검증해 오탐 없이 HOLD 처리하고, Mint/Freeze 포기 위장 + PermanentDelegate 민트는 DO NOT LIST 차단합니다.',
      descEn: 'Verifies Mainnet Paxos PYUSD compliance key as HOLD (zero false positives) while blocking Mint/Freeze-revoked PermanentDelegate traps as DO NOT LIST.',
      checkKo: '확인 포인트: 1페이지 STO 상장 체크리스트 + GitHub Actions CI YAML',
      checkEn: 'Check: 1-Page STO Listing Matrix + Copyable GitHub Actions CI YAML',
    },
    {
      id: 'course-idl-and-rpc',
      step: '03',
      badge: 'AI AGENT · IDL CI',
      accent: 'border-emerald-500/35 hover:border-emerald-400/60 bg-emerald-950/15',
      icon: Radio,
      titleKo: 'AI 에이전트 로컬 RPC 방화벽 (-32002 실시간 차단)',
      titleEn: 'AI Agent Local RPC Firewall (-32002 Live Block)',
      descKo: 'SOLANA_RPC_URL 한 줄 교체만으로 AI 에이전트의 프롬프트 인젝션 $0 Assign 탈취와 x402 한도 초과 송금을 브로드캐스트 전에 차단합니다.',
      descEn: 'Swap SOLANA_RPC_URL to intercept prompt-injected $0 Assign takeovers & x402 overspends with JSON-RPC -32002 before broadcast.',
      checkKo: '확인 포인트: 라이브 JSON-RPC 요청 vs -32002 차단 응답 스트림',
      checkEn: 'Check: Live JSON-RPC Request vs -32002 Blocked Stream',
    },
    {
      id: 'course-merkle-tamper',
      step: '04',
      badge: 'ANAM145 · RFC 6962',
      accent: 'border-cyan-500/40 hover:border-cyan-400/70 bg-cyan-950/15',
      icon: Fingerprint,
      titleKo: '무신뢰 운영자 DB 변조 적발 (RFC 6962 머클 트리)',
      titleEn: 'Zero-Trust Operator DB Tamper Test (RFC 6962)',
      descKo: '우측 청록 레일에서 운영자가 거절 영수증 1건을 삭제하거나 위조 Ed25519 키로 체인을 재서명해도, 브라우저가 서버 신뢰 없이 100% 적발합니다.',
      descEn: 'Delete 1 REJECT or re-sign with a rogue Ed25519 key in the right cyan rail — browser verifier catches MERKLE_PROOF_INVALID & SIGNER_UNTRUSTED offline.',
      checkKo: '확인 포인트: 우측 SVG 머클 트리 + Devnet SPL Memo 앵커 검증',
      checkEn: 'Check: Right Cyan SVG Merkle Tree + Devnet SPL Memo Anchor',
    },
  ];

  const byoSamples = [
    {
      key: 'devnet-sto',
      label: t('Devnet 위장 포기 STO 민트', 'Devnet Renouncement STO'),
      value: 'https://solscan.io/token/8V5XsgrAJQpQbeMc36DPtEYwvXZVWZYrYRNkcMVjNuiJ?cluster=devnet',
    },
    {
      key: 'pyusd',
      label: t('메인넷 PYUSD 민트', 'Mainnet PYUSD Mint'),
      value: '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo',
    },
    {
      key: 'drift-prog',
      label: t('메인넷 Drift BPF 프로그램', 'Mainnet Drift Program'),
      value: 'dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH',
    },
  ];

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/80 backdrop-blur-xs" />
        <Dialog.Content className="fixed left-1/2 top-1/2 z-50 flex max-h-[90vh] w-[95vw] max-w-[900px] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-lg border border-white/[0.14] bg-[#0c0c0f] text-zinc-100 shadow-2xl">
          {/* Header */}
          <div className="flex items-center justify-between border-b border-white/[0.08] px-4 py-3">
            <div className="flex items-center gap-2.5">
              <div className="flex h-7 w-7 items-center justify-center rounded-md bg-white text-zinc-950">
                <BookOpen className="h-4 w-4" />
              </div>
              <div>
                <Dialog.Title className="text-sm font-bold tracking-tight text-white">
                  {t(
                    'ProofGate v2 — 심사위원 60초 퀵 가이드',
                    'ProofGate v2 — 60-Second Judge Quick-Start Guide'
                  )}
                </Dialog.Title>
                <Dialog.Description className="text-[11px] text-zinc-400">
                  {t(
                    '솔라나 서명 경계의 결정론적 실행 전 방화벽(0 LLM) & RFC 6962 무신뢰 블랙박스',
                    'Deterministic Solana Pre-Execution Firewall (0 LLM) & RFC 6962 Zero-Trust Flight Recorder'
                  )}
                </Dialog.Description>
              </div>
            </div>
            <Dialog.Close asChild>
              <button
                type="button"
                className="rounded-md border border-white/[0.1] bg-white/[0.04] p-1.5 text-zinc-400 hover:bg-white/10 hover:text-white"
                aria-label="Close guide"
              >
                <X className="h-4 w-4" />
              </button>
            </Dialog.Close>
          </div>

          {/* Scrollable Body */}
          <div className="flex-1 overflow-y-auto p-4 space-y-4">
            {/* 1. Video Walkthrough / 3-Pane Map Banner */}
            <div className="grid grid-cols-1 gap-3 md:grid-cols-12 rounded-md border border-white/[0.09] bg-[#09090b] p-3">
              <div className="md:col-span-5 flex flex-col justify-between rounded-md border border-cyan-500/25 bg-cyan-950/15 p-3">
                {guideVideoUrl ? (
                  <video
                    src={guideVideoUrl}
                    controls
                    playsInline
                    className="h-full w-full rounded bg-black object-cover"
                  />
                ) : (
                  <>
                    <div className="flex items-center justify-between">
                      <span className="inline-flex items-center gap-1 rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono-tight text-[9px] font-semibold text-cyan-300">
                        <Play className="h-2.5 w-2.5" />
                        {t('60초 화면 구조 안내', '60s SCREEN MAP')}
                      </span>
                      <span className="font-mono-tight text-[9px] text-zinc-500">
                        0 LLM · &lt;1ms
                      </span>
                    </div>
                    <div className="my-2 space-y-1.5 text-[11px] leading-snug text-zinc-300">
                      <p>
                        <span className="font-mono-tight font-semibold text-white">① 상단 바:</span>{' '}
                        {t('Solscan URL·민트·Squads PDA·IDL 붙여넣기', 'Paste any Solscan URL, Mint, Squads PDA, or IDL')}
                      </p>
                      <p>
                        <span className="font-mono-tight font-semibold text-white">② 좌·중앙:</span>{' '}
                        {t('의도 vs 실행 Diff · CPI 그래프 · STO 체크리스트', 'Intent⇄Exec Diff · CPI Graph · STO Checklist')}
                      </p>
                      <p>
                        <span className="font-mono-tight font-semibold text-cyan-300">③ 우측 청록 레일:</span>{' '}
                        {t('Ed25519 영수증 · RFC 6962 머클 트리 · 변조 테스트', 'Ed25519 Receipt · RFC 6962 Tree · Tamper Test')}
                      </p>
                    </div>
                    <div className="font-mono-tight text-[10px] text-zinc-500">
                      {t('우측 상단 [? 가이드] 버튼으로 언제든 다시 열 수 있습니다.', 'Re-open anytime via the top-right [? Guide] button.')}
                    </div>
                  </>
                )}
              </div>

              {/* Quick 4-Course Grid Header + Direct Run */}
              <div className="md:col-span-7 flex flex-col justify-between space-y-2">
                <div>
                  <div className="font-mono-tight text-[10px] font-semibold uppercase tracking-wider text-zinc-400">
                    {t('무엇을 해결하나요? (3초 요약)', 'WHAT IT SOLVES IN 3 SECONDS')}
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-zinc-200">
                    {t(
                      'Drift($285M)·Kiln($41.5M)·Token-2022 러그풀은 지갑 화면에 "$0 변화" 또는 "발행권 포기 ✓"라고 뜰 때 서명 하나로 제어권이 넘어갑니다. ProofGate는 서명·상장·AI 에이전트 송금 직전에 바이트를 결정론적으로 해부해 차단하고, 그 거절 기록을 솔라나 온체인에 고정 가능한 RFC 6962 머클 증거팩으로 증명합니다.',
                      'Drift ($285M), Kiln ($41.5M), and Token-2022 rugs hijack control while wallet previews show "$0 delta" or "Mint Revoked ✓". ProofGate deterministically audits raw bytes pre-sign / pre-listing / pre-broadcast and proves every verdict with a tamper-evident RFC 6962 Merkle receipt.'
                    )}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-1.5 pt-1">
                  <span className="font-mono-tight text-[10px] text-zinc-500">
                    {t('본인 주소 테스트 복사:', 'Copy live addresses to paste:')}
                  </span>
                  {byoSamples.map((s) => (
                    <button
                      key={s.key}
                      type="button"
                      onClick={() => copySample(s.key, s.value)}
                      className="inline-flex items-center gap-1 rounded border border-white/[0.1] bg-white/[0.04] px-2 py-0.5 font-mono-tight text-[10px] text-zinc-300 hover:border-white/25 hover:text-white"
                    >
                      {copiedKey === s.key ? (
                        <Check className="h-2.5 w-2.5 text-emerald-400" />
                      ) : (
                        <Copy className="h-2.5 w-2.5 text-zinc-500" />
                      )}
                      {s.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* 1.5. WHO USES THIS? — 3 Explicit User Role Workspaces */}
            <div>
              <div className="mb-2 flex items-center justify-between">
                <span className="font-mono-tight text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
                  {t(
                    '누가 사용하나요? — 사용자 역할 선택 (비수탁 · 회원가입 불필요)',
                    'WHO USES PROOFGATE? — CHOOSE YOUR WORKSPACE ROLE (NON-CUSTODIAL)'
                  )}
                </span>
                {onSelectRole && (
                  <button
                    type="button"
                    onClick={() => {
                      onOpenChange(false);
                      onSelectRole('wallet', true);
                    }}
                    className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/15 px-2 py-0.5 font-mono-tight text-[10px] font-semibold text-cyan-200 hover:bg-cyan-500/25"
                  >
                    <Wallet className="h-3 w-3" />
                    {t('지갑 연결 (Phantom/Solflare)', 'Connect Wallet')}
                  </button>
                )}
              </div>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
                {[
                  {
                    role: 'wallet' as const,
                    icon: UserCheck,
                    tag: t('개인 · 멀티시그 사용자', 'WALLET / MULTISIG USER'),
                    desc: t(
                      'Phantom/Solflare 읽기 전용 연결로 내 지갑 Assign 잠금·보유 Token-2022·Squads 서명 전 검사',
                      'Connect Phantom/Solflare read-only to audit your wallet owner, held Token-2022 & Squads proposals'
                    ),
                    border: 'border-cyan-500/30 hover:border-cyan-400/60 bg-cyan-950/15',
                  },
                  {
                    role: 'sto' as const,
                    icon: Building2,
                    tag: t('부산 STO · 수탁 심사역', 'BUSAN STO COMPLIANCE'),
                    desc: t(
                      'Token-2022 위장 포기 권한 체크리스트 · Anchor IDL 감사 · RFC 9162 조작 불가 감사 증빙',
                      'Token-2022 Renouncement Theatre listing checklist, Anchor IDL audit & tamper-evident receipts'
                    ),
                    border: 'border-amber-500/30 hover:border-amber-400/60 bg-amber-950/15',
                  },
                  {
                    role: 'rpc' as const,
                    icon: Bot,
                    tag: t('AI 에이전트 · 개발팀', 'AI AGENT DEVSECOPS'),
                    desc: t(
                      'SOLANA_RPC_URL 1줄 교체로 AI 에이전트 무단 송금·$0 Assign 탈취를 -32002로 브로드캐스트 전 차단',
                      'Swap SOLANA_RPC_URL to block prompt-injected $0 Assign & overspends with JSON-RPC -32002'
                    ),
                    border: 'border-emerald-500/30 hover:border-emerald-400/60 bg-emerald-950/15',
                  },
                ].map((item) => {
                  const RIcon = item.icon;
                  return (
                    <button
                      key={item.role}
                      type="button"
                      onClick={() => {
                        onOpenChange(false);
                        onSelectRole?.(item.role, false);
                      }}
                      className={cn(
                        'rounded-md border p-2.5 text-left transition-all',
                        item.border
                      )}
                    >
                      <div className="flex items-center gap-1.5 font-mono-tight text-[10px] font-bold text-white">
                        <RIcon className="h-3.5 w-3.5" />
                        <span>{item.tag}</span>
                      </div>
                      <p className="mt-1 text-[10.5px] leading-snug text-zinc-300">
                        {item.desc}
                      </p>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* 2. 4 One-Click Guided Judge Courses */}
            <div>
              <div className="mb-2 flex items-center justify-between">
                <span className="font-mono-tight text-[10px] font-semibold uppercase tracking-wider text-zinc-400">
                  {t(
                    '추천 4단계 원클릭 테스트 코스 (클릭하면 즉시 실행됩니다)',
                    'RECOMMENDED 4-STEP ONE-CLICK JUDGE COURSES (CLICK TO RUN IMMEDIATELY)'
                  )}
                </span>
                <span className="font-mono-tight text-[10px] text-emerald-400">
                  {t('모두 실데이터 / 실코드 동작', '100% Live Execution')}
                </span>
              </div>
              <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                {courses.map((c) => {
                  const Icon = c.icon;
                  return (
                    <button
                      key={c.id}
                      type="button"
                      onClick={() => {
                        onOpenChange(false);
                        onRunCourse(c.id);
                      }}
                      className={cn(
                        'group flex flex-col justify-between rounded-md border p-3 text-left transition-all',
                        c.accent
                      )}
                    >
                      <div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1.5 font-mono-tight text-[10px] font-bold text-white">
                            <span className="rounded bg-white/10 px-1.5 py-0.5">{c.step}</span>
                            <Icon className="h-3.5 w-3.5" />
                            <span>{c.badge}</span>
                          </span>
                          <ArrowRight className="h-3.5 w-3.5 text-zinc-400 transition-transform group-hover:translate-x-0.5 group-hover:text-white" />
                        </div>
                        <div className="mt-1.5 text-xs font-semibold text-white">
                          {t(c.titleKo, c.titleEn)}
                        </div>
                        <p className="mt-1 text-[11px] leading-relaxed text-zinc-300">
                          {t(c.descKo, c.descEn)}
                        </p>
                      </div>
                      <div className="mt-2 border-t border-white/[0.07] pt-1.5 font-mono-tight text-[10px] text-zinc-400">
                        {t(c.checkKo, c.checkEn)}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Footer */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.08] bg-[#09090b] px-4 py-2.5">
            <div className="flex items-center gap-2 font-mono-tight text-[10px] text-zinc-500">
              <Terminal className="h-3.5 w-3.5 text-zinc-400" />
              <span>
                {t(
                  'CLI & CI 지원: proofgate rpc-guard · inspect-squads · inspect-mint · audit-idl',
                  'CLI & CI Ready: proofgate rpc-guard · inspect-squads · inspect-mint · audit-idl'
                )}
              </span>
            </div>
            <button
              type="button"
              onClick={() => onOpenChange(false)}
              className="rounded-md bg-white px-3.5 py-1.5 font-mono-tight text-[11px] font-bold text-zinc-950 hover:bg-zinc-200"
            >
              {t('바로 콘솔 둘러보기', 'Enter Live Console')}
            </button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
