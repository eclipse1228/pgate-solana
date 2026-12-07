'use client';

import React, { useMemo, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import * as Tabs from '@radix-ui/react-tabs';
import { Command } from 'cmdk';
import {
  CheckCircle2,
  FlaskConical,
  Gauge,
  Play,
  Search,
  Shield,
  ShieldAlert,
  ShieldOff,
  X,
} from 'lucide-react';
import { toast } from 'sonner';
import {
  buildDemoPresets,
  POLICY_PROFILES,
  runHoldoutBenchmark,
  SCOPE_BOUNDARY,
  simulateTamperAttack,
  verifyEvidencePack,
  type BenchmarkReport,
  type DemoPreset,
  type EvidencePack,
  type PolicyProfileId,
  type TamperAttackType,
} from '@proofgate/core';
import { cn } from '@/lib/cn';
import { LIVE_ADDRESSES } from '@/lib/soc-fixtures';
import type { ServerPubKeys } from './CryptographicRail';
import { useLang } from './i18n';

const TAMPER_ATTACKS: Array<{
  id: TamperAttackType;
  labelKo: string;
  labelEn: string;
}> = [
  { id: 'delete-rejection', labelKo: '1. 거절 영수증 1건 삭제', labelEn: '1. Delete REJECT Receipt' },
  { id: 'flip-verdict', labelKo: '2. REJECT → ALLOW 판정 조작', labelEn: '2. Flip REJECT → ALLOW' },
  { id: 'modify-reason', labelKo: '3. 정책 위반 사유 텍스트 변조', labelEn: '3. Modify Justification Text' },
  { id: 'truncate-tail', labelKo: '4. 말단 영수증 절삭 (Rollback)', labelEn: '4. Truncate Tail After Anchor' },
  { id: 'rogue-key-rewrite', labelKo: '5. 위조 Ed25519 키로 체인 재작성', labelEn: '5. Rogue Key Full Rewrite' },
  { id: 'spoof-counts', labelKo: '6. 요약 카운터(rejectedCount=0) 위조', labelEn: '6. Spoof Summary Counters' },
  { id: 'rollback-timestamp', labelKo: '7. 타임스탬프 과거 롤백', labelEn: '7. Timestamp Backdate Rollback' },
];

interface LabCommandModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  evidencePack: EvidencePack | null;
  serverPubKeys: ServerPubKeys | null;
  onSelectPreset: (preset: DemoPreset) => Promise<void>;
  onSelectLiveAddress: (addr: string, mode: 'wallet' | 'sto') => Promise<void>;
  onSwitchMode: (mode: 'wallet' | 'sto' | 'rpc') => void;
  onChangePolicy: (profileId: PolicyProfileId) => void;
}

export function LabCommandModal({
  open,
  onOpenChange,
  evidencePack,
  serverPubKeys,
  onSelectPreset,
  onSelectLiveAddress,
  onSwitchMode,
  onChangePolicy,
}: LabCommandModalProps) {
  const { lang, t } = useLang();
  const presets = useMemo(() => buildDemoPresets(), []);
  const [labTab, setLabTab] = useState<'cmdk' | 'incidents' | 'tamper' | 'benchmark'>('cmdk');
  const [selectedTamper, setSelectedTamper] = useState<TamperAttackType | null>(null);
  const [benchReport, setBenchReport] = useState<BenchmarkReport | null>(null);

  const activeBenchmark = useMemo(() => {
    if (!open && !benchReport) return null;
    return benchReport ?? runHoldoutBenchmark();
  }, [open, benchReport]);

  const tamperEval = useMemo(() => {
    if (!evidencePack || !serverPubKeys) return null;
    const packToVerify = selectedTamper
      ? simulateTamperAttack(evidencePack, selectedTamper)
      : { tamperedPack: evidencePack, attackDescription: '' };
    const result = verifyEvidencePack(packToVerify.tamperedPack, {
      expectedSignerPubKeyHex: serverPubKeys.gateSignerPubKeyHex,
      expectedPolicyAdminPubKeyHex: serverPubKeys.policyAdminPubKeyHex,
      expectedMerkleRootHash: evidencePack.merkleRootHash,
    });
    return {
      description: packToVerify.attackDescription,
      result,
    };
  }, [evidencePack, serverPubKeys, selectedTamper]);

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs" />
        <Dialog.Content className="fixed left-1/2 top-1/2 z-50 flex h-[82vh] max-h-[720px] w-[94vw] max-w-[960px] -translate-x-1/2 -translate-y-1/2 flex-col rounded-md border border-white/[0.14] bg-[#0c0c0f] text-zinc-100 shadow-2xl overflow-hidden focus:outline-none">
          {/* Header */}
          <div className="flex shrink-0 items-center justify-between border-b border-white/[0.08] bg-[#09090b] px-4 py-2.5">
            <div className="flex items-center gap-2">
              <FlaskConical className="h-4 w-4 text-cyan-400" />
              <Dialog.Title className="font-mono-tight text-xs font-semibold uppercase tracking-wider text-white">
                {t('PROOFGATE LAB · ⌘K 커맨드 팔레트 & 검증 스위트', 'PROOFGATE LAB · ⌘K PALETTE & VERIFICATION SUITE')}
              </Dialog.Title>
            </div>
            <Dialog.Close asChild>
              <button
                type="button"
                aria-label="Close Lab"
                className="rounded p-1 text-zinc-400 hover:bg-white/10 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </Dialog.Close>
          </div>

          <Tabs.Root
            value={labTab}
            onValueChange={(v) => setLabTab(v as typeof labTab)}
            className="flex flex-1 flex-col min-h-0"
          >
            <Tabs.List className="flex shrink-0 items-center gap-1 border-b border-white/[0.08] bg-[#0c0c0f] px-4 py-1.5">
              <Tabs.Trigger
                value="cmdk"
                className="rounded px-2.5 py-1 font-mono-tight text-[11px] font-medium text-zinc-400 data-[state=active]:bg-white/10 data-[state=active]:text-white"
              >
                ⌘K {t('빠른 실행', 'Quick Jump')}
              </Tabs.Trigger>
              <Tabs.Trigger
                value="incidents"
                className="rounded px-2.5 py-1 font-mono-tight text-[11px] font-medium text-zinc-400 data-[state=active]:bg-white/10 data-[state=active]:text-white"
              >
                {t('9 실사고 리플레이 · Cross-VM (EVM/Sui)', '9 Incident Replays & Cross-VM')}
              </Tabs.Trigger>
              <Tabs.Trigger
                value="tamper"
                className="rounded px-2.5 py-1 font-mono-tight text-[11px] font-medium text-zinc-400 data-[state=active]:bg-white/10 data-[state=active]:text-white"
              >
                {t('7종 변조 공격 랩', '7-Attack Tamper Lab')}
              </Tabs.Trigger>
              <Tabs.Trigger
                value="benchmark"
                className="rounded px-2.5 py-1 font-mono-tight text-[11px] font-medium text-zinc-400 data-[state=active]:bg-white/10 data-[state=active]:text-white"
              >
                {t('53/53 홀드아웃 벤치마크', '53/53 Holdout Benchmark')}
              </Tabs.Trigger>
            </Tabs.List>

            {/* Tab 1: cmdk Command Palette */}
            <Tabs.Content value="cmdk" className="flex-1 min-h-0 overflow-hidden p-3">
              <Command className="flex h-full flex-col rounded-md border border-white/[0.08] bg-[#09090b] overflow-hidden">
                <div className="flex items-center border-b border-white/[0.07] px-3">
                  <Search className="mr-2 h-3.5 w-3.5 text-zinc-500" />
                  <Command.Input
                    placeholder={t(
                      '시나리오, 메인넷 주소, 모드, 정책 프로파일 검색…',
                      'Search incidents, live Mainnet addresses, modes, policy profiles…'
                    )}
                    className="h-9 w-full bg-transparent font-mono-tight text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none"
                  />
                </div>
                <Command.List className="flex-1 overflow-y-auto p-2 space-y-2">
                  <Command.Empty className="py-6 text-center font-mono-tight text-xs text-zinc-500">
                    {t('일치하는 명령이 없습니다.', 'No matching commands.')}
                  </Command.Empty>

                  <Command.Group
                    heading={t('실시간 메인넷 검사 · LIVE MAINNET', 'LIVE MAINNET TARGETS')}
                    className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1 [&_[cmdk-group-heading]]:font-mono-tight [&_[cmdk-group-heading]]:text-[10px] [&_[cmdk-group-heading]]:text-zinc-500"
                  >
                    <Command.Item
                      onSelect={() => {
                        onOpenChange(false);
                        void onSelectLiveAddress(LIVE_ADDRESSES.DRIFT_SQUADS_V4_PDA, 'wallet');
                      }}
                      className="flex cursor-pointer items-center justify-between rounded px-2.5 py-1.5 text-xs text-zinc-200 aria-selected:bg-white/10"
                    >
                      <span>Drift $285M Squads v4 PDA (Live Mainnet)</span>
                      <span className="font-mono-tight text-[10px] text-red-400">SQUADS v4</span>
                    </Command.Item>
                    <Command.Item
                      onSelect={() => {
                        onOpenChange(false);
                        void onSelectLiveAddress(LIVE_ADDRESSES.PAXOS_PYUSD_MINT, 'sto');
                      }}
                      className="flex cursor-pointer items-center justify-between rounded px-2.5 py-1.5 text-xs text-zinc-200 aria-selected:bg-white/10"
                    >
                      <span>Paxos PYUSD Token-2022 Mint (Live Mainnet)</span>
                      <span className="font-mono-tight text-[10px] text-amber-300">HOLD</span>
                    </Command.Item>
                    <Command.Item
                      onSelect={() => {
                        onOpenChange(false);
                        void onSelectLiveAddress(LIVE_ADDRESSES.CIRCLE_USDC_MINT, 'sto');
                      }}
                      className="flex cursor-pointer items-center justify-between rounded px-2.5 py-1.5 text-xs text-zinc-200 aria-selected:bg-white/10"
                    >
                      <span>Circle USDC Mint (Live Mainnet)</span>
                      <span className="font-mono-tight text-[10px] text-emerald-400">LIST</span>
                    </Command.Item>
                  </Command.Group>

                  <Command.Group
                    heading={t('SOC 모드 전환 · MODES', 'SOC MODES')}
                    className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1 [&_[cmdk-group-heading]]:font-mono-tight [&_[cmdk-group-heading]]:text-[10px] [&_[cmdk-group-heading]]:text-zinc-500"
                  >
                    <Command.Item
                      onSelect={() => {
                        onSwitchMode('wallet');
                        onOpenChange(false);
                      }}
                      className="flex cursor-pointer items-center justify-between rounded px-2.5 py-1.5 text-xs text-zinc-200 aria-selected:bg-white/10"
                    >
                      <span>{t('Mode 1: 지갑 · Squads 서명', 'Mode 1: Wallet & Squads Sign')}</span>
                      <span className="font-mono-tight text-[10px] text-zinc-500">MODE 1</span>
                    </Command.Item>
                    <Command.Item
                      onSelect={() => {
                        onSwitchMode('sto');
                        onOpenChange(false);
                      }}
                      className="flex cursor-pointer items-center justify-between rounded px-2.5 py-1.5 text-xs text-zinc-200 aria-selected:bg-white/10"
                    >
                      <span>{t('Mode 2: 부산 STO · 프로그램 심사', 'Mode 2: STO & Program Gate')}</span>
                      <span className="font-mono-tight text-[10px] text-zinc-500">MODE 2</span>
                    </Command.Item>
                    <Command.Item
                      onSelect={() => {
                        onSwitchMode('rpc');
                        onOpenChange(false);
                      }}
                      className="flex cursor-pointer items-center justify-between rounded px-2.5 py-1.5 text-xs text-zinc-200 aria-selected:bg-white/10"
                    >
                      <span>{t('Mode 3: AI 에이전트 RPC 방화벽', 'Mode 3: AI Agent RPC Firewall')}</span>
                      <span className="font-mono-tight text-[10px] text-zinc-500">MODE 3</span>
                    </Command.Item>
                  </Command.Group>

                  <Command.Group
                    heading={t('9 실사고 리플레이 · HISTORICAL INCIDENTS', '9 HISTORICAL INCIDENTS')}
                    className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1 [&_[cmdk-group-heading]]:font-mono-tight [&_[cmdk-group-heading]]:text-[10px] [&_[cmdk-group-heading]]:text-zinc-500"
                  >
                    {presets.map((p) => (
                      <Command.Item
                        key={p.id}
                        value={`${p.badge} ${p.title} ${p.incidentDollar}`}
                        onSelect={() => {
                          onOpenChange(false);
                          void onSelectPreset(p);
                        }}
                        className="flex cursor-pointer items-center justify-between rounded px-2.5 py-1.5 text-xs text-zinc-200 aria-selected:bg-white/10"
                      >
                        <span className="truncate">{p.title}</span>
                        <span
                          className={cn(
                            'ml-2 shrink-0 font-mono-tight text-[10px]',
                            p.expectedVerdict === 'ALLOW' ? 'text-emerald-400' : 'text-red-400'
                          )}
                        >
                          {p.badge}
                        </span>
                      </Command.Item>
                    ))}
                  </Command.Group>

                  <Command.Group
                    heading={t('정책 프로파일 전환 · POLICY PROFILES', 'POLICY PROFILES')}
                    className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1 [&_[cmdk-group-heading]]:font-mono-tight [&_[cmdk-group-heading]]:text-[10px] [&_[cmdk-group-heading]]:text-zinc-500"
                  >
                    {Object.values(POLICY_PROFILES).map((prof) => (
                      <Command.Item
                        key={prof.id}
                        onSelect={() => {
                          onChangePolicy(prof.id);
                          onOpenChange(false);
                          toast.success(`Policy → ${prof.name}`);
                        }}
                        className="flex cursor-pointer items-center justify-between rounded px-2.5 py-1.5 text-xs text-zinc-200 aria-selected:bg-white/10"
                      >
                        <span>{prof.name}</span>
                        <span className="font-mono-tight text-[10px] text-zinc-500">{prof.id}</span>
                      </Command.Item>
                    ))}
                  </Command.Group>
                </Command.List>
              </Command>
            </Tabs.Content>

            {/* Tab 2: 9 Historical Incident Replays + Cross-VM EVM/Sui Lab */}
            <Tabs.Content value="incidents" className="flex-1 min-h-0 overflow-y-auto p-4">
              <div className="mb-3 flex items-center justify-between">
                <p className="text-xs text-zinc-400">
                  {t(
                    '클릭하면 서버(/api/inspect)가 결정론 판정 및 Ed25519·RFC 6962 영수증을 서명하여 메인 SOC 콘솔에 로드합니다 (Solana · EVM Bybit/EIP-7702 · Sui/Move Cetus · AI Agent).',
                    'Click any replay to evaluate via server (/api/inspect), sign an RFC 6962 receipt, and load into the main SOC console (Solana, EVM Bybit/EIP-7702, Sui/Move Cetus, AI Agent).'
                  )}
                </p>
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {presets.map((p) => {
                  const isAllow = p.expectedVerdict === 'ALLOW';
                  return (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => {
                        onOpenChange(false);
                        void onSelectPreset(p);
                      }}
                      className={cn(
                        'flex flex-col justify-between rounded-md border p-3 text-left transition',
                        isAllow
                          ? 'border-emerald-500/30 bg-emerald-950/15 hover:border-emerald-400/60'
                          : 'border-white/[0.09] bg-[#09090b] hover:border-red-500/45 hover:bg-red-950/15'
                      )}
                    >
                      <div>
                        <div className="flex items-center justify-between gap-1.5 font-mono-tight text-[10px]">
                          <span className={isAllow ? 'text-emerald-400 font-semibold' : 'text-red-400 font-semibold'}>
                            {p.badge}
                          </span>
                          <span className="text-zinc-500">{p.incidentDollar}</span>
                        </div>
                        <div className="mt-1.5 text-xs font-semibold text-zinc-100 leading-snug">
                          {p.title}
                        </div>
                        <p className="mt-1 text-[11px] text-zinc-400 leading-relaxed line-clamp-3">
                          {lang === 'ko' ? p.storyKorean : p.subtitle}
                        </p>
                      </div>
                      <div className="mt-2.5 flex items-center justify-between border-t border-white/[0.06] pt-1.5 font-mono-tight text-[10px]">
                        <span className="text-zinc-500">{p.recommendedProfile}</span>
                        <span className="text-cyan-300 inline-flex items-center gap-1">
                          <Play className="h-2.5 w-2.5" /> {t('실행', 'Replay')}
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>
            </Tabs.Content>

            {/* Tab 3: 7-Attack Tamper Lab */}
            <Tabs.Content value="tamper" className="flex-1 min-h-0 overflow-y-auto p-4 space-y-3">
              <div className="flex items-center justify-between">
                <p className="text-xs text-zinc-400">
                  {t(
                    '서버가 서명한 라이브 EvidencePack에 7종 운영자 DB 변조 공격을 주입하고, 브라우저 독립 검증기(고정 공개키 + RFC 6962 Merkle)로 즉시 적발합니다.',
                    'Inject any of 7 post-incident operator DB tamper attacks into the live server-signed EvidencePack and verify with pinned server public keys + RFC 6962 Merkle proofs.'
                  )}
                </p>
                {selectedTamper && (
                  <button
                    type="button"
                    onClick={() => setSelectedTamper(null)}
                    className="rounded border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 font-mono-tight text-[10px] text-cyan-200"
                  >
                    {t('원본 복원', 'Reset Clean')}
                  </button>
                )}
              </div>

              <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2 lg:grid-cols-4">
                {TAMPER_ATTACKS.map((atk) => (
                  <button
                    key={atk.id}
                    type="button"
                    onClick={() => setSelectedTamper(atk.id)}
                    className={cn(
                      'rounded-md border px-2.5 py-2 text-left font-mono-tight text-[11px] transition',
                      selectedTamper === atk.id
                        ? 'border-red-500 bg-red-500/20 text-red-100 font-semibold'
                        : 'border-white/[0.09] bg-[#09090b] text-zinc-300 hover:border-red-500/40'
                    )}
                  >
                    {lang === 'ko' ? atk.labelKo : atk.labelEn}
                  </button>
                ))}
              </div>

              {tamperEval && (
                <div
                  className={cn(
                    'rounded-md border p-3.5 space-y-2',
                    tamperEval.result.valid
                      ? 'border-cyan-500/35 bg-cyan-950/15'
                      : 'border-red-500/50 bg-red-950/20'
                  )}
                >
                  <div className="flex items-center justify-between">
                    <span
                      className={cn(
                        'inline-flex items-center gap-1.5 font-mono-tight text-xs font-bold',
                        tamperEval.result.valid ? 'text-cyan-300' : 'text-red-300'
                      )}
                    >
                      {tamperEval.result.valid ? (
                        <>
                          <CheckCircle2 className="h-4 w-4" />
                          {t('무결성 검증 통과 (변조 없음)', 'INTEGRITY VERIFIED (CLEAN)')}
                        </>
                      ) : (
                        <>
                          <ShieldAlert className="h-4 w-4" />
                          {t(
                            `변조 적발 — ${tamperEval.result.failures.length}건 실패`,
                            `TAMPER DETECTED — ${tamperEval.result.failures.length} FAILURES`
                          )}
                        </>
                      )}
                    </span>
                    <span className="font-mono-tight text-[10px] text-zinc-400">
                      Merkle Root: {tamperEval.result.merkleRootHash?.slice(0, 14)}…
                    </span>
                  </div>
                  {tamperEval.description && (
                    <p className="text-xs text-red-200">{tamperEval.description}</p>
                  )}
                  {tamperEval.result.failures.length > 0 && (
                    <div className="space-y-1 max-h-48 overflow-y-auto">
                      {tamperEval.result.failures.map((f, idx) => (
                        <div
                          key={`${f.code}-${idx}`}
                          className="rounded border border-red-500/30 bg-[#09090b] px-2.5 py-1.5 font-mono-tight text-[10px] text-red-200"
                        >
                          <span className="font-bold text-red-400">[{f.code}]</span> (seq {f.seq}){' '}
                          {f.detail}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </Tabs.Content>

            {/* Tab 4: 53/53 Holdout Benchmark & Scope Boundary */}
            <Tabs.Content value="benchmark" className="flex-1 min-h-0 overflow-y-auto p-4 space-y-4">
              {activeBenchmark && (
                <>
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Gauge className="h-4 w-4 text-emerald-400" />
                      <span className="text-xs font-semibold text-white">
                        {t(
                          '재현 가능한 오프라인 적대적 홀드아웃 벤치마크 (0 LLM · 데모 중복 0건)',
                          'Reproducible Offline Adversarial Holdout Benchmark (0 LLM · 0 Demo Overlap)'
                        )}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setBenchReport(runHoldoutBenchmark());
                        toast.success(t('53/53 벤치마크 재실행 완료', 'Re-ran 53/53 holdout benchmark'));
                      }}
                      className="inline-flex items-center gap-1 rounded bg-white px-2.5 py-1 font-mono-tight text-[10px] font-semibold text-zinc-950 hover:bg-zinc-200"
                    >
                      <Play className="h-3 w-3" /> {t('실시간 재실행', 'Re-Run Live')}
                    </button>
                  </div>

                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3 font-mono-tight">
                    <div className="rounded-md border border-emerald-500/30 bg-[#09090b] p-3">
                      <div className="text-[10px] text-zinc-500">AUTHOR HOLDOUT</div>
                      <div className="mt-1 text-lg font-bold text-emerald-400">
                        {activeBenchmark.independentHoldout.tprPct}% TPR · {activeBenchmark.independentHoldout.fprPct}% FPR
                      </div>
                      <div className="mt-1 text-[10px] text-zinc-400">
                        {activeBenchmark.independentHoldout.totalVectors} vectors · p50{' '}
                        {activeBenchmark.independentHoldout.latencyMs.p50}ms
                      </div>
                    </div>
                    <div className="rounded-md border border-white/[0.09] bg-[#09090b] p-3">
                      <div className="text-[10px] text-zinc-500">INCIDENT REPLAY</div>
                      <div className="mt-1 text-lg font-bold text-white">
                        {activeBenchmark.incidentReplay.truePositives + activeBenchmark.incidentReplay.trueNegatives}/
                        {activeBenchmark.incidentReplay.totalVectors} PASS
                      </div>
                      <div className="mt-1 text-[10px] text-zinc-400">
                        Bybit · Drift · Kiln · SlowMist · Cetus · x402
                      </div>
                    </div>
                    <div className="rounded-md border border-cyan-500/30 bg-[#09090b] p-3">
                      <div className="text-[10px] text-zinc-500">PINNED-KEY TAMPER SUITE</div>
                      <div className="mt-1 text-lg font-bold text-cyan-300">
                        {activeBenchmark.evidenceTamperSuite.attacksDetected}/
                        {activeBenchmark.evidenceTamperSuite.attacksTested} (
                        {activeBenchmark.evidenceTamperSuite.detectionRatePct}%)
                      </div>
                      <div className="mt-1 text-[10px] text-zinc-400">
                        Ed25519 + RFC 6962 Merkle Tree
                      </div>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                    <div className="rounded-md border border-white/[0.08] bg-[#09090b] p-3 space-y-1.5">
                      <div className="flex items-center gap-1.5 font-mono-tight text-[10px] font-semibold uppercase text-emerald-400">
                        <Shield className="h-3.5 w-3.5" />
                        {t('보호 범위 (IN-SCOPE)', 'PROTECTED SURFACE')}
                      </div>
                      <ul className="space-y-1 text-[11px] text-zinc-300 list-disc pl-4">
                        {SCOPE_BOUNDARY.protectedSurface.map((item) => (
                          <li key={item}>{item}</li>
                        ))}
                      </ul>
                    </div>
                    <div className="rounded-md border border-amber-500/25 bg-[#09090b] p-3 space-y-1.5">
                      <div className="flex items-center gap-1.5 font-mono-tight text-[10px] font-semibold uppercase text-amber-300">
                        <ShieldOff className="h-3.5 w-3.5" />
                        {t('정직한 범위 외 경계 (OUT-OF-SCOPE)', 'HONEST OUT-OF-SCOPE BOUNDARY')}
                      </div>
                      <div className="space-y-1.5 text-[11px]">
                        {SCOPE_BOUNDARY.outOfScopeExplicit.map((o) => (
                          <div key={o.vector}>
                            <span className="font-semibold text-zinc-100">{o.vector}:</span>{' '}
                            <span className="text-zinc-400">{o.whyOutOfScope}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                </>
              )}
            </Tabs.Content>
          </Tabs.Root>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
