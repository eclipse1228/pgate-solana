'use client';

import React, { useMemo, useState } from 'react';
import {
  AlertOctagon,
  CheckCircle2,
  Download,
  FileCheck2,
  Fingerprint,
  RotateCcw,
  ShieldCheck,
  Skull,
} from 'lucide-react';
import {
  simulateTamperAttack,
  verifyEvidencePack,
  type EvidencePack,
  type TamperAttackType,
} from '@proofgate/core';
import { useLang } from './i18n';
import { SpotlightCard } from './ObsidianPrimitives';

interface EvidenceVerifierPanelProps {
  cleanPack: EvidencePack;
  pinnedSignerPubKeyHex: string;
}

const TAMPER_BUTTONS: Array<{
  id: TamperAttackType;
  code: string;
  labelKo: string;
  labelEn: string;
  descKo: string;
  descEn: string;
}> = [
  { id: 'delete-rejection', code: 'ATK-01', labelKo: '거절 1건 삭제', labelEn: 'Delete 1 Rejection', descKo: '운영자 DB에서 REJECT 몰래 삭제', descEn: 'Operator deletes a REJECT from DB' },
  { id: 'flip-verdict', code: 'ATK-02', labelKo: 'REJECT → ALLOW 조작', labelEn: 'Flip REJECT → ALLOW', descKo: '서명 키 없이 판정 결과 변조', descEn: 'Tamper verdict without signing key' },
  { id: 'modify-reason', code: 'ATK-03', labelKo: '감사 사유 변조', labelEn: 'Modify Audit Reason', descKo: '정책 위반 사유 텍스트 은폐', descEn: 'Alter policy violation reason text' },
  { id: 'rogue-key-rewrite', code: 'ATK-04', labelKo: '위조 키 체인 재작성', labelEn: 'Rogue Key Rewrite', descKo: '공격자 Ed25519 키로 전체 재서명', descEn: 'Re-sign whole chain with rogue key' },
  { id: 'spoof-counts', code: 'ATK-05', labelKo: '요약 카운터 위조', labelEn: 'Spoof Summary Counts', descKo: '헤더 rejectedCount=0 조작', descEn: 'Forge header rejectedCount=0' },
  { id: 'rollback-timestamp', code: 'ATK-06', labelKo: '타임스탬프 롤백', labelEn: 'Rollback Timestamp', descKo: '영수증 시각을 2020년으로 위조', descEn: 'Forge receipt timestamp to 2020' },
  { id: 'truncate-tail', code: 'ATK-07', labelKo: '말단 영수증 절삭', labelEn: 'Truncate Tail Receipt', descKo: '앵커 이후 최신 거절 기록 절삭', descEn: 'Drop latest rejection after anchor' },
];

export function EvidenceVerifierPanel({
  cleanPack,
  pinnedSignerPubKeyHex,
}: EvidenceVerifierPanelProps) {
  const { t } = useLang();
  const [activeAttack, setActiveAttack] = useState<TamperAttackType | null>(null);
  const [customJson, setCustomJson] = useState('');
  const [customAnchor, setCustomAnchor] = useState('');

  const { activePack, attackNote, customParseErr, isExternalMode } = useMemo(() => {
    if (customJson.trim()) {
      try {
        const parsed = JSON.parse(customJson) as EvidencePack;
        return {
          activePack: parsed,
          attackNote: t(
            '외부에서 붙여넣은 EvidencePack JSON을 고정 게이트 공개키로 브라우저에서 직접 검증 중입니다 (서버 신뢰 0).',
            'Independently verifying pasted external EvidencePack JSON in-browser against the pinned public key (zero server trust).'
          ),
          customParseErr: null as string | null,
          isExternalMode: true,
        };
      } catch (e) {
        return {
          activePack: cleanPack,
          attackNote: t(
            '외부 JSON 파싱 오류 — 현재 세션의 라이브 EvidencePack을 표시합니다.',
            'External JSON parse error — showing live session EvidencePack.'
          ),
          customParseErr: e instanceof Error ? e.message : 'Invalid JSON',
          isExternalMode: false,
        };
      }
    }
    if (!activeAttack) {
      return {
        activePack: cleanPack,
        attackNote: t(
          '변조되지 않은 라이브 EvidencePack을 운영자 서버 없이 브라우저에서 독립 검증했습니다 (Zero Server Trust).',
          'Verified live untampered EvidencePack independently in-browser with zero operator server trust.'
        ),
        customParseErr: null as string | null,
        isExternalMode: false,
      };
    }
    const res = simulateTamperAttack(cleanPack, activeAttack);
    return {
      activePack: res.tamperedPack,
      attackNote: res.attackDescription,
      customParseErr: null as string | null,
      isExternalMode: false,
    };
  }, [activeAttack, cleanPack, customJson, t]);

  // 100% Independent Client-Side Verification
  const verification = useMemo(
    () =>
      verifyEvidencePack(activePack, {
        expectedAnchorHash: isExternalMode
          ? customAnchor.trim() || undefined
          : cleanPack.chainHeadHash,
        expectedAnchorCount: isExternalMode ? undefined : cleanPack.totalCount,
        expectedSignerPubKeyHex: pinnedSignerPubKeyHex,
        requireNonEmpty: true,
      }),
    [
      activePack,
      cleanPack.chainHeadHash,
      cleanPack.totalCount,
      customAnchor,
      isExternalMode,
      pinnedSignerPubKeyHex,
    ]
  );

  const safeReceipts = Array.isArray(activePack?.receipts) ? activePack.receipts : [];

  function downloadEvidenceJson() {
    const blob = new Blob([JSON.stringify(activePack, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `proofgate-evidence-pack-${activeAttack ?? 'clean'}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      {/* 1. Zero-Trust Verification Verdict Banner */}
      <SpotlightCard
        accent={verification.valid ? 'emerald' : 'crimson'}
        className="p-6"
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono-tight text-[11px] font-semibold ${
                  verification.valid
                    ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
                    : 'border-red-500/40 bg-red-500/15 text-red-300'
                }`}
              >
                {verification.valid ? (
                  <CheckCircle2 className="h-3.5 w-3.5" />
                ) : (
                  <AlertOctagon className="h-3.5 w-3.5" />
                )}
                {verification.valid
                  ? t('무결성 검증 통과', 'INTEGRITY VERIFIED')
                  : t('변조 / 누락 적발', 'TAMPERING DETECTED')}
              </span>
              <h2 className="text-base font-semibold tracking-tight text-white">
                {verification.valid
                  ? t(
                      `무신뢰 검증 통과 (${verification.verifiedCount}/${safeReceipts.length}건 영수증 유효)`,
                      `Zero-Trust Verification PASSED (${verification.verifiedCount}/${safeReceipts.length} receipts valid)`
                    )
                  : t(
                      `DB 변조 / 삭제 적발 (암호학 위반 ${verification.failures.length}건)`,
                      `DB Tampering / Deletion DETECTED (${verification.failures.length} cryptographic violation(s))`
                    )}
              </h2>
            </div>

            <p className="mt-2 text-xs leading-relaxed text-zinc-400">{attackNote}</p>

            <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div className="obsidian-inset truncate rounded-xl px-3.5 py-2.5 font-mono-tight text-[11px]">
                <span className="text-zinc-500">{t('고정 공개키 (Pinned PubKey) · ', 'Pinned Signer PubKey · ')}</span>
                <span className="text-zinc-200">{pinnedSignerPubKeyHex}</span>
              </div>
              <div className="obsidian-inset truncate rounded-xl px-3.5 py-2.5 font-mono-tight text-[11px]">
                <span className="text-zinc-500">{t('외부 앵커 헤드 (Anchor Head) · ', 'External Anchor Head · ')}</span>
                <span className="text-emerald-300">
                  {isExternalMode
                    ? customAnchor.trim() || t('선택 입력 (하단)', 'Optional (below)')
                    : cleanPack.chainHeadHash}
                </span>
              </div>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              onClick={() => {
                setActiveAttack(null);
                setCustomJson('');
                setCustomAnchor('');
              }}
              className="inline-flex items-center gap-1.5 rounded-xl border border-white/[0.1] bg-white/[0.04] px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:border-white/25 hover:bg-white/[0.08]"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              {t('원본 체인 복원', 'Restore Clean Chain')}
            </button>
            <button
              onClick={downloadEvidenceJson}
              className="inline-flex items-center gap-1.5 rounded-xl bg-white px-3.5 py-2 text-xs font-semibold text-zinc-950 transition hover:bg-zinc-200"
            >
              <Download className="h-3.5 w-3.5" />
              {t('증거팩 JSON 내보내기', 'Export Evidence JSON')}
            </button>
          </div>
        </div>

        {/* Cryptographic Failure Diagnostics */}
        {!verification.valid && (
          <div className="mt-4 space-y-2 border-t border-white/[0.08] pt-4">
            {verification.failures.map((f, idx) => (
              <div
                key={idx}
                className="flex flex-wrap items-start gap-2.5 rounded-xl border border-red-500/30 bg-red-950/30 px-3.5 py-2.5 font-mono-tight text-xs"
              >
                <span className="rounded-md bg-red-500 px-2 py-0.5 text-[10px] font-semibold text-white">
                  {f.code}
                </span>
                <span className="text-red-200">{f.detail}</span>
              </div>
            ))}
          </div>
        )}
      </SpotlightCard>

      {/* 2. 7-Attack Tamper Simulator Grid */}
      <SpotlightCard className="p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <Skull className="h-4 w-4 text-red-400" />
            {t(
              '운영자 DB 변조 시뮬레이터 (7종 공격 클릭 → 브라우저 독립 검증기가 100% 적발)',
              'Operator DB Tamper Simulator (Click any of 7 attacks → In-Browser Verifier catches 100%)'
            )}
          </h3>
          <span className="font-mono-tight text-[10px] text-zinc-500">
            Noble Ed25519 + SHA-256 · Client-Side Only
          </span>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          {TAMPER_BUTTONS.map((btn) => {
            const selected = !isExternalMode && activeAttack === btn.id;
            return (
              <button
                key={btn.id}
                onClick={() => {
                  setCustomJson('');
                  setActiveAttack(btn.id);
                }}
                className={`group rounded-xl border p-3.5 text-left transition-all ${
                  selected
                    ? 'border-red-500/50 bg-red-500/15 text-white shadow-[inset_0_1px_0_0_rgba(255,255,255,0.08)]'
                    : 'border-white/[0.07] bg-[#0c0c0f] text-zinc-300 hover:border-red-500/35 hover:bg-red-950/20'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono-tight text-[10px] text-zinc-500 group-hover:text-red-300">
                    {btn.code}
                  </span>
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      selected ? 'bg-red-400 shadow-[0_0_8px_rgba(248,113,113,0.9)]' : 'bg-zinc-700 group-hover:bg-red-400/70'
                    }`}
                  />
                </div>
                <div className="mt-1.5 text-xs font-semibold text-zinc-100">{t(btn.labelKo, btn.labelEn)}</div>
                <div className="mt-0.5 text-[11px] text-zinc-500">{t(btn.descKo, btn.descEn)}</div>
              </button>
            );
          })}

          <button
            onClick={() => {
              setActiveAttack(null);
              setCustomJson('');
              setCustomAnchor('');
            }}
            className={`group rounded-xl border p-3.5 text-left transition-all ${
              !isExternalMode && activeAttack === null
                ? 'border-emerald-500/40 bg-emerald-500/10 text-white'
                : 'border-white/[0.07] bg-[#0c0c0f] text-zinc-300 hover:border-emerald-500/35 hover:bg-emerald-950/15'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="font-mono-tight text-[10px] text-emerald-400">CLEAN</span>
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
            </div>
            <div className="mt-1.5 text-xs font-semibold text-zinc-100">{t('원본 무결성 체인', 'Clean Verified Chain')}</div>
            <div className="mt-0.5 text-[11px] text-zinc-500">{t('검증된 라이브 원장으로 복원', 'Restore clean live ledger')}</div>
          </button>
        </div>
      </SpotlightCard>

      {/* 3. Append-Only Signed Hash Chain */}
      <SpotlightCard className="p-6">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-3.5 border-b border-white/[0.06]">
          <h3 className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <Fingerprint className="h-4 w-4 text-zinc-400" />
            {t(
              `추가 전용 서명 해시체인 원장 (${safeReceipts.length}건 영수증)`,
              `Append-Only Signed Hash Chain (${safeReceipts.length} receipts)`
            )}
          </h3>
          <div className="flex items-center gap-3 font-mono-tight text-[11px]">
            <span className="text-red-300">REJECT {activePack?.rejectedCount ?? 0}</span>
            <span className="text-zinc-600">·</span>
            <span className="text-amber-300">HOLD {activePack?.heldCount ?? 0}</span>
            <span className="text-zinc-600">·</span>
            <span className="text-emerald-300">ALLOW {activePack?.allowedCount ?? 0}</span>
          </div>
        </div>

        <div className="mt-2 divide-y divide-white/[0.05]">
          {safeReceipts.map((r, idx) => {
            const hasFail = verification.failures.some((f) => f.seq === r.seq);
            return (
              <div
                key={`${r.seq}-${idx}`}
                className={`flex flex-col gap-2 py-3.5 px-3 transition rounded-lg sm:flex-row sm:items-center sm:justify-between ${
                  hasFail
                    ? 'bg-red-500/15 border border-red-500/30 my-1'
                    : 'hover:bg-white/[0.025]'
                }`}
              >
                <div className="flex items-start gap-3 min-w-0">
                  <span
                    className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${
                      hasFail
                        ? 'bg-red-400 shadow-[0_0_8px_rgba(248,113,113,0.9)]'
                        : r.verdict === 'REJECT'
                          ? 'bg-red-400/80'
                          : r.verdict === 'HOLD'
                            ? 'bg-amber-400/80'
                            : 'bg-emerald-400/80'
                    }`}
                  />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono-tight text-xs font-semibold text-white">
                        #{r.seq}
                      </span>
                      <span className="rounded border border-white/[0.08] bg-white/[0.03] px-1.5 py-0.5 font-mono-tight text-[10px] uppercase text-zinc-400">
                        {r.chain}
                      </span>
                      <span
                        className={`rounded-full px-2 py-0.5 font-mono-tight text-[10px] font-semibold ${
                          r.verdict === 'REJECT'
                            ? 'bg-red-500/15 text-red-300'
                            : r.verdict === 'HOLD'
                              ? 'bg-amber-500/15 text-amber-300'
                              : 'bg-emerald-500/15 text-emerald-300'
                        }`}
                      >
                        {r.verdict}
                      </span>
                      <span className="truncate text-xs font-medium text-zinc-200">
                        {r.headline}
                      </span>
                    </div>
                    <div className="mt-1 font-mono-tight text-[11px] text-zinc-500">
                      prev {(r.prevHash ?? '').slice(0, 10)}… → hash{' '}
                      <span className="text-zinc-300">{(r.receiptHash ?? '').slice(0, 14)}…</span>
                    </div>
                  </div>
                </div>

                <div className="shrink-0 pl-5 sm:pl-0 font-mono-tight text-[10px] text-zinc-500">
                  {hasFail ? (
                    <span className="rounded-md bg-red-500/20 px-2 py-0.5 font-semibold text-red-200">
                      {t('무결성 깨짐', 'INTEGRITY BROKEN')}
                    </span>
                  ) : (
                    <span className="text-zinc-500">{t('Ed25519 서명 유효 ✓', 'Ed25519 Valid ✓')}</span>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </SpotlightCard>

      {/* 4. Independent Paste-JSON Verifier */}
      <SpotlightCard className="p-6 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <FileCheck2 className="h-4 w-4 text-emerald-400" />
            {t(
              '외부 EvidencePack JSON 독립 검증 (100% 브라우저 오프라인)',
              'Independent External EvidencePack JSON Verifier (100% In-Browser)'
            )}
          </h3>
          <span className="font-mono-tight text-[10px] text-zinc-500">
            Zero Server Trust
          </span>
        </div>
        <input
          value={customAnchor}
          onChange={(e) => setCustomAnchor(e.target.value)}
          placeholder={t(
            '선택: 외부 / 온체인 앵커 헤드 해시 (64 hex chars)...',
            'Optional: external / on-chain anchor head hash (64 hex chars)...'
          )}
          className="obsidian-inset w-full rounded-xl px-3.5 py-2.5 font-mono-tight text-xs text-zinc-200 placeholder:text-zinc-600 focus:border-white/25 focus:outline-none"
        />
        <textarea
          rows={3}
          value={customJson}
          onChange={(e) => setCustomJson(e.target.value)}
          placeholder={t(
            '내보낸 ProofGate EvidencePack JSON을 붙여넣으면 서버 호출 없이 브라우저에서 즉시 검증합니다...',
            'Paste any exported ProofGate EvidencePack JSON to verify offline in your browser...'
          )}
          className="obsidian-inset w-full rounded-xl p-3.5 font-mono-tight text-xs text-zinc-200 placeholder:text-zinc-600 focus:border-white/25 focus:outline-none"
        />
        {customParseErr && (
          <p className="font-mono-tight text-xs text-red-400">{customParseErr}</p>
        )}
      </SpotlightCard>
    </div>
  );
}
