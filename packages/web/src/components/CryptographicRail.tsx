'use client';

import React, { useMemo, useState } from 'react';
import {
  Anchor,
  CheckCircle2,
  Clock,
  Copy,
  Download,
  ExternalLink,
  FileEdit,
  Fingerprint,
  GitFork,
  Hash,
  KeyRound,
  Lock,
  PackageCheck,
  RefreshCw,
  RotateCcw,
  Scissors,
  ShieldAlert,
  Terminal,
  Trash2,
} from 'lucide-react';
import { toast } from 'sonner';
import {
  formatAnchorMemo,
  formatC2spVerifierKey,
  simulateTamperAttack,
  verifyEvidencePack,
  verifyMerkleInclusionProof,
  type EvidencePack,
  type NormalizedVerdict,
  type PolicyProfileId,
  type ProofGateBundleV1,
  type TamperAttackType,
  type TamperSimulationResult,
} from '@proofgate/core';
import { cn, truncateMiddle } from '@/lib/cn';
import {
  PINNED_GATE_SIGNER_PUBKEY_HEX,
  PINNED_POLICY_ADMIN_PUBKEY_HEX,
} from '@/lib/pinned-key';
import { LIVE_ADDRESSES } from '@/lib/soc-fixtures';
import { useLang } from './i18n';
import { MerkleTreeSvg } from './MerkleTreeSvg';

export interface ServerPubKeys {
  gateSignerPubKeyHex: string;
  policyAdminPubKeyHex: string;
}

interface CryptographicRailProps {
  verdict: NormalizedVerdict;
  evidencePack: EvidencePack | null;
  serverPubKeys: ServerPubKeys | null;
  policyProfileId: PolicyProfileId;
  onEvidencePackUpdated: (pack: EvidencePack) => void;
}

interface AnchorResultState {
  broadcasted?: boolean;
  signature?: string;
  slot?: number;
  memoText?: string;
  explorerUrl?: string;
  anchorTxBase64?: string;
  note?: string;
}

interface VerifyTxResultState {
  verifiedOnChain: boolean;
  signerPinMatched?: boolean;
  pinnedGateSignerPrefix?: string;
  signature: string;
  slot: number | null;
  memoText: string | null;
  parsedAnchor: {
    signerPubKeyPrefix: string;
    treeSize: number;
    rejectedCount: number;
    rootHash: string;
  } | null;
  explorerUrl: string;
}

const TAMPER_BUTTONS: Array<{
  type: TamperAttackType;
  labelKo: string;
  labelEn: string;
  Icon: React.ComponentType<{ className?: string }>;
}> = [
  { type: 'delete-rejection', labelKo: '거절 1건 삭제', labelEn: 'Delete Reject', Icon: Trash2 },
  { type: 'flip-verdict', labelKo: '판정 변조', labelEn: 'Flip Verdict', Icon: RefreshCw },
  { type: 'modify-reason', labelKo: '사유 위조', labelEn: 'Edit Reason', Icon: FileEdit },
  { type: 'truncate-tail', labelKo: '꼬리 절단', labelEn: 'Truncate Tail', Icon: Scissors },
  { type: 'rogue-key-rewrite', labelKo: '위조키 재서명', labelEn: 'Rogue Key', Icon: KeyRound },
  { type: 'spoof-counts', labelKo: '집계 수 조작', labelEn: 'Spoof Counts', Icon: Hash },
  { type: 'rollback-timestamp', labelKo: '시각 롤백', labelEn: 'Rollback Time', Icon: Clock },
  { type: 'split-view-equivocation', labelKo: '이중 장부 Split-View', labelEn: 'Split-View Fork', Icon: GitFork },
];

export function CryptographicRail({
  verdict,
  evidencePack,
  serverPubKeys,
  policyProfileId,
  onEvidencePackUpdated,
}: CryptographicRailProps) {
  const { lang, t } = useLang();

  // Local 1-click 8-mode DB tamper simulation (including real-key Split-View Equivocation!)
  const [tamperMode, setTamperMode] = useState<TamperAttackType | null>(null);
  const [tamperSim, setTamperSim] = useState<TamperSimulationResult | null>(null);
  const [showC2spNote, setShowC2spNote] = useState(false);

  // Solana Devnet SPL Memo Anchor state
  const [anchoring, setAnchoring] = useState(false);
  const [anchorRes, setAnchorRes] = useState<AnchorResultState | null>({
    broadcasted: true,
    signature: LIVE_ADDRESSES.DEVNET_MEMO_ANCHOR_TX,
    slot: LIVE_ADDRESSES.DEVNET_MEMO_ANCHOR_SLOT,
    explorerUrl: `https://solscan.io/tx/${LIVE_ADDRESSES.DEVNET_MEMO_ANCHOR_TX}?cluster=devnet`,
  });
  const [verifyTxInput, setVerifyTxInput] = useState<string>(LIVE_ADDRESSES.DEVNET_MEMO_ANCHOR_TX);
  const [verifyingTx, setVerifyingTx] = useState(false);
  const [verifyTxRes, setVerifyTxRes] = useState<VerifyTxResultState | null>(null);
  const [verifyTxErr, setVerifyTxErr] = useState<string | null>(null);

  const activePack = useMemo(() => {
    if (!evidencePack) return null;
    if (!tamperMode || !tamperSim) return evidencePack;
    return tamperSim.tamperedPack;
  }, [evidencePack, tamperMode, tamperSim]);

  // Independent compile-time pinned-key verification (anti-TOFU)
  const pinnedKeyMatchesServer = Boolean(
    serverPubKeys &&
      serverPubKeys.gateSignerPubKeyHex.toLowerCase() === PINNED_GATE_SIGNER_PUBKEY_HEX &&
      serverPubKeys.policyAdminPubKeyHex.toLowerCase() === PINNED_POLICY_ADMIN_PUBKEY_HEX
  );

  const splitViewStandaloneValid = useMemo(() => {
    if (tamperMode !== 'split-view-equivocation' || !tamperSim?.simulatedSignerPubKeyHex) return null;
    return verifyEvidencePack(tamperSim.tamperedPack, {
      expectedSignerPubKeyHex: tamperSim.simulatedSignerPubKeyHex,
      requireNonEmpty: true,
    }).valid;
  }, [tamperMode, tamperSim]);

  const verification = useMemo(() => {
    if (!activePack) return null;
    if (tamperMode === 'split-view-equivocation' && tamperSim?.anchoredCheckpoint && tamperSim.simulatedSignerPubKeyHex) {
      return verifyEvidencePack(activePack, {
        expectedSignerPubKeyHex: tamperSim.simulatedSignerPubKeyHex,
        previousCheckpoint: tamperSim.anchoredCheckpoint,
        requireNonEmpty: true,
      });
    }
    return verifyEvidencePack(activePack, {
      expectedSignerPubKeyHex: PINNED_GATE_SIGNER_PUBKEY_HEX,
      expectedPolicyAdminPubKeyHex: PINNED_POLICY_ADMIN_PUBKEY_HEX,
      expectedMerkleRootHash: evidencePack?.merkleRootHash,
    });
  }, [activePack, evidencePack?.merkleRootHash, tamperMode, tamperSim]);

  const tamperDesc = tamperSim?.attackDescription ?? null;

  const activeReceipt = useMemo(() => {
    if (!activePack || activePack.receipts.length === 0) return verdict.evidenceReceipt;
    if (verdict.evidenceReceipt) {
      const found = activePack.receipts.find((r) => r.seq === verdict.evidenceReceipt?.seq);
      if (found) return found;
    }
    return activePack.receipts[activePack.receipts.length - 1];
  }, [activePack, verdict.evidenceReceipt]);

  const merkleProofValid = useMemo(() => {
    if (!activeReceipt?.merkleProof || !activePack?.merkleRootHash) return Boolean(verification?.valid);
    return (
      Boolean(verification?.valid) &&
      verifyMerkleInclusionProof(activeReceipt.merkleProof, evidencePack?.merkleRootHash)
    );
  }, [activeReceipt, activePack, verification?.valid, evidencePack?.merkleRootHash]);

  const memoPayloadText = useMemo(() => {
    if (anchorRes?.memoText) return anchorRes.memoText;
    if (evidencePack?.checkpoint) return formatAnchorMemo(evidencePack.checkpoint);
    if (evidencePack?.merkleRootHash && serverPubKeys) {
      return `proofgate-v2|${serverPubKeys.gateSignerPubKeyHex.slice(0, 16)}|${evidencePack.totalCount}|${evidencePack.rejectedCount}|${evidencePack.merkleRootHash}`;
    }
    return 'proofgate-v2|<pending>';
  }, [anchorRes?.memoText, evidencePack, serverPubKeys]);

  function triggerTamper(type: TamperAttackType) {
    if (!evidencePack || evidencePack.receipts.length === 0) {
      toast.error(t('아직 변조 테스트할 영수증이 없습니다.', 'No receipts yet to tamper.'));
      return;
    }
    const sim = simulateTamperAttack(evidencePack, type);
    setTamperMode(type);
    setTamperSim(sim);
    toast.error(
      type === 'split-view-equivocation'
        ? t(
            '이중 장부(Split-View) 주입 완료 → 단독 서명은 통과했지만 RFC 9162 Consistency Proof가 즉시 적발했습니다!',
            'Split-View fork injected → Standalone signatures passed, but RFC 9162 Consistency Proof caught equivocation!'
          )
        : t(
            'DB 변조 주입 완료 → 브라우저 Ed25519 · RFC 6962 검증기가 즉시 적발했습니다.',
            'DB tamper injected → Client Ed25519 & RFC 6962 verifier caught it immediately.'
          )
    );
  }

  function restoreClean() {
    setTamperMode(null);
    setTamperSim(null);
    toast.success(
      t('원본 서버 서명 증거팩으로 복원되었습니다.', 'Restored clean server-signed Evidence Pack.')
    );
  }

  async function handleAnchorCheckpoint() {
    setAnchoring(true);
    try {
      const resp = await fetch('/api/anchor', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ policyProfileId }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error ?? `HTTP ${resp.status}`);
      setAnchorRes(data);
      if (data.evidencePack) {
        setTamperMode(null);
        setTamperSim(null);
        onEvidencePackUpdated(data.evidencePack);
      }
      if (data.broadcasted) {
        toast.success(
          t('Solana Devnet SPL Memo 온체인 앵커링 완료!', 'Broadcasted SPL Memo anchor on Solana Devnet!')
        );
      } else {
        toast.success(
          t(
            '서명된 체크포인트 & Devnet Memo TX 생성 완료 (복사·서명 가능)',
            'Signed checkpoint & ready-to-sign Devnet Memo TX generated'
          )
        );
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setAnchoring(false);
    }
  }

  async function handleVerifyOnChainTx(e: React.FormEvent) {
    e.preventDefault();
    const sig = verifyTxInput.trim();
    if (!sig) return;
    setVerifyingTx(true);
    setVerifyTxErr(null);
    setVerifyTxRes(null);
    try {
      const resp = await fetch(`/api/anchor?tx=${encodeURIComponent(sig)}`);
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error ?? `HTTP ${resp.status}`);
      setVerifyTxRes(data);
      if (data.verifiedOnChain && data.signerPinMatched) {
        toast.success(
          t('Devnet 온체인 Memo 앵커 + 고정키 핀 일치 검증 완료!', 'Verified Devnet SPL Memo anchor + Pinned Key match!')
        );
      } else if (data.verifiedOnChain && !data.signerPinMatched) {
        toast.warning(
          t(
            '온체인 Memo는 존재하나 빌드 고정키(Pinned Key)와 불일치합니다!',
            'On-chain Memo found, but signer prefix does NOT match pinned production key!'
          )
        );
      } else {
        toast.warning(
          t('트랜잭션에서 proofgate-v2 Memo를 찾지 못했습니다.', 'No proofgate-v2 Memo found in transaction.')
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setVerifyTxErr(msg);
      toast.error(msg);
    } finally {
      setVerifyingTx(false);
    }
  }

  function copyText(text: string, label: string) {
    navigator.clipboard?.writeText(text);
    toast.success(label);
  }

  function downloadEvidencePack() {
    if (!activePack) return;
    const filename = `proofgate-evidence-pack-n${activePack.totalCount}.json`;
    const blob = new Blob([JSON.stringify(activePack, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
    toast.success(t(`${filename} 다운로드 완료`, `Downloaded ${filename}`));
  }

  function downloadSingleReceiptBundle() {
    if (!activePack || !activeReceipt || !activeReceipt.merkleProof || !activePack.checkpoint) {
      toast.error(t('단일 번들을 생성할 영수증/체크포인트가 없습니다.', 'Missing receipt or checkpoint for bundle.'));
      return;
    }
    const matchingPolicy =
      activePack.signedPolicies?.find((p) => p.policyHash === activeReceipt.policyHash) ??
      activePack.signedPolicy;
    const c2spVkey =
      activePack.checkpoint.c2spVerifierKey ??
      activePack.c2spVerifierKey ??
      formatC2spVerifierKey(activePack.checkpoint.origin, activePack.signerPubKeyHex);
    const bundle: ProofGateBundleV1 = {
      mediaType: 'application/vnd.proofgate.bundle.v1+json',
      version: '1.0',
      issuer: activePack.issuer,
      signerPubKeyHex: activePack.signerPubKeyHex,
      c2spVerifierKey: c2spVkey,
      receipt: activeReceipt,
      merkleProof: activeReceipt.merkleProof,
      checkpoint: activePack.checkpoint,
      c2spCheckpointNote: activePack.checkpoint.c2spCheckpointNote ?? '',
      signedPolicy: matchingPolicy,
      onChainAnchor: activePack.onChainAnchor,
      consistencyProof: activePack.consistencyProof,
    };
    const filename = `proofgate-receipt-${activeReceipt.seq}.proofgate.bundle.json`;
    const blob = new Blob([JSON.stringify(bundle, null, 2)], {
      type: 'application/vnd.proofgate.bundle.v1+json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
    toast.success(t(`${filename} 단일 번들 다운로드 완료`, `Downloaded ${filename}`));
  }

  const refusalSentence =
    lang === 'ko'
      ? verdict.actionableSummary?.refusalSentenceKo ??
        `[${verdict.verdict}] ${verdict.headline} — ${verdict.oneLineReason}`
      : verdict.actionableSummary?.refusalSentenceEn ??
        `[${verdict.verdict}] ${verdict.headline} — ${verdict.oneLineReason}`;

  const c2spVkeyDisplay = useMemo(() => {
    if (activePack?.checkpoint?.c2spVerifierKey) return activePack.checkpoint.c2spVerifierKey;
    if (activePack?.c2spVerifierKey) return activePack.c2spVerifierKey;
    if (serverPubKeys) {
      return formatC2spVerifierKey('proofgate.busan/v2', serverPubKeys.gateSignerPubKeyHex);
    }
    return null;
  }, [activePack, serverPubKeys]);

  const downloadedPackName = `proofgate-evidence-pack-n${activePack?.totalCount ?? 1}.json`;
  const cliCmd = c2spVkeyDisplay
    ? `npx proofgate verify-evidence ${downloadedPackName} --vkey "${c2spVkeyDisplay}" --policy-admin ${
        serverPubKeys?.policyAdminPubKeyHex ?? PINNED_POLICY_ADMIN_PUBKEY_HEX
      }`
    : `npx proofgate verify-evidence ${downloadedPackName} --signer ${
        serverPubKeys?.gateSignerPubKeyHex ?? PINNED_GATE_SIGNER_PUBKEY_HEX
      } --policy-admin ${serverPubKeys?.policyAdminPubKeyHex ?? PINNED_POLICY_ADMIN_PUBKEY_HEX}`;

  const isValid = Boolean(verification?.valid);

  return (
    <aside className="flex h-full min-h-0 flex-col bg-[#0E121A] text-slate-200">
      {/* Top Rail Status Header */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] bg-[#07090E] px-4 py-3">
        <div className="flex items-center gap-2">
          <Fingerprint className="h-4 w-4 text-cyan-400" />
          <span className="text-xs font-bold tracking-tight text-white">
            {t('암호학 무결성 검증 레일 (RFC 6962)', 'Cryptographic Integrity Rail (RFC 6962)')}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Compile-Time Pinned Public Key Verification Badge */}
          <span
            className={cn(
              'inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-mono-tight text-[10px] font-semibold',
              pinnedKeyMatchesServer
                ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                : 'border-amber-500/35 bg-amber-500/10 text-amber-300'
            )}
          >
            <Lock className="h-3 w-3" />
            {pinnedKeyMatchesServer
              ? t(`빌드 고정키 핀 일치 (${PINNED_GATE_SIGNER_PUBKEY_HEX.slice(0, 8)}…)`, `PINNED KEY MATCH (${PINNED_GATE_SIGNER_PUBKEY_HEX.slice(0, 8)}…)`)
              : t('빌드 고정키 대조 중', 'PINNED KEY EXPECTED')}
          </span>

          <span
            className={cn(
              'inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-mono-tight text-[10px] font-bold',
              isValid
                ? 'border-cyan-500/35 bg-cyan-500/12 text-cyan-300'
                : 'border-red-500/45 bg-red-500/15 text-red-300'
            )}
          >
            {isValid ? (
              <>
                <CheckCircle2 className="h-3 w-3" />
                {t('ED25519 검증 완료', 'ED25519 VERIFIED')}
              </>
            ) : (
              <>
                <ShieldAlert className="h-3 w-3" />
                {t('DB 변조 즉시 적발', 'TAMPER DETECTED')}
              </>
            )}
          </span>
        </div>
      </div>

      {/* 2-Column Spacious Body on Desktop, Stacked on Mobile */}
      <div className="grid grid-cols-1 gap-4 p-4 lg:grid-cols-2">
        {/* LEFT COLUMN: Pinned Ed25519 Receipt + Merkle Inclusion Proof Tree */}
        <div className="space-y-4">
          {/* 1. Pinned-Key Ed25519 Receipt */}
          <section className="rounded-xl border border-white/[0.08] bg-[#07090E] p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-bold text-cyan-300">
                {t('Ed25519 고정키 서명 영수증', 'Pinned-Key Ed25519 Receipt')}
              </span>
              <span className="rounded-md border border-white/[0.08] bg-[#0E121A] px-2 py-0.5 font-mono-tight text-[10px] text-slate-300">
                SEQ #{activeReceipt?.seq ?? 0} · N={activePack?.totalCount ?? 0}
              </span>
            </div>

            <div className="grid grid-cols-1 gap-1.5 rounded-lg border border-white/[0.06] bg-[#0E121A] p-3 font-mono-tight text-[11px]">
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-500">GATE PUBKEY</span>
                <span className="text-cyan-300 truncate">
                  {serverPubKeys ? truncateMiddle(serverPubKeys.gateSignerPubKeyHex, 8, 8) : '—'}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-500">POLICY ADMIN</span>
                <span className="text-slate-300 truncate">
                  {serverPubKeys ? truncateMiddle(serverPubKeys.policyAdminPubKeyHex, 8, 8) : '—'}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-500">RECEIPT HASH</span>
                <span className="text-cyan-200 truncate">
                  {activeReceipt ? truncateMiddle(activeReceipt.receiptHash, 8, 8) : '—'}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-500">SIGNATURE</span>
                <span className="text-slate-400 truncate">
                  {activeReceipt ? truncateMiddle(activeReceipt.signatureHex, 8, 8) : '—'}
                </span>
              </div>
            </div>

            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-400">{t('브라우저 독립 검증 결과', 'Browser Zero-Trust Check')}</span>
              <span className={cn('font-mono-tight font-semibold', isValid ? 'text-emerald-400' : 'text-red-400')}>
                {verification
                  ? isValid
                    ? `✓ ${verification.verifiedCount}/${activePack?.receipts.length ?? 0} · C2SP & Policy OK`
                    : `✗ ${verification.failures.length} ${t('건 무결성 위반', 'Failures')}`
                  : '…'}
              </span>
            </div>

            {activePack?.checkpoint?.c2spCheckpointNote && (
              <div className="border-t border-white/[0.06] pt-2.5">
                <button
                  type="button"
                  onClick={() => setShowC2spNote((v) => !v)}
                  className="flex w-full items-center justify-between text-[11px] font-semibold text-cyan-300 hover:text-cyan-200"
                >
                  <span>{t('C2SP tlog-checkpoint 서명 노트 & vkey 보기', 'Inspect C2SP tlog-checkpoint Note & vkey')}</span>
                  <span className="font-mono-tight text-[10px] text-slate-400">{showC2spNote ? '▲' : '▼'}</span>
                </button>
                {showC2spNote && (
                  <div className="mt-2 space-y-2">
                    {c2spVkeyDisplay && (
                      <div
                        onClick={() => copyText(c2spVkeyDisplay, t('C2SP vkey 복사됨', 'Copied C2SP vkey'))}
                        className="cursor-pointer rounded border border-white/[0.07] bg-[#0E121A] px-2.5 py-1.5 font-mono-tight text-[10px] text-emerald-300 break-all"
                      >
                        <div className="text-[9px] text-slate-500">C2SP VERIFIER KEY (vkey)</div>
                        {c2spVkeyDisplay}
                      </div>
                    )}
                    <pre className="overflow-x-auto rounded border border-cyan-500/20 bg-[#0E121A] p-2.5 font-mono-tight text-[10px] leading-relaxed text-cyan-200 whitespace-pre-wrap break-all">
                      {activePack.checkpoint.c2spCheckpointNote}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </section>

          {/* 2. RFC 6962 Binary Merkle Inclusion Proof Tree */}
          <section className="rounded-xl border border-white/[0.08] bg-[#07090E] p-4 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-white">
                {t('RFC 6962 바이너리 머클 포함 증명 트리', 'RFC 6962 Merkle Inclusion Tree')}
              </span>
              <span
                className={cn(
                  'rounded-md px-2 py-0.5 font-mono-tight text-[10px] font-bold',
                  merkleProofValid
                    ? 'bg-cyan-500/15 text-cyan-300'
                    : 'bg-red-500/15 text-red-300'
                )}
              >
                {merkleProofValid ? 'PROOF OK' : 'MISMATCH'}
              </span>
            </div>
            <MerkleTreeSvg proof={activeReceipt?.merkleProof} valid={merkleProofValid} />
          </section>
        </div>

        {/* RIGHT COLUMN: 7-Mode Operator DB Tamper Test + Devnet SPL Memo Anchor */}
        <div className="space-y-4">
          {/* 3. All 7 Operator DB Tamper Simulations (1-Click) */}
          <section
            className={cn(
              'rounded-xl border p-4 space-y-3',
              tamperMode
                ? 'border-red-500/45 bg-red-500/[0.06]'
                : 'border-white/[0.08] bg-[#07090E]'
            )}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-xs font-bold text-white">
                  {t('8종 운영자 DB 변조 · Split-View 원클릭 테스트', '8-Mode Operator DB & Split-View Tamper Simulator')}
                </div>
                <div className="mt-0.5 text-[11px] text-slate-400">
                  {t(
                    '버튼을 눌러 DB 조작을 주입하면 클라이언트 검증기가 즉시 적발합니다.',
                    'Inject any operator database attack and watch offline Ed25519/Merkle verification catch it.'
                  )}
                </div>
              </div>
              {tamperMode && (
                <button
                  type="button"
                  onClick={restoreClean}
                  className="inline-flex items-center gap-1 rounded-lg bg-white px-2.5 py-1.5 text-[11px] font-bold text-[#07090E] transition hover:bg-slate-200"
                >
                  <RotateCcw className="h-3 w-3" />
                  {t('원본 복원', 'Restore Clean')}
                </button>
              )}
            </div>

            <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3 lg:grid-cols-2 xl:grid-cols-3">
              {TAMPER_BUTTONS.map(({ type, labelKo, labelEn, Icon }) => {
                const active = tamperMode === type;
                return (
                  <button
                    key={type}
                    type="button"
                    onClick={() => triggerTamper(type)}
                    className={cn(
                      'inline-flex items-center justify-start gap-1.5 rounded-lg border px-2.5 py-2 text-[11px] font-medium transition',
                      active
                        ? 'border-red-500 bg-red-500/20 text-red-100'
                        : 'border-white/[0.08] bg-[#0E121A] text-slate-300 hover:border-red-500/40 hover:bg-[#151B26] hover:text-white'
                    )}
                  >
                    <Icon className={cn('h-3.5 w-3.5 shrink-0', active ? 'text-red-300' : 'text-slate-400')} />
                    <span className="truncate">{t(labelKo, labelEn)}</span>
                  </button>
                );
              })}

              <button
                type="button"
                onClick={restoreClean}
                disabled={!tamperMode}
                className="inline-flex items-center justify-start gap-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-2 text-[11px] font-semibold text-cyan-200 transition hover:bg-cyan-500/20 disabled:opacity-35"
              >
                <RotateCcw className="h-3.5 w-3.5 shrink-0" />
                <span className="truncate">{t('원본 복원', 'Restore')}</span>
              </button>
            </div>

            {tamperMode && verification && !verification.valid && (
              <div className="space-y-2 rounded-lg border border-red-500/35 bg-[#07090E] p-3">
                <div className="flex items-center gap-1.5 text-xs font-bold text-red-300">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  {tamperMode === 'split-view-equivocation'
                    ? t('이중 장부(Split-View) 즉시 적발 — RFC 9162 Consistency Proof', 'Split-View Equivocation Caught — RFC 9162 Consistency Proof')
                    : t('변조 공격 즉시 적발 (오프라인 검증 실패)', 'Tamper Attack Caught Offline')}
                </div>
                {tamperMode === 'split-view-equivocation' && splitViewStandaloneValid !== null && (
                  <div className="flex flex-wrap gap-1.5 font-mono-tight text-[10px]">
                    <span className="rounded border border-amber-500/35 bg-amber-500/12 px-2 py-0.5 text-amber-200">
                      {t('단독 서명·포함 증명: PASS (진짜 키 재서명)', 'Standalone Sig/Inclusion: PASS (real-key re-sign)')}
                    </span>
                    <span className="rounded border border-red-500/45 bg-red-500/15 px-2 py-0.5 font-bold text-red-200">
                      {t('RFC 9162 일관성 증명: FAIL (CONSISTENCY_BROKEN)', 'RFC 9162 Consistency: FAIL (CONSISTENCY_BROKEN)')}
                    </span>
                  </div>
                )}
                {tamperDesc && (
                  <p className="text-[11px] leading-relaxed text-red-200/90">{tamperDesc}</p>
                )}
                <p className="font-mono-tight text-[10px] leading-relaxed text-slate-400">
                  {verification.failures[0]?.detail}
                </p>
              </div>
            )}
          </section>

          {/* 4. Solana Devnet SPL Memo On-Chain Anchor & Verifier */}
          <section className="rounded-xl border border-white/[0.08] bg-[#07090E] p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-bold text-cyan-300">
                <Anchor className="h-3.5 w-3.5" />
                {t('Solana Devnet 온체인 Memo 앵커 검증', 'Solana Devnet On-Chain Memo Anchor')}
              </span>
              <a
                href={
                  evidencePack?.onChainAnchor?.explorerUrl ??
                  `https://solscan.io/tx/${LIVE_ADDRESSES.DEVNET_MEMO_ANCHOR_TX}?cluster=devnet`
                }
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 font-mono-tight text-[10px] text-cyan-400 hover:underline"
              >
                Solscan Devnet <ExternalLink className="h-2.5 w-2.5" />
              </a>
            </div>

            <div
              onClick={() => copyText(memoPayloadText, t('SPL Memo 페이로드 복사됨', 'Copied SPL Memo payload'))}
              title="Click to copy SPL Memo"
              className="cursor-pointer rounded-lg border border-cyan-500/20 bg-[#0E121A] px-3 py-2 font-mono-tight text-[10px] text-cyan-200 break-all transition hover:border-cyan-400/45"
            >
              {memoPayloadText}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={anchoring}
                onClick={handleAnchorCheckpoint}
                className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/12 px-3 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20 disabled:opacity-50"
              >
                <Anchor className="h-3.5 w-3.5" />
                {anchoring
                  ? t('체크포인트 생성 중…', 'Creating Checkpoint…')
                  : t('Devnet Memo 체크포인트 생성', 'Create Devnet Memo Checkpoint')}
              </button>
            </div>

            {anchorRes && (
              <div className="rounded-lg border border-white/[0.07] bg-[#0E121A] p-2.5 font-mono-tight text-[10px]">
                {anchorRes.broadcasted && anchorRes.explorerUrl ? (
                  <div className="flex items-center justify-between gap-2 text-cyan-300">
                    <span>ON-CHAIN SLOT {anchorRes.slot?.toLocaleString()}</span>
                    <a
                      href={anchorRes.explorerUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 hover:underline"
                    >
                      Solscan <ExternalLink className="h-2.5 w-2.5" />
                    </a>
                  </div>
                ) : (
                  anchorRes.anchorTxBase64 && (
                    <div className="space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="text-slate-400">
                          {t('서명 대기 Devnet Memo TX', 'Unsigned Devnet Memo TX')}
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            copyText(
                              anchorRes.anchorTxBase64!,
                              t('anchorTxBase64 복사됨', 'Copied anchorTxBase64')
                            )
                          }
                          className="inline-flex items-center gap-1 text-cyan-300 hover:text-cyan-200"
                        >
                          <Copy className="h-2.5 w-2.5" /> Base64
                        </button>
                      </div>
                      <div className="truncate text-slate-500">{anchorRes.anchorTxBase64}</div>
                    </div>
                  )
                )}
              </div>
            )}

            {/* Verify any Devnet Memo Tx live on-chain */}
            <form onSubmit={handleVerifyOnChainTx} className="flex gap-2">
              <input
                value={verifyTxInput}
                onChange={(e) => setVerifyTxInput(e.target.value)}
                placeholder={t('Devnet Memo Tx 서명 온체인 조회…', 'Paste Devnet Memo Tx sig to verify…')}
                className="min-w-0 flex-1 rounded-lg border border-white/[0.09] bg-[#0E121A] px-3 py-1.5 font-mono-tight text-[11px] text-slate-200 placeholder:text-slate-600 focus:border-cyan-400/50 focus:outline-none"
              />
              <button
                type="submit"
                disabled={verifyingTx || !verifyTxInput.trim()}
                className="shrink-0 rounded-lg border border-white/[0.12] bg-[#151B26] px-3 py-1.5 text-xs font-semibold text-slate-100 transition hover:border-cyan-400/45 hover:text-white disabled:opacity-40"
              >
                {verifyingTx ? '…' : t('온체인 검증', 'Verify')}
              </button>
            </form>

            {verifyTxErr && (
              <div className="font-mono-tight text-[10px] text-red-400">{verifyTxErr}</div>
            )}
            {verifyTxRes && (
              <div
                className={cn(
                  'rounded-lg border p-2.5 font-mono-tight text-[10px] space-y-1',
                  verifyTxRes.verifiedOnChain && verifyTxRes.signerPinMatched
                    ? 'border-cyan-500/30 bg-cyan-500/[0.08]'
                    : 'border-amber-500/35 bg-amber-500/[0.08]'
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={
                      verifyTxRes.verifiedOnChain && verifyTxRes.signerPinMatched
                        ? 'text-cyan-300 font-bold'
                        : 'text-amber-300 font-bold'
                    }
                  >
                    {verifyTxRes.verifiedOnChain && verifyTxRes.signerPinMatched
                      ? t('✓ 온체인 Memo 앵커 + 고정키 핀 일치 검증 완료', '✓ ON-CHAIN ANCHOR + PINNED KEY VERIFIED')
                      : verifyTxRes.verifiedOnChain
                        ? t('⚠ 온체인 Memo 존재 — 빌드 고정키(Pinned Key) 불일치', '⚠ ON-CHAIN MEMO FOUND — PINNED KEY MISMATCH')
                        : t('proofgate-v2 Memo 없음', 'NO PROOFGATE MEMO')}
                  </span>
                  <a
                    href={verifyTxRes.explorerUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-0.5 text-cyan-400 hover:underline"
                  >
                    Solscan <ExternalLink className="h-2.5 w-2.5" />
                  </a>
                </div>
                {verifyTxRes.parsedAnchor && (
                  <div className="text-slate-300">
                    N={verifyTxRes.parsedAnchor.treeSize} · REJECT={verifyTxRes.parsedAnchor.rejectedCount} · PIN=
                    {verifyTxRes.signerPinMatched ? 'MATCH' : 'MISMATCH'} · ROOT{' '}
                    {verifyTxRes.parsedAnchor.rootHash.slice(0, 12)}…
                  </div>
                )}
              </div>
            )}
          </section>
        </div>
      </div>

      {/* Bottom Export & Verification Bar */}
      <div className="shrink-0 border-t border-white/[0.08] bg-[#07090E] p-3 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
        <button
          type="button"
          onClick={() => copyText(refusalSentence, t('거부 문구가 복사되었습니다.', 'Copied refusal sentence'))}
          className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#0E121A] px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-white/25 hover:bg-[#151B26]"
        >
          <Copy className="h-3.5 w-3.5 shrink-0" />
          <span>{t('판정 문구 복사', 'Copy Refusal Note')}</span>
        </button>
        <button
          type="button"
          onClick={downloadSingleReceiptBundle}
          disabled={!activePack || !activeReceipt?.merkleProof}
          className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/12 px-3 py-2 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/20 disabled:opacity-40"
        >
          <PackageCheck className="h-3.5 w-3.5 shrink-0" />
          <span>{t('단일 번들 (.bundle.json)', 'Download Bundle v1')}</span>
        </button>
        <button
          type="button"
          onClick={downloadEvidencePack}
          disabled={!activePack}
          className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/12 px-3 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20 disabled:opacity-40"
        >
          <Download className="h-3.5 w-3.5 shrink-0" />
          <span>{t('전체 증거팩 JSON', 'Full Evidence JSON')}</span>
        </button>
        <button
          type="button"
          onClick={() => copyText(cliCmd, t('CLI 오프라인 검증 명령이 복사되었습니다.', 'Copied CLI verify command'))}
          className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#0E121A] px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-white/25 hover:bg-[#151B26]"
        >
          <Terminal className="h-3.5 w-3.5 shrink-0" />
          <span>{t('CLI 오프라인 검증 복사', 'Copy CLI Verify')}</span>
        </button>
      </div>
    </aside>
  );
}
