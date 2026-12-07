'use client';

import React, { useMemo, useState } from 'react';
import {
  AlertOctagon,
  CheckCircle2,
  Download,
  FileCheck2,
  Fingerprint,
  RotateCcw,
  Skull,
} from 'lucide-react';
import {
  simulateTamperAttack,
  verifyEvidencePack,
  type EvidencePack,
  type TamperAttackType,
} from '@proofgate/core';

interface EvidenceVerifierPanelProps {
  cleanPack: EvidencePack;
  pinnedSignerPubKeyHex: string;
}

const TAMPER_BUTTONS: Array<{ id: TamperAttackType; label: string; desc: string }> = [
  { id: 'delete-rejection', label: 'Delete 1 REJECT', desc: 'Silent omission in operator DB' },
  { id: 'flip-verdict', label: 'Flip REJECT → ALLOW', desc: 'Mutate verdict without key' },
  { id: 'modify-reason', label: 'Alter Audit Reason', desc: 'Hide policy violation text' },
  { id: 'rogue-key-rewrite', label: 'Rogue-Key Rewrite', desc: 'Re-sign full chain w/ rogue Ed25519' },
  { id: 'spoof-counts', label: 'Spoof Header Counts', desc: 'Set rejectedCount=0 in metadata' },
  { id: 'rollback-timestamp', label: 'Rollback Timestamp', desc: 'Backdate receipt to 2020' },
  { id: 'truncate-tail', label: 'Truncate Tail', desc: 'Drop latest receipt after anchor' },
];

export function EvidenceVerifierPanel({
  cleanPack,
  pinnedSignerPubKeyHex,
}: EvidenceVerifierPanelProps) {
  const [activeAttack, setActiveAttack] = useState<TamperAttackType | null>(null);
  const [customJson, setCustomJson] = useState('');
  const [customAnchor, setCustomAnchor] = useState('');

  const { activePack, attackNote, customParseErr, isExternalMode } = useMemo(() => {
    if (customJson.trim()) {
      try {
        const parsed = JSON.parse(customJson) as EvidencePack;
        return {
          activePack: parsed,
          attackNote:
            'Verifying externally pasted EvidencePack JSON against pinned gate public key (zero server trust).',
          customParseErr: null as string | null,
          isExternalMode: true,
        };
      } catch (e) {
        return {
          activePack: cleanPack,
          attackNote: 'External JSON parse error — showing live session EvidencePack.',
          customParseErr: e instanceof Error ? e.message : 'Invalid JSON',
          isExternalMode: false,
        };
      }
    }
    if (!activeAttack) {
      return {
        activePack: cleanPack,
        attackNote:
          'Untampered live EvidencePack verified directly in your browser (zero server trust).',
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
  }, [activeAttack, cleanPack, customJson]);

  // 100% Independent Client-Side Verification:
  // - Session mode pins current session's external anchor head & count + pinned gate pubkey.
  // - External JSON paste mode pins gate pubkey + optional user-supplied external anchor hash.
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
    <div className="space-y-5">
      {/* Header & Verification Verdict */}
      <div
        className={`rounded-xl border p-5 ${
          verification.valid
            ? 'border-emerald-500/40 bg-emerald-950/20'
            : 'border-red-500/50 bg-red-950/30'
        }`}
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              {verification.valid ? (
                <CheckCircle2 className="h-5 w-5 text-emerald-400" />
              ) : (
                <AlertOctagon className="h-5 w-5 text-red-400" />
              )}
              <h2 className="text-base font-bold text-white">
                {verification.valid
                  ? `ZERO-TRUST VERIFICATION PASSED (${verification.verifiedCount}/${safeReceipts.length} Receipts Valid)`
                  : `TAMPER / OMISSION DETECTED (${verification.failures.length} Cryptographic Violation${verification.failures.length > 1 ? 's' : ''})`}
              </h2>
            </div>
            <p className="mt-1.5 text-xs text-slate-300">{attackNote}</p>
            <div className="mt-3 grid grid-cols-1 gap-1.5 font-mono-tight text-[11px] text-slate-400 sm:grid-cols-2">
              <div className="truncate">
                <span className="text-slate-500">Pinned Gate PubKey: </span>
                <span className="text-cyan-300">{pinnedSignerPubKeyHex}</span>
              </div>
              <div className="truncate">
                <span className="text-slate-500">External Anchor Head: </span>
                <span className="text-emerald-300">
                  {isExternalMode
                    ? customAnchor.trim() || 'Optional (enter below)'
                    : cleanPack.chainHeadHash}
                </span>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => {
                setActiveAttack(null);
                setCustomJson('');
                setCustomAnchor('');
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-600 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-400"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Restore Clean Chain
            </button>
            <button
              onClick={downloadEvidenceJson}
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-100 px-3 py-1.5 text-xs font-bold text-slate-950 hover:bg-white"
            >
              <Download className="h-3.5 w-3.5" />
              Export Pack JSON
            </button>
          </div>
        </div>

        {/* Failure Diagnostics */}
        {!verification.valid && (
          <div className="mt-4 space-y-2 border-t border-red-500/30 pt-3">
            {verification.failures.map((f, idx) => (
              <div
                key={idx}
                className="flex flex-wrap items-start gap-2 rounded-lg border border-red-500/40 bg-black/50 p-2.5 font-mono-tight text-xs"
              >
                <span className="rounded bg-red-600 px-2 py-0.5 text-[10px] font-bold text-white">
                  {f.code}
                </span>
                <span className="text-red-200">{f.detail}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 7-Attack Tamper Simulator */}
      <div className="rounded-xl border border-slate-800 bg-[#0d121b] p-5">
        <h3 className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-red-300">
          <Skull className="h-4 w-4" />
          Interactive Operator-DB Tamper Simulator (Click Any Attack → Independent Browser Verifier Catches It)
        </h3>
        <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {TAMPER_BUTTONS.map((btn) => {
            const selected = !isExternalMode && activeAttack === btn.id;
            return (
              <button
                key={btn.id}
                onClick={() => {
                  setCustomJson('');
                  setActiveAttack(btn.id);
                }}
                className={`rounded-lg border p-3 text-left transition ${
                  selected
                    ? 'border-red-400 bg-red-950/50 text-white'
                    : 'border-slate-800 bg-slate-950/70 text-slate-300 hover:border-red-500/50 hover:bg-red-950/20'
                }`}
              >
                <div className="text-xs font-bold">{btn.label}</div>
                <div className="mt-0.5 text-[11px] text-slate-400">{btn.desc}</div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Hash-Chain Ledger Table */}
      <div className="rounded-xl border border-slate-800 bg-[#0d121b] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-300">
            <Fingerprint className="h-4 w-4 text-cyan-400" />
            Append-Only Signed Hash Chain ({safeReceipts.length} Receipts)
          </h3>
          <div className="flex gap-2 font-mono-tight text-[11px]">
            <span className="text-red-300">REJECT: {activePack?.rejectedCount ?? 0}</span>
            <span className="text-amber-300">HOLD: {activePack?.heldCount ?? 0}</span>
            <span className="text-emerald-300">ALLOW: {activePack?.allowedCount ?? 0}</span>
          </div>
        </div>

        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left font-mono-tight text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] text-slate-500">
                <th className="py-2 pr-3">SEQ</th>
                <th className="py-2 pr-3">CHAIN</th>
                <th className="py-2 pr-3">VERDICT</th>
                <th className="py-2 pr-3">PREV HASH → RECEIPT HASH</th>
                <th className="py-2 pr-3">HEADLINE</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {safeReceipts.map((r, idx) => {
                const hasFail = verification.failures.some((f) => f.seq === r.seq);
                return (
                  <tr
                    key={`${r.seq}-${idx}`}
                    className={hasFail ? 'bg-red-950/35 text-red-100' : 'text-slate-300'}
                  >
                    <td className="py-2 pr-3 font-bold">#{r.seq}</td>
                    <td className="py-2 pr-3 uppercase text-cyan-300">{r.chain}</td>
                    <td className="py-2 pr-3">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                          r.verdict === 'REJECT'
                            ? 'bg-red-500/25 text-red-200'
                            : r.verdict === 'HOLD'
                              ? 'bg-amber-500/25 text-amber-200'
                              : 'bg-emerald-500/25 text-emerald-200'
                        }`}
                      >
                        {r.verdict}
                      </span>
                    </td>
                    <td className="py-2 pr-3 text-[11px] text-slate-400">
                      {(r.prevHash ?? '').slice(0, 8)}… →{' '}
                      <span className="text-slate-200">{(r.receiptHash ?? '').slice(0, 12)}…</span>
                    </td>
                    <td className="py-2 pr-3 font-sans text-xs">{r.headline}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Independent Paste-JSON Verifier */}
      <div className="rounded-xl border border-slate-800 bg-[#0d121b] p-5 space-y-2">
        <h3 className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-300">
          <FileCheck2 className="h-4 w-4 text-emerald-400" />
          Verify External EvidencePack JSON (Offline in Browser)
        </h3>
        <input
          value={customAnchor}
          onChange={(e) => setCustomAnchor(e.target.value)}
          placeholder="Optional: External / On-Chain Anchor Head Hash (64 hex chars)..."
          className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono-tight text-xs text-slate-200"
        />
        <textarea
          rows={3}
          value={customJson}
          onChange={(e) => setCustomJson(e.target.value)}
          placeholder="Paste an exported ProofGate EvidencePack JSON here to verify independently without any server call..."
          className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono-tight text-xs text-slate-200"
        />
        {customParseErr && <p className="text-xs text-red-400">{customParseErr}</p>}
      </div>
    </div>
  );
}
