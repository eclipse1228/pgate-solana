'use client';

import React from 'react';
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

interface VerdictPanelProps {
  verdict: NormalizedVerdict;
  koreanStory?: string;
}

export function VerdictPanel({ verdict, koreanStory }: VerdictPanelProps) {
  const isReject = verdict.verdict === 'REJECT';
  const isHold = verdict.verdict === 'HOLD';

  const bannerClasses = isReject
    ? 'border-red-500/40 bg-red-950/35 text-red-100'
    : isHold
      ? 'border-amber-500/40 bg-amber-950/35 text-amber-100'
      : 'border-emerald-500/40 bg-emerald-950/30 text-emerald-100';

  const badgeClasses = isReject
    ? 'bg-red-500 text-white shadow-lg shadow-red-500/25'
    : isHold
      ? 'bg-amber-500 text-slate-950 shadow-lg shadow-amber-500/25'
      : 'bg-emerald-500 text-slate-950 shadow-lg shadow-emerald-500/25';

  return (
    <div className="space-y-4">
      {/* 1. Blockaid-Style Top Verdict Strip */}
      <div className={`rounded-xl border p-4 ${bannerClasses}`}>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className={`mt-0.5 flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-bold tracking-wider ${badgeClasses}`}>
              {isReject ? (
                <AlertOctagon className="h-4 w-4" />
              ) : isHold ? (
                <AlertTriangle className="h-4 w-4" />
              ) : (
                <CheckCircle2 className="h-4 w-4" />
              )}
              {verdict.verdict}
            </div>
            <div>
              <h2 className="text-base font-semibold leading-snug text-white">
                {verdict.headline}
              </h2>
              <p className="mt-1 text-sm text-slate-300">{verdict.oneLineReason}</p>
              {koreanStory && (
                <p className="mt-1.5 text-xs text-slate-400 leading-relaxed">
                  {koreanStory}
                </p>
              )}
            </div>
          </div>

          {/* Deterministic Telemetry Pills */}
          <div className="flex flex-wrap items-center gap-2 font-mono-tight text-xs">
            <span className="rounded-md border border-white/10 bg-black/40 px-2.5 py-1 text-slate-200">
              RISK <strong className={isReject ? 'text-red-400' : isHold ? 'text-amber-300' : 'text-emerald-400'}>{verdict.riskScore}/100</strong>
            </span>
            <span className="rounded-md border border-cyan-500/30 bg-cyan-950/40 px-2.5 py-1 text-cyan-300">
              {verdict.latencyMs.toFixed(2)} ms
            </span>
            <span className="rounded-md border border-white/10 bg-black/40 px-2.5 py-1 text-slate-300">
              0 LLM · OFFLINE
            </span>
          </div>
        </div>

        {/* Incident Match Chips */}
        {verdict.incidentMatches.length > 0 && (
          <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-white/10 pt-3">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Matched Real-World Exploits:
            </span>
            {verdict.incidentMatches.map((inc) => (
              <a
                key={inc.id}
                href={inc.sourceUrl}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 rounded-full border border-red-400/30 bg-red-950/60 px-2.5 py-0.5 text-xs text-red-200 transition hover:border-red-300 hover:bg-red-900/60"
              >
                <span className="font-semibold">{inc.name}</span>
                <span className="text-red-300/90 font-mono-tight">({inc.lossUsd})</span>
                <ExternalLink className="h-3 w-3 opacity-70" />
              </a>
            ))}
          </div>
        )}
      </div>

      {/* 2. Hexagate / Bybit Split-Screen: WHAT UI SHOWED vs WHAT CHAIN EXECUTES */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-700/60 bg-[#0d121b] p-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
              <Eye className="h-3.5 w-3.5 text-slate-400" />
              What the Wallet / Frontend Showed
            </div>
            {verdict.originDomain && (
              <span className="rounded bg-slate-800 px-2 py-0.5 font-mono-tight text-[11px] text-slate-300">
                origin: {verdict.originDomain}
              </span>
            )}
          </div>
          <p className="mt-2.5 rounded-lg border border-slate-800 bg-slate-950/80 p-3 text-sm text-slate-200">
            {verdict.intentDiff.displayedUiIntent}
          </p>
          {verdict.intentDiff.expectedActions.length > 0 && (
            <div className="mt-2.5 flex flex-wrap gap-1.5">
              <span className="text-[11px] text-slate-500">Expected:</span>
              {verdict.intentDiff.expectedActions.map((act, idx) => (
                <span
                  key={idx}
                  className="rounded bg-slate-800/90 px-2 py-0.5 font-mono-tight text-[11px] text-slate-300"
                >
                  {act}
                </span>
              ))}
            </div>
          )}
        </div>

        <div
          className={`rounded-xl border p-4 ${
            verdict.intentDiff.mismatchDetected
              ? 'border-red-500/40 bg-red-950/15'
              : 'border-emerald-500/30 bg-emerald-950/10'
          }`}
        >
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
              <Terminal className="h-3.5 w-3.5 text-cyan-400" />
              What the Chain Will Actually Execute
            </div>
            <span
              className={`rounded px-2 py-0.5 font-mono-tight text-[11px] font-bold ${
                verdict.intentDiff.mismatchDetected
                  ? 'bg-red-500/20 text-red-300 border border-red-500/40'
                  : 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
              }`}
            >
              {verdict.intentDiff.mismatchDetected ? 'MISMATCH / HIDDEN MUTATION' : 'VERIFIED MATCH'}
            </span>
          </div>
          <p className="mt-2.5 rounded-lg border border-white/10 bg-black/50 p-3 font-mono-tight text-xs text-slate-100 break-all">
            {verdict.intentDiff.actualExecutedSummary}
          </p>
          {verdict.intentDiff.hiddenActions.length > 0 && (
            <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-semibold text-red-400">Hidden / Blocked:</span>
              {verdict.intentDiff.hiddenActions.map((act, idx) => (
                <span
                  key={idx}
                  className="rounded border border-red-500/40 bg-red-500/15 px-2 py-0.5 font-mono-tight text-[11px] text-red-200"
                >
                  {act}
                </span>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* 3. Phalcon-Style Asset Waterfall + Silent Authority Matrix */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {/* Asset Deltas */}
        <div className="rounded-xl border border-slate-800 bg-[#0d121b] p-4">
          <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            <Cpu className="h-3.5 w-3.5 text-cyan-400" />
            Asset Exposure & Balance Waterfall
          </h3>
          <div className="mt-3 space-y-2">
            {verdict.assetDeltas.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-400">
                No direct balance transfer detected in static decode.
              </div>
            ) : (
              verdict.assetDeltas.map((d, i) => (
                <div
                  key={i}
                  className={`rounded-lg border p-2.5 text-xs ${
                    d.direction === 'UNLIMITED_EXPOSURE' || d.hiddenRisk
                      ? 'border-red-500/35 bg-red-950/25'
                      : d.direction === 'OUT'
                        ? 'border-slate-700 bg-slate-900/70'
                        : 'border-emerald-500/25 bg-emerald-950/15'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-slate-200">{d.asset}</span>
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
                    <p className="mt-1 text-[11px] text-red-300/90">{d.hiddenRisk}</p>
                  )}
                </div>
              ))
            )}
          </div>
        </div>

        {/* Authority Changes */}
        <div className="rounded-xl border border-slate-800 bg-[#0d121b] p-4">
          <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            <ShieldAlert className="h-3.5 w-3.5 text-red-400" />
            Control & Authority Mutations ({verdict.authorityChanges.length})
          </h3>
          <div className="mt-3 space-y-2">
            {verdict.authorityChanges.length === 0 ? (
              <div className="rounded-lg border border-emerald-500/25 bg-emerald-950/15 p-3 text-xs text-emerald-300">
                ✓ Zero account owner, delegate, multisig, or upgrade authority mutations.
              </div>
            ) : (
              verdict.authorityChanges.map((ac, i) => (
                <div
                  key={i}
                  className="rounded-lg border border-red-500/35 bg-red-950/20 p-2.5 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <span className="font-mono-tight font-semibold text-red-200">
                      {ac.authorityType}
                    </span>
                    <div className="flex items-center gap-1.5">
                      {ac.zeroBalanceDeltaMasking && (
                        <span className="rounded bg-red-500/25 px-1.5 py-0.5 font-mono-tight text-[10px] font-bold text-red-200">
                          $0 PREVIEW MASK
                        </span>
                      )}
                      {ac.irreversible && (
                        <span className="rounded bg-amber-500/20 px-1.5 py-0.5 font-mono-tight text-[10px] text-amber-200">
                          IRREVERSIBLE
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="mt-1.5 flex items-center gap-1.5 font-mono-tight text-[11px] text-slate-300 break-all">
                    <span className="text-slate-400">{ac.targetAccount.slice(0, 14)}…</span>
                    <ArrowRight className="h-3 w-3 shrink-0 text-red-400" />
                    <span className="text-red-300">{ac.newAuthority}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* 4. Token-2022 Extension Table (when present) */}
      {verdict.token2022Report && (
        <div className="rounded-xl border border-cyan-500/30 bg-[#0d121b] p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-300">
              Token-2022 TLV Extension Allowlist Report ({verdict.token2022Report.cluster})
            </h3>
            <div className="flex flex-wrap gap-2 font-mono-tight text-[11px]">
              <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-300">
                MintAuth: {verdict.token2022Report.mintAuthority ? 'ACTIVE' : 'REVOKED ✓'}
              </span>
              <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-300">
                FreezeAuth: {verdict.token2022Report.freezeAuthority ? 'ACTIVE' : 'REVOKED ✓'}
              </span>
              {verdict.token2022Report.renouncementTheatreDetected && (
                <span className="rounded bg-red-600 px-2 py-0.5 font-bold text-white">
                  RENOUNCEMENT THEATRE DETECTED
                </span>
              )}
            </div>
          </div>
          <div className="mt-3 space-y-2">
            {verdict.token2022Report.extensions.length === 0 ? (
              <p className="text-xs text-emerald-300">
                ✓ Clean standard mint — zero dangerous Token-2022 confiscation/hook/fee extensions found.
              </p>
            ) : (
              verdict.token2022Report.extensions.map((ext, i) => (
                <div
                  key={i}
                  className={`rounded-lg border p-2.5 text-xs ${
                    ext.risk === 'CRITICAL'
                      ? 'border-red-500/40 bg-red-950/25'
                      : ext.risk === 'WARN'
                        ? 'border-amber-500/35 bg-amber-950/20'
                        : 'border-slate-700 bg-slate-900/50'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono-tight font-semibold text-white">{ext.type}</span>
                    <span
                      className={`rounded px-1.5 py-0.5 font-mono-tight text-[10px] font-bold ${
                        ext.risk === 'CRITICAL'
                          ? 'bg-red-500/30 text-red-200'
                          : 'bg-amber-500/25 text-amber-200'
                      }`}
                    >
                      {ext.risk}
                    </span>
                  </div>
                  <p className="mt-1 text-slate-300">{ext.detail}</p>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* 5. Call / CPI Invocation Tree + Findings */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-[#0d121b] p-4">
          <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            <GitBranch className="h-3.5 w-3.5 text-cyan-400" />
            Decoded Instruction / CPI / Call Tree ({verdict.trace.length})
          </h3>
          <div className="mt-3 space-y-1.5 font-mono-tight text-xs">
            {verdict.trace.map((node, i) => (
              <div
                key={i}
                style={{ marginLeft: `${node.depth * 16}px` }}
                className={`rounded-md border px-2.5 py-2 ${
                  node.risk === 'CRITICAL'
                    ? 'border-red-500/40 bg-red-950/25 text-red-100'
                    : node.risk === 'WARN'
                      ? 'border-amber-500/30 bg-amber-950/20 text-amber-100'
                      : 'border-slate-800 bg-slate-950/70 text-slate-300'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold">
                    {node.depth > 0 ? '↳ ' : ''}
                    {node.program}::{node.action}
                  </span>
                  <span className="text-[10px] uppercase opacity-80">{node.risk}</span>
                </div>
                <p className="mt-0.5 text-[11px] opacity-80 break-all">{node.detail}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0d121b] p-4">
          <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
            Deterministic Policy Findings ({verdict.findings.length})
          </h3>
          <div className="mt-3 space-y-2">
            {verdict.findings.length === 0 ? (
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/15 p-3 text-xs text-emerald-200">
                ✓ All deterministic static & policy assertions passed with 0 violations.
              </div>
            ) : (
              verdict.findings.map((f) => (
                <div
                  key={f.id}
                  className="rounded-lg border border-slate-700/80 bg-slate-950/70 p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <span className="font-mono-tight font-bold text-red-300">{f.ruleCode}</span>
                    <span className="rounded bg-red-500/20 px-1.5 py-0.5 font-mono-tight text-[10px] text-red-200">
                      {f.severity}
                    </span>
                  </div>
                  <p className="mt-1 font-medium text-slate-100">{f.title}</p>
                  <p className="mt-1 text-slate-400">{f.technicalDetail}</p>
                  {f.mitigation && (
                    <p className="mt-1.5 text-[11px] text-cyan-300">
                      Mitigation: {f.mitigation}
                    </p>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* 6. Lighthouse Guard & Signed Cryptographic Receipt Footer */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {verdict.lighthouseGuard && (
          <div className="rounded-xl border border-slate-800 bg-[#0d121b] p-4">
            <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
              <Lock className="h-3.5 w-3.5" />
              Anti-TOCTOU Lighthouse Guard Assertion Spec
            </h3>
            <p className="mt-1 text-[11px] text-slate-400">
              Program <code className="font-mono-tight text-slate-300">{verdict.lighthouseGuard.programId}</code> — appends on-chain post-state assertions so simulation-spoofing transactions revert on-chain.
            </p>
            <div className="mt-2.5 space-y-1.5 font-mono-tight text-[11px]">
              {verdict.lighthouseGuard.assertions.map((a, idx) => (
                <div key={idx} className="rounded border border-slate-800 bg-slate-950/80 p-2">
                  <span className="text-cyan-300">{a.type}</span>: <span className="text-slate-200">{a.condition}</span>
                  <div className="mt-0.5 text-[10px] text-slate-400">{a.rationale}</div>
                </div>
              ))}
            </div>
          </div>
        )}

        {verdict.evidenceReceipt && (
          <div className="rounded-xl border border-emerald-500/25 bg-[#0d121b] p-4 lg:col-span-1">
            <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-emerald-300">
              <Fingerprint className="h-3.5 w-3.5" />
              Signed Cryptographic Evidence Receipt (Seq #{verdict.evidenceReceipt.seq})
            </h3>
            <div className="mt-2.5 space-y-1 font-mono-tight text-[11px] text-slate-300 break-all">
              <div>
                <span className="text-slate-500">receiptHash  : </span>
                {verdict.evidenceReceipt.receiptHash}
              </div>
              <div>
                <span className="text-slate-500">prevHash     : </span>
                {verdict.evidenceReceipt.prevHash}
              </div>
              <div>
                <span className="text-slate-500">verdictDigest: </span>
                {verdict.evidenceReceipt.verdictDigest}
              </div>
              <div>
                <span className="text-slate-500">ed25519Sig   : </span>
                {verdict.evidenceReceipt.signatureHex.slice(0, 64)}…
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
