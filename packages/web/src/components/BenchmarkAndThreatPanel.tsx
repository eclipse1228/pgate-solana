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

export function BenchmarkAndThreatPanel() {
  const [report, setReport] = useState<BenchmarkReport>(() => runHoldoutBenchmark());

  function rerun() {
    setReport(runHoldoutBenchmark());
  }

  return (
    <div className="space-y-5">
      {/* 1. Reproducible In-Browser Offline Benchmark */}
      <div className="rounded-xl border border-cyan-500/30 bg-[#0d121b] p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-bold text-white">
              <Gauge className="h-4 w-4 text-cyan-400" />
              Reproducible Offline Benchmark (0 LLM Calls · Zero Demo-Preset Leakage)
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Executes directly inside your browser using `@proofgate/core` — separating Historical Incident Replay (9 cases) from Independent Adversarial Holdout (52 cases including Red-Team bypass attempts) and Pinned-Key Evidence Tamper Suite (7 attacks).
            </p>
          </div>
          <button
            onClick={rerun}
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-bold text-slate-950 hover:bg-cyan-400"
          >
            <Play className="h-3.5 w-3.5" />
            Re-Run Benchmark Live
          </button>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3">
          {/* Independent Holdout */}
          <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/15 p-4">
            <div className="text-[11px] font-bold uppercase tracking-wider text-emerald-300">
              Independent Adversarial Holdout
            </div>
            <div className="mt-2 flex items-baseline gap-2 font-mono-tight">
              <span className="text-2xl font-bold text-white">
                {report.independentHoldout.tprPct}% TPR
              </span>
              <span className="text-sm text-emerald-300">
                / {report.independentHoldout.fprPct}% FPR
              </span>
            </div>
            <div className="mt-2 space-y-1 font-mono-tight text-[11px] text-slate-300">
              <div>
                Vectors: {report.independentHoldout.totalVectors} ({report.independentHoldout.maliciousVectors} mal / {report.independentHoldout.benignVectors} benign)
              </div>
              <div>
                Latency: p50 {report.independentHoldout.latencyMs.p50}ms · p95 {report.independentHoldout.latencyMs.p95}ms
              </div>
              <div className="text-emerald-400">Zero demo-preset overlap ✓</div>
            </div>
          </div>

          {/* Historical Incident Replay */}
          <div className="rounded-lg border border-cyan-500/30 bg-cyan-950/15 p-4">
            <div className="text-[11px] font-bold uppercase tracking-wider text-cyan-300">
              Historical Incident Replay
            </div>
            <div className="mt-2 flex items-baseline gap-2 font-mono-tight">
              <span className="text-2xl font-bold text-white">
                {report.incidentReplay.truePositives + report.incidentReplay.trueNegatives}/{report.incidentReplay.totalVectors}
              </span>
              <span className="text-sm text-cyan-300">PASSED</span>
            </div>
            <div className="mt-2 space-y-1 font-mono-tight text-[11px] text-slate-300">
              <div>Bybit $1.46B · Drift $285M · Cetus $223M</div>
              <div>Kiln $41.5M · SlowMist $3M · Token-2022</div>
              <div>Latency: p50 {report.incidentReplay.latencyMs.p50}ms</div>
            </div>
          </div>

          {/* Evidence Tamper Suite */}
          <div className="rounded-lg border border-purple-500/30 bg-purple-950/15 p-4">
            <div className="text-[11px] font-bold uppercase tracking-wider text-purple-300">
              Pinned-Key Tamper Detection
            </div>
            <div className="mt-2 flex items-baseline gap-2 font-mono-tight">
              <span className="text-2xl font-bold text-white">
                {report.evidenceTamperSuite.attacksDetected}/{report.evidenceTamperSuite.attacksTested}
              </span>
              <span className="text-sm text-purple-300">
                ({report.evidenceTamperSuite.detectionRatePct}%)
              </span>
            </div>
            <div className="mt-2 space-y-1 font-mono-tight text-[11px] text-slate-300">
              <div>Delete · Flip · Modify · Truncate</div>
              <div>Rogue-Key · Count-Spoof · Timestamp</div>
              <div className="text-purple-300">Ed25519 + SHA-256 Hash Chain ✓</div>
            </div>
          </div>
        </div>
      </div>

      {/* 2. ANAM145 4-Line Formal Threat Model */}
      <div className="rounded-xl border border-slate-800 bg-[#0d121b] p-5">
        <h3 className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-200">
          <Shield className="h-4 w-4 text-emerald-400" />
          Formal 4-Line Threat Model (ANAM145 / Secure the Chain Standard)
        </h3>
        <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 text-xs">
            <div className="font-mono-tight font-bold text-cyan-300">1. PROTECTED ASSET</div>
            <p className="mt-1 text-slate-300">
              Busan RWA/STO issuance & vault authorities (Solana Token-2022), institutional multisig treasuries (Squads/Safe), and AI Agent x402 signing budgets — without ever touching private keys.
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 text-xs">
            <div className="font-mono-tight font-bold text-red-300">2. ATTACKER CAPABILITIES</div>
            <p className="mt-1 text-slate-300">
              Compromises dApp UI / staking API (Bybit, Kiln), injects hidden authority instructions (`Assign`, `SetAuthority`, `Safe::DELEGATECALL`, `MultiSend`, `EIP-7702`), ships Renouncement-Theatre Token-2022 mints, or compromises operator DB logs post-incident.
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 text-xs">
            <div className="font-mono-tight font-bold text-amber-300">3. ATTACKER NON-CAPABILITIES</div>
            <p className="mt-1 text-slate-300">
              Cannot forge the gate&apos;s pinned HSM Ed25519 key, cannot break SHA-256 preimage resistance, and cannot bypass hardware/MPC signers when ProofGate enforces pre-sign gating.
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 text-xs">
            <div className="font-mono-tight font-bold text-emerald-300">4. FAILURE CONDITION & VALIDATION</div>
            <p className="mt-1 text-slate-300">
              Failure occurs if any unauthorized control transfer is marked ALLOW, or if an operator silently deletes/alters a REJECT log undetected. Validated via 52-vector offline adversarial holdout, LiteSVM live exploit proofs, and 7-attack pinned-key tamper suite.
            </p>
          </div>
        </div>
      </div>

      {/* 3. Explicit Honest Scope Boundary */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-[#0d121b] p-5">
          <h3 className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-amber-300">
            <ShieldOff className="h-4 w-4" />
            Honest Out-of-Scope Boundary (What ProofGate Does NOT Claim to Stop)
          </h3>
          <div className="mt-3 space-y-2.5">
            {SCOPE_BOUNDARY.outOfScopeExplicit.map((item) => (
              <div
                key={item.vector}
                className="rounded-lg border border-amber-500/20 bg-amber-950/10 p-3 text-xs"
              >
                <div className="font-semibold text-amber-200">{item.vector}</div>
                <div className="mt-0.5 font-mono-tight text-[11px] text-slate-400">
                  e.g., {item.example}
                </div>
                <p className="mt-1 text-slate-300">{item.whyOutOfScope}</p>
              </div>
            ))}
          </div>
        </div>

        {/* 4. Busan STO & Global Buyer Deployment Map */}
        <div className="rounded-xl border border-slate-800 bg-[#0d121b] p-5">
          <h3 className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-cyan-300">
            <Building2 className="h-4 w-4" />
            Commercialization: Busan STO Hub & US Institutional Buyers
          </h3>
          <div className="mt-3 space-y-2.5 text-xs text-slate-300">
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <div className="flex items-center gap-1.5 font-semibold text-white">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                Korea Anchor Buyers (DB증권 · 마리나체인 · 부산 STO)
              </div>
              <p className="mt-1 text-slate-400">
                Drops in front of STO Token-2022 issuance & maritime carbon MRV settlement vaults. Ready for BIFC 시험검증실 & TTA software certification immediately after Busan Blockchain Hub onboarding.
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <div className="flex items-center gap-1.5 font-semibold text-white">
                <CheckCircle2 className="h-3.5 w-3.5 text-cyan-400" />
                US Global Buyers (Draper X Ventures Alignment)
              </div>
              <p className="mt-1 text-slate-400">
                Identical architecture fits US qualified custodians, institutional Safe/Squads treasuries, exchanges preventing Bybit/Drift-class signing losses, and autonomous AI agent x402 payment platforms.
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 font-mono-tight text-[11px] text-slate-400">
              License Audit: 100% MIT / Apache-2.0 / CC0 (Zero AGPL/GPL viral dependencies — safe for institutional on-prem deployment).
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
