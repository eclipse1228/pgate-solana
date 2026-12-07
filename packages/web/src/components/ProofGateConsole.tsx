'use client';

import React, { useMemo, useRef, useState } from 'react';
import {
  Activity,
  ChevronRight,
  Code2,
  Fingerprint,
  Gauge,
  Radio,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
} from 'lucide-react';
import {
  buildDemoPresets,
  DEFAULT_DEMO_SIGNER_PUBKEY_HEX,
  EvidenceLedger,
  inspectRequest,
  POLICY_PROFILES,
  type ChainId,
  type EvidencePack,
  type InspectRequest,
  type NormalizedVerdict,
  type PolicyProfileId,
} from '@proofgate/core';
import { BenchmarkAndThreatPanel } from './BenchmarkAndThreatPanel';
import { EvidenceVerifierPanel } from './EvidenceVerifierPanel';
import { LiveSolanaPanel } from './LiveSolanaPanel';
import { VerdictPanel } from './VerdictPanel';

type ActiveTab = 'gate' | 'live-solana' | 'evidence' | 'benchmark';

export function ProofGateConsole() {
  const presets = useMemo(() => buildDemoPresets(), []);
  const ledgerRef = useRef<EvidenceLedger | null>(null);

  // Initialize deterministic EvidenceLedger seeded with all 9 real-world presets
  const initialData = useMemo(() => {
    const ledger = new EvidenceLedger();
    const initialVerdicts: Record<string, NormalizedVerdict> = {};
    for (const p of presets) {
      initialVerdicts[p.id] = inspectRequest(p.request, ledger);
    }
    ledgerRef.current = ledger;
    return {
      verdicts: initialVerdicts,
      pack: ledger.exportPack(),
      pubKey: ledger.publicKeyHex,
    };
  }, [presets]);

  const [activeTab, setActiveTab] = useState<ActiveTab>('gate');
  const [selectedPresetId, setSelectedPresetId] = useState<string>(presets[0].id);
  const [policyProfileId, setPolicyProfileId] = useState<PolicyProfileId>('busan-sto-custody');
  const [currentVerdict, setCurrentVerdict] = useState<NormalizedVerdict>(
    initialData.verdicts[presets[0].id]
  );
  const [currentStory, setCurrentStory] = useState<string | undefined>(presets[0].storyKorean);
  const [evidencePack, setEvidencePack] = useState<EvidencePack>(initialData.pack);

  // Custom Raw Payload Inspector drawer state
  const [showCustom, setShowCustom] = useState(false);
  const [customChain, setCustomChain] = useState<ChainId>('solana');
  const [customOrigin, setCustomOrigin] = useState('app-safe.global');
  const [customIntent, setCustomIntent] = useState('Routine Treasury Transfer');
  const [customInput, setCustomInput] = useState('');

  const sampleSolanaTxs = useMemo(
    () =>
      presets
        .filter((p) => p.request.chain === 'solana' && p.request.solanaTxBase64)
        .map((p) => ({
          label: p.badge,
          base64: p.request.solanaTxBase64!,
          intent: p.request.displayedIntent ?? p.title,
          expected: p.request.expectedActions ?? [],
        })),
    [presets]
  );

  function evaluateAndRecord(req: InspectRequest, story?: string) {
    const ledger = ledgerRef.current ?? new EvidenceLedger();
    ledgerRef.current = ledger;
    const verdict = inspectRequest({ ...req, policyProfileId }, ledger);
    setCurrentVerdict(verdict);
    setCurrentStory(story);
    setEvidencePack(ledger.exportPack());
  }

  function handleSelectPreset(id: string) {
    const preset = presets.find((p) => p.id === id);
    if (!preset) return;
    setSelectedPresetId(id);
    setShowCustom(false);
    const ledger = ledgerRef.current ?? new EvidenceLedger();
    ledgerRef.current = ledger;
    const verdict = inspectRequest(
      { ...preset.request, policyProfileId },
      ledger
    );
    setCurrentVerdict(verdict);
    setCurrentStory(preset.storyKorean);
    setEvidencePack(ledger.exportPack());
  }

  function handleProfileChange(nextProfile: PolicyProfileId) {
    setPolicyProfileId(nextProfile);
    const preset = presets.find((p) => p.id === selectedPresetId);
    if (preset && !showCustom) {
      const ledger = ledgerRef.current ?? new EvidenceLedger();
      ledgerRef.current = ledger;
      const verdict = inspectRequest(
        { ...preset.request, policyProfileId: nextProfile },
        ledger
      );
      setCurrentVerdict(verdict);
      setEvidencePack(ledger.exportPack());
    }
  }

  function handleCustomInspect() {
    const trimmed = customInput.trim();
    if (!trimmed) return;

    let req: InspectRequest;
    if (customChain === 'solana') {
      req = {
        chain: 'solana',
        policyProfileId,
        originDomain: customOrigin || undefined,
        displayedIntent: customIntent,
        solanaTxBase64: trimmed,
      };
    } else if (customChain === 'evm') {
      req = {
        chain: 'evm',
        policyProfileId,
        originDomain: customOrigin || undefined,
        displayedIntent: customIntent,
        evmTx: {
          to: '0x1db92e2eebc8e0c075a02bea49a2935bcd2dfcf4',
          data: trimmed.startsWith('0x') ? trimmed : '0x',
        },
      };
    } else if (customChain === 'sui') {
      req = {
        chain: 'sui',
        policyProfileId,
        displayedIntent: customIntent,
        moveInput: {
          moduleName: 'custom_move_module',
          moveSource: trimmed,
        },
      };
    } else {
      req = {
        chain: 'agent',
        policyProfileId,
        displayedIntent: customIntent,
        agentInput: {
          artifactType: 'skill-md',
          content: trimmed,
        },
      };
    }
    evaluateAndRecord(req, 'Custom payload evaluated offline via deterministic ProofGate engine.');
  }

  function handleExternalVerdict(verdict: NormalizedVerdict) {
    const ledger = ledgerRef.current ?? new EvidenceLedger();
    ledgerRef.current = ledger;
    ledger.issueReceipt(verdict);
    setEvidencePack(ledger.exportPack());
  }

  return (
    <div className="min-h-screen">
      {/* Top Institutional Security Command Bar */}
      <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-[#070a0f]/95 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-950/60 text-cyan-300 shadow-lg shadow-cyan-500/10">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-extrabold tracking-tight text-white">
                  PROOFGATE
                </h1>
                <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono-tight text-[10px] font-bold text-cyan-300 border border-cyan-500/30">
                  BUSAN 2026 · SECURE THE CHAIN
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Multi-Chain Pre-Sign Control & Zero-Trust Evidence Gate (Solana · EVM · Move · AI Agents)
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Active Policy Switcher */}
            <div className="flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-[#0d121b] px-2.5 py-1.5">
              <SlidersHorizontal className="h-3.5 w-3.5 text-cyan-400" />
              <span className="text-[11px] text-slate-400">Policy:</span>
              <select
                value={policyProfileId}
                onChange={(e) => handleProfileChange(e.target.value as PolicyProfileId)}
                className="bg-transparent text-xs font-semibold text-slate-100 focus:outline-none"
              >
                {Object.values(POLICY_PROFILES).map((prof) => (
                  <option key={prof.id} value={prof.id} className="bg-slate-950 text-slate-100">
                    {prof.name}
                  </option>
                ))}
              </select>
            </div>

            <div className="hidden items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-950/30 px-2.5 py-1.5 font-mono-tight text-[11px] text-emerald-300 xl:flex">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              NON-CUSTODIAL · 0 LLM · FAIL-CLOSED
            </div>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-4 sm:px-6">
          {[
            {
              id: 'gate' as const,
              label: 'Pre-Sign Control Gate',
              icon: ShieldAlert,
              badge: '9 Scenarios',
            },
            {
              id: 'live-solana' as const,
              label: 'Live Token-2022 & Devnet RPC',
              icon: Radio,
              badge: 'LIVE RPC',
            },
            {
              id: 'evidence' as const,
              label: 'Zero-Trust Evidence Pack',
              icon: Fingerprint,
              badge: `${evidencePack.totalCount} Receipts`,
            },
            {
              id: 'benchmark' as const,
              label: 'Benchmark & Threat Model',
              icon: Gauge,
              badge: '53 Holdout · 88μs',
            },
          ].map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex shrink-0 items-center gap-2 border-b-2 px-3.5 py-2.5 text-xs font-semibold transition ${
                  active
                    ? 'border-cyan-400 text-white'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className={`h-3.5 w-3.5 ${active ? 'text-cyan-400' : 'text-slate-500'}`} />
                {tab.label}
                <span
                  className={`rounded-full px-1.5 py-0.5 font-mono-tight text-[10px] ${
                    active
                      ? 'bg-cyan-500/20 text-cyan-300'
                      : 'bg-slate-800 text-slate-400'
                  }`}
                >
                  {tab.badge}
                </span>
              </button>
            );
          })}
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
        {activeTab === 'gate' && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            {/* Left Scenario Selector Rail */}
            <aside className="space-y-3 lg:col-span-4">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-bold uppercase tracking-wider text-slate-400">
                  Real-World Multi-Chain Scenarios ($1.8B+)
                </h2>
                <button
                  onClick={() => setShowCustom((v) => !v)}
                  className="inline-flex items-center gap-1 rounded-md border border-cyan-500/40 bg-cyan-950/40 px-2 py-1 text-[11px] font-semibold text-cyan-300 hover:bg-cyan-900/50"
                >
                  <Code2 className="h-3 w-3" />
                  {showCustom ? 'Hide Raw Input' : 'Paste Custom Tx'}
                </button>
              </div>

              {showCustom && (
                <div className="rounded-xl border border-cyan-500/40 bg-[#0d121b] p-3.5 space-y-2.5">
                  <div className="text-xs font-bold text-cyan-300">
                    Custom Offline Payload Inspector
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <select
                      value={customChain}
                      onChange={(e) => setCustomChain(e.target.value as ChainId)}
                      className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200"
                    >
                      <option value="solana">Solana Base64 Tx</option>
                      <option value="evm">EVM Calldata (0x...)</option>
                      <option value="sui">Sui Move Source</option>
                      <option value="agent">Agent SKILL.md / npm</option>
                    </select>
                    <input
                      value={customOrigin}
                      onChange={(e) => setCustomOrigin(e.target.value)}
                      placeholder="Origin domain (optional)"
                      className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200"
                    />
                  </div>
                  <input
                    value={customIntent}
                    onChange={(e) => setCustomIntent(e.target.value)}
                    placeholder="Declared UI Intent..."
                    className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
                  />
                  <textarea
                    rows={4}
                    value={customInput}
                    onChange={(e) => setCustomInput(e.target.value)}
                    placeholder={
                      customChain === 'solana'
                        ? 'Paste unsigned base64 Solana tx...'
                        : customChain === 'evm'
                          ? 'Paste EVM 0x calldata (e.g. Safe execTransaction, approve, permit)...'
                          : customChain === 'sui'
                            ? 'Paste Move function source...'
                            : 'Paste SKILL.md, MCP manifest, or package.json...'
                    }
                    className="w-full rounded border border-slate-700 bg-slate-950 p-2 font-mono-tight text-xs text-slate-200"
                  />
                  <button
                    onClick={handleCustomInspect}
                    className="w-full rounded-lg bg-cyan-500 py-2 text-xs font-bold text-slate-950 hover:bg-cyan-400"
                  >
                    Evaluate Offline & Issue Signed Receipt
                  </button>
                </div>
              )}

              <div className="space-y-2">
                {presets.map((preset) => {
                  const selected = !showCustom && selectedPresetId === preset.id;
                  const isBenign = preset.expectedVerdict === 'ALLOW';
                  return (
                    <button
                      key={preset.id}
                      onClick={() => handleSelectPreset(preset.id)}
                      className={`group w-full rounded-xl border p-3 text-left transition ${
                        selected
                          ? isBenign
                            ? 'border-emerald-400/70 bg-emerald-950/25 shadow-lg shadow-emerald-500/5'
                            : 'border-cyan-400/80 bg-[#121a27] shadow-lg shadow-cyan-500/10'
                          : 'border-slate-800/90 bg-[#0d121b] hover:border-slate-600'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`rounded px-1.5 py-0.5 font-mono-tight text-[10px] font-bold ${
                            isBenign
                              ? 'bg-emerald-500/20 text-emerald-300'
                              : 'bg-red-500/15 text-red-300'
                          }`}
                        >
                          {preset.badge}
                        </span>
                        <span className="font-mono-tight text-[10px] text-slate-400">
                          {preset.incidentDollar}
                        </span>
                      </div>
                      <div className="mt-1.5 flex items-start justify-between gap-2">
                        <div className="text-xs font-semibold leading-snug text-slate-100">
                          {preset.title}
                        </div>
                        <ChevronRight
                          className={`mt-0.5 h-4 w-4 shrink-0 transition ${
                            selected ? 'text-cyan-400 translate-x-0.5' : 'text-slate-600 group-hover:text-slate-400'
                          }`}
                        />
                      </div>
                    </button>
                  );
                })}
              </div>
            </aside>

            {/* Right Hero Verdict & Split-Screen Workspace */}
            <section className="lg:col-span-8">
              <VerdictPanel verdict={currentVerdict} koreanStory={currentStory} />
            </section>
          </div>
        )}

        {activeTab === 'live-solana' && (
          <LiveSolanaPanel
            policyProfileId={policyProfileId}
            onNewVerdict={handleExternalVerdict}
            sampleSolanaTxs={sampleSolanaTxs}
          />
        )}

        {activeTab === 'evidence' && (
          <EvidenceVerifierPanel
            cleanPack={evidencePack}
            pinnedSignerPubKeyHex={initialData.pubKey || DEFAULT_DEMO_SIGNER_PUBKEY_HEX}
          />
        )}

        {activeTab === 'benchmark' && <BenchmarkAndThreatPanel />}
      </main>

      {/* Footer */}
      <footer className="mt-12 border-t border-slate-800/80 py-5">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2 px-4 text-xs text-slate-500 sm:px-6">
          <div className="flex items-center gap-2">
            <Activity className="h-3.5 w-3.5 text-cyan-500" />
            <span>
              ProofGate — Busan Blockchain Hackathon 2026 (Track 03: Secure the Chain)
            </span>
          </div>
          <div className="font-mono-tight text-[11px]">
            MIT License · Zero Custody · Zero LLM in Decision Path · Solana + EVM + Sui/Move + x402
          </div>
        </div>
      </footer>
    </div>
  );
}
