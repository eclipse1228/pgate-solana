'use client';

import React, { useState } from 'react';
import { Activity, Loader2, Radio, Search, ShieldCheck } from 'lucide-react';
import type { NormalizedVerdict, PolicyProfileId } from '@proofgate/core';
import { VerdictPanel } from './VerdictPanel';

interface LiveSolanaPanelProps {
  policyProfileId: PolicyProfileId;
  onNewVerdict: (verdict: NormalizedVerdict) => void;
  sampleSolanaTxs: Array<{ label: string; base64: string; intent: string; expected: string[] }>;
}

const LIVE_MINT_PRESETS = [
  {
    label: 'PYUSD (Mainnet Token-2022 · PermanentDelegate)',
    address: '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo',
    cluster: 'mainnet-beta' as const,
  },
  {
    label: 'USDC (Mainnet SPL · Clean Baseline)',
    address: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    cluster: 'mainnet-beta' as const,
  },
  {
    label: 'JUP (Mainnet SPL · Clean Baseline)',
    address: 'JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN',
    cluster: 'mainnet-beta' as const,
  },
];

export function LiveSolanaPanel({
  policyProfileId,
  onNewVerdict,
  sampleSolanaTxs,
}: LiveSolanaPanelProps) {
  const [mintAddress, setMintAddress] = useState(LIVE_MINT_PRESETS[0].address);
  const [mintCluster, setMintCluster] = useState<'mainnet-beta' | 'devnet' | 'surfpool-local'>('mainnet-beta');
  const [mintLoading, setMintLoading] = useState(false);
  const [mintError, setMintError] = useState<string | null>(null);
  const [mintVerdict, setMintVerdict] = useState<NormalizedVerdict | null>(null);

  const [txBase64, setTxBase64] = useState(sampleSolanaTxs[0]?.base64 ?? '');
  const [txIntent, setTxIntent] = useState(sampleSolanaTxs[0]?.intent ?? 'Live Devnet Pre-Sign Check');
  const [txExpected, setTxExpected] = useState<string[]>(sampleSolanaTxs[0]?.expected ?? []);
  const [simCluster, setSimCluster] = useState<'devnet' | 'mainnet-beta' | 'surfpool-local'>('devnet');
  const [simLoading, setSimLoading] = useState(false);
  const [simError, setSimError] = useState<string | null>(null);
  const [simVerdict, setSimVerdict] = useState<NormalizedVerdict | null>(null);

  async function inspectLiveMint(addr = mintAddress, cluster = mintCluster) {
    setMintLoading(true);
    setMintError(null);
    try {
      const res = await fetch('/api/token2022', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mintAddress: addr, cluster, policyProfileId }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error ?? 'RPC lookup failed');
      setMintVerdict(json.verdict);
      onNewVerdict(json.verdict);
    } catch (e) {
      setMintError(e instanceof Error ? e.message : String(e));
    } finally {
      setMintLoading(false);
    }
  }

  async function runLiveSimulation() {
    setSimLoading(true);
    setSimError(null);
    try {
      const res = await fetch('/api/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          solanaTxBase64: txBase64,
          cluster: simCluster,
          policyProfileId,
          displayedIntent: txIntent,
          expectedActions: txExpected,
        }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error ?? 'Simulation failed');
      setSimVerdict(json.verdict);
      onNewVerdict(json.verdict);
    } catch (e) {
      setSimError(e instanceof Error ? e.message : String(e));
    } finally {
      setSimLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Live On-Chain Token-2022 Mint Inspector */}
      <div className="rounded-xl border border-cyan-500/30 bg-[#0d121b] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-bold text-white">
              <Radio className="h-4 w-4 text-cyan-400" />
              Live On-Chain Solana Token-2022 TLV & 2nd-Hop BPF Hook Inspector
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Fetches live on-chain mint bytes from Solana Mainnet-Beta / Devnet / Surfpool local fork and audits PermanentDelegate, TransferHook upgradeability, Mutable TransferFee, MintCloseAuthority, and DefaultAccountState.
            </p>
          </div>
          <span className="rounded-full border border-cyan-500/40 bg-cyan-950/50 px-2.5 py-1 font-mono-tight text-[11px] text-cyan-300">
            LIVE SOLANA RPC
          </span>
        </div>

        <div className="mt-3 flex flex-wrap gap-2">
          {LIVE_MINT_PRESETS.map((p) => (
            <button
              key={p.address}
              onClick={() => {
                setMintAddress(p.address);
                setMintCluster(p.cluster);
                void inspectLiveMint(p.address, p.cluster);
              }}
              className="rounded-lg border border-slate-700 bg-slate-900/90 px-3 py-1.5 text-xs text-slate-200 transition hover:border-cyan-400 hover:text-cyan-200"
            >
              {p.label}
            </button>
          ))}
        </div>

        <div className="mt-3 flex flex-col gap-2 sm:flex-row">
          <input
            value={mintAddress}
            onChange={(e) => setMintAddress(e.target.value)}
            placeholder="Paste ANY Solana Mainnet/Devnet Mint Address (e.g., Busan RWA/STO mint)..."
            className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono-tight text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
          />
          <select
            value={mintCluster}
            onChange={(e) => setMintCluster(e.target.value as 'mainnet-beta' | 'devnet' | 'surfpool-local')}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
          >
            <option value="mainnet-beta">Solana Mainnet-Beta</option>
            <option value="devnet">Solana Devnet</option>
            <option value="surfpool-local">Surfpool Local (Localhost Only · 127.0.0.1:8899)</option>
          </select>
          <button
            onClick={() => void inspectLiveMint()}
            disabled={mintLoading}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-bold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
          >
            {mintLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
            Inspect Live Mint
          </button>
        </div>

        {mintError && (
          <div className="mt-3 rounded-lg border border-red-500/40 bg-red-950/40 p-3 text-xs text-red-200">
            {mintError}
          </div>
        )}

        {mintVerdict && (
          <div className="mt-4">
            <VerdictPanel verdict={mintVerdict} />
          </div>
        )}
      </div>

      {/* Live Solana Devnet / Surfpool Pre-Sign Simulation */}
      <div className="rounded-xl border border-slate-800 bg-[#0d121b] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-bold text-white">
              <Activity className="h-4 w-4 text-emerald-400" />
              Live Solana Devnet / Surfpool `simulateTransaction` + CPI Inner-Instruction Audit
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Runs static wire decode first, then enriches with live RPC simulation (`sigVerify: false`, `innerInstructions: true`, pre/post owner & SPL layout diff). Monotonic fail-closed: simulation can NEVER downgrade a static REJECT.
            </p>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap gap-2">
          {sampleSolanaTxs.map((s) => (
            <button
              key={s.label}
              onClick={() => {
                setTxBase64(s.base64);
                setTxIntent(s.intent);
                setTxExpected(s.expected);
              }}
              className="rounded-lg border border-slate-700 bg-slate-900/80 px-2.5 py-1 text-xs text-slate-300 hover:border-emerald-400 hover:text-emerald-200"
            >
              Load: {s.label}
            </button>
          ))}
        </div>

        <div className="mt-3 space-y-2">
          <input
            value={txIntent}
            onChange={(e) => setTxIntent(e.target.value)}
            placeholder="Declared UI Intent..."
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
          />
          <textarea
            rows={3}
            value={txBase64}
            onChange={(e) => setTxBase64(e.target.value)}
            placeholder="Paste unsigned base64 Solana Legacy or Versioned v0 transaction..."
            className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono-tight text-xs text-slate-200"
          />
          <div className="flex flex-wrap items-center justify-between gap-2">
            <select
              value={simCluster}
              onChange={(e) => setSimCluster(e.target.value as 'devnet' | 'mainnet-beta' | 'surfpool-local')}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
            >
              <option value="devnet">Solana Devnet RPC</option>
              <option value="mainnet-beta">Solana Mainnet-Beta RPC</option>
              <option value="surfpool-local">Surfpool Local Mainnet Fork (Localhost Only · 127.0.0.1:8899)</option>
            </select>
            <button
              onClick={() => void runLiveSimulation()}
              disabled={simLoading}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-bold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              {simLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
              Run Static Gate + Live RPC Simulation
            </button>
          </div>
        </div>

        {simError && (
          <div className="mt-3 rounded-lg border border-red-500/40 bg-red-950/40 p-3 text-xs text-red-200">
            {simError}
          </div>
        )}

        {simVerdict && (
          <div className="mt-4 space-y-3">
            {simVerdict.simulation && (
              <div className="rounded-lg border border-slate-700 bg-slate-950/90 p-3 font-mono-tight text-[11px] text-slate-300">
                <div className="flex flex-wrap gap-4 text-cyan-300">
                  <span>Cluster: {simVerdict.simulation.cluster}</span>
                  <span>CU Consumed: {simVerdict.simulation.unitsConsumed ?? 0}</span>
                  <span>Zero-Delta Mask: {String(simVerdict.simulation.simulatedBalanceDeltaZero)}</span>
                  <span>TOCTOU Warning: {String(simVerdict.simulation.toctouWarning)}</span>
                </div>
                {simVerdict.simulation.logs.length > 0 && (
                  <pre className="mt-2 max-h-32 overflow-auto text-[10px] text-slate-400">
                    {simVerdict.simulation.logs.join('\n')}
                  </pre>
                )}
              </div>
            )}
            <VerdictPanel verdict={simVerdict} />
          </div>
        )}
      </div>
    </div>
  );
}
