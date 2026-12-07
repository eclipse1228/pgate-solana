'use client';

import React from 'react';
import * as Tooltip from '@radix-ui/react-tooltip';
import type { EvidenceReceipt, MerkleInclusionProof } from '@proofgate/core';
import { cn } from '@/lib/cn';

/**
 * Inline SVG Latency Sparkline (ring buffer of recent inspections)
 */
export function LatencySparkline({ values }: { values: number[] }) {
  const safe = values.length >= 2 ? values : [0.12, ...values, 0.14];
  const max = Math.max(...safe, 1);
  const min = Math.min(...safe, 0);
  const range = Math.max(max - min, 0.1);
  const w = 68;
  const h = 18;

  const points = safe
    .map((v, i) => {
      const x = (i / Math.max(1, safe.length - 1)) * (w - 4) + 2;
      const y = h - 2 - ((v - min) / range) * (h - 4);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');

  return (
    <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} className="overflow-visible">
      <polyline
        fill="none"
        stroke="#a1a1aa"
        strokeWidth="1.25"
        strokeLinejoin="round"
        strokeLinecap="round"
        points={points}
      />
    </svg>
  );
}

/**
 * 16-Cell Grafana-style Verdict Heatmap from evidencePack.receipts
 */
export function VerdictHeatmap16({
  receipts,
  onSelectSeq,
}: {
  receipts: EvidenceReceipt[];
  onSelectSeq?: (seq: number) => void;
}) {
  const last16 = receipts.slice(-16);
  const padded: Array<EvidenceReceipt | null> = [
    ...Array(Math.max(0, 16 - last16.length)).fill(null),
    ...last16,
  ];

  return (
    <Tooltip.Provider delayDuration={120}>
      <div className="flex items-center gap-[3px]" aria-label="16-cell verdict heatmap">
        {padded.map((r, idx) => {
          const colorCls = !r
            ? 'bg-zinc-800/70'
            : r.verdict === 'REJECT'
              ? 'bg-red-500/85 hover:bg-red-400'
              : r.verdict === 'HOLD'
                ? 'bg-amber-400/85 hover:bg-amber-300'
                : 'bg-emerald-400/85 hover:bg-emerald-300';

          if (!r) {
            return <span key={`empty-${idx}`} className={cn('h-3.5 w-2 rounded-[2px]', colorCls)} />;
          }

          return (
            <Tooltip.Root key={`cell-${r.seq}-${idx}`}>
              <Tooltip.Trigger asChild>
                <button
                  type="button"
                  onClick={() => onSelectSeq?.(r.seq)}
                  className={cn('h-3.5 w-2 rounded-[2px] transition-transform hover:scale-110', colorCls)}
                  aria-label={`Receipt #${r.seq} ${r.verdict}`}
                />
              </Tooltip.Trigger>
              <Tooltip.Portal>
                <Tooltip.Content
                  sideOffset={5}
                  className="z-50 max-w-[240px] rounded-md border border-white/15 bg-zinc-950 px-2.5 py-1.5 font-mono-tight text-[10px] text-zinc-200 shadow-xl"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-white">#{r.seq} · {r.verdict}</span>
                    <span className="text-cyan-400">{r.receiptHash.slice(0, 10)}…</span>
                  </div>
                  <div className="mt-0.5 truncate text-zinc-400">{r.headline}</div>
                </Tooltip.Content>
              </Tooltip.Portal>
            </Tooltip.Root>
          );
        })}
      </div>
    </Tooltip.Provider>
  );
}

/**
 * Custom SVG RFC 6962 Binary Merkle Inclusion Proof Tree
 * - Cyan (#22d3ee) reserved exclusively for active cryptographic proof path
 * - Muted slate/zinc for sibling hashes along auditPath
 */
export function MerkleTreeSvg({
  proof,
  valid,
}: {
  proof?: MerkleInclusionProof;
  valid: boolean;
}) {
  if (!proof) {
    return (
      <div className="flex h-[116px] items-center justify-center rounded border border-white/[0.06] bg-[#09090b] font-mono-tight text-[10px] text-zinc-500">
        Waiting for RFC 6962 Merkle proof…
      </div>
    );
  }

  const levels = Math.max(1, proof.auditPath.length);
  const displayLevels = Math.min(levels, 4);
  const svgW = 320;
  const svgH = 26 + displayLevels * 28 + 18;
  const pathStroke = valid ? '#22d3ee' : '#ef4444';
  const pathFill = valid ? 'rgba(34,211,238,0.12)' : 'rgba(239,68,68,0.16)';

  // Build bottom-up levels from leaf -> root
  // Level 0 at bottom = leaf + first sibling; Top = Root
  const rootY = 16;
  const stepY = displayLevels > 0 ? (svgH - 36) / displayLevels : 28;

  // Determine left/right orientation at each step using RFC 6962 bit logic
  const steps: Array<{
    siblingHash: string;
    activeOnLeft: boolean;
    y: number;
    parentY: number;
  }> = [];

  let fn = proof.leafIndex;
  let sn = Math.max(0, proof.treeSize - 1);
  for (let i = 0; i < displayLevels; i++) {
    const siblingHash = proof.auditPath[i] ?? proof.rootHash;
    const isRightChild = (fn & 1) === 1 || fn === sn;
    const y = svgH - 18 - i * stepY;
    const parentY = i === displayLevels - 1 ? rootY : svgH - 18 - (i + 1) * stepY;
    steps.push({
      siblingHash,
      activeOnLeft: !isRightChild,
      y,
      parentY,
    });
    if (isRightChild) {
      while ((fn & 1) === 0 && fn !== 0) {
        fn >>= 1;
        sn >>= 1;
      }
    }
    fn >>= 1;
    sn >>= 1;
  }

  const rootX = svgW / 2;

  return (
    <div className="rounded border border-cyan-500/20 bg-[#09090b] p-1.5">
      <svg
        viewBox={`0 0 ${svgW} ${svgH}`}
        className="w-full h-auto block"
        role="img"
        aria-label="RFC 6962 Merkle Inclusion Proof Tree"
      >
        <defs>
          <filter id="cyanGlow" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="1.8" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Draw edges + sibling nodes for each proof step */}
        {steps.map((st, idx) => {
          const spread = Math.max(46, 98 - idx * 14);
          const activeX = st.activeOnLeft ? rootX - spread * 0.55 : rootX + spread * 0.55;
          const siblingX = st.activeOnLeft ? rootX + spread * 0.55 : rootX - spread * 0.55;
          const nextActiveX =
            idx === steps.length - 1
              ? rootX
              : steps[idx + 1].activeOnLeft
                ? rootX - Math.max(46, 98 - (idx + 1) * 14) * 0.55
                : rootX + Math.max(46, 98 - (idx + 1) * 14) * 0.55;

          const activeLabel = idx === 0 ? `L#${proof.leafIndex} ${proof.leafHash.slice(0, 6)}` : `H${idx}`;
          const sibLabel = `S${idx} ${st.siblingHash.slice(0, 6)}`;

          return (
            <g key={`lvl-${idx}`}>
              {/* Sibling muted edge */}
              <line
                x1={siblingX}
                y1={st.y - 8}
                x2={nextActiveX}
                y2={st.parentY + 8}
                stroke="rgba(161,161,170,0.3)"
                strokeWidth="1"
                strokeDasharray="2 2"
              />
              {/* Active glowing cyan proof edge */}
              <line
                x1={activeX}
                y1={st.y - 8}
                x2={nextActiveX}
                y2={st.parentY + 8}
                stroke={pathStroke}
                strokeWidth="1.6"
                filter="url(#cyanGlow)"
              />

              {/* Sibling box */}
              <rect
                x={siblingX - 40}
                y={st.y - 8}
                width="80"
                height="16"
                rx="3"
                fill="rgba(24,24,27,0.9)"
                stroke="rgba(255,255,255,0.12)"
                strokeWidth="0.8"
              />
              <text
                x={siblingX}
                y={st.y + 3}
                textAnchor="middle"
                fill="#71717a"
                fontSize="8.5"
                fontFamily="monospace"
              >
                {sibLabel}
              </text>

              {/* Active proof node box */}
              <rect
                x={activeX - 44}
                y={st.y - 8}
                width="88"
                height="16"
                rx="3"
                fill={pathFill}
                stroke={pathStroke}
                strokeWidth="1"
              />
              <text
                x={activeX}
                y={st.y + 3}
                textAnchor="middle"
                fill={valid ? '#67e8f9' : '#fca5a5'}
                fontSize="8.5"
                fontWeight="600"
                fontFamily="monospace"
              >
                {activeLabel}
              </text>
            </g>
          );
        })}

        {/* Single-leaf tree special edge */}
        {proof.auditPath.length === 0 && (
          <line
            x1={rootX}
            y1={svgH - 22}
            x2={rootX}
            y2={rootY + 9}
            stroke={pathStroke}
            strokeWidth="1.6"
          />
        )}

        {/* Root Node (RFC 6962 Root) */}
        <rect
          x={rootX - 66}
          y={rootY - 9}
          width="132"
          height="18"
          rx="3"
          fill={pathFill}
          stroke={pathStroke}
          strokeWidth="1.25"
          filter="url(#cyanGlow)"
        />
        <text
          x={rootX}
          y={rootY + 3}
          textAnchor="middle"
          fill={valid ? '#22d3ee' : '#f87171'}
          fontSize="9"
          fontWeight="700"
          fontFamily="monospace"
        >
          ROOT {proof.rootHash.slice(0, 10)}… (N={proof.treeSize})
        </text>
      </svg>
    </div>
  );
}
