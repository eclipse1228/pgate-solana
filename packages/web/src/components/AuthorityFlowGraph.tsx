'use client';

import React, { useMemo } from 'react';
import {
  Background,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import { AlertOctagon, Cpu, KeyRound, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { NormalizedVerdict } from '@proofgate/core';
import { cn, truncateMiddle } from '@/lib/cn';
import { useLang } from './i18n';

interface FlowNodeData extends Record<string, unknown> {
  kind: 'signer' | 'program' | 'authority';
  title: string;
  subtitle: string;
  risk: 'SAFE' | 'WARN' | 'CRITICAL';
  filterTerm: string;
  badge?: string;
}

type SocFlowNode = Node<FlowNodeData, 'socNode'>;

function SocCustomNode({ data, selected }: NodeProps<SocFlowNode>) {
  const isCritical = data.risk === 'CRITICAL' || data.kind === 'authority';
  const isWarn = data.risk === 'WARN' && !isCritical;

  const cardCls = isCritical
    ? 'border-red-500/45 border-l-[3px] border-l-[#F05252] bg-[#0E121A] text-red-100'
    : isWarn
      ? 'border-amber-500/45 border-l-[3px] border-l-[#F5A623] bg-[#0E121A] text-amber-100'
      : data.kind === 'signer'
        ? 'border-white/20 border-l-[3px] border-l-cyan-400 bg-[#151B26] text-white'
        : 'border-emerald-500/35 border-l-[3px] border-l-emerald-400 bg-[#0E121A] text-emerald-100';

  const Icon =
    data.kind === 'authority'
      ? AlertOctagon
      : data.kind === 'signer'
        ? KeyRound
        : isCritical
          ? ShieldAlert
          : isWarn
            ? Cpu
            : ShieldCheck;

  return (
    <div
      className={cn(
        'w-[248px] rounded-xl border px-3.5 py-2.5 shadow-md transition cursor-pointer hover:bg-[#151B26]',
        cardCls,
        selected && 'ring-1 ring-cyan-400/80'
      )}
    >
      <Handle
        type="target"
        position={Position.Top}
        className="!h-1.5 !w-1.5 !border-0 !bg-slate-500"
      />
      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 text-[11px] font-bold tracking-tight truncate">
          <Icon
            className={cn(
              'h-3.5 w-3.5 shrink-0',
              isCritical
                ? 'text-red-400'
                : isWarn
                  ? 'text-amber-400'
                  : data.kind === 'signer'
                    ? 'text-cyan-400'
                    : 'text-emerald-400'
            )}
          />
          <span className="truncate">{data.title}</span>
        </span>
        {data.badge && (
          <span
            className={cn(
              'shrink-0 rounded-md px-1.5 py-0.5 font-mono-tight text-[9px] font-bold',
              isCritical
                ? 'bg-red-500/20 text-red-300'
                : isWarn
                  ? 'bg-amber-500/20 text-amber-300'
                  : 'bg-white/[0.08] text-slate-300'
            )}
          >
            {data.badge}
          </span>
        )}
      </div>
      <div className="mt-1.5 truncate font-mono-tight text-[11px] text-slate-300">
        {data.subtitle}
      </div>
      <Handle
        type="source"
        position={Position.Bottom}
        className="!h-1.5 !w-1.5 !border-0 !bg-slate-500"
      />
    </div>
  );
}

const NODE_TYPES = { socNode: SocCustomNode };

interface AuthorityFlowGraphProps {
  verdict: NormalizedVerdict;
  activeNodeFilter: string | null;
  onSelectNodeFilter: (term: string | null) => void;
}

export function AuthorityFlowGraph({
  verdict,
  activeNodeFilter,
  onSelectNodeFilter,
}: AuthorityFlowGraphProps) {
  const { t } = useLang();

  const { nodes, edges } = useMemo(() => {
    const builtNodes: SocFlowNode[] = [];
    const builtEdges: Edge[] = [];
    const colSpacing = 280;
    const rowSpacing = 98;

    // Tier 0: Root Subject
    const rootLabel = verdict.squadsReport?.multisigPda
      ? 'SQUADS v4'
      : verdict.token2022Report
        ? 'TOKEN-2022'
        : verdict.anchorIdlReport
          ? 'ANCHOR IDL'
          : verdict.chain.toUpperCase();

    const rootSub = verdict.squadsReport?.vaultTransactionPda
      ? truncateMiddle(verdict.squadsReport.vaultTransactionPda, 6, 5)
      : verdict.token2022Report?.mintAddress
        ? truncateMiddle(verdict.token2022Report.mintAddress, 6, 5)
        : verdict.originDomain ?? truncateMiddle(verdict.payloadHash, 6, 6);

    builtNodes.push({
      id: 'root',
      type: 'socNode',
      position: { x: 0, y: 0 },
      data: {
        kind: 'signer',
        title: rootLabel,
        subtitle: rootSub,
        risk: verdict.verdict === 'REJECT' ? 'WARN' : 'SAFE',
        filterTerm: '',
        badge: 'ROOT',
      },
    });

    // Group trace nodes by tier so every tier can be horizontally centered around x = 0
    const traceSlice = verdict.trace.slice(0, 8);
    const tierNodes = new Map<number, Array<{ idx: number; nodeId: string }>>();
    let maxTier = 1;

    traceSlice.forEach((tr, i) => {
      const tier = Math.min(Math.max(1, tr.depth + 1), 3);
      if (tier > maxTier) maxTier = tier;
      const list = tierNodes.get(tier) ?? [];
      list.push({ idx: i, nodeId: `trace-${i}` });
      tierNodes.set(tier, list);
    });

    for (const [tier, list] of tierNodes.entries()) {
      const offset = ((list.length - 1) * colSpacing) / 2;
      list.forEach(({ idx, nodeId }, posInTier) => {
        const tr = traceSlice[idx];
        const isCrit = tr.risk === 'CRITICAL';
        const isWarn = tr.risk === 'WARN';

        builtNodes.push({
          id: nodeId,
          type: 'socNode',
          position: { x: posInTier * colSpacing - offset, y: tier * rowSpacing },
          data: {
            kind: 'program',
            title: tr.program,
            subtitle: tr.action,
            risk: tr.risk,
            filterTerm: tr.program,
            badge: tr.depth > 0 ? `CPI d${tr.depth}` : `IX #${idx + 1}`,
          },
        });

        let sourceId = 'root';
        if (tier > 1) {
          for (let j = idx - 1; j >= 0; j--) {
            const prevTier = Math.min(Math.max(1, traceSlice[j].depth + 1), 3);
            if (prevTier < tier) {
              sourceId = `trace-${j}`;
              break;
            }
          }
        }

        builtEdges.push({
          id: `e-${sourceId}-${nodeId}`,
          source: sourceId,
          target: nodeId,
          animated: isCrit,
          style: {
            stroke: isCrit ? '#F05252' : isWarn ? '#F5A623' : '#475569',
            strokeWidth: isCrit ? 2 : 1.35,
          },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            color: isCrit ? '#F05252' : isWarn ? '#F5A623' : '#475569',
            width: 14,
            height: 14,
          },
        });
      });
    }

    // Bottom Authority Mutation Tier (centered around x = 0)
    const authTier = maxTier + 1;
    const authSlice = verdict.authorityChanges.slice(0, 5);
    const authOffset = ((authSlice.length - 1) * colSpacing) / 2;

    authSlice.forEach((ac, idx) => {
      const nodeId = `auth-${idx}`;
      builtNodes.push({
        id: nodeId,
        type: 'socNode',
        position: { x: idx * colSpacing - authOffset, y: authTier * rowSpacing },
        data: {
          kind: 'authority',
          title: ac.authorityType,
          subtitle: `→ ${truncateMiddle(ac.newAuthority, 6, 5)}`,
          risk: 'CRITICAL',
          filterTerm: ac.authorityType,
          badge: ac.zeroBalanceDeltaMasking ? '$0 MASK' : 'AUTH',
        },
      });

      const critIdx = traceSlice.findIndex((tr) => tr.risk === 'CRITICAL');
      const src =
        critIdx >= 0
          ? `trace-${critIdx}`
          : traceSlice.length > 0
            ? `trace-${Math.min(idx, traceSlice.length - 1)}`
            : 'root';

      builtEdges.push({
        id: `e-${src}-${nodeId}`,
        source: src,
        target: nodeId,
        animated: true,
        style: {
          stroke: '#F05252',
          strokeWidth: 2,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: '#F05252',
          width: 14,
          height: 14,
        },
      });
    });

    return { nodes: builtNodes, edges: builtEdges };
  }, [verdict]);

  return (
    <div className="flex h-full min-h-[240px] flex-col bg-[#07090E] overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] bg-[#0E121A] px-4 py-2.5">
        <div className="flex items-center gap-2.5">
          <span className="text-xs font-bold tracking-tight text-white">
            {t('권한 · CPI 호출 흐름 그래프', 'Authority & CPI Flow Graph')}
          </span>
          <span className="rounded-md border border-white/[0.08] bg-[#07090E] px-2 py-0.5 font-mono-tight text-[10px] text-slate-400">
            {nodes.length}N · {edges.length}E
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-[10px] text-slate-400">
          <div className="hidden sm:flex items-center gap-2.5">
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-cyan-400" />
              {t('시작점', 'Root')}
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              {t('정상', 'Safe')}
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-amber-400" />
              {t('주의', 'Warn')}
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-red-500" />
              {t('권한 탈취', 'Critical')}
            </span>
          </div>

          {activeNodeFilter ? (
            <button
              type="button"
              onClick={() => onSelectNodeFilter(null)}
              className="rounded-md border border-cyan-500/35 bg-cyan-500/12 px-2 py-0.5 font-mono-tight text-[10px] font-semibold text-cyan-200 hover:bg-cyan-500/20"
            >
              {t(`필터: ${activeNodeFilter} ×`, `Filter: ${activeNodeFilter} ×`)}
            </button>
          ) : (
            <span className="text-slate-500">
              {t('노드 클릭 → 아래 실행 추적 필터', 'Click node → filter trace below')}
            </span>
          )}
        </div>
      </div>

      <div className="relative flex-1 min-h-[190px]">
        <ReactFlow
          key={`${verdict.payloadHash}-${verdict.trace.length}-${verdict.authorityChanges.length}`}
          nodes={nodes}
          edges={edges}
          nodeTypes={NODE_TYPES}
          forceColorMode="dark"
          nodesDraggable={false}
          nodesConnectable={false}
          elementsSelectable={true}
          panOnScroll={false}
          zoomOnScroll={false}
          fitView
          fitViewOptions={{ padding: 0.18, maxZoom: 1.05 }}
          onNodeClick={(_, node) => {
            const term = (node.data as FlowNodeData).filterTerm;
            onSelectNodeFilter(term ? (activeNodeFilter === term ? null : term) : null);
          }}
        >
          <Background color="rgba(255,255,255,0.05)" gap={20} size={1} />
        </ReactFlow>
      </div>
    </div>
  );
}
