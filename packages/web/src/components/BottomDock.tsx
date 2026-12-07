'use client';

import React, { useMemo, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import {
  flexRender,
  tableFeatures,
  useTable,
  type ColumnDef,
} from '@tanstack/react-table';
import { ChevronDown, ChevronRight, FilterX } from 'lucide-react';
import type { EvidenceReceipt, NormalizedVerdict, ThreatFinding, TraceNode } from '@proofgate/core';
import { cn, truncateMiddle } from '@/lib/cn';
import { useLang } from './i18n';

const DOCK_FEATURES = tableFeatures({});

interface BottomDockProps {
  verdict: NormalizedVerdict;
  receipts: EvidenceReceipt[];
  nodeFilter: string | null;
  onClearNodeFilter: () => void;
}

export function BottomDock({
  verdict,
  receipts,
  nodeFilter,
  onClearNodeFilter,
}: BottomDockProps) {
  const { t } = useLang();
  const [tab, setTab] = useState<'findings' | 'trace' | 'events'>('findings');
  const [sevFilter, setSevFilter] = useState<'ALL' | 'CRITICAL' | 'HIGH'>('ALL');
  const [expandedKey, setExpandedKey] = useState<string | null>(null);

  const filteredFindings = useMemo(() => {
    return verdict.findings.filter((f) => {
      if (sevFilter === 'CRITICAL' && f.severity !== 'CRITICAL') return false;
      if (sevFilter === 'HIGH' && f.severity !== 'CRITICAL' && f.severity !== 'HIGH') return false;
      if (nodeFilter) {
        const hay = `${f.ruleCode} ${f.title} ${f.summary} ${f.technicalDetail} ${f.affectedAddress ?? ''}`.toLowerCase();
        if (!hay.includes(nodeFilter.toLowerCase())) return false;
      }
      return true;
    });
  }, [verdict.findings, sevFilter, nodeFilter]);

  const filteredTrace = useMemo(() => {
    return verdict.trace.filter((tr) => {
      if (!nodeFilter) return true;
      const hay = `${tr.program} ${tr.action} ${tr.detail} ${tr.target ?? ''}`.toLowerCase();
      return hay.includes(nodeFilter.toLowerCase());
    });
  }, [verdict.trace, nodeFilter]);

  const reversedReceipts = useMemo(() => [...receipts].reverse(), [receipts]);

  const findingColumns = useMemo<ColumnDef<typeof DOCK_FEATURES, ThreatFinding>[]>(
    () => [
      {
        id: 'severity',
        header: () => t('심각도', 'SEV'),
        accessorFn: (row) => row.severity,
        cell: ({ row }) => {
          const sev = row.original.severity;
          return (
            <span
              className={cn(
                'inline-block rounded px-1.5 py-0.5 font-mono-tight text-[9px] font-bold',
                sev === 'CRITICAL'
                  ? 'bg-red-500/20 text-red-300'
                  : sev === 'HIGH'
                    ? 'bg-amber-500/20 text-amber-300'
                    : 'bg-white/10 text-zinc-300'
              )}
            >
              {sev}
            </span>
          );
        },
      },
      {
        id: 'ruleCode',
        header: () => t('규칙 코드', 'RULE CODE'),
        accessorFn: (row) => row.ruleCode,
        cell: ({ row }) => (
          <span className="font-mono-tight text-[11px] text-zinc-200">{row.original.ruleCode}</span>
        ),
      },
      {
        id: 'title',
        header: () => t('탐지 내용', 'FINDING'),
        accessorFn: (row) => row.title,
        cell: ({ row }) => (
          <span className="text-[11px] text-zinc-300 truncate block max-w-[420px]">
            {row.original.title}
          </span>
        ),
      },
      {
        id: 'mask',
        header: () => t('속성', 'FLAG'),
        accessorFn: (row) => (row.zeroDeltaMasking ? '$0 MASK' : row.incidentId ?? '—'),
        cell: ({ row }) =>
          row.original.zeroDeltaMasking ? (
            <span className="rounded bg-red-500/20 px-1.5 py-0.5 font-mono-tight text-[9px] font-semibold text-red-300">
              $0 MASKING
            </span>
          ) : (
            <span className="font-mono-tight text-[10px] text-zinc-500">
              {row.original.incidentId ?? '—'}
            </span>
          ),
      },
    ],
    [t]
  );

  const traceColumns = useMemo<ColumnDef<typeof DOCK_FEATURES, TraceNode>[]>(
    () => [
      {
        id: 'depth',
        header: () => 'DEPTH',
        accessorFn: (r) => r.depth,
        cell: ({ row }) => (
          <span className="font-mono-tight text-[10px] text-zinc-500">
            {'·'.repeat(row.original.depth)}d{row.original.depth}
          </span>
        ),
      },
      {
        id: 'program',
        header: () => t('프로그램', 'PROGRAM'),
        accessorFn: (r) => r.program,
        cell: ({ row }) => (
          <span className="font-mono-tight text-[11px] text-zinc-100">{row.original.program}</span>
        ),
      },
      {
        id: 'action',
        header: () => t('명령', 'ACTION'),
        accessorFn: (r) => r.action,
        cell: ({ row }) => (
          <span className="font-mono-tight text-[11px] text-zinc-300">{row.original.action}</span>
        ),
      },
      {
        id: 'risk',
        header: () => t('위험도', 'RISK'),
        accessorFn: (r) => r.risk,
        cell: ({ row }) => (
          <span
            className={cn(
              'rounded px-1.5 py-0.5 font-mono-tight text-[9px] font-bold',
              row.original.risk === 'CRITICAL'
                ? 'bg-red-500/20 text-red-300'
                : row.original.risk === 'WARN'
                  ? 'bg-amber-500/20 text-amber-300'
                  : 'bg-emerald-500/15 text-emerald-300'
            )}
          >
            {row.original.risk}
          </span>
        ),
      },
    ],
    [t]
  );

  const eventColumns = useMemo<ColumnDef<typeof DOCK_FEATURES, EvidenceReceipt>[]>(
    () => [
      {
        id: 'seq',
        header: () => 'SEQ',
        accessorFn: (r) => r.seq,
        cell: ({ row }) => (
          <span className="font-mono-tight text-[10px] text-zinc-400">#{row.original.seq}</span>
        ),
      },
      {
        id: 'verdict',
        header: () => t('판정', 'VERDICT'),
        accessorFn: (r) => r.verdict,
        cell: ({ row }) => (
          <span
            className={cn(
              'rounded px-1.5 py-0.5 font-mono-tight text-[9px] font-bold',
              row.original.verdict === 'REJECT'
                ? 'bg-red-500/20 text-red-300'
                : row.original.verdict === 'HOLD'
                  ? 'bg-amber-500/20 text-amber-300'
                  : 'bg-emerald-500/15 text-emerald-300'
            )}
          >
            {row.original.verdict}
          </span>
        ),
      },
      {
        id: 'chain',
        header: () => 'CHAIN',
        accessorFn: (r) => r.chain,
        cell: ({ row }) => (
          <span className="font-mono-tight text-[10px] uppercase text-zinc-400">
            {row.original.chain}
          </span>
        ),
      },
      {
        id: 'headline',
        header: () => t('이벤트 요약', 'EVENT'),
        accessorFn: (r) => r.headline,
        cell: ({ row }) => (
          <span className="text-[11px] text-zinc-300 truncate block max-w-[360px]">
            {row.original.headline}
          </span>
        ),
      },
      {
        id: 'hash',
        header: () => 'RECEIPT',
        accessorFn: (r) => r.receiptHash,
        cell: ({ row }) => (
          <span className="font-mono-tight text-[10px] text-cyan-400">
            {truncateMiddle(row.original.receiptHash, 6, 4)}
          </span>
        ),
      },
    ],
    [t]
  );

  const findingsTable = useTable({
    features: DOCK_FEATURES,
    data: filteredFindings,
    columns: findingColumns,
  });

  const traceTable = useTable({
    features: DOCK_FEATURES,
    data: filteredTrace,
    columns: traceColumns,
  });

  const eventsTable = useTable({
    features: DOCK_FEATURES,
    data: reversedReceipts,
    columns: eventColumns,
  });

  return (
    <div className="flex h-[176px] shrink-0 flex-col border-t border-white/[0.08] bg-[#0c0c0f]">
      <Tabs.Root
        value={tab}
        onValueChange={(v) => {
          setTab(v as 'findings' | 'trace' | 'events');
          setExpandedKey(null);
        }}
        className="flex h-full flex-col min-h-0"
      >
        <div className="flex shrink-0 items-center justify-between border-b border-white/[0.07] px-2.5 py-1">
          <Tabs.List className="flex items-center gap-1">
            <Tabs.Trigger
              value="findings"
              className="rounded px-2 py-0.5 font-mono-tight text-[10px] font-semibold uppercase tracking-wider text-zinc-400 data-[state=active]:bg-white/[0.09] data-[state=active]:text-white"
            >
              {t(`정책 위반 Findings (${filteredFindings.length})`, `FINDINGS (${filteredFindings.length})`)}
            </Tabs.Trigger>
            <Tabs.Trigger
              value="trace"
              className="rounded px-2 py-0.5 font-mono-tight text-[10px] font-semibold uppercase tracking-wider text-zinc-400 data-[state=active]:bg-white/[0.09] data-[state=active]:text-white"
            >
              {t(`명령 추적 Trace (${filteredTrace.length})`, `TRACE (${filteredTrace.length})`)}
            </Tabs.Trigger>
            <Tabs.Trigger
              value="events"
              className="rounded px-2 py-0.5 font-mono-tight text-[10px] font-semibold uppercase tracking-wider text-zinc-400 data-[state=active]:bg-white/[0.09] data-[state=active]:text-white"
            >
              {t(`게이트 이벤트 Events (${receipts.length})`, `GATE EVENTS (${receipts.length})`)}
            </Tabs.Trigger>
          </Tabs.List>

          <div className="flex items-center gap-1.5">
            {nodeFilter && (
              <button
                type="button"
                onClick={onClearNodeFilter}
                className="inline-flex items-center gap-1 rounded border border-cyan-500/35 bg-cyan-500/10 px-1.5 py-0.5 font-mono-tight text-[10px] text-cyan-300"
              >
                <FilterX className="h-2.5 w-2.5" />
                {nodeFilter}
              </button>
            )}
            {tab === 'findings' && (
              <div className="flex items-center gap-0.5 rounded border border-white/[0.08] bg-[#09090b] p-0.5 font-mono-tight text-[9px]">
                {(['ALL', 'CRITICAL', 'HIGH'] as const).map((lvl) => (
                  <button
                    key={lvl}
                    type="button"
                    onClick={() => setSevFilter(lvl)}
                    className={cn(
                      'rounded px-1.5 py-0.5 transition',
                      sevFilter === lvl
                        ? 'bg-white/15 text-white font-semibold'
                        : 'text-zinc-500 hover:text-zinc-300'
                    )}
                  >
                    {lvl}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Findings Table */}
        <Tabs.Content value="findings" className="flex-1 min-h-0 overflow-y-auto">
          {filteredFindings.length === 0 ? (
            <div className="flex h-full items-center justify-center font-mono-tight text-[11px] text-emerald-400/80">
              {t('정책 위반 없음 · 0 Findings', 'Zero policy findings detected.')}
            </div>
          ) : (
            <table className="w-full border-collapse text-left">
              <thead className="sticky top-0 z-10 bg-[#09090b] border-b border-white/[0.07]">
                {findingsTable.getHeaderGroups().map((hg) => (
                  <tr key={hg.id}>
                    <th className="w-6 px-2 py-1" />
                    {hg.headers.map((h) => (
                      <th
                        key={h.id}
                        className="px-2 py-1 font-mono-tight text-[10px] font-medium uppercase tracking-wider text-zinc-500"
                      >
                        {flexRender(h.column.columnDef.header, h.getContext())}
                      </th>
                    ))}
                  </tr>
                ))}
              </thead>
              <tbody className="divide-y divide-white/[0.05]">
                {findingsTable.getRowModel().rows.map((row) => {
                  const key = `f-${row.original.id}-${row.id}`;
                  const open = expandedKey === key;
                  return (
                    <React.Fragment key={key}>
                      <tr
                        onClick={() => setExpandedKey(open ? null : key)}
                        className="h-7 cursor-pointer hover:bg-white/[0.04]"
                      >
                        <td className="px-2 text-zinc-500">
                          {open ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
                        </td>
                        {row.getAllCells().map((cell) => (
                          <td key={cell.id} className="px-2 py-0.5 align-middle">
                            {flexRender(cell.column.columnDef.cell, cell.getContext())}
                          </td>
                        ))}
                      </tr>
                      {open && (
                        <tr className="bg-[#09090b]">
                          <td colSpan={5} className="px-6 py-2 text-[11px] space-y-1">
                            <div className="text-zinc-300">{row.original.summary}</div>
                            <div className="font-mono-tight text-[10px] text-zinc-400">
                              {row.original.technicalDetail}
                            </div>
                            {row.original.mitigation && (
                              <div className="font-mono-tight text-[10px] text-emerald-300/90">
                                {t('권고 조치:', 'Mitigation:')} {row.original.mitigation}
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          )}
        </Tabs.Content>

        {/* Trace Table */}
        <Tabs.Content value="trace" className="flex-1 min-h-0 overflow-y-auto">
          <table className="w-full border-collapse text-left">
            <thead className="sticky top-0 z-10 bg-[#09090b] border-b border-white/[0.07]">
              {traceTable.getHeaderGroups().map((hg) => (
                <tr key={hg.id}>
                  <th className="w-6 px-2 py-1" />
                  {hg.headers.map((h) => (
                    <th
                      key={h.id}
                      className="px-2 py-1 font-mono-tight text-[10px] font-medium uppercase tracking-wider text-zinc-500"
                    >
                      {flexRender(h.column.columnDef.header, h.getContext())}
                    </th>
                  ))}
                </tr>
              ))}
            </thead>
            <tbody className="divide-y divide-white/[0.05]">
              {traceTable.getRowModel().rows.map((row) => {
                const key = `t-${row.id}`;
                const open = expandedKey === key;
                return (
                  <React.Fragment key={key}>
                    <tr
                      onClick={() => setExpandedKey(open ? null : key)}
                      className="h-7 cursor-pointer hover:bg-white/[0.04]"
                    >
                      <td className="px-2 text-zinc-500">
                        {open ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
                      </td>
                      {row.getAllCells().map((cell) => (
                        <td key={cell.id} className="px-2 py-0.5 align-middle">
                          {flexRender(cell.column.columnDef.cell, cell.getContext())}
                        </td>
                      ))}
                    </tr>
                    {open && (
                      <tr className="bg-[#09090b]">
                        <td colSpan={5} className="px-6 py-2 font-mono-tight text-[10px] text-zinc-300 space-y-0.5">
                          <div>{row.original.detail}</div>
                          {row.original.programId && (
                            <div className="text-zinc-500">Program ID: {row.original.programId}</div>
                          )}
                          {row.original.target && (
                            <div className="text-zinc-500">Target: {row.original.target}</div>
                          )}
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </Tabs.Content>

        {/* Gate Events Table */}
        <Tabs.Content value="events" className="flex-1 min-h-0 overflow-y-auto">
          <table className="w-full border-collapse text-left">
            <thead className="sticky top-0 z-10 bg-[#09090b] border-b border-white/[0.07]">
              {eventsTable.getHeaderGroups().map((hg) => (
                <tr key={hg.id}>
                  <th className="w-6 px-2 py-1" />
                  {hg.headers.map((h) => (
                    <th
                      key={h.id}
                      className="px-2 py-1 font-mono-tight text-[10px] font-medium uppercase tracking-wider text-zinc-500"
                    >
                      {flexRender(h.column.columnDef.header, h.getContext())}
                    </th>
                  ))}
                </tr>
              ))}
            </thead>
            <tbody className="divide-y divide-white/[0.05]">
              {eventsTable.getRowModel().rows.map((row) => {
                const key = `e-${row.original.seq}`;
                const open = expandedKey === key;
                return (
                  <React.Fragment key={key}>
                    <tr
                      onClick={() => setExpandedKey(open ? null : key)}
                      className="h-7 cursor-pointer hover:bg-white/[0.04]"
                    >
                      <td className="px-2 text-zinc-500">
                        {open ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
                      </td>
                      {row.getAllCells().map((cell) => (
                        <td key={cell.id} className="px-2 py-0.5 align-middle">
                          {flexRender(cell.column.columnDef.cell, cell.getContext())}
                        </td>
                      ))}
                    </tr>
                    {open && (
                      <tr className="bg-[#09090b]">
                        <td colSpan={6} className="px-6 py-2 font-mono-tight text-[10px] text-zinc-400 space-y-0.5">
                          <div>
                            TS: {row.original.timestampIso} · Profile: {row.original.policyProfileId}
                          </div>
                          <div className="text-cyan-300">
                            Receipt: {row.original.receiptHash}
                          </div>
                          <div>Rules: {row.original.ruleCodes.join(', ') || 'NONE'}</div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </Tabs.Content>
      </Tabs.Root>
    </div>
  );
}
