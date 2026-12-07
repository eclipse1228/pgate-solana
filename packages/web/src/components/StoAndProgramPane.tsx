'use client';

import React, { useMemo, useState } from 'react';
import * as Collapsible from '@radix-ui/react-collapsible';
import {
  flexRender,
  tableFeatures,
  useTable,
  type ColumnDef,
} from '@tanstack/react-table';
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  FileCode2,
  FileJson,
  GitBranch,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Upload,
} from 'lucide-react';
import { toast } from 'sonner';
import type {
  AnchorIdlFindingDetail,
  NormalizedVerdict,
  StoIssuanceChecklist,
} from '@proofgate/core';
import { cn, truncateMiddle } from '@/lib/cn';
import {
  GITHUB_ACTIONS_CI_YAML,
  LIVE_ADDRESSES,
  SAFE_ANCHOR_IDL,
  VULNERABLE_ANCHOR_IDL,
} from '@/lib/soc-fixtures';
import { useLang } from './i18n';

const TABLE_FEATURES = tableFeatures({});

interface StoAndProgramPaneProps {
  verdict: NormalizedVerdict;
  loading: boolean;
  onRunOmni: (input: string, label?: string) => Promise<void>;
  onRunIdlJson: (idlJson: Record<string, unknown>, label?: string) => Promise<void>;
  onRunBusanStoFixture: () => Promise<void>;
}

export function StoAndProgramPane({
  verdict,
  loading,
  onRunOmni,
  onRunIdlJson,
  onRunBusanStoFixture,
}: StoAndProgramPaneProps) {
  const { lang, t } = useLang();
  const [idlOpen, setIdlOpen] = useState(false);
  const [idlRaw, setIdlRaw] = useState('');
  const [expandedRow, setExpandedRow] = useState<string | null>(null);
  const [dragOver, setDragOver] = useState(false);

  const stoChecklist = verdict.stoIssuanceChecklist;
  const idlReport = verdict.anchorIdlReport;

  const stoColumns = useMemo<
    ColumnDef<typeof TABLE_FEATURES, StoIssuanceChecklist['rows'][number]>[]
  >(
    () => [
      {
        id: 'status',
        header: () => t('상태', 'STATUS'),
        accessorFn: (r) => r.status,
        cell: ({ row }) => {
          const st = row.original.status;
          return (
            <span
              className={cn(
                'inline-block rounded px-1.5 py-0.5 font-mono-tight text-[9px] font-bold',
                st === 'FAIL'
                  ? 'bg-red-500/20 text-red-300'
                  : st === 'WARN'
                    ? 'bg-amber-500/20 text-amber-300'
                    : 'bg-emerald-500/15 text-emerald-300'
              )}
            >
              {st}
            </span>
          );
        },
      },
      {
        id: 'label',
        header: () => t('점검 항목 (TLV / 권한)', 'CHECK ITEM (TLV / AUTHORITY)'),
        accessorFn: (r) => (lang === 'ko' ? r.labelKo : r.labelEn),
        cell: ({ row }) => (
          <span className="text-[11px] font-medium text-zinc-100">
            {lang === 'ko' ? row.original.labelKo : row.original.labelEn}
          </span>
        ),
      },
      {
        id: 'value',
        header: () => t('온체인 값', 'ON-CHAIN VALUE'),
        accessorFn: (r) => r.value,
        cell: ({ row }) => (
          <span className="font-mono-tight text-[10px] text-zinc-300 truncate block max-w-[200px]">
            {row.original.value}
          </span>
        ),
      },
      {
        id: 'note',
        header: () => t('심사 소견', 'RATIONALE'),
        accessorFn: (r) => (lang === 'ko' ? r.noteKo : r.noteEn),
        cell: ({ row }) => (
          <span className="text-[11px] text-zinc-400 truncate block max-w-[260px]">
            {lang === 'ko' ? row.original.noteKo : row.original.noteEn}
          </span>
        ),
      },
    ],
    [lang, t]
  );

  const idlColumns = useMemo<ColumnDef<typeof TABLE_FEATURES, AnchorIdlFindingDetail>[]>(
    () => [
      {
        id: 'severity',
        header: () => t('심각도', 'SEV'),
        accessorFn: (r) => r.severity,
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
        accessorFn: (r) => r.ruleCode,
        cell: ({ row }) => (
          <span className="font-mono-tight text-[10px] text-zinc-200">{row.original.ruleCode}</span>
        ),
      },
      {
        id: 'target',
        header: () => t('명령 · 계정', 'INSTRUCTION · ACCOUNT'),
        accessorFn: (r) => `${r.instruction ?? '*'}::${r.account ?? '*'}`,
        cell: ({ row }) => (
          <span className="font-mono-tight text-[10px] text-amber-300/90">
            {row.original.instruction ?? 'program'}
            {row.original.account ? ` :: ${row.original.account}` : ''}
          </span>
        ),
      },
      {
        id: 'mitigation',
        header: () => t('수정 권고', 'MITIGATION'),
        accessorFn: (r) => r.mitigation,
        cell: ({ row }) => (
          <span className="text-[11px] text-zinc-300 truncate block max-w-[280px]">
            {row.original.mitigation}
          </span>
        ),
      },
    ],
    [t]
  );

  const stoTable = useTable({
    features: TABLE_FEATURES,
    data: stoChecklist?.rows ?? [],
    columns: stoColumns,
  });

  const idlTable = useTable({
    features: TABLE_FEATURES,
    data: idlReport?.findings ?? [],
    columns: idlColumns,
  });

  async function handlePasteIdlSubmit() {
    const trimmed = idlRaw.trim();
    if (!trimmed) return;
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      await onRunIdlJson(parsed, t('커스텀 Anchor IDL 감사', 'Custom Anchor IDL Audit'));
      setIdlOpen(false);
    } catch {
      toast.error(t('유효한 JSON 형식이 아닙니다.', 'Invalid JSON format.'));
    }
  }

  function handleDropFile(e: React.DragEvent) {
    e.preventDefault();
    setDragOver(false);
    const file = e.dataTransfer.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = async () => {
      const text = String(reader.result ?? '');
      setIdlRaw(text);
      try {
        const parsed = JSON.parse(text) as Record<string, unknown>;
        await onRunIdlJson(parsed, `IDL: ${file.name}`);
        setIdlOpen(false);
      } catch {
        toast.error(t('드롭한 파일이 유효한 Anchor IDL JSON이 아닙니다.', 'Dropped file is not valid JSON.'));
      }
    };
    reader.readAsText(file);
  }

  function copyStr(s: string, msg: string) {
    navigator.clipboard?.writeText(s);
    toast.success(msg);
  }

  const cliSnippet =
    stoChecklist?.cliCommand ??
    (idlReport?.programId
      ? `pnpm --filter @proofgate/cli start -- watch-program ${idlReport.programId} --cluster mainnet`
      : 'pnpm --filter @proofgate/cli start -- audit-idl examples/anchor-idl-vulnerable.json --profile busan-sto-custody');

  return (
    <div className="flex h-full min-h-0 flex-col gap-2">
      {/* Quick-Load Action Strip */}
      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
        <button
          type="button"
          disabled={loading}
          onClick={() => onRunOmni(LIVE_ADDRESSES.PAXOS_PYUSD_MINT, 'Live Mainnet PYUSD')}
          className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-1 font-mono-tight text-[10px] font-medium text-amber-200 hover:bg-amber-500/20 disabled:opacity-50"
        >
          {t('Mainnet PYUSD (규제 공시)', 'Mainnet PYUSD (HOLD)')}
        </button>
        <button
          type="button"
          disabled={loading}
          onClick={() => onRunOmni(LIVE_ADDRESSES.CIRCLE_USDC_MINT, 'Live Mainnet USDC')}
          className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-1 font-mono-tight text-[10px] font-medium text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-50"
        >
          {t('Mainnet USDC (통과)', 'Mainnet USDC (LIST)')}
        </button>
        <button
          type="button"
          disabled={loading}
          onClick={onRunBusanStoFixture}
          className="rounded border border-red-500/35 bg-red-500/10 px-2 py-1 font-mono-tight text-[10px] font-medium text-red-200 hover:bg-red-500/20 disabled:opacity-50"
        >
          {t('Live Devnet 위장 포기 STO (8V5X…NuiJ)', 'Live Devnet Renouncement STO')}
        </button>
        <button
          type="button"
          disabled={loading}
          onClick={() => onRunOmni(LIVE_ADDRESSES.DRIFT_PROGRAM_ID, 'Live Drift BPF Upgradeable')}
          className="rounded border border-white/[0.12] bg-white/[0.04] px-2 py-1 font-mono-tight text-[10px] font-medium text-zinc-200 hover:bg-white/[0.09] disabled:opacity-50"
        >
          {t('Live Mainnet Drift BPF 감시 (dRiftyHA…)', 'Live Drift BPF Watch (dRiftyHA…)')}
        </button>
        <button
          type="button"
          disabled={loading}
          onClick={() => onRunIdlJson(VULNERABLE_ANCHOR_IDL, 'Vulnerable Anchor IDL')}
          className="rounded border border-red-500/35 bg-red-500/10 px-2 py-1 font-mono-tight text-[10px] font-medium text-red-200 hover:bg-red-500/20 disabled:opacity-50"
        >
          {t('취약 Anchor IDL (Loopscale/Sealevel)', 'Vulnerable Anchor IDL')}
        </button>
        <button
          type="button"
          disabled={loading}
          onClick={() => onRunIdlJson(SAFE_ANCHOR_IDL, 'Hardened Anchor IDL')}
          className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-1 font-mono-tight text-[10px] font-medium text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-50"
        >
          {t('안전 Anchor IDL 감사', 'Safe Anchor IDL')}
        </button>

        <button
          type="button"
          onClick={() => setIdlOpen((o) => !o)}
          className="ml-auto inline-flex items-center gap-1 rounded border border-white/[0.12] bg-white/[0.04] px-2 py-1 font-mono-tight text-[10px] text-zinc-200 hover:bg-white/[0.09]"
        >
          <Upload className="h-3 w-3" />
          {t('Anchor IDL JSON 붙여넣기/드롭', 'Paste / Drop IDL JSON')}
        </button>
      </div>

      {/* Collapsible Drag/Paste Custom Anchor IDL JSON */}
      <Collapsible.Root open={idlOpen} onOpenChange={setIdlOpen}>
        <Collapsible.Content>
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={handleDropFile}
            className={cn(
              'rounded-md border p-2.5 space-y-2 transition-colors',
              dragOver
                ? 'border-cyan-400/60 bg-cyan-950/20'
                : 'border-white/[0.09] bg-[#0c0c0f]'
            )}
          >
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 font-mono-tight text-[10px] uppercase text-zinc-300">
                <FileJson className="h-3.5 w-3.5 text-zinc-400" />
                {t('Anchor 0.30 / Legacy IDL JSON 직접 감사 (드래그&드롭 가능)', 'Audit Anchor 0.30 / Legacy IDL JSON (Drag & Drop supported)')}
              </span>
              <button
                type="button"
                onClick={handlePasteIdlSubmit}
                disabled={loading || !idlRaw.trim()}
                className="rounded bg-white px-2.5 py-1 font-mono-tight text-[10px] font-semibold text-zinc-950 hover:bg-zinc-200 disabled:opacity-40"
              >
                {t('9규칙 즉시 감사', 'Run 9-Rule Audit')}
              </button>
            </div>
            <textarea
              rows={3}
              value={idlRaw}
              onChange={(e) => setIdlRaw(e.target.value)}
              placeholder='{"address": "...", "metadata": {"name": "..."}, "instructions": [...]}'
              className="w-full rounded border border-white/[0.08] bg-[#09090b] p-2 font-mono-tight text-[11px] text-zinc-200 placeholder:text-zinc-600 focus:border-white/25 focus:outline-none"
            />
          </div>
        </Collapsible.Content>
      </Collapsible.Root>

      {/* Main Content Matrix: STO Preflight OR Anchor IDL Audit */}
      <div className="flex-1 min-h-0 flex flex-col rounded-md border border-white/[0.08] bg-[#0c0c0f] overflow-hidden">
        {stoChecklist ? (
          <>
            {/* Busan STO Preflight Header + Stamp */}
            <div className="flex shrink-0 items-center justify-between gap-3 border-b border-white/[0.08] bg-[#09090b] px-3 py-2">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="font-mono-tight text-[10px] uppercase tracking-wider text-zinc-400">
                    {t('부산 STO 상장·수탁 사전 심사 매트릭스', 'BUSAN STO PREFLIGHT MATRIX')}
                  </span>
                  <span className="font-mono-tight text-[10px] text-zinc-500">
                    {truncateMiddle(stoChecklist.mintAddress, 6, 6)} · {stoChecklist.cluster}
                  </span>
                  {verdict.token2022Report?.renouncementTheatreDetected && (
                    <span className="rounded border border-red-500/40 bg-red-500/15 px-1.5 py-0.5 font-mono-tight text-[9px] font-bold text-red-300">
                      RENOUNCEMENT THEATRE
                    </span>
                  )}
                </div>
                <p className="mt-0.5 text-[11px] text-zinc-300 truncate">
                  {lang === 'ko' ? stoChecklist.summaryKo : stoChecklist.summaryEn}
                </p>
              </div>
              <div
                className={cn(
                  'shrink-0 rounded border-2 px-3 py-1 font-mono-tight text-sm font-black tracking-wider',
                  stoChecklist.decision === 'DO_NOT_LIST'
                    ? 'border-red-500/70 bg-red-500/15 text-red-300'
                    : stoChecklist.decision === 'HOLD'
                      ? 'border-amber-400/70 bg-amber-500/15 text-amber-300'
                      : 'border-emerald-400/70 bg-emerald-500/15 text-emerald-300'
                )}
              >
                {stoChecklist.decision}
              </div>
            </div>

            {/* Expandable TanStack Table for STO TLV Rows */}
            <div className="flex-1 min-h-0 overflow-y-auto">
              <table className="w-full border-collapse text-left">
                <thead className="sticky top-0 z-10 bg-[#09090b] border-b border-white/[0.07]">
                  {stoTable.getHeaderGroups().map((hg) => (
                    <tr key={hg.id}>
                      <th className="w-6 px-2 py-1.5" />
                      {hg.headers.map((h) => (
                        <th
                          key={h.id}
                          className="px-2 py-1.5 font-mono-tight text-[10px] font-medium uppercase tracking-wider text-zinc-500"
                        >
                          {flexRender(h.column.columnDef.header, h.getContext())}
                        </th>
                      ))}
                    </tr>
                  ))}
                </thead>
                <tbody className="divide-y divide-white/[0.05]">
                  {stoTable.getRowModel().rows.map((row) => {
                    const rKey = `sto-${row.original.key}`;
                    const open = expandedRow === rKey;
                    return (
                      <React.Fragment key={rKey}>
                        <tr
                          onClick={() => setExpandedRow(open ? null : rKey)}
                          className="h-8 cursor-pointer hover:bg-white/[0.04]"
                        >
                          <td className="px-2 text-zinc-500">
                            {open ? (
                              <ChevronDown className="h-3 w-3" />
                            ) : (
                              <ChevronRight className="h-3 w-3" />
                            )}
                          </td>
                          {row.getAllCells().map((cell) => (
                            <td key={cell.id} className="px-2 py-1 align-middle">
                              {flexRender(cell.column.columnDef.cell, cell.getContext())}
                            </td>
                          ))}
                        </tr>
                        {open && (
                          <tr className="bg-[#09090b]">
                            <td colSpan={5} className="px-7 py-2 text-[11px] space-y-1">
                              <div className="font-mono-tight text-[10px] text-zinc-400">
                                KEY: {row.original.key} · RAW: {row.original.value}
                              </div>
                              <div className="text-zinc-200">
                                {lang === 'ko' ? row.original.noteKo : row.original.noteEn}
                              </div>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        ) : idlReport ? (
          <>
            {/* 9-Rule Anchor IDL / BPF Upgrade Authority Header */}
            <div className="flex shrink-0 items-center justify-between gap-3 border-b border-white/[0.08] bg-[#09090b] px-3 py-2">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <FileCode2 className="h-3.5 w-3.5 text-zinc-300" />
                  <span className="font-mono-tight text-[11px] font-semibold text-white">
                    {idlReport.programName}
                  </span>
                  <span className="rounded border border-white/10 bg-white/[0.04] px-1.5 py-0.5 font-mono-tight text-[9px] text-zinc-400">
                    IDL {idlReport.idlSpecVersion} · {idlReport.rulesEvaluated} RULES
                  </span>
                  {idlReport.upgradeAuthority && (
                    <span className="rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono-tight text-[9px] text-amber-200">
                      UPGRADE AUTH: {truncateMiddle(idlReport.upgradeAuthority, 5, 4)}
                    </span>
                  )}
                </div>
                <p className="mt-0.5 text-[10px] text-zinc-400 truncate">
                  {idlReport.scopeCaveat}
                </p>
              </div>
              <div
                className={cn(
                  'shrink-0 inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono-tight text-xs font-bold',
                  idlReport.findings.length > 0
                    ? 'border-red-500/50 bg-red-500/15 text-red-300'
                    : 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                )}
              >
                {idlReport.findings.length > 0 ? (
                  <>
                    <ShieldAlert className="h-3.5 w-3.5" />
                    {idlReport.findings.length} {t('건 적발', 'ISSUES')}
                  </>
                ) : (
                  <>
                    <ShieldCheck className="h-3.5 w-3.5" />
                    {t('9규칙 통과', '9/9 PASS')}
                  </>
                )}
              </div>
            </div>

            <div className="flex-1 min-h-0 overflow-y-auto">
              {idlReport.findings.length === 0 ? (
                <div className="flex h-full flex-col items-center justify-center gap-1.5 p-6 text-center">
                  <CheckCircle2 className="h-6 w-6 text-emerald-400" />
                  <div className="text-xs font-semibold text-emerald-300">
                    {t(
                      '9개 결정론적 Anchor IDL / Sealevel 보안 규칙 100% 통과',
                      'Passed all 9 deterministic Anchor IDL / Sealevel security rules'
                    )}
                  </div>
                  <div className="font-mono-tight text-[10px] text-zinc-500">
                    {idlReport.instructionCount} instructions · {idlReport.accountStructCount} accounts audited
                  </div>
                </div>
              ) : (
                <table className="w-full border-collapse text-left">
                  <thead className="sticky top-0 z-10 bg-[#09090b] border-b border-white/[0.07]">
                    {idlTable.getHeaderGroups().map((hg) => (
                      <tr key={hg.id}>
                        <th className="w-6 px-2 py-1.5" />
                        {hg.headers.map((h) => (
                          <th
                            key={h.id}
                            className="px-2 py-1.5 font-mono-tight text-[10px] font-medium uppercase tracking-wider text-zinc-500"
                          >
                            {flexRender(h.column.columnDef.header, h.getContext())}
                          </th>
                        ))}
                      </tr>
                    ))}
                  </thead>
                  <tbody className="divide-y divide-white/[0.05]">
                    {idlTable.getRowModel().rows.map((row, idx) => {
                      const rKey = `idl-${row.original.ruleCode}-${idx}`;
                      const open = expandedRow === rKey;
                      return (
                        <React.Fragment key={rKey}>
                          <tr
                            onClick={() => setExpandedRow(open ? null : rKey)}
                            className="h-8 cursor-pointer hover:bg-white/[0.04]"
                          >
                            <td className="px-2 text-zinc-500">
                              {open ? (
                                <ChevronDown className="h-3 w-3" />
                              ) : (
                                <ChevronRight className="h-3 w-3" />
                              )}
                            </td>
                            {row.getAllCells().map((cell) => (
                              <td key={cell.id} className="px-2 py-1 align-middle">
                                {flexRender(cell.column.columnDef.cell, cell.getContext())}
                              </td>
                            ))}
                          </tr>
                          {open && (
                            <tr className="bg-[#09090b]">
                              <td colSpan={5} className="px-7 py-2 text-[11px] space-y-1">
                                <div className="font-semibold text-zinc-100">{row.original.title}</div>
                                <div className="text-zinc-400">{row.original.detail}</div>
                                <div className="font-mono-tight text-[10px] text-emerald-300">
                                  {t('수정 가이드:', 'Fix:')} {row.original.mitigation}
                                </div>
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </>
        ) : (
          <div className="flex flex-1 flex-col items-center justify-center gap-2 p-6 text-center">
            <div className="font-mono-tight text-xs text-zinc-300">
              {t(
                '상단 버튼에서 Mainnet PYUSD / USDC / 위장 포기 STO 민트 / Drift BPF / Anchor IDL을 선택하거나 JSON을 드롭하세요.',
                'Select a live Mainnet mint, Drift BPF program, or Anchor IDL above — or drop an IDL JSON file.'
              )}
            </div>
            <div className="font-mono-tight text-[10px] text-zinc-500">
              {t(`현재 활성 판정: ${verdict.headline}`, `Active verdict: ${verdict.headline}`)}
            </div>
          </div>
        )}

        {/* Bottom Copyable CLI + GitHub Actions CI Strip */}
        <div className="flex shrink-0 items-center justify-between gap-2 border-t border-white/[0.08] bg-[#09090b] px-3 py-1.5">
          <div className="flex items-center gap-2 min-w-0 font-mono-tight text-[10px] text-zinc-400">
            <Terminal className="h-3 w-3 shrink-0 text-zinc-500" />
            <span className="truncate">{cliSnippet}</span>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <button
              type="button"
              onClick={() => copyStr(cliSnippet, t('CLI 명령 복사 완료', 'Copied CLI command'))}
              className="inline-flex items-center gap-1 rounded border border-white/[0.1] bg-white/[0.04] px-2 py-0.5 font-mono-tight text-[10px] text-zinc-200 hover:bg-white/[0.09]"
            >
              <Copy className="h-2.5 w-2.5" /> CLI
            </button>
            <button
              type="button"
              onClick={() =>
                copyStr(
                  GITHUB_ACTIONS_CI_YAML,
                  t('.github/workflows/proofgate-audit.yml 복사됨', 'Copied .github/workflows/proofgate-audit.yml')
                )
              }
              className="inline-flex items-center gap-1 rounded border border-white/[0.1] bg-white/[0.04] px-2 py-0.5 font-mono-tight text-[10px] text-zinc-200 hover:bg-white/[0.09]"
            >
              <GitBranch className="h-2.5 w-2.5" />
              {t('CI YAML 복사', 'Copy CI YAML')}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
