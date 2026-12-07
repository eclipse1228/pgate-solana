'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { Command, CornerDownLeft, Search, X } from 'lucide-react';

interface SpotlightCardProps {
  children: React.ReactNode;
  className?: string;
  accent?: 'neutral' | 'crimson' | 'emerald' | 'amber';
}

export function SpotlightCard({
  children,
  className = '',
  accent = 'neutral',
}: SpotlightCardProps) {
  const [pos, setPos] = useState({ x: 0, y: 0, active: false });

  const handleMove = useCallback((e: React.MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    setPos({ x: e.clientX - rect.left, y: e.clientY - rect.top, active: true });
  }, []);

  const glowColor =
    accent === 'crimson'
      ? 'rgba(239, 68, 68, 0.14)'
      : accent === 'emerald'
        ? 'rgba(16, 185, 129, 0.13)'
        : accent === 'amber'
          ? 'rgba(245, 158, 11, 0.13)'
          : 'rgba(255, 255, 255, 0.065)';

  const borderTone =
    accent === 'crimson'
      ? 'border-red-500/25'
      : accent === 'emerald'
        ? 'border-emerald-500/25'
        : accent === 'amber'
          ? 'border-amber-500/25'
          : 'border-white/[0.08]';

  return (
    <div
      onMouseMove={handleMove}
      onMouseLeave={() => setPos((p) => ({ ...p, active: false }))}
      className={`relative overflow-hidden rounded-2xl bg-[#111114] border ${borderTone} shadow-[inset_0_1px_0_0_rgba(255,255,255,0.06),0_16px_40px_-18px_rgba(0,0,0,0.8)] transition-colors ${className}`}
    >
      <div
        className="pointer-events-none absolute -inset-px transition-opacity duration-300"
        style={{
          opacity: pos.active ? 1 : 0,
          background: `radial-gradient(360px circle at ${pos.x}px ${pos.y}px, ${glowColor}, transparent 65%)`,
        }}
      />
      <div className="relative z-10">{children}</div>
    </div>
  );
}

interface StatusBarsProps {
  title: string;
  subtitle: string;
  totalBars?: number;
  statusLabel?: string;
}

export function StatusBars({
  title,
  subtitle,
  totalBars = 53,
  statusLabel = '100% Deterministic · 0 LLM',
}: StatusBarsProps) {
  const [hovered, setHovered] = useState<number | null>(null);

  return (
    <div className="rounded-xl border border-white/[0.07] bg-[#0c0c0f] p-3.5 shadow-[inset_0_1px_0_0_rgba(255,255,255,0.04)]">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2">
          <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.8)]" />
          <span className="font-medium text-zinc-200">{title}</span>
          <span className="text-zinc-500">· {subtitle}</span>
        </div>
        <span className="font-mono-tight text-[11px] text-emerald-400">
          {hovered !== null
            ? `Holdout Vector #${hovered + 1} · PASS (<0.15ms)`
            : statusLabel}
        </span>
      </div>

      <div className="mt-2.5 flex h-7 items-end gap-[3px]">
        {Array.from({ length: totalBars }).map((_, i) => {
          const isMaliciousSlot = i < 41;
          const isHov = hovered === i;
          return (
            <motion.div
              key={i}
              initial={{ scaleY: 0.2, opacity: 0 }}
              animate={{ scaleY: 1, opacity: 1 }}
              transition={{ delay: i * 0.008, duration: 0.25 }}
              onMouseEnter={() => setHovered(i)}
              onMouseLeave={() => setHovered(null)}
              className={`h-full flex-1 origin-bottom cursor-pointer rounded-[2px] transition-all duration-150 ${
                isHov
                  ? 'bg-white scale-y-110'
                  : isMaliciousSlot
                    ? 'bg-emerald-500/75 hover:bg-emerald-400'
                    : 'bg-zinc-500/65 hover:bg-zinc-300'
              }`}
            />
          );
        })}
      </div>

      <div className="mt-2 flex items-center justify-between font-mono-tight text-[10px] text-zinc-500">
        <span>41 Adversarial Malicious (100% Blocked)</span>
        <span>12 Benign Controls (0% FP)</span>
      </div>
    </div>
  );
}

export interface CommandItem {
  id: string;
  group: string;
  label: string;
  hint: string;
  onSelect: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  items: CommandItem[];
}

export function CommandPaletteModal({ open, onClose, items }: CommandPaletteProps) {
  const [query, setQuery] = useState('');

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key === 'Escape') onClose();
    }
    if (open) window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  const filtered = items.filter(
    (item) =>
      item.label.toLowerCase().includes(query.toLowerCase()) ||
      item.group.toLowerCase().includes(query.toLowerCase()) ||
      item.hint.toLowerCase().includes(query.toLowerCase())
  );

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          onClick={onClose}
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 px-4 pt-[12vh] backdrop-blur-sm"
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: -8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: -8 }}
            transition={{ type: 'spring', stiffness: 420, damping: 32 }}
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-xl overflow-hidden rounded-2xl border border-white/[0.12] bg-[#111114] shadow-2xl"
          >
            <div className="flex items-center gap-2.5 border-b border-white/[0.08] px-4 py-3">
              <Search className="h-4 w-4 text-zinc-500" />
              <input
                autoFocus
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Jump to scenario, live PYUSD RPC, tamper attack, or policy..."
                className="w-full bg-transparent text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none"
              />
              <button
                onClick={onClose}
                className="rounded-md p-1 text-zinc-500 hover:bg-white/[0.06] hover:text-zinc-200"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="max-h-80 overflow-y-auto p-2">
              {filtered.length === 0 ? (
                <div className="py-8 text-center text-xs text-zinc-500">
                  No matching commands.
                </div>
              ) : (
                filtered.map((item) => (
                  <button
                    key={item.id}
                    onClick={() => {
                      item.onSelect();
                      onClose();
                    }}
                    className="flex w-full items-center justify-between rounded-xl px-3 py-2.5 text-left transition hover:bg-white/[0.06]"
                  >
                    <div>
                      <div className="text-xs font-medium text-zinc-100">{item.label}</div>
                      <div className="mt-0.5 font-mono-tight text-[11px] text-zinc-500">
                        {item.group} · {item.hint}
                      </div>
                    </div>
                    <CornerDownLeft className="h-3.5 w-3.5 text-zinc-600" />
                  </button>
                ))
              )}
            </div>
            <div className="flex items-center justify-between border-t border-white/[0.06] bg-[#0c0c0f] px-4 py-2 font-mono-tight text-[10px] text-zinc-500">
              <span className="inline-flex items-center gap-1">
                <Command className="h-3 w-3" /> ProofGate Command Palette
              </span>
              <span>ESC to close</span>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
