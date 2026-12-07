'use client';

import React, { useEffect, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import {
  CheckCircle2,
  Eye,
  LogOut,
  ShieldCheck,
  Sparkles,
  Wallet,
  X,
} from 'lucide-react';
import { isValidSolanaAddress } from '@proofgate/core';
import { truncateMiddle } from '@/lib/cn';
import { useLang } from './i18n';

export interface ConnectedWalletSession {
  address: string;
  providerLabel: string;
  kind: 'extension' | 'watch-only' | 'demo-session';
  clusterHint?: 'mainnet-beta' | 'devnet';
}

interface SolanaInjectedProvider {
  isPhantom?: boolean;
  isSolflare?: boolean;
  isBackpack?: boolean;
  publicKey?: { toBase58(): string } | null;
  connect: (opts?: { onlyIfTrusted?: boolean }) => Promise<{ publicKey?: { toBase58(): string } } | void>;
  disconnect?: () => Promise<void>;
}

interface DetectedProvider {
  id: string;
  name: string;
  provider: SolanaInjectedProvider;
}

function detectInjectedSolanaWallets(): DetectedProvider[] {
  if (typeof window === 'undefined') return [];
  const w = window as unknown as {
    phantom?: { solana?: SolanaInjectedProvider };
    solflare?: SolanaInjectedProvider;
    backpack?: { solana?: SolanaInjectedProvider };
    solana?: SolanaInjectedProvider;
  };
  const found: DetectedProvider[] = [];
  if (w.phantom?.solana) {
    found.push({ id: 'phantom', name: 'Phantom', provider: w.phantom.solana });
  }
  if (w.solflare) {
    found.push({ id: 'solflare', name: 'Solflare', provider: w.solflare });
  }
  if (w.backpack?.solana) {
    found.push({ id: 'backpack', name: 'Backpack', provider: w.backpack.solana });
  }
  if (found.length === 0 && w.solana) {
    found.push({
      id: 'solana',
      name: w.solana.isPhantom ? 'Phantom' : w.solana.isSolflare ? 'Solflare' : 'Solana Wallet',
      provider: w.solana,
    });
  }
  return found;
}

interface WalletConnectModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  session: ConnectedWalletSession | null;
  onConnect: (session: ConnectedWalletSession) => void;
  onDisconnect: () => void;
}

export const DEMO_WALLET_SESSIONS: ConnectedWalletSession[] = [
  {
    address: '39q7k6uS2hz5rzvkPdqxAyW7CNBYsJkVr58dEJz4ERhG',
    providerLabel: 'Demo Devnet STO Operator',
    kind: 'demo-session',
    clusterHint: 'devnet',
  },
  {
    address: '2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk',
    providerLabel: 'Mainnet Paxos Compliance Watch',
    kind: 'watch-only',
    clusterHint: 'mainnet-beta',
  },
];

export function WalletConnectModal({
  open,
  onOpenChange,
  session,
  onConnect,
  onDisconnect,
}: WalletConnectModalProps) {
  const { t } = useLang();
  const [providers, setProviders] = useState<DetectedProvider[]>([]);
  const [watchInput, setWatchInput] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [connectingId, setConnectingId] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setProviders(detectInjectedSolanaWallets());
      setError(null);
    }
  }, [open]);

  async function connectInjected(p: DetectedProvider) {
    setConnectingId(p.id);
    setError(null);
    try {
      const res = await p.provider.connect();
      const pk = res?.publicKey?.toBase58() ?? p.provider.publicKey?.toBase58();
      if (!pk) throw new Error('No public key returned by wallet extension.');
      onConnect({
        address: pk,
        providerLabel: p.name,
        kind: 'extension',
      });
      onOpenChange(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setConnectingId(null);
    }
  }

  function connectWatchAddress(e: React.FormEvent) {
    e.preventDefault();
    const cleaned = watchInput.trim();
    if (!isValidSolanaAddress(cleaned)) {
      setError(
        t(
          '유효한 솔라나 Base58 지갑 주소를 입력해 주세요.',
          'Please enter a valid Solana Base58 wallet address.'
        )
      );
      return;
    }
    setError(null);
    onConnect({
      address: cleaned,
      providerLabel: 'Watch-Only Address',
      kind: 'watch-only',
    });
    setWatchInput('');
    onOpenChange(false);
  }

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs" />
        <Dialog.Content className="fixed left-1/2 top-1/2 z-50 w-[94vw] max-w-[468px] -translate-x-1/2 -translate-y-1/2 overflow-hidden rounded-2xl border border-white/[0.12] bg-[#0E121A] text-slate-100 shadow-2xl">
          <div className="flex items-center justify-between border-b border-white/[0.08] bg-[#07090E] px-5 py-3.5">
            <div className="flex items-center gap-2">
              <Wallet className="h-4 w-4 text-cyan-400" />
              <Dialog.Title className="text-sm font-bold tracking-tight text-white">
                {t('비수탁 지갑 스캔 (읽기 전용)', 'Connect Solana Wallet (Read-Only)')}
              </Dialog.Title>
            </div>
            <Dialog.Close asChild>
              <button
                type="button"
                className="rounded-lg border border-white/[0.1] bg-[#151B26] p-1 text-slate-400 transition hover:border-white/25 hover:text-white"
                aria-label="Close wallet modal"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </Dialog.Close>
          </div>

          <div className="space-y-4 p-5">
            <div className="flex items-start gap-2.5 rounded-xl border border-emerald-500/25 bg-emerald-500/[0.07] px-3.5 py-2.5 text-xs leading-relaxed text-emerald-200">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
              <span>
                {t(
                  '100% 비수탁 · 서명 요청 없음. 공개키만 읽어 지갑 소유권(Assign 잠금)과 보유 Token-2022 영구 압류 권한을 실시간 검사합니다.',
                  '100% Non-Custodial · Zero signing requests. Reads only your public key to audit wallet owner integrity and held Token-2022 extensions.'
                )}
              </span>
            </div>

            {session && (
              <div className="flex items-center justify-between gap-2 rounded-xl border border-cyan-500/30 bg-cyan-500/[0.08] px-3.5 py-2.5">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 font-mono-tight text-[10px] text-cyan-300">
                    <CheckCircle2 className="h-3 w-3 shrink-0" />
                    <span className="truncate">{session.providerLabel}</span>
                    <span className="rounded bg-cyan-500/20 px-1.5 py-0.5 text-[9px] font-bold uppercase">
                      {session.kind === 'extension' ? 'LIVE' : session.kind === 'demo-session' ? 'DEMO' : 'WATCH'}
                    </span>
                  </div>
                  <div className="mt-0.5 font-mono-tight text-xs font-semibold text-white">
                    {truncateMiddle(session.address, 10, 8)}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    onDisconnect();
                    onOpenChange(false);
                  }}
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-red-500/35 bg-red-500/12 px-2.5 py-1.5 text-[11px] font-semibold text-red-200 transition hover:bg-red-500/20"
                >
                  <LogOut className="h-3 w-3" />
                  {t('해제', 'Disconnect')}
                </button>
              </div>
            )}

            {/* 1. Browser Wallet Extensions */}
            <div className="space-y-2">
              <div className="text-[11px] font-semibold text-slate-400">
                {t('브라우저 지갑 확장 (Phantom · Solflare · Backpack)', 'Browser Wallet Extensions')}
              </div>
              {providers.length > 0 ? (
                <div className="grid grid-cols-1 gap-1.5">
                  {providers.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      disabled={connectingId === p.id}
                      onClick={() => void connectInjected(p)}
                      className="flex items-center justify-between rounded-xl border border-white/[0.1] bg-[#151B26] px-3.5 py-2.5 text-left transition hover:border-cyan-400/50 hover:bg-[#1B2230]"
                    >
                      <span className="text-xs font-bold text-white">{p.name}</span>
                      <span className="rounded-md bg-emerald-500/15 px-2 py-0.5 font-mono-tight text-[10px] font-semibold text-emerald-300">
                        {connectingId === p.id ? t('연결 중…', 'Connecting…') : t('설치됨 · 연결', 'Detected · Connect')}
                      </span>
                    </button>
                  ))}
                </div>
              ) : (
                <div className="rounded-xl border border-dashed border-white/[0.1] bg-[#07090E] px-3.5 py-3 text-xs leading-relaxed text-slate-400">
                  {t(
                    '브라우저에 지갑 확장이 감지되지 않았습니다. 아래 Watch-Only 주소 입력이나 데모 지갑으로 바로 체험하세요.',
                    'No Phantom/Solflare extension detected. Paste any watch-only address or pick a Demo Session below.'
                  )}
                </div>
              )}
            </div>

            {/* 2. Watch-Only Address */}
            <form onSubmit={connectWatchAddress} className="space-y-2">
              <label className="block text-[11px] font-semibold text-slate-400">
                {t('읽기 전용 지갑 주소 직접 입력 (Watch-Only)', 'Watch-Only Solana Wallet Address')}
              </label>
              <div className="flex gap-2">
                <input
                  value={watchInput}
                  onChange={(e) => setWatchInput(e.target.value)}
                  placeholder={t('솔라나 공개키 붙여넣기 (예: 7Hk9…)', 'Paste your Solana pubkey…')}
                  className="min-w-0 flex-1 rounded-xl border border-white/[0.1] bg-[#07090E] px-3 py-2 font-mono-tight text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-400/50 focus:outline-none"
                />
                <button
                  type="submit"
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-white px-3.5 py-2 text-xs font-bold text-[#07090E] transition hover:bg-slate-200"
                >
                  <Eye className="h-3.5 w-3.5" />
                  {t('스캔', 'Scan')}
                </button>
              </div>
            </form>

            {/* 3. Instant Demo Sessions */}
            <div className="space-y-2">
              <div className="text-[11px] font-semibold text-slate-400">
                {t('원클릭 체험용 지갑 세션', 'Instant Demo Wallet Sessions')}
              </div>
              <div className="grid grid-cols-1 gap-2">
                {DEMO_WALLET_SESSIONS.map((demo) => (
                  <button
                    key={demo.address}
                    type="button"
                    onClick={() => {
                      onConnect(demo);
                      onOpenChange(false);
                    }}
                    className="flex items-center justify-between gap-2 rounded-xl border border-white/[0.08] bg-[#07090E] px-3.5 py-2.5 text-left transition hover:border-cyan-400/40 hover:bg-[#151B26]"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-100">
                        <Sparkles className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
                        <span className="truncate">{demo.providerLabel}</span>
                      </div>
                      <div className="mt-0.5 font-mono-tight text-[10px] text-slate-500">
                        {truncateMiddle(demo.address, 10, 8)} · {demo.clusterHint}
                      </div>
                    </div>
                    <span className="shrink-0 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2 py-1 font-mono-tight text-[10px] font-semibold text-cyan-300">
                      {t('연결 & 스캔', 'Scan')}
                    </span>
                  </button>
                ))}
              </div>
            </div>

            {error && (
              <div className="rounded-xl border border-red-500/35 bg-red-500/10 px-3 py-2 text-xs text-red-200">
                {error}
              </div>
            )}
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
