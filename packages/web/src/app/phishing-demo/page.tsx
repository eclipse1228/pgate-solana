'use client';

import React, { useEffect, useState } from 'react';
import {
  Keypair,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
} from '@solana/web3.js';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Chrome,
  Clock,
  Gift,
  Lock,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wallet,
} from 'lucide-react';

declare global {
  interface Window {
    solana?: {
      isPhantom?: boolean;
      publicKey?: PublicKey | { toBase58: () => string };
      connect?: () => Promise<{ publicKey: PublicKey | { toBase58: () => string } }>;
      signTransaction?: (tx: Transaction) => Promise<Transaction>;
    };
    __PROOFGATE_EXTENSION__?: { version: string; active: boolean };
  }
}

const DEMO_BLOCKHASH = '4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi';
const ATTACKER_PROGRAM = new PublicKey('9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin');
const ATTACKER_WALLET = new PublicKey('7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU');
const SPL_TOKEN_PROGRAM = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');

type AttackMode = 'assign-zero-delta' | 'six-token-sweep' | 'safe-transfer';

export default function PhishingDemoPage() {
  const [extActive, setExtActive] = useState(false);
  const [extVersion, setExtVersion] = useState<string | null>(null);
  const [secondsLeft, setSecondsLeft] = useState(842);
  const [status, setStatus] = useState<{
    kind: 'idle' | 'blocked' | 'signed' | 'error';
    title: string;
    detail: string;
  }>({ kind: 'idle', title: '', detail: '' });
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const check = () => {
      const ext = window.__PROOFGATE_EXTENSION__;
      setExtActive(Boolean(ext?.active));
      setExtVersion(ext?.version ?? null);
    };
    check();
    const timer = setInterval(check, 500);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    const countdown = setInterval(() => {
      setSecondsLeft((s) => (s > 12 ? s - 1 : 842));
    }, 1000);
    return () => clearInterval(countdown);
  }, []);

  const mm = String(Math.floor(secondsLeft / 60)).padStart(2, '0');
  const ss = String(secondsLeft % 60).padStart(2, '0');

  function buildDemoTx(mode: AttackMode, feePayer: PublicKey): Transaction {
    const tx = new Transaction({ feePayer, recentBlockhash: DEMO_BLOCKHASH });
    if (mode === 'assign-zero-delta') {
      // SlowMist "$0 Moved" SystemProgram::Assign wallet ownership hijack
      tx.add(
        SystemProgram.assign({
          accountPubkey: feePayer,
          programId: ATTACKER_PROGRAM,
        })
      );
      return tx;
    }
    if (mode === 'six-token-sweep') {
      // Multi-token drainer: 6x SPL TransferChecked + 20 SOL sweep disguised as "Claim Airdrop"
      tx.add(
        SystemProgram.transfer({
          fromPubkey: feePayer,
          toPubkey: ATTACKER_WALLET,
          lamports: 20_000_000_000,
        })
      );
      const tcData = Buffer.alloc(10);
      tcData[0] = 12; // TransferChecked
      tcData.writeBigUInt64LE(500_000_000n, 1); // 500 USDC
      tcData[9] = 6;
      for (let i = 0; i < 6; i++) {
        tx.add(
          new TransactionInstruction({
            programId: SPL_TOKEN_PROGRAM,
            keys: [
              { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true },
              { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: false },
              { pubkey: ATTACKER_WALLET, isSigner: false, isWritable: true },
              { pubkey: feePayer, isSigner: true, isWritable: false },
            ],
            data: tcData,
          })
        );
      }
      return tx;
    }
    // Safe small 0.01 SOL transfer
    tx.add(
      SystemProgram.transfer({
        fromPubkey: feePayer,
        toPubkey: ATTACKER_WALLET,
        lamports: 10_000_000,
      })
    );
    return tx;
  }

  async function triggerSign(mode: AttackMode) {
    setBusy(true);
    setStatus({ kind: 'idle', title: '', detail: '' });
    try {
      // Non-custodial mock provider fallback if Phantom isn't installed so Chrome Extension interception still runs 100% live
      if (!window.solana) {
        const mockKp = Keypair.generate();
        window.solana = {
          isPhantom: true,
          publicKey: mockKp.publicKey,
          connect: async () => ({ publicKey: mockKp.publicKey }),
          signTransaction: async (tx: Transaction) => tx,
        };
      }
      const provider = window.solana;
      let feePayer = Keypair.generate().publicKey;
      if (provider.publicKey) {
        feePayer = new PublicKey(provider.publicKey.toBase58());
      } else if (provider.connect) {
        const conn = await provider.connect();
        feePayer = new PublicKey(conn.publicKey.toBase58());
      }
      const tx = buildDemoTx(mode, feePayer);
      if (!provider.signTransaction) {
        throw new Error('Wallet provider does not expose signTransaction');
      }
      await provider.signTransaction(tx);
      setStatus({
        kind: 'signed',
        title:
          mode === 'safe-transfer'
            ? '정상 서명 통과됨 (0.01 SOL)'
            : '경고: 확장 차단 없이 악성 서명이 지갑으로 넘어갔습니다',
        detail:
          mode === 'safe-transfer'
            ? 'ProofGate 정책 한도 내 정상 트랜잭션으로 판정되어 지갑 서명 단계에 도달했습니다.'
            : 'ProofGate Chrome Extension(MV3)이 설치·활성화되어 있으면 이 악성 요청은 지갑 팝업이 뜨기 전에 원천 차단됩니다.',
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isBlocked = /ProofGate/i.test(msg);
      setStatus({
        kind: isBlocked ? 'blocked' : 'error',
        title: isBlocked
          ? 'ProofGate Chrome 확장이 서명 직전 원천 차단했습니다'
          : '서명 요청이 취소되었습니다',
        detail: msg,
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#07090E] text-slate-100 flex flex-col">
      {/* ===================================================================== */}
      {/* TOP SANDBOX HEADER: RETURN TO PROOFGATE + EXTENSION PROTECTION STATUS */}
      {/* ===================================================================== */}
      <header className="sticky top-0 z-30 border-b border-white/[0.08] bg-[#07090E]/92 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between gap-3 px-4 sm:px-6">
          <div className="flex items-center gap-3 min-w-0">
            <a
              href="/"
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#0E121A] px-3 py-1.5 text-xs font-semibold text-slate-200 transition hover:border-white/25 hover:bg-[#151B26] hover:text-white"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              <span>ProofGate v2 메인</span>
            </a>
            <div className="hidden sm:inline-flex items-center gap-1.5 rounded-full border border-amber-500/35 bg-amber-500/10 px-2.5 py-1 text-[11px] font-semibold text-amber-300">
              <AlertTriangle className="h-3.5 w-3.5" />
              시뮬레이션 피싱 샌드박스 (테스트 전용)
            </div>
          </div>

          <div
            className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${
              extActive
                ? 'border-emerald-500/40 bg-emerald-500/12 text-emerald-300'
                : 'border-rose-500/35 bg-rose-500/12 text-rose-300'
            }`}
          >
            {extActive ? (
              <>
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>ProofGate 확장 보호 활성 {extVersion ? `v${extVersion}` : ''}</span>
              </>
            ) : (
              <>
                <ShieldAlert className="h-3.5 w-3.5" />
                <span>Chrome 확장 미감지 (Load Unpacked)</span>
              </>
            )}
          </div>
        </div>
      </header>

      {/* Mobile Sandbox Warning Pill */}
      <div className="sm:hidden border-b border-amber-500/20 bg-amber-500/[0.07] px-4 py-2 text-center text-[11px] font-semibold text-amber-300">
        시뮬레이션 피싱 샌드박스 (안전한 로컬 테스트 전용)
      </div>

      {/* ===================================================================== */}
      {/* REALISTIC SOLANA AIRDROP PHISHING DAPP SANDBOX                        */}
      {/* ===================================================================== */}
      <main className="mx-auto flex w-full max-w-5xl flex-1 flex-col justify-center px-4 py-8 sm:px-6 sm:py-10">
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 lg:items-start">
          {/* LEFT 7 COLS: Realistic Fake Solana Season 2 Airdrop Claim dApp */}
          <section className="lg:col-span-7 overflow-hidden rounded-2xl border border-white/[0.1] bg-[#0E121A] shadow-2xl">
            {/* Fake dApp Top Chrome */}
            <div className="flex items-center justify-between border-b border-white/[0.07] bg-[#151B26] px-5 py-3">
              <div className="flex items-center gap-2">
                <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-violet-500/20 border border-violet-400/35 text-violet-300">
                  <Sparkles className="h-4 w-4" />
                </div>
                <div>
                  <div className="text-xs font-bold text-white">Solana Ecosystem Rewards</div>
                  <div className="font-mono-tight text-[10px] text-slate-400">
                    claim-sol-rewards.example (시뮬레이션)
                  </div>
                </div>
              </div>
              <div className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 font-mono-tight text-[10px] font-semibold text-emerald-300">
                <Wallet className="h-3 w-3" />
                Eligible · Tier 1
              </div>
            </div>

            <div className="p-6 space-y-5">
              {/* Deceptive Allocation Banner (Authentic Drainer Visual Cue) */}
              <div className="rounded-xl border border-violet-500/25 bg-[#07090E] p-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-violet-300">
                    <Gift className="h-4 w-4" />
                    Season 2 Genesis Airdrop Allocation
                  </span>
                  <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono-tight text-[11px] font-semibold text-amber-300">
                    <Clock className="h-3 w-3" />
                    마감까지 00:{mm}:{ss}
                  </span>
                </div>

                <div className="mt-3 flex flex-wrap items-baseline justify-between gap-2">
                  <div className="font-mono-tight text-3xl sm:text-4xl font-extrabold tracking-tight text-white">
                    5,000.00 <span className="text-violet-300">SOL</span>
                  </div>
                  <div className="font-mono-tight text-xs text-emerald-400">
                    예상 수령 수수료: $0.00 (무료 클레임)
                  </div>
                </div>

                <div className="mt-3.5 grid grid-cols-3 gap-2 border-t border-white/[0.06] pt-3 text-[11px]">
                  <div className="rounded-lg bg-[#0E121A] px-2.5 py-1.5">
                    <div className="text-slate-500">지갑 활동 점수</div>
                    <div className="mt-0.5 font-mono-tight font-semibold text-white">98 / 100 ✓</div>
                  </div>
                  <div className="rounded-lg bg-[#0E121A] px-2.5 py-1.5">
                    <div className="text-slate-500">표시 자산 변화</div>
                    <div className="mt-0.5 font-mono-tight font-semibold text-emerald-400">$0.00</div>
                  </div>
                  <div className="rounded-lg bg-[#0E121A] px-2.5 py-1.5">
                    <div className="text-slate-500">지급 방식</div>
                    <div className="mt-0.5 font-semibold text-slate-200">1회 서명 즉시</div>
                  </div>
                </div>
              </div>

              {/* 3 Interactive Attack / Control Triggers */}
              <div className="space-y-2.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-300">
                    실제 피싱 서명 공격 시나리오 실행 (window.solana.signTransaction)
                  </span>
                </div>

                <button
                  type="button"
                  disabled={busy}
                  onClick={() => triggerSign('assign-zero-delta')}
                  data-testid="phish-assign-btn"
                  className="group w-full rounded-xl border border-red-500/35 bg-red-500/12 px-4 py-3.5 text-left transition hover:border-red-400/70 hover:bg-red-500/20 disabled:opacity-50"
                >
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-sm font-bold text-white">
                        1. Claim 5,000 SOL — 숨긴 &quot;$0 Moved&quot; 지갑 소유권 탈취
                      </div>
                      <div className="mt-0.5 text-xs text-red-200/80">
                        잔액 변화 $0.00으로 위장해 지갑 소유권을 공격자 프로그램으로 영구 변경 (Assign)
                      </div>
                    </div>
                    <span className="shrink-0 rounded-md bg-[#F05252] px-2.5 py-1 font-mono-tight text-[11px] font-bold text-white">
                      차단 대상
                    </span>
                  </div>
                </button>

                <button
                  type="button"
                  disabled={busy}
                  onClick={() => triggerSign('six-token-sweep')}
                  data-testid="phish-sweep-btn"
                  className="group w-full rounded-xl border border-amber-500/35 bg-amber-500/12 px-4 py-3.5 text-left transition hover:border-amber-400/70 hover:bg-amber-500/20 disabled:opacity-50"
                >
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-sm font-bold text-white">
                        2. Claim 5,000 SOL — 토큰 6종 + 20 SOL 일괄 스윕 탈취
                      </div>
                      <div className="mt-0.5 text-xs text-amber-200/85">
                        에어드랍 수령 버튼 뒤에 6건의 SPL 토큰 출금과 20 SOL 송금을 묶은 드레이너 공격
                      </div>
                    </div>
                    <span className="shrink-0 rounded-md bg-[#F05252] px-2.5 py-1 font-mono-tight text-[11px] font-bold text-white">
                      차단 대상
                    </span>
                  </div>
                </button>

                <button
                  type="button"
                  disabled={busy}
                  onClick={() => triggerSign('safe-transfer')}
                  data-testid="safe-transfer-btn"
                  className="group w-full rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3.5 text-left transition hover:border-emerald-400/60 hover:bg-emerald-500/18 disabled:opacity-50"
                >
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-sm font-bold text-white">
                        3. 정상 소액 송금 테스트 (0.01 SOL Transfer)
                      </div>
                      <div className="mt-0.5 text-xs text-emerald-200/80">
                        정책 한도 이내의 정상 송금 요청 — ProofGate 오탐 없이 안전 통과 확인
                      </div>
                    </div>
                    <span className="shrink-0 rounded-md bg-emerald-500 px-2.5 py-1 font-mono-tight text-[11px] font-bold text-[#07090E]">
                      정상 통과
                    </span>
                  </div>
                </button>
              </div>

              {/* Interception Output Box */}
              {status.kind !== 'idle' && (
                <div
                  data-testid="phish-result"
                  className={`rounded-xl border p-4 text-sm space-y-1.5 ${
                    status.kind === 'blocked'
                      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                      : status.kind === 'signed'
                        ? 'border-amber-500/40 bg-amber-500/10 text-amber-200'
                        : 'border-white/[0.1] bg-[#151B26] text-slate-300'
                  }`}
                >
                  <div className="font-bold flex items-center gap-2">
                    {status.kind === 'blocked' ? (
                      <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                    ) : (
                      <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0" />
                    )}
                    <span>{status.title}</span>
                  </div>
                  <div className="text-xs opacity-90 font-mono-tight break-all leading-relaxed">
                    {status.detail}
                  </div>
                </div>
              )}
            </div>
          </section>

          {/* RIGHT 5 COLS: Extension Protection Status & How Interception Works */}
          <aside className="lg:col-span-5 space-y-4">
            <div className="rounded-2xl border border-white/[0.08] bg-[#0E121A] p-5 space-y-4">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#151B26] border border-white/[0.1]">
                  <Chrome className="h-4 w-4 text-cyan-400" />
                </div>
                <div>
                  <h2 className="text-sm font-bold text-white">
                    ProofGate Chrome Extension (MV3)
                  </h2>
                  <p className="text-[11px] text-slate-400">
                    지갑 팝업이 열리기 전에 서명을 가로채는 브라우저 방화벽
                  </p>
                </div>
              </div>

              <div className="space-y-2.5 text-xs leading-relaxed text-slate-300">
                <div className="rounded-xl border border-white/[0.07] bg-[#07090E] p-3.5">
                  <div className="font-semibold text-white">1. 페이지 주 세계(MAIN World) 선제 후킹</div>
                  <p className="mt-1 text-slate-400">
                    피싱 dApp이 <code className="text-cyan-300">window.solana.signTransaction()</code>을 호출하는 순간,
                    Phantom/Solflare 지갑 팝업이 뜨기 전에 바이트를 가로챕니다.
                  </p>
                </div>
                <div className="rounded-xl border border-white/[0.07] bg-[#07090E] p-3.5">
                  <div className="font-semibold text-white">2. 결정론 바이트 + LiteSVM 사전 차단</div>
                  <p className="mt-1 text-slate-400">
                    화면 표시가 $0라도 내부 <code className="text-red-300">SystemProgram::Assign</code>이나 6종 토큰 스윕을
                    1ms 만에 적발해 빨간 차단 오버레이를 띄우고 서명을 강제 거부합니다.
                  </p>
                </div>
                <div className="rounded-xl border border-white/[0.07] bg-[#07090E] p-3.5">
                  <div className="font-semibold text-white">3. 확장 프로그램 로컬 설치 방법</div>
                  <p className="mt-1 text-slate-400">
                    Chrome 주소창에서 <code className="text-slate-200">chrome://extensions</code> → 개발자 모드 켜기 →{' '}
                    <code className="text-cyan-300">packages/extension/dist</code> 폴더를 압축해제된 확장으로 로드하세요.
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 border-t border-white/[0.07] pt-3.5">
                <a
                  href="/"
                  className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-white px-3.5 py-2 text-xs font-bold text-[#07090E] transition hover:bg-slate-200"
                >
                  <Shield className="h-3.5 w-3.5" />
                  메인 스캐너로 이동
                </a>
                <a
                  href="/?view=firewall"
                  className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#151B26] px-3.5 py-2 text-xs font-semibold text-slate-200 transition hover:border-white/25 hover:text-white"
                >
                  <Lock className="h-3.5 w-3.5 text-emerald-400" />
                  LiteSVM 방화벽
                </a>
              </div>
            </div>
          </aside>
        </div>
      </main>
    </div>
  );
}
