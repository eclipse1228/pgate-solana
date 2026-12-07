'use client';

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  BellRing,
  Check,
  Clock,
  Cloud,
  Copy,
  Database,
  ExternalLink,
  KeyRound,
  Loader2,
  Plus,
  Radar,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Users,
  Zap,
} from 'lucide-react';
import { useLang, type Lang } from './i18n';

/* ------------------------------------------------------------------------------------------ */
/* Response shape of POST /api/watchdog (kept local: the route module is server-only)         */
/* ------------------------------------------------------------------------------------------ */

type Verdict = 'ALLOW' | 'HOLD' | 'REJECT';
type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
type AlertFormat = 'generic' | 'slack' | 'discord' | 'telegram';
type Cluster = 'mainnet-beta' | 'devnet';
type AlertPolicy = 'payload-critical-only' | 'all-risky' | 'all-proposals';
type PayloadRiskLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE';
type PostureGrade = 'CRITICAL' | 'WARN' | 'HEALTHY';

interface HostedSubscription {
  id: string;
  multisigPda: string;
  cluster: Cluster;
  format: AlertFormat;
  webhookMasked: string;
  alertPolicy: AlertPolicy;
  label?: string;
  lastSeenTxIndex: string;
  lastCheckedAt: string | null;
  lastAlertedAt: string | null;
  lastError: string | null;
  totalAlertsSent: number;
  createdAt: string;
}

interface SubscriptionsListResponse {
  backend: 'vercel-blob-private' | 'local-file' | 'memory-fallback';
  count: number;
  maxSubscriptions: number;
  subscriptions: HostedSubscription[];
  error?: string;
}

interface WatchedProposal {
  transactionIndex: string;
  vaultTransactionPda: string;
  proposalPda: string;
  accountKind: 'vault_transaction' | 'config_transaction' | 'batch' | 'closed' | 'unknown';
  stale: boolean;
  proposal: {
    status: string;
    statusTimestampIso?: string;
    approvals: string[];
    rejections: string[];
    cancellations: string[];
  } | null;
  executableNow: boolean;
  open: boolean;
  verdict: Verdict | null;
  riskScore: number | null;
  governancePostureRisk?: PostureGrade;
  payloadRisk?: PayloadRiskLevel;
  headline: string;
  topFindings: Array<{ ruleCode: string; severity: Severity; title: string; summary: string }>;
  innerInstructionCount?: number;
  innerInstructions?: Array<{ programLabel: string; action: string; risk: 'SAFE' | 'WARN' | 'CRITICAL' }>;
  deepLink: string;
  explorerUrl: string;
  receipt?: { receiptHash: string; seq: number };
  error?: string;
}

interface WatchdogResponse {
  scannedAtIso: string;
  cluster: Cluster;
  rpcHost: string;
  posture: {
    multisigPda: string;
    resolvedFrom?: { inputPda: string; inputAccountKind: string };
    configAuthority: string | null;
    threshold: number;
    memberCount: number;
    voterCount: number;
    timeLockSeconds: number;
    transactionIndex: string;
    staleTransactionIndex: string;
    postureGrade: 'CRITICAL' | 'WARN' | 'HEALTHY';
    postureFindings: Array<{ severity: Severity; code: string; message: string }>;
  };
  scanWindow: { fromIndex: string; toIndex: string; limit: number };
  proposals: WatchedProposal[];
  summary: {
    scanned: number;
    found: number;
    reject: number;
    hold: number;
    allow: number;
    open: number;
    openRisky: number;
    executableNow: number;
  };
  evidence: {
    signerPubKeyHex: string;
    receiptsIssued: number;
    checkpoint: { treeSize: number; rootHash: string };
  };
  daemonCommands: Record<'once' | AlertFormat, string>;
  alertPreviews: ({ transactionIndex: string; wouldAlert: boolean } & Record<AlertFormat, unknown>) | null;
  dispatch: {
    attempted: boolean;
    reason?: string;
    ok?: boolean;
    status?: number;
    error?: string;
    target?: string;
  };
  latencyMs: number;
  error?: string;
}

/* ------------------------------------------------------------------------------------------ */

const DRIFT_VAULT_TX_PDA = '2QmMUBZYv2Ssm6ED73Gapt8cgn9u1HQbPaJtfYdDDAwc';

const FORMAT_META: Record<AlertFormat, { label: string; placeholder: string }> = {
  slack: { label: 'Slack', placeholder: 'https://hooks.slack.com/services/T…/B…/…' },
  discord: { label: 'Discord', placeholder: 'https://discord.com/api/webhooks/…/…' },
  telegram: { label: 'Telegram', placeholder: 'https://api.telegram.org/bot<TOKEN>/sendMessage' },
  generic: { label: 'Signed JSON', placeholder: 'https://your-soc.example.com/proofgate-webhook' },
};

function short(a: string, n = 4): string {
  return a.length > n * 2 + 1 ? `${a.slice(0, n)}…${a.slice(-n)}` : a;
}

function stripRuleCodes(s: string): string {
  return s
    .replace(/\b[A-Z]{2,}(?:_[A-Z0-9]+){2,}\b/g, '')
    .replace(/\(\s*\)/g, '')
    .replace(/\s{2,}/g, ' ')
    .trim();
}

function translatePostureFinding(
  f: { severity: Severity; code: string; message: string },
  lang: Lang
): string {
  if (lang === 'en') return stripRuleCodes(f.message);
  switch (f.code) {
    case 'SOL_SQUADS_ZERO_TIMELOCK':
      return '실행 대기 시간(Timelock)이 0초로 설정되어 있어, 승인 정족수가 충족되는 즉시 방어 시간 없이 실행됩니다.';
    case 'SOL_SQUADS_SHORT_TIMELOCK':
      return '실행 대기 시간(Timelock)이 1시간 미만으로 짧아 이상 제안을 취소할 골든타임이 부족합니다.';
    case 'SOL_SQUADS_SINGLE_SIGNER_THRESHOLD':
      return '단 1명의 서명만으로 금고 출금이 가능한 1-of-N 구조입니다. 키 1개 탈취로 전체 자산이 위험합니다.';
    case 'SOL_SQUADS_MINORITY_THRESHOLD':
    case 'SOL_SQUADS_MINORITY_QUORUM':
      return '승인 정족수(Threshold)가 전체 투표권자의 과반 이하입니다. 소수 서명자 키 유출만으로 금고가 장악될 수 있습니다.';
    case 'SOL_SQUADS_CONTROLLED_MULTISIG':
      return '멀티시그 투표 없이 규칙·멤버를 바꿀 수 있는 단독 설정 관리자(Config Authority)가 활성 상태입니다.';
    case 'SOL_SQUADS_MEMBERS_UNDECODED':
      return '멀티시그 멤버 목록을 온체인에서 완전히 디코딩하지 못했습니다.';
    default:
      return stripRuleCodes(f.message);
  }
}

function pickPrimaryFinding(
  findings: Array<{ ruleCode: string; severity: Severity; title: string; summary: string }>
) {
  if (findings.length === 0) return undefined;
  const preferred = findings.find(
    (f) =>
      f.ruleCode === 'SOL_SQUADS_INNER_PROTOCOL_ADMIN_MUTATION' ||
      f.ruleCode === 'SOL_SQUADS_INNER_ALT_PRESENT' ||
      f.ruleCode.startsWith('SOL_SQUADS_CONFIG_') ||
      f.ruleCode === 'SOL_SQUADS_SPENDING_LIMIT_ANY_DESTINATION'
  );
  return preferred ?? findings[0];
}

function localizeProposalFallback(text: string, lang: Lang): string {
  const clean = stripRuleCodes(text);
  if (lang === 'en') return clean;
  if (/account closed|rent reclaimed/i.test(clean)) {
    return '트랜잭션 계정이 닫혀 렌트가 회수되었습니다 — 실행할 내용 없음';
  }
  return clean;
}

function translateProposalFinding(
  f: { ruleCode: string; severity: Severity; title: string; summary: string },
  lang: Lang
): string {
  if (lang === 'en') return stripRuleCodes(f.title);
  switch (f.ruleCode) {
    case 'SOL_SQUADS_INNER_PROTOCOL_ADMIN_MUTATION':
      return '숨겨진 프로토콜 관리자 권한 탈취 명령 ($0 변화 위장)';
    case 'SOL_SQUADS_ZERO_TIMELOCK':
      return '실행 대기 시간(Timelock) 0초 — 승인 즉시 실행 위험';
    case 'SOL_SQUADS_SHORT_TIMELOCK':
      return '실행 대기 시간 1시간 미만 — 취소 골든타임 부족';
    case 'SOL_SQUADS_SINGLE_SIGNER_THRESHOLD':
      return '단일 서명자(1-of-N) 정족수 — 단독 탈취 위험';
    case 'SOL_SQUADS_INNER_ALT_PRESENT':
      return '미확인 주소 조회표(ALT) 참조 — 실행 대상 변조 위험';
    case 'SOL_SQUADS_CONFIG_ADD_MEMBER':
      return '멀티시그 새 서명자 추가 설정 변경';
    case 'SOL_SQUADS_CONFIG_REMOVE_MEMBER':
      return '멀티시그 기존 서명자 제거 설정 변경';
    case 'SOL_SQUADS_CONFIG_CHANGE_THRESHOLD':
      return '멀티시그 승인 정족수(Threshold) 변경';
    case 'SOL_SQUADS_CONFIG_SET_TIMELOCK':
    case 'SOL_SQUADS_CONFIG_DISABLE_TIMELOCK':
      return '멀티시그 대기 시간(Timelock) 변경·해제';
    case 'SOL_SQUADS_CONFIG_ADD_SPENDING_LIMIT':
    case 'SOL_SQUADS_SPENDING_LIMIT_ANY_DESTINATION':
      return '투표 우회 금고 지출 한도(Spending Limit) 설정';
    case 'SOL_SQUADS_BATCH_REQUIRES_PER_TX_AUDIT':
      return '배치(Batch) 멀티시그 제안 — 개별 트랜잭션 사전 감사 필요';
    case 'SOL_UNKNOWN_PROGRAM_ID':
      return '미확인 외부 스마트컨트랙트 호출 포함';
    default:
      return stripRuleCodes(f.title);
  }
}

function verdictBadge(v: Verdict | null, tr: (ko: string, en: string) => string) {
  if (v === 'REJECT')
    return {
      text: tr('즉시 차단', 'BLOCK NOW'),
      cls: 'border-red-500/35 bg-red-500/12 text-red-300',
      Icon: ShieldAlert,
    };
  if (v === 'HOLD')
    return {
      text: tr('검토 필요', 'REVIEW'),
      cls: 'border-amber-500/35 bg-amber-500/12 text-amber-300',
      Icon: AlertTriangle,
    };
  if (v === 'ALLOW')
    return {
      text: tr('안전', 'SAFE'),
      cls: 'border-emerald-500/35 bg-emerald-500/12 text-emerald-300',
      Icon: ShieldCheck,
    };
  return {
    text: tr('종료됨', 'CLOSED'),
    cls: 'border-white/10 bg-[#151B26] text-slate-500',
    Icon: Check,
  };
}

function statusLabel(s: string | undefined, tr: (ko: string, en: string) => string): string {
  switch (s) {
    case 'Draft':
      return tr('초안', 'Draft');
    case 'Active':
      return tr('투표 중', 'Active');
    case 'Approved':
      return tr('승인됨', 'Approved');
    case 'Executing':
      return tr('실행 중', 'Executing');
    case 'Executed':
      return tr('실행 완료', 'Executed');
    case 'Rejected':
      return tr('거부됨', 'Rejected');
    case 'Cancelled':
      return tr('취소됨', 'Cancelled');
    default:
      return tr('제안 없음', 'No proposal');
  }
}

function payloadRiskBadge(
  payloadRisk: PayloadRiskLevel | undefined,
  postureRisk: PostureGrade | undefined,
  accountKind: WatchedProposal['accountKind'],
  tr: (ko: string, en: string) => string
) {
  if (accountKind === 'closed' || !payloadRisk) return null;
  if (payloadRisk === 'CRITICAL') {
    return {
      text: tr('페이로드 공격 탐지', 'PAYLOAD CRITICAL'),
      cls: 'border-red-500/40 bg-red-500/15 text-red-200',
    };
  }
  if (payloadRisk === 'HIGH') {
    return {
      text: tr('페이로드 고위험', 'PAYLOAD HIGH'),
      cls: 'border-amber-500/35 bg-amber-500/12 text-amber-200',
    };
  }
  if (payloadRisk === 'MEDIUM') {
    return {
      text: tr('페이로드 검토', 'PAYLOAD REVIEW'),
      cls: 'border-amber-500/25 bg-amber-500/[0.07] text-amber-300',
    };
  }
  if (postureRisk === 'CRITICAL' || postureRisk === 'WARN') {
    return {
      text: tr('거버넌스 경고만 · 페이로드 정상', 'POSTURE ONLY · PAYLOAD CLEAN'),
      cls: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-200',
    };
  }
  return {
    text: tr('페이로드 정상', 'PAYLOAD CLEAN'),
    cls: 'border-emerald-500/25 bg-emerald-500/10 text-emerald-300',
  };
}

function alertPolicyLabel(policy: AlertPolicy, tr: (ko: string, en: string) => string): string {
  switch (policy) {
    case 'payload-critical-only':
      return tr('페이로드 치명 위협만 (권장)', 'Payload Critical Only');
    case 'all-risky':
      return tr('모든 위험·경고 제안', 'All Risky Proposals');
    case 'all-proposals':
      return tr('모든 신규 제안', 'All New Proposals');
  }
}

const TOKEN_STORAGE_KEY = 'proofgate_watchdog_manage_tokens_v1';

function readStoredTokens(): Record<string, string> {
  if (typeof window === 'undefined') return {};
  try {
    const raw = window.localStorage.getItem(TOKEN_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as Record<string, string>) : {};
  } catch {
    return {};
  }
}

function writeStoredTokens(tokens: Record<string, string>) {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(TOKEN_STORAGE_KEY, JSON.stringify(tokens));
  } catch {
    /* ignore storage quota errors */
  }
}

function CopyButton({ text, label, copiedLabel }: { text: string; label: string; copiedLabel: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        } catch {
          /* clipboard unavailable */
        }
      }}
      className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-white/[0.1] bg-[#151B26] px-2.5 py-1.5 text-[11px] font-medium text-slate-200 transition hover:border-white/25 hover:text-white"
    >
      {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
      {copied ? copiedLabel : label}
    </button>
  );
}

export interface WatchdogPanelProps {
  /** Override UI language; defaults to the app-wide LangProvider. */
  lang?: Lang;
  className?: string;
}

export function WatchdogPanel({ lang: langProp, className = '' }: WatchdogPanelProps) {
  const ctx = useLang();
  const lang = langProp ?? ctx.lang;
  const tr = (ko: string, en: string) => (lang === 'ko' ? ko : en);

  const [pda, setPda] = useState(DRIFT_VAULT_TX_PDA);
  const [cluster, setCluster] = useState<Cluster>('mainnet-beta');
  const [limit, setLimit] = useState(5);
  const [format, setFormat] = useState<AlertFormat>('slack');
  const [webhookUrl, setWebhookUrl] = useState('');
  const [telegramChatId, setTelegramChatId] = useState('');
  const [alertPolicy, setAlertPolicy] = useState<AlertPolicy>('payload-critical-only');
  const [subLabel, setSubLabel] = useState('');
  const [loading, setLoading] = useState<'scan' | 'send' | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<WatchdogResponse | null>(null);

  // Hosted snapshot subscriptions state
  const [subs, setSubs] = useState<HostedSubscription[]>([]);
  const [storeBackend, setStoreBackend] = useState<'vercel-blob-private' | 'local-file' | 'memory-fallback' | null>(null);
  const [subsLoading, setSubsLoading] = useState(false);
  const [subSubmitting, setSubSubmitting] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [subError, setSubError] = useState<string | null>(null);
  const [createdToken, setCreatedToken] = useState<{ id: string; token: string; multisigPda: string } | null>(null);
  const [savedTokens, setSavedTokens] = useState<Record<string, string>>({});

  const fetchSubscriptions = useCallback(async () => {
    setSubsLoading(true);
    try {
      const res = await fetch('/api/watchdog/subscriptions', { cache: 'no-store' });
      const json = (await res.json()) as SubscriptionsListResponse;
      if (res.ok) {
        setSubs(Array.isArray(json.subscriptions) ? json.subscriptions : []);
        setStoreBackend(json.backend ?? null);
      }
    } catch {
      /* non-fatal background load */
    } finally {
      setSubsLoading(false);
    }
  }, []);

  useEffect(() => {
    setSavedTokens(readStoredTokens());
    void fetchSubscriptions();
  }, [fetchSubscriptions]);

  async function handleSubscribe() {
    const targetPda = (data?.posture.multisigPda ?? pda).trim();
    const hook = webhookUrl.trim();
    if (!targetPda || !hook) return;
    setSubSubmitting(true);
    setSubError(null);
    setCreatedToken(null);
    try {
      const res = await fetch('/api/watchdog/subscriptions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          multisigPda: targetPda,
          cluster,
          webhookUrl: hook,
          format,
          telegramChatId: telegramChatId.trim() || undefined,
          alertPolicy,
          label: subLabel.trim() || undefined,
        }),
      });
      const json = (await res.json()) as {
        ok?: boolean;
        backend?: 'vercel-blob-private' | 'local-file' | 'memory-fallback';
        subscription?: HostedSubscription;
        manageToken?: string;
        error?: string;
      };
      if (!res.ok || !json.subscription) {
        throw new Error(json.error ?? `HTTP ${res.status}`);
      }
      if (json.backend) setStoreBackend(json.backend);
      if (json.manageToken) {
        const nextTokens = { ...savedTokens, [json.subscription.id]: json.manageToken };
        setSavedTokens(nextTokens);
        writeStoredTokens(nextTokens);
        setCreatedToken({
          id: json.subscription.id,
          token: json.manageToken,
          multisigPda: json.subscription.multisigPda,
        });
      }
      setSubLabel('');
      await fetchSubscriptions();
    } catch (e) {
      setSubError(e instanceof Error ? e.message : String(e));
    } finally {
      setSubSubmitting(false);
    }
  }

  async function handleUnsubscribe(id: string) {
    let token = savedTokens[id];
    if (!token && typeof window !== 'undefined') {
      const prompted = window.prompt(
        tr('이 구독의 관리 토큰(manageToken)을 입력하세요:', 'Enter manageToken for this subscription:')
      );
      if (!prompted?.trim()) return;
      token = prompted.trim();
    }
    setDeletingId(id);
    setSubError(null);
    try {
      const res = await fetch('/api/watchdog/subscriptions', {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id, manageToken: token }),
      });
      const json = (await res.json()) as { ok?: boolean; error?: string };
      if (!res.ok) throw new Error(json.error ?? `HTTP ${res.status}`);
      const nextTokens = { ...savedTokens };
      delete nextTokens[id];
      setSavedTokens(nextTokens);
      writeStoredTokens(nextTokens);
      if (createdToken?.id === id) setCreatedToken(null);
      await fetchSubscriptions();
    } catch (e) {
      setSubError(e instanceof Error ? e.message : String(e));
    } finally {
      setDeletingId(null);
    }
  }

  async function run(opts: { send: boolean; target?: string; clusterOverride?: Cluster }) {
    const target = (opts.target ?? pda).trim();
    if (!target) return;
    setLoading(opts.send ? 'send' : 'scan');
    setError(null);
    try {
      const res = await fetch('/api/watchdog', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          multisigPda: target,
          cluster: opts.clusterOverride ?? cluster,
          limit,
          format,
          webhookUrl: webhookUrl.trim() || undefined,
          telegramChatId: telegramChatId.trim() || undefined,
          dryRunAlert: !opts.send,
        }),
      });
      const json = (await res.json()) as WatchdogResponse;
      if (!res.ok) throw new Error(json.error ?? `HTTP ${res.status}`);
      setData(json);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(null);
    }
  }

  const preview = useMemo(() => {
    if (!data?.alertPreviews) return '';
    return JSON.stringify(data.alertPreviews[format], null, 2);
  }, [data, format]);

  const daemonCmd = useMemo(() => {
    if (!data) return '';
    const ms = data.posture.multisigPda;
    const dev = data.cluster === 'devnet' ? ' --cluster devnet' : '';
    if (webhookUrl.trim()) {
      return `npx proofgate watch-squads ${ms} --webhook ${webhookUrl.trim()}${
        format !== 'generic' ? ` --format ${format}` : ''
      }${format === 'telegram' ? ` --telegram-chat-id ${telegramChatId.trim() || '<CHAT_ID>'}` : ''}${dev}`;
    }
    return data.daemonCommands[format];
  }, [data, format, webhookUrl, telegramChatId]);

  const executableIndices = useMemo(() => {
    if (!data) return [];
    return data.proposals.filter((row) => row.executableNow).map((row) => `#${row.transactionIndex}`);
  }, [data]);

  const p = data?.posture;
  const totalVoters = p ? p.voterCount || p.memberCount : 0;
  const thresholdDanger = Boolean(
    p && (p.threshold <= 1 || (totalVoters > 0 && p.threshold * 2 <= totalVoters))
  );
  const timelockDanger = Boolean(p && p.timeLockSeconds < 3600);
  const execNowDanger = Boolean(data && data.summary.executableNow > 0);

  return (
    <section className={`rounded-2xl border border-white/[0.08] bg-[#0E121A] p-5 sm:p-6 ${className}`}>
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="max-w-2xl">
          <h2 className="flex items-center gap-2 text-base font-bold tracking-tight text-white">
            <Radar className="h-4 w-4 text-amber-400" />
            {tr('Squads v4 멀티시그 제안 워치독', 'Squads v4 Multisig Proposal Watchdog')}
          </h2>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
            {tr(
              '부모 Multisig PDA를 메인넷에서 실시간 해독하고 최근 VaultTransaction 제안을 일괄 감사합니다. 위험 제안마다 Ed25519 서명 영수증을 발급하고 Slack · Discord · Telegram으로 즉시 경보를 보냅니다.',
              'Decodes the parent Multisig PDA live from mainnet, batch-audits recent VaultTransaction proposals, issues an Ed25519-signed receipt per risky proposal, and alerts Slack / Discord / Telegram instantly.'
            )}
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 font-mono-tight text-[10px] font-semibold text-emerald-300">
          <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" />
          LIVE SQUADS V4 RPC
        </span>
      </div>

      {/* Quick Demo CTA */}
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => {
            setPda(DRIFT_VAULT_TX_PDA);
            setCluster('mainnet-beta');
            void run({ send: false, target: DRIFT_VAULT_TX_PDA, clusterOverride: 'mainnet-beta' });
          }}
          disabled={loading !== null}
          className="inline-flex items-center gap-1.5 rounded-lg border border-red-500/35 bg-red-500/10 px-3.5 py-2 text-xs font-semibold text-red-200 transition hover:border-red-400/60 hover:bg-red-500/20 disabled:opacity-50"
        >
          <ShieldAlert className="h-3.5 w-3.5 text-red-400" />
          {tr('Drift $285M 해킹 멀티시그 라이브 스캔', 'Live-Scan Drift $285M Exploit Multisig')}
        </button>
        <span className="text-[11px] text-slate-500">
          {tr(
            'VaultTransaction PDA를 넣어도 부모 Multisig를 자동 추적합니다',
            'Automatically extracts parent Multisig from any VaultTransaction PDA'
          )}
        </span>
      </div>

      {/* Search & Scan Bar */}
      <div className="mt-3.5 flex flex-col gap-2 sm:flex-row">
        <input
          value={pda}
          onChange={(e) => setPda(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && void run({ send: false })}
          spellCheck={false}
          placeholder={tr(
            'Squads Multisig PDA 또는 VaultTransaction PDA 입력…',
            'Paste Squads Multisig PDA or VaultTransaction PDA…'
          )}
          className="flex-1 rounded-xl border border-white/[0.1] bg-[#07090E] px-3.5 py-2.5 font-mono-tight text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-400/50 focus:outline-none"
        />
        <div className="flex gap-2">
          <select
            value={cluster}
            onChange={(e) => setCluster(e.target.value as Cluster)}
            className="flex-1 sm:flex-none rounded-xl border border-white/[0.1] bg-[#07090E] px-3 py-2.5 text-xs text-slate-200 focus:border-cyan-400/50 focus:outline-none"
          >
            <option value="mainnet-beta" className="bg-[#0E121A]">
              Mainnet-Beta
            </option>
            <option value="devnet" className="bg-[#0E121A]">
              Devnet
            </option>
          </select>
          <select
            value={limit}
            onChange={(e) => setLimit(Number(e.target.value))}
            className="rounded-xl border border-white/[0.1] bg-[#07090E] px-3 py-2.5 text-xs text-slate-200 focus:border-cyan-400/50 focus:outline-none"
            aria-label={tr('조회할 제안 수', 'Proposals to scan')}
          >
            {[5, 10, 20].map((n) => (
              <option key={n} value={n} className="bg-[#0E121A]">
                {tr(`최근 ${n}개`, `Last ${n}`)}
              </option>
            ))}
          </select>
        </div>
        <button
          type="button"
          onClick={() => void run({ send: false })}
          disabled={loading !== null || !pda.trim()}
          className="inline-flex shrink-0 items-center justify-center gap-1.5 rounded-xl bg-white px-5 py-2.5 text-xs font-bold text-[#07090E] transition hover:bg-slate-200 disabled:opacity-45"
        >
          {loading === 'scan' ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <Radar className="h-3.5 w-3.5" />
          )}
          {tr('실시간 스캔', 'Scan Live')}
        </button>
      </div>

      {error && (
        <div className="mt-4 rounded-xl border border-red-500/35 bg-red-500/10 p-3.5 font-mono-tight text-xs text-red-200">
          {error}
        </div>
      )}

      {data && p && (
        <div className="mt-6 space-y-5 border-t border-white/[0.07] pt-6">
          {/* =============================================================== */}
          {/* HIGH-IMPACT GOVERNANCE RISK DASHBOARD                           */}
          {/* =============================================================== */}
          <div
            className={`rounded-2xl border p-5 ${
              p.postureGrade === 'CRITICAL'
                ? 'border-red-500/35 bg-[#07090E] shadow-[inset_0_2px_0_0_rgba(240,82,82,0.8)]'
                : p.postureGrade === 'WARN'
                  ? 'border-amber-500/35 bg-[#07090E] shadow-[inset_0_2px_0_0_rgba(245,166,35,0.8)]'
                  : 'border-emerald-500/30 bg-[#07090E] shadow-[inset_0_2px_0_0_rgba(16,185,129,0.75)]'
            }`}
          >
            {/* Top Posture Title + Multisig Link */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-bold ${
                    p.postureGrade === 'CRITICAL'
                      ? 'bg-[#F05252] text-white'
                      : p.postureGrade === 'WARN'
                        ? 'bg-[#F5A623] text-slate-950'
                        : 'bg-emerald-500 text-slate-950'
                  }`}
                >
                  {p.postureGrade === 'HEALTHY' ? (
                    <ShieldCheck className="h-3.5 w-3.5" />
                  ) : (
                    <ShieldAlert className="h-3.5 w-3.5" />
                  )}
                  {p.postureGrade === 'CRITICAL'
                    ? tr('거버넌스 치명적 위험', 'CRITICAL GOVERNANCE RISK')
                    : p.postureGrade === 'WARN'
                      ? tr('거버넌스 주의 필요', 'GOVERNANCE WARNING')
                      : tr('거버넌스 양호', 'HEALTHY GOVERNANCE')}
                </span>
                <span className="font-mono-tight text-[11px] text-slate-400">
                  {data.rpcHost} · {data.latencyMs}ms
                </span>
              </div>

              <a
                href={`https://explorer.solana.com/address/${p.multisigPda}${
                  data.cluster === 'devnet' ? '?cluster=devnet' : ''
                }`}
                target="_blank"
                rel="noreferrer noopener"
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#0E121A] px-2.5 py-1 font-mono-tight text-[11px] text-slate-200 transition hover:border-white/25 hover:text-white"
              >
                Multisig {short(p.multisigPda, 6)} <ExternalLink className="h-3 w-3 text-slate-400" />
              </a>
            </div>

            {p.resolvedFrom && (
              <p className="mt-2 font-mono-tight text-[11px] text-slate-400">
                {tr(
                  `입력한 제안 PDA(${short(p.resolvedFrom.inputPda, 6)})의 온체인 바이트에서 부모 Multisig 계정을 자동 추출했습니다.`,
                  `Parent Multisig auto-extracted from bytes 8..40 of ${p.resolvedFrom.inputAccountKind} ${short(p.resolvedFrom.inputPda, 6)}.`
                )}
              </p>
            )}

            {/* 4 Prominent Governance Risk KPI Cards */}
            <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {/* KPI 1: Timelock */}
              <div
                className={`rounded-xl border p-3.5 ${
                  timelockDanger
                    ? 'border-red-500/40 bg-red-500/[0.08]'
                    : 'border-white/[0.08] bg-[#0E121A]'
                }`}
              >
                <div className="flex items-center justify-between text-[11px] font-medium text-slate-400">
                  <span className="inline-flex items-center gap-1.5">
                    <Clock className={`h-3.5 w-3.5 ${timelockDanger ? 'text-red-400' : 'text-slate-400'}`} />
                    Timelock
                  </span>
                  {p.timeLockSeconds === 0 && (
                    <span className="rounded bg-[#F05252] px-1.5 py-0.5 text-[9px] font-bold text-white">
                      {tr('위험', 'RISK')}
                    </span>
                  )}
                </div>
                <div
                  className={`mt-2 font-mono-tight text-2xl font-extrabold tracking-tight ${
                    timelockDanger ? 'text-red-400' : 'text-white'
                  }`}
                >
                  {p.timeLockSeconds}
                  {tr('초', 's')}
                </div>
                <div className={`mt-1 text-[11px] ${timelockDanger ? 'text-red-300' : 'text-slate-400'}`}>
                  {p.timeLockSeconds === 0
                    ? tr('대기 시간 없음 · 승인 즉시 실행', '0s delay · Instant execution')
                    : p.timeLockSeconds < 3600
                      ? tr('1시간 미만 · 대응 시간 부족', '< 1 hour · Short window')
                      : tr('충분한 실행 지연 보호', 'Protected delay window')}
                </div>
              </div>

              {/* KPI 2: Threshold */}
              <div
                className={`rounded-xl border p-3.5 ${
                  thresholdDanger
                    ? 'border-amber-500/40 bg-amber-500/[0.08]'
                    : 'border-white/[0.08] bg-[#0E121A]'
                }`}
              >
                <div className="flex items-center justify-between text-[11px] font-medium text-slate-400">
                  <span className="inline-flex items-center gap-1.5">
                    <Users className={`h-3.5 w-3.5 ${thresholdDanger ? 'text-amber-400' : 'text-slate-400'}`} />
                    Threshold
                  </span>
                  {thresholdDanger && (
                    <span className="rounded bg-[#F5A623] px-1.5 py-0.5 text-[9px] font-bold text-slate-950">
                      {tr('과반 미만', 'LOW')}
                    </span>
                  )}
                </div>
                <div
                  className={`mt-2 font-mono-tight text-2xl font-extrabold tracking-tight ${
                    thresholdDanger ? 'text-amber-300' : 'text-white'
                  }`}
                >
                  {p.threshold} / {totalVoters || '?'}
                </div>
                <div className={`mt-1 text-[11px] ${thresholdDanger ? 'text-amber-200/90' : 'text-slate-400'}`}>
                  {p.threshold <= 1
                    ? tr('단일 서명자 단독 실행 위험', 'Single-signer takeover risk')
                    : thresholdDanger
                      ? tr('과반 미만 정족수 — 키 유출 취약', 'Minority quorum vulnerable')
                      : tr('과반 이상 정족수 충족', 'Majority quorum enforced')}
                </div>
              </div>

              {/* KPI 3: Executable Now */}
              <div
                className={`rounded-xl border p-3.5 ${
                  execNowDanger
                    ? 'border-red-500/45 bg-red-500/[0.1]'
                    : 'border-white/[0.08] bg-[#0E121A]'
                }`}
              >
                <div className="flex items-center justify-between text-[11px] font-medium text-slate-400">
                  <span className="inline-flex items-center gap-1.5">
                    <Zap className={`h-3.5 w-3.5 ${execNowDanger ? 'text-red-400' : 'text-slate-400'}`} />
                    {tr('지금 즉시 실행 가능', 'Executable Now')}
                  </span>
                  {execNowDanger && (
                    <span className="rounded bg-[#F05252] px-1.5 py-0.5 text-[9px] font-bold text-white">
                      {tr('긴급', 'LIVE')}
                    </span>
                  )}
                </div>
                <div
                  className={`mt-2 font-mono-tight text-2xl font-extrabold tracking-tight ${
                    execNowDanger ? 'text-red-400' : 'text-emerald-400'
                  }`}
                >
                  {executableIndices.length > 0
                    ? executableIndices.join(', ')
                    : tr('0건', 'None')}
                </div>
                <div className={`mt-1 text-[11px] ${execNowDanger ? 'text-red-200' : 'text-slate-400'}`}>
                  {execNowDanger
                    ? tr(
                        `총 ${data.summary.executableNow}건의 제안이 지금 즉시 실행 가능합니다`,
                        `${data.summary.executableNow} proposal(s) ready to execute now`
                      )
                    : tr('즉시 실행 대기 중인 제안 없음', 'No immediately executable proposals')}
                </div>
              </div>

              {/* KPI 4: Config Authority & Latest Proposal */}
              <div
                className={`rounded-xl border p-3.5 ${
                  p.configAuthority
                    ? 'border-red-500/35 bg-red-500/[0.07]'
                    : 'border-white/[0.08] bg-[#0E121A]'
                }`}
              >
                <div className="flex items-center justify-between text-[11px] font-medium text-slate-400">
                  <span className="inline-flex items-center gap-1.5">
                    <KeyRound className="h-3.5 w-3.5 text-slate-400" />
                    {tr('최신 제안 · 설정권', 'Latest · Authority')}
                  </span>
                </div>
                <div className="mt-2 font-mono-tight text-2xl font-extrabold tracking-tight text-white">
                  #{p.transactionIndex}
                </div>
                <div className={`mt-1 text-[11px] ${p.configAuthority ? 'text-red-300' : 'text-slate-400'}`}>
                  {p.configAuthority
                    ? tr(
                        `단독 설정권 활성 (${short(p.configAuthority, 4)})`,
                        `Config auth active (${short(p.configAuthority, 4)})`
                      )
                    : tr(`자율 멀티시그 · 만료 ≤ #${p.staleTransactionIndex}`, `Autonomous · stale ≤ #${p.staleTransactionIndex}`)}
                </div>
              </div>
            </div>

            {/* Governance Risk Bullet Findings (Plain Korean/English) */}
            {p.postureFindings.length > 0 && (
              <div className="mt-4 space-y-1.5 border-t border-white/[0.07] pt-3.5">
                {p.postureFindings.map((f) => (
                  <div
                    key={f.code}
                    className="flex items-start gap-2 rounded-lg border border-white/[0.06] bg-[#0E121A] px-3 py-2 text-xs leading-relaxed text-slate-200"
                  >
                    <span
                      className={`mt-0.5 shrink-0 rounded px-1.5 py-0.5 text-[10px] font-bold ${
                        f.severity === 'CRITICAL'
                          ? 'bg-[#F05252] text-white'
                          : f.severity === 'HIGH'
                            ? 'bg-[#F5A623] text-slate-950'
                            : 'bg-[#151B26] text-slate-300'
                      }`}
                    >
                      {f.severity === 'CRITICAL'
                        ? tr('치명적', 'CRIT')
                        : f.severity === 'HIGH'
                          ? tr('주의', 'HIGH')
                          : tr('참고', 'INFO')}
                    </span>
                    <span>{translatePostureFinding(f, lang)}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Summary Telemetry Strip */}
          <div className="flex flex-wrap items-center gap-2 font-mono-tight text-[11px]">
            <Chip>
              {tr(
                `스캔 범위 #${data.scanWindow.fromIndex}–#${data.scanWindow.toIndex}`,
                `Window #${data.scanWindow.fromIndex}–#${data.scanWindow.toIndex}`
              )}
            </Chip>
            <Chip tone="red">{tr(`차단 ${data.summary.reject}건`, `Block ${data.summary.reject}`)}</Chip>
            <Chip tone="amber">{tr(`검토 ${data.summary.hold}건`, `Review ${data.summary.hold}`)}</Chip>
            <Chip tone="emerald">{tr(`안전 ${data.summary.allow}건`, `Safe ${data.summary.allow}`)}</Chip>
            <Chip>
              {tr(`Ed25519 서명 영수증 ${data.evidence.receiptsIssued}건`, `Signed receipts ${data.evidence.receiptsIssued}`)}
            </Chip>
          </div>

          {/* =============================================================== */}
          {/* PROPOSALS: DESKTOP TABLE + MOBILE RESPONSIVE CARDS              */}
          {/* =============================================================== */}
          {/* Desktop Table */}
          <div className="hidden md:block overflow-x-auto rounded-xl border border-white/[0.08] bg-[#07090E]">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-white/[0.08] bg-[#0E121A] text-[10px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-3.5 py-2.5 font-semibold">#</th>
                  <th className="px-3.5 py-2.5 font-semibold">PDA</th>
                  <th className="px-3.5 py-2.5 font-semibold">{tr('승인 상태', 'Status')}</th>
                  <th className="px-3.5 py-2.5 font-semibold">{tr('판정', 'Verdict')}</th>
                  <th className="px-3.5 py-2.5 font-semibold">{tr('핵심 탐지 사유', 'Key Finding')}</th>
                  <th className="px-3.5 py-2.5 font-semibold text-right">{tr('상세 검증', 'Verify')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {data.proposals.map((row) => {
                  const b = verdictBadge(row.verdict, tr);
                  const top = pickPrimaryFinding(row.topFindings);
                  const inner = row.innerInstructions?.map((i) => i.action).join(', ');
                  return (
                    <tr
                      key={row.transactionIndex}
                      className={
                        row.executableNow
                          ? 'bg-red-500/[0.05]'
                          : row.accountKind === 'closed'
                            ? 'opacity-50'
                            : 'hover:bg-white/[0.015]'
                      }
                    >
                      <td className="px-3.5 py-3 font-mono-tight font-bold text-white">
                        #{row.transactionIndex}
                      </td>
                      <td className="px-3.5 py-3 font-mono-tight text-[11px] text-slate-300" title={row.vaultTransactionPda}>
                        <div>{short(row.vaultTransactionPda, 5)}</div>
                        <div className="text-[10px] text-slate-500">
                          {row.accountKind.replace('_', ' ')}
                        </div>
                      </td>
                      <td className="px-3.5 py-3 text-[11px] text-slate-200">
                        <div className="font-medium">{statusLabel(row.proposal?.status, tr)}</div>
                        {row.proposal && (
                          <div className="font-mono-tight text-[10px] text-slate-500">
                            {row.proposal.approvals.length}/{p.threshold} {tr('승인', 'approvals')}
                          </div>
                        )}
                        {row.executableNow && (
                          <div className="mt-1 inline-flex items-center gap-1 rounded bg-red-500/15 px-1.5 py-0.5 font-mono-tight text-[10px] font-bold text-red-300">
                            <Zap className="h-2.5 w-2.5" />
                            {tr('지금 즉시 실행 가능', 'EXECUTABLE NOW')}
                          </div>
                        )}
                      </td>
                      <td className="px-3.5 py-3">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-bold ${b.cls}`}
                        >
                          <b.Icon className="h-3 w-3" />
                          {b.text}
                        </span>
                        {(() => {
                          const pb = payloadRiskBadge(
                            row.payloadRisk,
                            row.governancePostureRisk,
                            row.accountKind,
                            tr
                          );
                          return pb ? (
                            <div className="mt-1">
                              <span
                                className={`inline-block rounded border px-1.5 py-0.5 text-[9px] font-semibold ${pb.cls}`}
                              >
                                {pb.text}
                              </span>
                            </div>
                          ) : null;
                        })()}
                        {row.riskScore !== null && (
                          <div className="mt-1 font-mono-tight text-[10px] text-slate-500">
                            {tr(`위험도 ${row.riskScore}/100`, `risk ${row.riskScore}/100`)}
                          </div>
                        )}
                      </td>
                      <td className="max-w-[300px] px-3.5 py-3 text-xs leading-snug text-slate-200">
                        {top ? (
                          <div>
                            <div className="font-medium text-slate-100">
                              {translateProposalFinding(top, lang)}
                            </div>
                            {inner && (
                              <div
                                className="mt-0.5 truncate font-mono-tight text-[10px] text-slate-500"
                                title={inner}
                              >
                                {inner}
                              </div>
                            )}
                          </div>
                        ) : (
                          <span className="text-slate-500">
                            {localizeProposalFallback(row.error ?? row.headline, lang)}
                          </span>
                        )}
                      </td>
                      <td className="px-3.5 py-3 text-right">
                        {row.accountKind !== 'closed' ? (
                          <a
                            href={row.deepLink}
                            target="_blank"
                            rel="noreferrer noopener"
                            className="inline-flex items-center gap-1 rounded-lg border border-white/[0.1] bg-[#151B26] px-2.5 py-1.5 text-[11px] font-medium text-slate-200 transition hover:border-white/25 hover:text-white"
                          >
                            {tr('독립 검증', 'Inspect')}
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        ) : (
                          <a
                            href={row.explorerUrl}
                            target="_blank"
                            rel="noreferrer noopener"
                            className="text-[11px] text-slate-500 hover:text-slate-300"
                          >
                            Explorer
                          </a>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Mobile Stacked Proposal Cards (Zero horizontal breakage on 390px) */}
          <div className="md:hidden space-y-2.5">
            {data.proposals.map((row) => {
              const b = verdictBadge(row.verdict, tr);
              const top = pickPrimaryFinding(row.topFindings);
              return (
                <div
                  key={row.transactionIndex}
                  className={`rounded-xl border p-3.5 space-y-2 ${
                    row.executableNow
                      ? 'border-red-500/35 bg-red-500/[0.06]'
                      : 'border-white/[0.08] bg-[#07090E]'
                  } ${row.accountKind === 'closed' ? 'opacity-55' : ''}`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono-tight text-sm font-bold text-white">
                        #{row.transactionIndex}
                      </span>
                      <span className="font-mono-tight text-[11px] text-slate-400">
                        {short(row.vaultTransactionPda, 5)}
                      </span>
                    </div>
                    <span
                      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-bold ${b.cls}`}
                    >
                      <b.Icon className="h-3 w-3" />
                      {b.text}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                    <span>{statusLabel(row.proposal?.status, tr)}</span>
                    {row.proposal && (
                      <span className="font-mono-tight">
                        · {row.proposal.approvals.length}/{p.threshold} {tr('승인', 'approvals')}
                      </span>
                    )}
                    {row.executableNow && (
                      <span className="rounded bg-red-500/15 px-1.5 py-0.5 font-mono-tight text-[10px] font-bold text-red-300">
                        {tr('지금 즉시 실행 가능', 'EXECUTABLE NOW')}
                      </span>
                    )}
                    {(() => {
                      const pb = payloadRiskBadge(
                        row.payloadRisk,
                        row.governancePostureRisk,
                        row.accountKind,
                        tr
                      );
                      return pb ? (
                        <span className={`rounded border px-1.5 py-0.5 text-[9px] font-semibold ${pb.cls}`}>
                          {pb.text}
                        </span>
                      ) : null;
                    })()}
                  </div>

                  <div className="text-xs text-slate-200 leading-relaxed">
                    {top
                      ? translateProposalFinding(top, lang)
                      : localizeProposalFallback(row.error ?? row.headline, lang)}
                  </div>

                  {row.accountKind !== 'closed' && (
                    <div className="pt-1">
                      <a
                        href={row.deepLink}
                        target="_blank"
                        rel="noreferrer noopener"
                        className="inline-flex items-center gap-1 rounded-lg border border-white/[0.1] bg-[#151B26] px-2.5 py-1.5 text-[11px] font-medium text-slate-200"
                      >
                        {tr('독립 검증 열기', 'Inspect independently')}
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          {/* Alerts Config + Payload Preview */}
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-white/[0.08] bg-[#07090E] p-4">
              <div className="flex items-center gap-2 text-xs font-bold text-white">
                <BellRing className="h-4 w-4 text-amber-400" />
                {tr('경보 웹훅 채널 설정', 'Alert Webhook Channel')}
              </div>
              <div className="mt-3 flex flex-wrap gap-1.5">
                {(Object.keys(FORMAT_META) as AlertFormat[]).map((f) => (
                  <button
                    key={f}
                    type="button"
                    onClick={() => setFormat(f)}
                    className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
                      format === f
                        ? 'border-white/25 bg-[#151B26] text-white'
                        : 'border-white/[0.07] bg-[#0E121A] text-slate-400 hover:text-white'
                    }`}
                  >
                    {FORMAT_META[f].label}
                  </button>
                ))}
              </div>
              <input
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
                spellCheck={false}
                placeholder={FORMAT_META[format].placeholder}
                className="mt-3 w-full rounded-xl border border-white/[0.1] bg-[#0E121A] px-3 py-2 font-mono-tight text-[11px] text-slate-100 placeholder:text-slate-600 focus:border-cyan-400/50 focus:outline-none"
              />
              {format === 'telegram' && (
                <input
                  value={telegramChatId}
                  onChange={(e) => setTelegramChatId(e.target.value)}
                  placeholder="Telegram chat_id (-100123… / @channel)"
                  className="mt-2 w-full rounded-xl border border-white/[0.1] bg-[#0E121A] px-3 py-2 font-mono-tight text-[11px] text-slate-100 placeholder:text-slate-600 focus:border-cyan-400/50 focus:outline-none"
                />
              )}
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void run({ send: true })}
                  disabled={loading !== null || !webhookUrl.trim() || !data.alertPreviews}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-white px-3.5 py-1.5 text-[11px] font-bold text-[#07090E] transition hover:bg-slate-200 disabled:opacity-35"
                >
                  {loading === 'send' ? (
                    <Loader2 className="h-3 w-3 animate-spin" />
                  ) : (
                    <Send className="h-3 w-3" />
                  )}
                  {tr('테스트 경보 발송', 'Send Test Alert')}
                </button>
                <span className="text-[10px] text-slate-500">
                  {tr(
                    'HTTPS 전용 · 사설 IP 차단(SSRF 방어)',
                    'HTTPS only · Private IPs blocked (SSRF guard)'
                  )}
                </span>
              </div>
              {data.dispatch && (data.dispatch.attempted || (webhookUrl.trim() && data.dispatch.reason)) && (
                <div
                  className={`mt-3 rounded-lg border px-3 py-2 font-mono-tight text-[10px] ${
                    data.dispatch.attempted && data.dispatch.ok
                      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                      : data.dispatch.attempted || data.dispatch.reason?.startsWith('SSRF')
                        ? 'border-red-500/30 bg-red-500/10 text-red-300'
                        : 'border-white/[0.08] bg-[#0E121A] text-slate-400'
                  }`}
                >
                  {data.dispatch.attempted
                    ? `${data.dispatch.ok ? '✓' : '✗'} ${data.dispatch.target} → HTTP ${data.dispatch.status}${
                        data.dispatch.error ? ` · ${data.dispatch.error}` : ''
                      }`
                    : data.dispatch.reason}
                </div>
              )}
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-[#07090E] p-4">
              <div className="flex items-center justify-between gap-2">
                <div className="text-xs font-bold text-white">
                  {tr(
                    `${FORMAT_META[format].label} 서명 경보 페이로드 미리보기`,
                    `${FORMAT_META[format].label} Signed Alert Preview`
                  )}
                  {data.alertPreviews && (
                    <span className="ml-1.5 font-mono-tight text-[10px] text-slate-500">
                      #{data.alertPreviews.transactionIndex}
                    </span>
                  )}
                </div>
                {preview && (
                  <CopyButton text={preview} label={tr('복사', 'Copy')} copiedLabel={tr('복사됨', 'Copied')} />
                )}
              </div>
              <pre className="mt-3 max-h-60 overflow-auto rounded-lg border border-white/[0.06] bg-[#0E121A] p-3 font-mono-tight text-[10px] leading-relaxed text-slate-300">
                {preview || tr('알림 대상 제안이 없습니다.', 'No proposal to alert on.')}
              </pre>
            </div>
          </div>

          {/* CLI Live WebSocket Daemon Command */}
          <div className="rounded-xl border border-white/[0.08] bg-[#07090E] p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-bold text-white">
                <Terminal className="h-4 w-4 text-emerald-400" />
                {tr('CLI 실시간 WebSocket 워치독 데몬 원클릭 실행', 'CLI Real-Time WebSocket Watchdog Daemon')}
              </div>
              <CopyButton
                text={daemonCmd}
                label={tr('명령어 복사', 'Copy Command')}
                copiedLabel={tr('복사됨', 'Copied')}
              />
            </div>
            <code className="mt-3 block overflow-x-auto whitespace-pre rounded-lg border border-white/[0.07] bg-[#0E121A] px-3.5 py-2.5 font-mono-tight text-[11px] text-emerald-300">
              $ {daemonCmd}
            </code>
            <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
              {tr(
                `웹소켓 accountSubscribe + 15초 폴링 폴백으로 새 제안을 1초 내 해독·알림합니다. 서명자 ${data.evidence.signerPubKeyHex.slice(0, 12)}… · Merkle root ${data.evidence.checkpoint.rootHash.slice(0, 12)}…`,
                `Detects transaction_index bumps via websocket accountSubscribe + 15s fallback, decoding new proposals in ~1s. Signer ${data.evidence.signerPubKeyHex.slice(0, 12)}… · Merkle root ${data.evidence.checkpoint.rootHash.slice(0, 12)}…`
              )}
            </p>
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* HOSTED SNAPSHOT WATCHDOG SUBSCRIPTIONS (VERCEL BLOB + CRON)       */}
      {/* ================================================================= */}
      <div className="mt-6 rounded-2xl border border-cyan-500/25 bg-[#07090E] p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-xs font-bold text-white">
              <Cloud className="h-4 w-4 text-cyan-400" />
              {tr('웹훅 테스트 & 일일 스냅샷 구독 (Vercel Blob)', 'Webhook Test & Daily Snapshot Subscriptions')}
            </div>
            <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
              {tr(
                'Vercel Private Blob + 인증 크론(/api/cron/watchdog · 일 1회 스냅샷 + 수동 즉시 실행)으로 신규 Squads 제안을 점검합니다. 1초 단위 실시간 감시는 위 CLI WebSocket 데몬을 사용하세요.',
                'Persists subscriptions in Vercel Private Blob + authenticated /api/cron/watchdog (daily snapshot + on-demand trigger). Use the CLI WebSocket daemon above for ~1s real-time monitoring.'
              )}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 font-mono-tight text-[10px] font-semibold text-cyan-200">
              <Database className="h-3 w-3" />
              {storeBackend === 'vercel-blob-private'
                ? 'Vercel Blob Private'
                : storeBackend === 'local-file'
                  ? 'Local Store'
                  : 'Persistent Store'}
            </span>
            <button
              type="button"
              onClick={() => void fetchSubscriptions()}
              disabled={subsLoading}
              aria-label={tr('구독 목록 새로고침', 'Refresh subscriptions')}
              className="rounded-lg border border-white/[0.1] bg-[#0E121A] p-1.5 text-slate-400 transition hover:border-white/25 hover:text-white disabled:opacity-40"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${subsLoading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </div>

        {/* Subscription Registration Form */}
        <div className="mt-4 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          <div className="sm:col-span-2">
            <label className="mb-1 block text-[10px] font-semibold text-slate-400">
              {tr('알림 받을 웹훅 URL (HTTPS)', 'Alert Webhook URL (HTTPS)')}
            </label>
            <input
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
              spellCheck={false}
              placeholder={FORMAT_META[format].placeholder}
              className="w-full rounded-xl border border-white/[0.1] bg-[#0E121A] px-3 py-2 font-mono-tight text-[11px] text-slate-100 placeholder:text-slate-600 focus:border-cyan-400/50 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1 block text-[10px] font-semibold text-slate-400">
              {tr('채널 형식', 'Channel Format')}
            </label>
            <select
              value={format}
              onChange={(e) => setFormat(e.target.value as AlertFormat)}
              className="w-full rounded-xl border border-white/[0.1] bg-[#0E121A] px-3 py-2 text-[11px] text-slate-100 focus:border-cyan-400/50 focus:outline-none"
            >
              {(Object.keys(FORMAT_META) as AlertFormat[]).map((f) => (
                <option key={f} value={f} className="bg-[#0E121A]">
                  {FORMAT_META[f].label}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="mb-1 block text-[10px] font-semibold text-slate-400">
              {tr('경보 필터 정책', 'Alert Policy')}
            </label>
            <select
              value={alertPolicy}
              onChange={(e) => setAlertPolicy(e.target.value as AlertPolicy)}
              className="w-full rounded-xl border border-white/[0.1] bg-[#0E121A] px-3 py-2 text-[11px] text-slate-100 focus:border-cyan-400/50 focus:outline-none"
            >
              <option value="payload-critical-only" className="bg-[#0E121A]">
                {tr('페이로드 치명 위협만 (권장)', 'Payload Critical Only (Rec)')}
              </option>
              <option value="all-risky" className="bg-[#0E121A]">
                {tr('모든 위험·경고 제안', 'All Risky Proposals')}
              </option>
              <option value="all-proposals" className="bg-[#0E121A]">
                {tr('모든 신규 제안', 'All New Proposals')}
              </option>
            </select>
          </div>
        </div>

        <div className="mt-2.5 flex flex-wrap items-center gap-2">
          <input
            value={subLabel}
            onChange={(e) => setSubLabel(e.target.value)}
            placeholder={tr('메모 / 금고 별칭 (선택, 예: 재무 멀티시그)', 'Optional label (e.g. Treasury Vault)')}
            className="min-w-[180px] flex-1 rounded-xl border border-white/[0.1] bg-[#0E121A] px-3 py-2 text-[11px] text-slate-100 placeholder:text-slate-600 focus:border-cyan-400/50 focus:outline-none"
          />
          {format === 'telegram' && (
            <input
              value={telegramChatId}
              onChange={(e) => setTelegramChatId(e.target.value)}
              placeholder="Telegram chat_id (-100… / @channel)"
              className="min-w-[180px] flex-1 rounded-xl border border-white/[0.1] bg-[#0E121A] px-3 py-2 font-mono-tight text-[11px] text-slate-100 placeholder:text-slate-600 focus:border-cyan-400/50 focus:outline-none"
            />
          )}
          <button
            type="button"
            onClick={() => void handleSubscribe()}
            disabled={subSubmitting || !pda.trim() || !webhookUrl.trim()}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-cyan-400 px-4 py-2 text-xs font-bold text-[#07090E] transition hover:bg-cyan-300 disabled:opacity-40"
          >
            {subSubmitting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
            {tr('스냅샷 감시 구독 등록', 'Register Snapshot Watch')}
          </button>
        </div>

        {subError && (
          <div className="mt-3 rounded-lg border border-red-500/35 bg-red-500/10 px-3 py-2 font-mono-tight text-[11px] text-red-200">
            {subError}
          </div>
        )}

        {createdToken && (
          <div className="mt-3 rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-100">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold">
                {tr(
                  `✓ 스냅샷 구독이 등록되었습니다 (${short(createdToken.multisigPda, 6)}). 해지용 관리 토큰은 지금 1회만 표시됩니다.`,
                  `✓ Subscribed (${short(createdToken.multisigPda, 6)}). Save this one-time manageToken to unsubscribe later.`
                )}
              </span>
              <CopyButton
                text={createdToken.token}
                label={tr('토큰 복사', 'Copy Token')}
                copiedLabel={tr('복사됨', 'Copied')}
              />
            </div>
            <div className="mt-1.5 break-all rounded bg-[#07090E] px-2.5 py-1.5 font-mono-tight text-[10px] text-emerald-300">
              {createdToken.token}
            </div>
          </div>
        )}

        {/* Active Subscriptions List */}
        <div className="mt-4 border-t border-white/[0.07] pt-3.5">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-300">
            <span>
              {tr(`활성 호스팅 구독 (${subs.length}건)`, `Active Hosted Subscriptions (${subs.length})`)}
            </span>
            <span className="font-mono-tight text-[10px] text-slate-500">
              Cron: /api/cron/watchdog
            </span>
          </div>

          {subs.length === 0 ? (
            <p className="mt-2 text-[11px] text-slate-500">
              {tr(
                '등록된 스냅샷 감시 구독이 없습니다. 위에서 Multisig PDA와 웹훅 URL을 입력해 바로 시작하세요.',
                'No hosted snapshot subscriptions yet. Enter a Squads Multisig PDA and HTTPS webhook above to start.'
              )}
            </p>
          ) : (
            <div className="mt-2.5 space-y-2">
              {subs.map((s) => (
                <div
                  key={s.id}
                  className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-white/[0.07] bg-[#0E121A] px-3 py-2.5 text-[11px]"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono-tight font-bold text-white" title={s.multisigPda}>
                        {short(s.multisigPda, 6)}
                      </span>
                      {s.label && (
                        <span className="rounded bg-white/[0.07] px-1.5 py-0.5 text-[10px] text-slate-200">
                          {s.label}
                        </span>
                      )}
                      <span className="rounded border border-white/[0.08] bg-[#07090E] px-1.5 py-0.5 font-mono-tight text-[9px] uppercase text-slate-400">
                        {s.cluster} · {s.format}
                      </span>
                      <span className="rounded border border-cyan-500/25 bg-cyan-500/10 px-1.5 py-0.5 text-[9px] text-cyan-200">
                        {alertPolicyLabel(s.alertPolicy, tr)}
                      </span>
                    </div>
                    <div className="truncate font-mono-tight text-[10px] text-slate-500">
                      {s.webhookMasked} · {tr(`최근 제안 #${s.lastSeenTxIndex}`, `cursor #${s.lastSeenTxIndex}`)} ·{' '}
                      {tr(`누적 경보 ${s.totalAlertsSent}건`, `${s.totalAlertsSent} alert(s)`)}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleUnsubscribe(s.id)}
                    disabled={deletingId === s.id}
                    className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-red-500/30 bg-red-500/10 px-2.5 py-1 text-[10px] font-semibold text-red-200 transition hover:bg-red-500/20 disabled:opacity-40"
                  >
                    {deletingId === s.id ? (
                      <Loader2 className="h-3 w-3 animate-spin" />
                    ) : (
                      <Trash2 className="h-3 w-3" />
                    )}
                    {tr('구독 해지', 'Remove')}
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

function Chip({ children, tone }: { children: React.ReactNode; tone?: 'red' | 'amber' | 'emerald' }) {
  const cls =
    tone === 'red'
      ? 'border-red-500/30 bg-red-500/10 text-red-300'
      : tone === 'amber'
        ? 'border-amber-500/30 bg-amber-500/10 text-amber-300'
        : tone === 'emerald'
          ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
          : 'border-white/[0.08] bg-[#07090E] text-slate-300';
  return <span className={`rounded-full border px-2.5 py-1 ${cls}`}>{children}</span>;
}

export default WatchdogPanel;
