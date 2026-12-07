/**
 * Shared constants + message contracts for the ProofGate MV3 extension.
 *
 * Transport overview
 * ------------------
 *   page (MAIN world)  ──private CustomEvent channel──▶  content.js (ISOLATED)
 *   content.js         ──chrome.runtime Port────────────▶  background.js (service worker)
 *   background.js      ──chrome.windows.create──────────▶  review.html (pre-sign review)
 *
 * The MAIN ⇄ ISOLATED hop uses a per-document secret negotiated synchronously at
 * document_start (before any page script can run). Page scripts therefore can
 * neither forge an `approved: true` result nor spam review popups. Public
 * `window.postMessage` notifications are mirrored for observability only and are
 * never trusted by the interceptor.
 */
import type { NormalizedVerdict, PolicyProfileId, Verdict } from '@proofgate/core';

export const EXTENSION_VERSION = '2.0.0';
export const PORT_NAME = 'proofgate-intercept';

export const MSG_INTERCEPT_TX = 'PROOFGATE_INTERCEPT_TX';
export const MSG_INTERCEPT_RESULT = 'PROOFGATE_INTERCEPT_RESULT';
export const MSG_DECISION = 'PROOFGATE_DECISION';
export const MSG_PING = 'PROOFGATE_PING';

export const EVT_HELLO = 'proofgate:hello';
export const EVT_HANDSHAKE = 'proofgate:handshake';
export const EVT_ACK = 'proofgate:ack';
export const evtTx = (secret: string) => `proofgate:tx:${secret}`;
export const evtResult = (secret: string) => `proofgate:result:${secret}`;
export const evtState = (secret: string) => `proofgate:state:${secret}`;

export const STORAGE_SETTINGS = 'pg:settings';
export const STORAGE_LOG = 'pg:log';
export const STORAGE_LEDGER_KEY = 'pg:ledgerKey';
export const reviewKey = (id: string) => `review:${id}`;

export const WEB_CONSOLE_URL = 'https://proofgate-busan.vercel.app';
export const MAX_TXS_PER_REQUEST = 64;
export const MAX_TX_BASE64_LEN = 1_500_000;

export type SupportedProfileId = Extract<
  PolicyProfileId,
  'retail-strict' | 'institutional-multisig' | 'ai-agent-x402'
>;

export const PROFILE_OPTIONS: Array<{ id: SupportedProfileId; label: string; hint: string }> = [
  { id: 'retail-strict', label: 'retail-strict', hint: '개인 지갑 · 피싱/$0 Assign/스윕 차단' },
  { id: 'institutional-multisig', label: 'institutional-multisig', hint: 'Squads/Safe 멀티시그 · 관리자 권한 변경 차단' },
  { id: 'ai-agent-x402', label: 'ai-agent-x402', hint: 'AI 에이전트 · x402 결제 한도 가드' },
];

export interface ExtensionSettings {
  enabled: boolean;
  profileId: SupportedProfileId;
  /** Local LiteSVM / ProofGate proxy (InspectRequest JSON → { verdict }). Zero remote fallback! */
  localProxyUrl: string;
  /** @deprecated Kept optional for storage migration only; remote server fallback is disabled for zero-server-trust. */
  remoteApiUrl?: string;
  liveEnrichment: boolean;
  /** When enabled (always enforced for institutional-multisig & ai-agent-x402), CRITICAL REJECT removes override button and hard-blocks signing. */
  hardDenyCritical: boolean;
}

export const DEFAULT_SETTINGS: ExtensionSettings = {
  enabled: true,
  profileId: 'retail-strict',
  localProxyUrl: 'http://127.0.0.1:8999/proofgate/inspect',
  liveEnrichment: true,
  hardDenyCritical: false,
};

export function isHardDenyEffective(profileId: SupportedProfileId, hardDenyCritical: boolean): boolean {
  return profileId === 'institutional-multisig' || profileId === 'ai-agent-x402' || hardDenyCritical;
}

export function normalizeSettings(raw: unknown): ExtensionSettings {
  const s = (raw && typeof raw === 'object' ? raw : {}) as Partial<ExtensionSettings>;
  const profileOk = PROFILE_OPTIONS.some((p) => p.id === s.profileId);
  return {
    enabled: typeof s.enabled === 'boolean' ? s.enabled : DEFAULT_SETTINGS.enabled,
    profileId: profileOk ? (s.profileId as SupportedProfileId) : DEFAULT_SETTINGS.profileId,
    localProxyUrl:
      typeof s.localProxyUrl === 'string' && s.localProxyUrl.trim()
        ? s.localProxyUrl.trim()
        : DEFAULT_SETTINGS.localProxyUrl,
    liveEnrichment: typeof s.liveEnrichment === 'boolean' ? s.liveEnrichment : DEFAULT_SETTINGS.liveEnrichment,
    hardDenyCritical: typeof s.hardDenyCritical === 'boolean' ? s.hardDenyCritical : DEFAULT_SETTINGS.hardDenyCritical,
  };
}

export interface SiwsInputPayload {
  domain?: string;
  address?: string;
  statement?: string;
  uri?: string;
  version?: string;
  chainId?: string;
  nonce?: string;
  issuedAt?: string;
  expirationTime?: string;
  notBefore?: string;
  requestId?: string;
  resources?: string[];
}

export interface OffchainMessagePayload {
  kind: 'signMessage' | 'signIn';
  messageBase64?: string;
  display?: string;
  siwsInput?: SiwsInputPayload;
}

export interface OffchainMessageView {
  kind: 'signMessage' | 'signIn';
  utf8Text?: string;
  isValidUtf8: boolean;
  byteLength: number;
  hexPreview?: string;
  claimedDomain?: string;
  actualHostname: string;
  domainMismatch: boolean;
  siwsInput?: SiwsInputPayload;
  suspiciousPatterns: string[];
}

/** MAIN → ISOLATED → background request. */
export interface InterceptTxMessage {
  type: typeof MSG_INTERCEPT_TX;
  requestId: string;
  origin: string;
  href: string;
  method: string;
  transport: 'legacy-provider' | 'legacy-request' | 'wallet-standard';
  providerPath?: string;
  payloadKind?: 'transaction' | 'message' | 'siws';
  txsBase64: string[];
  offchainMessages?: OffchainMessagePayload[];
  pageTitle: string;
}

/** background → ISOLATED → MAIN decision. */
export interface InterceptResultMessage {
  type: typeof MSG_INTERCEPT_RESULT;
  requestId: string;
  approved: boolean;
  reason: string;
  verdict?: Verdict;
  riskScore?: number;
  decidedBy: 'user' | 'window-closed' | 'protection-disabled' | 'fail-closed' | 'timeout';
}

export interface DecisionMessage {
  type: typeof MSG_DECISION;
  id: string;
  approved: boolean;
  acknowledgedRisk: boolean;
}

export interface PhishingCheck {
  host: string;
  suspicious: boolean;
  reason?: string;
}

export interface LiveEnrichment {
  status: 'disabled' | 'pending' | 'done' | 'unavailable';
  source?: 'local-litesvm-proxy' | 'remote-proofgate-api';
  endpoint?: string;
  latencyMs?: number;
  errors?: string[];
  liveVerdict?: Verdict;
  upgradedVerdict?: boolean;
  serverReceiptHash?: string;
  serverSignerPubKeyHex?: string;
  serverMerkleRootHash?: string;
}

export interface LocalEvidence {
  receiptHash: string;
  rfc6962LeafHash: string;
  merkleRootHash: string;
  treeSize: number;
  leafIndex: number;
  auditPath: string[];
  signerPubKeyHex: string;
  signatureHex: string;
  prevHash: string;
  seq: number;
}

export interface ReviewRecord {
  id: string;
  requestId: string;
  createdAtIso: string;
  origin: string;
  href: string;
  host: string;
  pageTitle: string;
  method: string;
  transport: InterceptTxMessage['transport'];
  payloadKind?: 'transaction' | 'message' | 'siws';
  txCount: number;
  firstTxBase64?: string;
  offchainMessage?: OffchainMessageView;
  estimatedUsdOutflowFormatted?: string;
  profileId: SupportedProfileId;
  hardDenyActive?: boolean;
  phishing: PhishingCheck;
  engineLatencyMs: number;
  verdict: NormalizedVerdict;
  offlineVerdict: Verdict;
  localEvidence?: LocalEvidence;
  live: LiveEnrichment;
}

export interface LogEntry {
  id: string;
  atIso: string;
  origin: string;
  host: string;
  method: string;
  verdict: Verdict | 'BYPASS';
  riskScore: number;
  headline: string;
  decision: 'BLOCKED' | 'APPROVED' | 'ABANDONED';
  decidedBy: InterceptResultMessage['decidedBy'];
  reason: string;
}

export function verdictRank(v: Verdict): number {
  return v === 'REJECT' ? 2 : v === 'HOLD' ? 1 : 0;
}

export function hostOf(origin: string): string {
  try {
    return new URL(origin).host;
  } catch {
    return origin;
  }
}

export function hostnameOf(origin: string): string {
  try {
    return new URL(origin).hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return origin.toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '');
  }
}

export function formatUsdCompactSafe(usd: number): string {
  if (!Number.isFinite(usd) || usd < 0) return '$0.00';
  if (usd >= 1_000_000) return `$${(usd / 1_000_000).toFixed(2)}M`;
  if (usd >= 1_000) return `$${usd.toLocaleString('en-US', { maximumFractionDigits: 2 })}`;
  if (usd >= 0.01) return `$${usd.toFixed(2)}`;
  if (usd > 0) return `$${usd.toFixed(6)}`;
  return '$0.00';
}
