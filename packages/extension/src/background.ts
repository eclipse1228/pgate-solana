/**
 * ProofGate MV3 service worker — pre-sign decision engine.
 *
 * 1. Offline, deterministic first verdict with the bundled @proofgate/core engine (no network, ~1-3 ms).
 *    Works when every API is down → fail-closed on $0 Assign, SetAuthority, multi-token sweeps,
 *    phishing origins, Squads inner admin instructions, unknown programs, undecodable bytes …
 * 2. Ed25519-signed, hash-chained local evidence receipt with an RFC 6962 Merkle inclusion proof.
 * 3. Opens the pre-sign review window and suspends the dApp's signing call until the user decides.
 *    Closing the window, navigating away, or any internal error = BLOCK.
 * 4. In parallel, best-effort live enrichment (local LiteSVM proxy → hosted ProofGate API). Live results can
 *    only make the verdict stricter (monotonic), never weaker.
 */
import './polyfills';
import {
  EvidenceLedger,
  OFFLINE_REFERENCE_TOKEN_PRICES,
  SCOPE_BOUNDARY,
  SOL_NATIVE_MINT,
  buildMerkleInclusionProof,
  canonicalJson,
  checkOriginPhishing,
  computePolicyHash,
  decodeSolanaWireTransaction,
  evaluateVerdict,
  fetchSolanaTokenUsdPrices,
  formatUsdCompact,
  getPolicyProfile,
  inspectRequest,
  resolveIncidents,
  rfc6962LeafHash,
  sha256Hex,
  type AssetDelta,
  type InspectRequest,
  type NormalizedVerdict,
  type ThreatFinding,
  type Verdict,
} from '@proofgate/core';
import {
  DEFAULT_SETTINGS,
  EXTENSION_VERSION,
  MSG_DECISION,
  MSG_INTERCEPT_RESULT,
  MSG_INTERCEPT_TX,
  MSG_PING,
  PORT_NAME,
  STORAGE_LEDGER_KEY,
  STORAGE_LOG,
  STORAGE_SETTINGS,
  hostOf,
  hostnameOf,
  isHardDenyEffective,
  normalizeSettings,
  reviewKey,
  verdictRank,
  type DecisionMessage,
  type ExtensionSettings,
  type InterceptResultMessage,
  type InterceptTxMessage,
  type LiveEnrichment,
  type LocalEvidence,
  type LogEntry,
  type OffchainMessagePayload,
  type OffchainMessageView,
  type PhishingCheck,
  type ReviewRecord,
  type SiwsInputPayload,
  type SupportedProfileId,
} from './shared';

const LOG_LIMIT = 50;
const LOCAL_PROXY_TIMEOUT_MS = 1500;
const REMOTE_API_TIMEOUT_MS = 6000;
const PRICE_ORACLE_TIMEOUT_MS = 800;
const REVIEW_WINDOW = { width: 440, height: 680 };

const SPL_TOKEN_PROGRAM_ID = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const TOKEN_2022_PROGRAM_ID = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';

// ---------------------------------------------------------------------------------------------------
// Token mint extraction & real-time USD price oracle (800ms cap + offline fallback).
// ---------------------------------------------------------------------------------------------------
function collectMintsFromIx(
  programId: string,
  accounts: string[],
  data: Uint8Array,
  out: Set<string>
): void {
  if (programId !== SPL_TOKEN_PROGRAM_ID && programId !== TOKEN_2022_PROGRAM_ID) return;
  const opcode = data[0] ?? -1;
  const isT22 = programId === TOKEN_2022_PROGRAM_ID;
  if (opcode === 12 || opcode === 13 || (isT22 && opcode === 26 && data[1] === 1)) {
    const mint = accounts[1];
    if (mint && mint.length >= 32 && mint.length <= 48 && !mint.startsWith('UNRESOLVED_ALT')) {
      out.add(mint);
    }
  } else if (opcode === 255) {
    // Token-2022 / p-token Batch wrapper: [nAcc:u8, dLen:u8, innerData...]
    let off = 1;
    let acc = 0;
    while (off + 2 <= data.length) {
      const nAcc = data[off];
      const dLen = data[off + 1];
      if (dLen === 0 || off + 2 + dLen > data.length || acc + nAcc > accounts.length) break;
      const inner = data.subarray(off + 2, off + 2 + dLen);
      if (inner[0] !== 255) {
        collectMintsFromIx(programId, accounts.slice(acc, acc + nAcc), inner, out);
      }
      acc += nAcc;
      off += 2 + dLen;
    }
  }
}

export function extractMintsFromTxs(txsBase64: string[]): string[] {
  const mints = new Set<string>();
  for (const b64 of txsBase64) {
    if (!b64) continue;
    try {
      const decoded = decodeSolanaWireTransaction(b64);
      for (const ix of decoded.instructions) {
        collectMintsFromIx(ix.programId, ix.accounts, ix.data, mints);
      }
    } catch {
      /* ignore unparseable tx; inspectRequest handles fail-closed */
    }
  }
  return Array.from(mints);
}

function buildOfflinePriceMap(mints: string[]): NonNullable<InspectRequest['tokenUsdPrices']> {
  const map: NonNullable<InspectRequest['tokenUsdPrices']> = {};
  const solRef = OFFLINE_REFERENCE_TOKEN_PRICES[SOL_NATIVE_MINT];
  if (solRef) {
    map[SOL_NATIVE_MINT] = { usdPrice: solRef.usdPrice, decimals: solRef.decimals, symbol: solRef.symbol };
  }
  for (const mint of mints) {
    const ref = OFFLINE_REFERENCE_TOKEN_PRICES[mint];
    if (ref) map[mint] = { usdPrice: ref.usdPrice, decimals: ref.decimals, symbol: ref.symbol };
  }
  return map;
}

let priceOracleBackoffUntil = 0;

async function resolveTokenUsdPrices(
  txsBase64: string[],
  timeoutMs = PRICE_ORACLE_TIMEOUT_MS
): Promise<NonNullable<InspectRequest['tokenUsdPrices']>> {
  const mints = extractMintsFromTxs(txsBase64);
  const fallback = buildOfflinePriceMap(mints);
  if (Date.now() < priceOracleBackoffUntil) return fallback;

  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const live = await Promise.race([
      fetchSolanaTokenUsdPrices(mints, { timeoutMs, includeSol: true }),
      new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), timeoutMs);
      }),
    ]);
    if (!live) {
      // Short backoff only on hard timeout so offline/firewalled sessions never stall repeatedly.
      priceOracleBackoffUntil = Date.now() + 10_000;
      return fallback;
    }
    const merged: NonNullable<InspectRequest['tokenUsdPrices']> = { ...fallback };
    for (const [mint, info] of Object.entries(live)) {
      if (info && typeof info.usdPrice === 'number' && Number.isFinite(info.usdPrice) && info.usdPrice >= 0) {
        merged[mint] = { usdPrice: info.usdPrice, decimals: info.decimals, symbol: info.symbol };
      }
    }
    return merged;
  } catch {
    return fallback;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------------------------------
// Offline transaction engine + signAllTransactions cumulative batch cap (Opus N9 defense).
// ---------------------------------------------------------------------------------------------------
export interface OfflineEvaluation {
  verdict: NormalizedVerdict;
  perTx: Array<Pick<NormalizedVerdict, 'verdict' | 'riskScore' | 'headline'>>;
  phishing: PhishingCheck;
  latencyMs: number;
}

function extractSolOutFromVerdict(v: NormalizedVerdict): number {
  let total = 0;
  for (const d of v.assetDeltas) {
    if (d.direction === 'OUT' && d.symbol === 'SOL') {
      const m = d.delta.match(/^-([0-9]+(?:\.[0-9]+)?)\s*SOL/i);
      if (m) total += Number(m[1]);
    }
  }
  return total;
}

function countTokenTransfers(v: NormalizedVerdict): number {
  return v.intentDiff.actualActions.filter((a) => /^(?:SPLToken|Token2022)::Transfer/.test(a)).length;
}

function extractUnpricedTokenUnitsFromVerdict(v: NormalizedVerdict): number {
  let total = 0;
  for (const d of v.assetDeltas) {
    if (d.direction === 'OUT' && d.symbol !== 'SOL' && d.usdValue === undefined) {
      const m = d.delta.match(/^-([0-9][0-9,]*(?:\.[0-9]+)?)/);
      if (m) {
        const parsed = Number(m[1].replace(/,/g, ''));
        if (Number.isFinite(parsed) && parsed > 0) total += parsed;
      }
    }
  }
  return total;
}

function looksLikeSmuggledSolanaTx(bytes: Uint8Array, rawBase64: string): boolean {
  if (bytes.length < 64 || bytes.length > 1644) return false;
  // 1. Direct full wire transaction check
  try {
    const decoded = decodeSolanaWireTransaction(rawBase64);
    if (decoded.instructions.length > 0 && Boolean(decoded.feePayer)) return true;
  } catch {
    /* not a full wire tx */
  }
  // 2. Raw serialized Solana Message (legacy or v0) passed to signMessage without signature prefix
  try {
    const wrapped = new Uint8Array(65 + bytes.length);
    wrapped[0] = 1; // 1 dummy signature slot
    wrapped.set(bytes, 65);
    let bin = '';
    for (let i = 0; i < wrapped.length; i++) bin += String.fromCharCode(wrapped[i]);
    const wrappedB64 = typeof Buffer !== 'undefined' ? Buffer.from(wrapped).toString('base64') : btoa(bin);
    const decoded = decodeSolanaWireTransaction(wrappedB64);
    if (decoded.instructions.length > 0 && Boolean(decoded.feePayer)) return true;
  } catch {
    /* not a raw Solana message */
  }
  return false;
}

export function evaluateOffline(input: {
  txsBase64: string[];
  origin: string;
  profileId: SupportedProfileId;
  pageTitle?: string;
  tokenUsdPrices?: InspectRequest['tokenUsdPrices'];
}): OfflineEvaluation {
  const started = performance.now();
  const profile = getPolicyProfile(input.profileId);
  const host = hostOf(input.origin);
  const phishing: PhishingCheck = { host, ...checkOriginPhishing(input.origin || host) };
  const txs = input.txsBase64.length ? input.txsBase64 : [''];
  const results: NormalizedVerdict[] = txs.map((b64) => {
    const req: InspectRequest = {
      chain: 'solana',
      policyProfileId: input.profileId,
      originDomain: host,
      // The page title is the only "claimed intent" a wallet popup can see; core flags contradictions
      // such as "Claim airdrop" pages that actually drain SOL/SPL.
      displayedIntent: input.pageTitle ? `dApp page: ${input.pageTitle}` : undefined,
      tokenUsdPrices: input.tokenUsdPrices,
      // Empty string = unserializable transaction → SOL_UNVERIFIED_PAYLOAD (CRITICAL, fail-closed).
      solanaTxBase64: b64 || undefined,
    };
    try {
      return inspectRequest(req);
    } catch (e) {
      return inspectRequest({ ...req, solanaTxBase64: undefined, displayedIntent: `engine error: ${(e as Error).message}` });
    }
  });
  let worst = results[0];
  for (const r of results) {
    if (verdictRank(r.verdict) > verdictRank(worst.verdict) || (r.verdict === worst.verdict && r.riskScore > worst.riskScore)) {
      worst = r;
    }
  }

  // Opus N9: Cumulative batch outflow cap across all transactions in signAllTransactions / multi-tx calls.
  if (results.length > 1) {
    let sumSolOut = 0;
    let sumUsdOut = 0;
    let sumUnpricedTokenUnits = 0;
    let sumTokenTransfers = 0;
    const mergedDeltas: AssetDelta[] = [];
    for (const r of results) {
      sumSolOut += extractSolOutFromVerdict(r);
      sumUsdOut += r.estimatedUsdOutflow ?? 0;
      sumUnpricedTokenUnits += extractUnpricedTokenUnitsFromVerdict(r);
      sumTokenTransfers += countTokenTransfers(r);
      for (const d of r.assetDeltas) {
        if (mergedDeltas.length < 12) mergedDeltas.push(d);
      }
    }
    const maxSolOut = profile.maxSolOutflow;
    const maxUsdOut = profile.maxUsdOutflow ?? 3_500;
    const maxUnpricedUnits = profile.maxTokenOutflowUi ?? 5_000;
    const maxBatchTokenTransfers = (profile.maxTokenTransfersPerTx ?? 2) * 2;
    const breaches: string[] = [];
    if (sumSolOut > maxSolOut) breaches.push(`SOL ${sumSolOut.toFixed(2)} > cap ${maxSolOut} SOL`);
    if (sumUsdOut > maxUsdOut) breaches.push(`USD ${formatUsdCompact(sumUsdOut)} > cap ${formatUsdCompact(maxUsdOut)}`);
    if (sumUnpricedTokenUnits > maxUnpricedUnits) {
      breaches.push(`unpriced tokens ${sumUnpricedTokenUnits.toLocaleString()} > cap ${maxUnpricedUnits.toLocaleString()}`);
    }
    if (sumTokenTransfers > maxBatchTokenTransfers) {
      breaches.push(`${sumTokenTransfers} token transfers > batch cap ${maxBatchTokenTransfers}`);
    }
    const totalBatchUsd = Number(sumUsdOut.toFixed(2));
    if (breaches.length > 0) {
      const batchFinding: ThreatFinding = {
        id: 'sol-batch-cumulative-limit',
        ruleCode: 'SOL_BATCH_CUMULATIVE_LIMIT_EXCEEDED',
        severity: 'CRITICAL',
        title: `Batch Split-Sweep Detected (${results.length} txs): Cumulative Outflow Exceeds Policy Cap`,
        summary: `Combined outflow across ${results.length} batched transactions breaches ${profile.name} limits: ${breaches.join(' · ')}.`,
        technicalDetail: `Opus N9 cumulative guard across ${results.length} txs: SOL=${sumSolOut.toFixed(4)}/${maxSolOut}, USD=${formatUsdCompact(sumUsdOut)}/${formatUsdCompact(maxUsdOut)}, tokenTransfers=${sumTokenTransfers}/${maxBatchTokenTransfers}.`,
        incidentId: 'slowmist-assign-2025',
        mitigation: 'Reject split-sweep signAllTransactions batches whose aggregate outflow violates single-policy caps.',
      };
      const findings = [batchFinding, ...worst.findings];
      const { verdict: nextVerdict, riskScore: nextScore } = evaluateVerdict(findings, profile, worst.verdict);
      worst = {
        ...worst,
        verdict: nextVerdict,
        riskScore: nextScore,
        estimatedUsdOutflow: totalBatchUsd,
        headline: `REJECTED: ${batchFinding.title}`,
        oneLineReason: batchFinding.summary,
        findings,
        assetDeltas: mergedDeltas.length ? mergedDeltas : worst.assetDeltas,
        incidentMatches: resolveIncidents(findings),
      };
    } else {
      worst = {
        ...worst,
        estimatedUsdOutflow: totalBatchUsd,
        assetDeltas: mergedDeltas.length ? mergedDeltas : worst.assetDeltas,
      };
    }
  }

  return {
    verdict: worst,
    perTx: results.map((r) => ({ verdict: r.verdict, riskScore: r.riskScore, headline: r.headline })),
    phishing,
    latencyMs: Number((performance.now() - started).toFixed(3)),
  };
}

// ---------------------------------------------------------------------------------------------------
// Deterministic off-chain message security engine (signMessage & signIn / SIWS).
// ---------------------------------------------------------------------------------------------------
export interface OfflineMessageEvaluation {
  verdict: NormalizedVerdict;
  phishing: PhishingCheck;
  offchainMessage: OffchainMessageView;
  latencyMs: number;
}

const SIWS_HEADER_RE = /^\s*([^\s\r\n]+)\s+wants you to sign in with your (?:Solana|Ethereum) account:/im;

const OFFCHAIN_LURE_PATTERNS: Array<{ label: string; re: RegExp; severity: 'CRITICAL' | 'HIGH' }> = [
  { label: 'seed phrase', re: /\bseed\s*phrase\b|\brecovery\s*phrase\b|\bmnemonic\b|시드\s*구문|복구\s*문구|니모닉/i, severity: 'CRITICAL' },
  { label: 'private key', re: /\bprivate\s*key\b|\bsecret\s*(?:key|recovery)\b|개인\s*키|비밀\s*키/i, severity: 'CRITICAL' },
  { label: 'approve unlimited', re: /\bapprove\s+unlimited\b|\bunlimited\s+approv(?:al|e)\b|무제한\s*(?:승인|위임)/i, severity: 'CRITICAL' },
  { label: 'claim airdrop', re: /\bclaim\s+(?:your\s+)?(?:free\s+)?(?:sol\s+|solana\s+)?(?:airdrop|reward|bonus)\b|\bclaim\s+airdrop\b|에어드랍\s*수령|무료\s*보상\s*수령/i, severity: 'HIGH' },
];

function decodeBase64ToBytes(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToHexPreview(bytes: Uint8Array, maxBytes = 96): string {
  const slice = bytes.subarray(0, maxBytes);
  const hex = Array.from(slice, (b) => b.toString(16).padStart(2, '0')).join(' ');
  return bytes.length > maxBytes ? `${hex} … (+${bytes.length - maxBytes} bytes)` : hex;
}

function hasBinaryControlBytes(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if ((b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) || b === 0x7f) return true;
  }
  return false;
}

function extractDomainHostname(raw: string): { hostname: string; malformed: boolean } {
  const trimmed = raw.trim();
  if (!trimmed) return { hostname: '', malformed: true };
  if (/[@\s]/.test(trimmed)) return { hostname: trimmed.toLowerCase(), malformed: true };
  if (!trimmed.includes('://') && trimmed.includes('/')) {
    return { hostname: trimmed.toLowerCase(), malformed: true };
  }
  try {
    const parsed = new URL(trimmed.includes('://') ? trimmed : `https://${trimmed}`);
    if (parsed.username || parsed.password) return { hostname: parsed.hostname.toLowerCase(), malformed: true };
    return { hostname: parsed.hostname.toLowerCase().replace(/\.$/, ''), malformed: false };
  } catch {
    return { hostname: trimmed.toLowerCase(), malformed: true };
  }
}

function formatSiwsPreview(siws: SiwsInputPayload, actualHostname: string): string {
  const dom = siws.domain?.trim() || `${actualHostname} (wallet default)`;
  const lines: string[] = [`${dom} wants you to sign in with your Solana account:`];
  if (siws.address) lines.push(siws.address);
  if (siws.statement) lines.push('', siws.statement);
  const meta: string[] = [];
  if (siws.uri) meta.push(`URI: ${siws.uri}`);
  if (siws.version) meta.push(`Version: ${siws.version}`);
  if (siws.chainId) meta.push(`Chain ID: ${siws.chainId}`);
  if (siws.nonce) meta.push(`Nonce: ${siws.nonce}`);
  if (siws.issuedAt) meta.push(`Issued At: ${siws.issuedAt}`);
  if (siws.expirationTime) meta.push(`Expiration Time: ${siws.expirationTime}`);
  if (siws.notBefore) meta.push(`Not Before: ${siws.notBefore}`);
  if (siws.requestId) meta.push(`Request ID: ${siws.requestId}`);
  if (meta.length) lines.push('', ...meta);
  if (siws.resources?.length) {
    lines.push('Resources:', ...siws.resources.map((r) => `- ${r}`));
  }
  return lines.join('\n');
}

export function evaluateOfflineMessage(input: {
  messages: OffchainMessagePayload[];
  origin: string;
  profileId: SupportedProfileId;
  method: string;
  pageTitle?: string;
}): OfflineMessageEvaluation {
  const started = performance.now();
  const profile = getPolicyProfile(input.profileId);
  const policyHash = computePolicyHash(profile);
  const host = hostOf(input.origin);
  const actualHostname = hostnameOf(input.origin);
  const phishing: PhishingCheck = { host, ...checkOriginPhishing(input.origin || host) };
  const findings: ThreatFinding[] = [];
  const suspiciousPatterns: string[] = [];

  // 1. Phishing origin check (1,783+ MIT phishing DB + homograph rules)
  if (phishing.suspicious) {
    findings.push({
      id: 'sol-msg-phish-origin',
      ruleCode: 'SOL_PHISHING_ORIGIN_DOMAIN',
      severity: 'CRITICAL',
      title: `Phishing Origin Blocked: ${host}`,
      summary: phishing.reason ?? `Origin ${host} matched the ProofGate phishing domain blocklist.`,
      technicalDetail: 'Checked offline against MIT phishing domain database and IDN homograph rules before off-chain signing.',
      affectedAddress: host,
      incidentId: 'slowmist-assign-2025',
    });
  }

  const list = input.messages.length ? input.messages : [];
  const primary = list[0];
  let primaryView: OffchainMessageView = {
    kind: input.method === 'signIn' ? 'signIn' : 'signMessage',
    utf8Text: '',
    isValidUtf8: false,
    byteLength: 0,
    actualHostname,
    domainMismatch: false,
    suspiciousPatterns,
  };

  if (list.length === 0) {
    findings.push({
      id: 'sol-offchain-missing',
      ruleCode: 'SOL_OFFCHAIN_BLIND_MESSAGE',
      severity: 'CRITICAL',
      title: 'Missing / Unserializable Off-Chain Message (Fail-Closed)',
      summary: 'No inspectable message or SIWS payload was provided for pre-sign verification.',
      technicalDetail: 'ProofGate fails closed when signMessage / signIn payload bytes cannot be extracted.',
    });
  }

  const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

  list.forEach((m, idx) => {
    let textToInspect = '';
    let isValidUtf8 = true;
    let byteLength = 0;
    let hexPreview: string | undefined;
    let claimedDomain: string | undefined;
    let domainMismatch = false;

    const checkDomainClaim = (claimed: string, sourceLabel: string) => {
      if (!claimedDomain) claimedDomain = claimed;
      const parsed = extractDomainHostname(claimed);
      if (parsed.malformed || parsed.hostname !== actualHostname) {
        domainMismatch = true;
        findings.push({
          id: `sol-siws-domain-mismatch-${idx}-${sourceLabel}`,
          ruleCode: 'SOL_SIWS_DOMAIN_MISMATCH',
          severity: 'CRITICAL',
          title: `SIWS Domain Mismatch: Claims "${claimed}" from "${actualHostname}"`,
          summary: `${sourceLabel} claims domain "${claimed}" but the requesting page hostname is "${actualHostname}" — cross-site SIWS phishing attempt.`,
          technicalDetail: `Expected hostname "${actualHostname}", received "${claimed}" (parsed="${parsed.hostname}", malformed=${parsed.malformed}).`,
          affectedAddress: claimed,
          incidentId: 'slowmist-assign-2025',
          mitigation: 'Reject any SIWS or login signature whose claimed domain differs from the active browser hostname.',
        });
      }
    };

    if (m.kind === 'signIn') {
      const siws = m.siwsInput ?? {};
      textToInspect = formatSiwsPreview(siws, actualHostname);
      byteLength = new TextEncoder().encode(textToInspect).length;
      if (siws.domain && siws.domain.trim()) {
        checkDomainClaim(siws.domain.trim(), 'SIWS domain field');
      }
      if (siws.uri && siws.uri.trim()) {
        checkDomainClaim(siws.uri.trim(), 'SIWS URI');
      }
      if (siws.statement) {
        const hdr = siws.statement.match(SIWS_HEADER_RE);
        if (hdr?.[1]) checkDomainClaim(hdr[1].trim(), 'SIWS statement header');
      }
    } else {
      if (m.messageBase64 === undefined) {
        isValidUtf8 = false;
        findings.push({
          id: `sol-offchain-unserializable-${idx}`,
          ruleCode: 'SOL_OFFCHAIN_BLIND_MESSAGE',
          severity: 'CRITICAL',
          title: 'Unserializable Off-Chain Message Payload (Fail-Closed)',
          summary: 'Message passed to signMessage could not be serialized to inspectable bytes.',
          technicalDetail: 'ProofGate blocks blind signing of unserializable off-chain objects.',
        });
      } else {
        let bytes: Uint8Array;
        try {
          bytes = decodeBase64ToBytes(m.messageBase64);
        } catch {
          bytes = new Uint8Array();
          isValidUtf8 = false;
        }
        byteLength = bytes.length;
        if (isValidUtf8) {
          try {
            const decoded = utf8Decoder.decode(bytes);
            if (hasBinaryControlBytes(bytes)) {
              isValidUtf8 = false;
              hexPreview = bytesToHexPreview(bytes);
            } else {
              textToInspect = decoded;
            }
          } catch {
            isValidUtf8 = false;
            hexPreview = bytesToHexPreview(bytes);
          }
        }
        if (!isValidUtf8) {
          if (looksLikeSmuggledSolanaTx(bytes, m.messageBase64)) {
            findings.push({
              id: `sol-offchain-tx-smuggle-${idx}`,
              ruleCode: 'SOL_OFFCHAIN_SERIALIZED_TX_SMUGGLE',
              severity: 'CRITICAL',
              title: `Serialized Solana Transaction Smuggled Inside signMessage (${byteLength} bytes)`,
              summary: 'Payload passed to signMessage parses as a valid serialized Solana transaction/message — signing it authorizes an on-chain transaction blindly.',
              technicalDetail: `Hex preview: ${hexPreview ?? '(empty)'}`,
              incidentId: 'slowmist-assign-2025',
              mitigation: 'Reject immediately. Legitimate dApps never ask signMessage() to sign serialized Solana transaction bytes.',
            });
          } else {
            findings.push({
              id: `sol-offchain-binary-${idx}`,
              ruleCode: 'SOL_OFFCHAIN_BLIND_MESSAGE',
              severity: 'HIGH',
              title: `Blind Binary Off-Chain Message Detected (${byteLength} bytes, non-UTF8)`,
              summary: 'Message contains unreadable non-UTF8 or binary control bytes — blind signing can authorize hidden off-chain permits or orders.',
              technicalDetail: `Hex preview: ${hexPreview ?? '(empty)'}`,
              incidentId: 'slowmist-assign-2025',
              mitigation: 'Never sign opaque binary payloads unless verified by a trusted application protocol.',
            });
          }
        } else {
          const hdr = textToInspect.match(SIWS_HEADER_RE);
          if (hdr?.[1]) {
            checkDomainClaim(hdr[1].trim(), 'SIWS message header');
          }
        }
      }
    }

    // Check phishing / credential lure patterns on human-readable text
    if (isValidUtf8 && textToInspect) {
      let worstPatternSeverity: 'CRITICAL' | 'HIGH' | null = null;
      const matchedHere: string[] = [];
      for (const p of OFFCHAIN_LURE_PATTERNS) {
        if (p.re.test(textToInspect)) {
          matchedHere.push(p.label);
          if (!suspiciousPatterns.includes(p.label)) suspiciousPatterns.push(p.label);
          if (p.severity === 'CRITICAL') worstPatternSeverity = 'CRITICAL';
          else if (!worstPatternSeverity) worstPatternSeverity = 'HIGH';
        }
      }
      if (worstPatternSeverity && matchedHere.length > 0) {
        findings.push({
          id: `sol-offchain-lure-${idx}`,
          ruleCode: 'SOL_OFFCHAIN_BLIND_MESSAGE',
          severity: worstPatternSeverity,
          title: `Phishing / Credential Lure Detected in Off-Chain Message (${matchedHere.join(', ')})`,
          summary: `Message text contains high-risk social-engineering pattern(s): ${matchedHere.join(', ')}.`,
          technicalDetail: `Matched deterministic off-chain lure pattern(s): [${matchedHere.join(', ')}].`,
          incidentId: 'slowmist-assign-2025',
        });
      }
    }

    if (idx === 0) {
      primaryView = {
        kind: m.kind,
        utf8Text: isValidUtf8 ? textToInspect : undefined,
        isValidUtf8,
        byteLength,
        hexPreview,
        claimedDomain,
        actualHostname,
        domainMismatch,
        siwsInput: m.siwsInput,
        suspiciousPatterns,
      };
    }
  });

  const { verdict, riskScore } = evaluateVerdict(findings, profile);
  const payloadHash = sha256Hex(
    canonicalJson({
      method: input.method,
      originDomain: host,
      messages: input.messages,
    })
  );
  const headline =
    verdict === 'REJECT'
      ? `REJECTED: ${findings[0]?.title ?? 'Critical off-chain signature violation'}`
      : verdict === 'HOLD'
        ? `HOLD FOR REVIEW: ${findings[0]?.title ?? 'Off-chain signature requires verification'}`
        : `ALLOWED: ${primary?.kind === 'signIn' ? 'SIWS sign-in verified' : 'UTF-8 message verified'} (${actualHostname})`;
  const oneLineReason =
    verdict === 'ALLOW'
      ? `Origin (${actualHostname}) and UTF-8 message content passed deterministic off-chain checks.`
      : findings[0]?.summary ?? 'Blocked by fail-closed off-chain policy.';

  const normalized: NormalizedVerdict = {
    verdict,
    chain: 'solana',
    policyProfileId: profile.id,
    policyHash,
    payloadHash,
    headline,
    oneLineReason,
    riskScore,
    offlineDeterministic: true,
    llmUsedInVerdict: false,
    failClosed: true,
    latencyMs: Number((performance.now() - started).toFixed(3)),
    originDomain: host,
    intentDiff: {
      displayedUiIntent: input.pageTitle ? `dApp page: ${input.pageTitle}` : `Wallet::${input.method}`,
      actualExecutedSummary:
        primary?.kind === 'signIn'
          ? `SIWS signIn (domain=${primaryView.claimedDomain ?? actualHostname})`
          : `Off-chain signMessage (${primaryView.byteLength} B, ${primaryView.isValidUtf8 ? 'UTF-8' : 'BINARY'})`,
      mismatchDetected: primaryView.domainMismatch || phishing.suspicious || suspiciousPatterns.length > 0,
      expectedActions: [],
      actualActions: [`Wallet::${input.method}`],
      hiddenActions: primaryView.domainMismatch ? ['SIWS_DOMAIN_MISMATCH'] : [],
    },
    assetDeltas: [],
    authorityChanges: [],
    findings,
    trace: [
      {
        depth: 0,
        program: 'OffChainSignature',
        action: input.method,
        target: primaryView.claimedDomain ?? actualHostname,
        risk: verdict === 'REJECT' ? 'CRITICAL' : verdict === 'HOLD' ? 'WARN' : 'SAFE',
        detail: `${input.method} on ${actualHostname} (${primaryView.byteLength} bytes, ${primaryView.isValidUtf8 ? 'UTF-8' : 'non-UTF8 binary'})`,
      },
    ],
    programIds: [],
    incidentMatches: resolveIncidents(findings),
    scopeBoundary: SCOPE_BOUNDARY,
  };

  return {
    verdict: normalized,
    phishing,
    offchainMessage: primaryView,
    latencyMs: normalized.latencyMs,
  };
}

(globalThis as Record<string, unknown>).ProofGateEngine = Object.freeze({
  version: EXTENSION_VERSION,
  defaultSettings: DEFAULT_SETTINGS,
  evaluateOffline,
  evaluateOfflineMessage,
  extractMintsFromTxs,
});

// ---------------------------------------------------------------------------------------------------
// Settings, ledger, log.
// ---------------------------------------------------------------------------------------------------
async function getSettings(): Promise<ExtensionSettings> {
  const got = await chrome.storage.local.get(STORAGE_SETTINGS);
  return normalizeSettings(got[STORAGE_SETTINGS]);
}

let ledgerPromise: Promise<EvidenceLedger> | null = null;
function getLedger(): Promise<EvidenceLedger> {
  if (!ledgerPromise) {
    ledgerPromise = (async () => {
      const got = await chrome.storage.local.get(STORAGE_LEDGER_KEY);
      const stored: unknown = got[STORAGE_LEDGER_KEY];
      let key: string;
      if (typeof stored === 'string' && /^[0-9a-f]{64}$/.test(stored)) {
        key = stored;
      } else {
        key = EvidenceLedger.generateEphemeralKeyHex();
        await chrome.storage.local.set({ [STORAGE_LEDGER_KEY]: key });
      }
      return new EvidenceLedger(key, 'ProofGate Chrome Extension (local)', `proofgate.extension/v${EXTENSION_VERSION}`);
    })();
  }
  return ledgerPromise;
}

async function issueLocalEvidence(verdict: NormalizedVerdict): Promise<{ verdict: NormalizedVerdict; evidence: LocalEvidence }> {
  const ledger = await getLedger();
  const receipt = ledger.issueReceipt(verdict);
  const receipts = ledger.exportPack().receipts;
  const proof = buildMerkleInclusionProof(
    receipts.map((r) => r.receiptHash),
    receipt.seq
  );
  const withProof = { ...receipt, merkleProof: proof };
  return {
    verdict: { ...verdict, evidenceReceipt: withProof },
    evidence: {
      receiptHash: receipt.receiptHash,
      rfc6962LeafHash: rfc6962LeafHash(receipt.receiptHash),
      merkleRootHash: proof.rootHash,
      treeSize: proof.treeSize,
      leafIndex: proof.leafIndex,
      auditPath: proof.auditPath,
      signerPubKeyHex: receipt.signerPubKeyHex,
      signatureHex: receipt.signatureHex,
      prevHash: receipt.prevHash,
      seq: receipt.seq,
    },
  };
}

let logQueue: Promise<void> = Promise.resolve();
function appendLog(entry: LogEntry): Promise<void> {
  logQueue = logQueue
    .then(async () => {
      const got = await chrome.storage.local.get(STORAGE_LOG);
      const list: LogEntry[] = Array.isArray(got[STORAGE_LOG]) ? got[STORAGE_LOG] : [];
      list.unshift(entry);
      await chrome.storage.local.set({ [STORAGE_LOG]: list.slice(0, LOG_LIMIT) });
    })
    .catch(() => undefined);
  return logQueue;
}

// ---------------------------------------------------------------------------------------------------
// Pending review bookkeeping.
// ---------------------------------------------------------------------------------------------------
interface PendingReview {
  id: string;
  requestId: string;
  port: chrome.runtime.Port;
  record: ReviewRecord;
  windowId?: number;
  settled: boolean;
}

const pendingById = new Map<string, PendingReview>();
const pendingByWindow = new Map<number, string>();

function newReviewId(): string {
  const b = new Uint8Array(12);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

async function storeRecord(record: ReviewRecord): Promise<void> {
  try {
    await chrome.storage.session.set({ [reviewKey(record.id)]: record });
  } catch {
    /* memory copy still served via runtime message */
  }
}

function settle(
  p: PendingReview,
  approved: boolean,
  decidedBy: InterceptResultMessage['decidedBy'],
  reason: string,
  opts: { closeWindow?: boolean; logDecision?: LogEntry['decision'] } = {}
): void {
  if (p.settled) return;
  p.settled = true;
  pendingById.delete(p.id);
  if (p.windowId !== undefined) pendingByWindow.delete(p.windowId);

  const v = p.record.verdict;
  const msg: InterceptResultMessage = {
    type: MSG_INTERCEPT_RESULT,
    requestId: p.requestId,
    approved,
    reason,
    verdict: v.verdict,
    riskScore: v.riskScore,
    decidedBy,
  };
  try {
    p.port.postMessage(msg);
  } catch {
    /* page already gone */
  }
  void appendLog({
    id: p.id,
    atIso: new Date().toISOString(),
    origin: p.record.origin,
    host: p.record.host,
    method: p.record.method,
    verdict: v.verdict,
    riskScore: v.riskScore,
    headline: v.headline,
    decision: opts.logDecision ?? (approved ? 'APPROVED' : 'BLOCKED'),
    decidedBy,
    reason,
  });
  if (opts.closeWindow !== false && p.windowId !== undefined) {
    chrome.windows.remove(p.windowId).catch(() => undefined);
  }
  setTimeout(() => {
    chrome.storage.session.remove(reviewKey(p.id)).catch(() => undefined);
  }, 5 * 60_000);
}

chrome.windows.onRemoved.addListener((windowId) => {
  const id = pendingByWindow.get(windowId);
  if (!id) return;
  const p = pendingById.get(id);
  if (p) {
    p.windowId = undefined;
    settle(p, false, 'window-closed', 'review window closed without approval (fail-closed)', { closeWindow: false });
  }
});

// ---------------------------------------------------------------------------------------------------
// Live enrichment (best-effort, monotonic).
// ---------------------------------------------------------------------------------------------------
async function fetchJsonWithTimeout(url: string, body: unknown, timeoutMs: number): Promise<unknown> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-ProofGate-Client': `extension/${EXTENSION_VERSION}` },
      body: JSON.stringify(body),
      signal: ctrl.signal,
      credentials: 'omit',
      cache: 'no-store',
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

function isVerdict(v: unknown): v is NormalizedVerdict {
  const x = v as NormalizedVerdict;
  return !!x && typeof x === 'object' && (x.verdict === 'ALLOW' || x.verdict === 'HOLD' || x.verdict === 'REJECT') && Array.isArray(x.findings);
}

function mergeMonotonic(offline: NormalizedVerdict, live: NormalizedVerdict): NormalizedVerdict {
  const stricter = verdictRank(live.verdict) > verdictRank(offline.verdict);
  const base = stricter ? live : offline;
  const seen = new Set(base.findings.map((f) => f.id + f.ruleCode));
  const findings = [...base.findings];
  for (const f of (stricter ? offline : live).findings) {
    if (!seen.has(f.id + f.ruleCode)) findings.push(f);
  }
  const useLiveDeltas =
    (live.assetDeltas?.length ?? 0) > (offline.assetDeltas?.length ?? 0) ||
    (stricter && (live.assetDeltas?.length ?? 0) > 0 && (offline.assetDeltas?.length ?? 0) === 0);
  const effectiveUsd = useLiveDeltas
    ? (live.estimatedUsdOutflow ?? offline.estimatedUsdOutflow)
    : (offline.estimatedUsdOutflow ?? 0) > 0
      ? offline.estimatedUsdOutflow
      : live.estimatedUsdOutflow;
  return {
    ...base,
    verdict: stricter ? live.verdict : offline.verdict,
    riskScore: Math.max(offline.riskScore, live.riskScore),
    estimatedUsdOutflow: effectiveUsd && effectiveUsd > 0 ? Number(effectiveUsd.toFixed(2)) : offline.estimatedUsdOutflow,
    findings,
    simulation: live.simulation ?? offline.simulation,
    assetDeltas: useLiveDeltas ? live.assetDeltas : offline.assetDeltas,
    authorityChanges: (live.authorityChanges?.length ?? 0) >= offline.authorityChanges.length ? live.authorityChanges : offline.authorityChanges,
    evidenceReceipt: offline.evidenceReceipt, // keep the locally verifiable receipt as the primary one
    latencyMs: offline.latencyMs,
  };
}

async function enrichLive(p: PendingReview, settings: ExtensionSettings, txBase64: string | undefined): Promise<void> {
  const record = p.record;
  if (!settings.liveEnrichment || !txBase64) {
    record.live = { status: 'disabled' };
    await storeRecord(record);
    return;
  }
  const errors: string[] = [];
  const started = performance.now();
  const displayedIntent = record.pageTitle ? `dApp page: ${record.pageTitle}` : undefined;
  // Zero-Server-Trust: ONLY query local LiteSVM proxy (127.0.0.1:8999). Never exfiltrate unsigned TXs to a remote server.
  const attempts: Array<{ source: NonNullable<LiveEnrichment['source']>; url: string; body: unknown; timeout: number }> = [
    {
      source: 'local-litesvm-proxy',
      url: settings.localProxyUrl,
      body: {
        chain: 'solana',
        policyProfileId: record.profileId,
        originDomain: record.host,
        displayedIntent,
        solanaTxBase64: txBase64,
      } satisfies InspectRequest,
      timeout: LOCAL_PROXY_TIMEOUT_MS,
    },
  ];
  for (const a of attempts) {
    if (p.settled) return;
    try {
      const json = (await fetchJsonWithTimeout(a.url, a.body, a.timeout)) as {
        verdict?: unknown;
        evidencePack?: { merkleRootHash?: string; signerPubKeyHex?: string };
      };
      const live = isVerdict(json?.verdict) ? json.verdict : isVerdict(json) ? (json as unknown as NormalizedVerdict) : null;
      if (!live) throw new Error('response did not contain a ProofGate verdict');
      const before = record.verdict.verdict;
      record.verdict = mergeMonotonic(record.verdict, live);
      if ((record.verdict.estimatedUsdOutflow ?? 0) > 0) {
        record.estimatedUsdOutflowFormatted = formatUsdCompact(record.verdict.estimatedUsdOutflow!);
      }
      record.live = {
        status: 'done',
        source: a.source,
        endpoint: a.url,
        latencyMs: Number((performance.now() - started).toFixed(1)),
        errors,
        liveVerdict: live.verdict,
        upgradedVerdict: verdictRank(record.verdict.verdict) > verdictRank(before),
        serverReceiptHash: live.evidenceReceipt?.receiptHash,
        serverSignerPubKeyHex: live.evidenceReceipt?.signerPubKeyHex ?? json?.evidencePack?.signerPubKeyHex,
        serverMerkleRootHash: json?.evidencePack?.merkleRootHash,
      };
      if (!p.settled) await storeRecord(record);
      return;
    } catch (e) {
      errors.push(`${a.source}: ${(e as Error).name === 'AbortError' ? 'timeout' : (e as Error).message}`);
    }
  }
  record.live = {
    status: 'unavailable',
    errors,
    latencyMs: Number((performance.now() - started).toFixed(1)),
  };
  if (!p.settled) await storeRecord(record);
}

// ---------------------------------------------------------------------------------------------------
// Intercept handling.
// ---------------------------------------------------------------------------------------------------
async function handleIntercept(port: chrome.runtime.Port, msg: InterceptTxMessage): Promise<void> {
  const settings = await getSettings();
  const origin = port.sender?.origin ?? msg.origin;

  if (!settings.enabled) {
    const reply: InterceptResultMessage = {
      type: MSG_INTERCEPT_RESULT,
      requestId: msg.requestId,
      approved: true,
      reason: 'ProofGate protection is turned OFF',
      decidedBy: 'protection-disabled',
    };
    port.postMessage(reply);
    void appendLog({
      id: msg.requestId,
      atIso: new Date().toISOString(),
      origin,
      host: hostOf(origin),
      method: msg.method,
      verdict: 'BYPASS',
      riskScore: 0,
      headline: 'Protection OFF — passed through without inspection',
      decision: 'APPROVED',
      decidedBy: 'protection-disabled',
      reason: reply.reason,
    });
    return;
  }

  const isOffchain = msg.payloadKind === 'message' || msg.payloadKind === 'siws';
  const id = newReviewId();
  const hardDenyActive = isHardDenyEffective(settings.profileId, settings.hardDenyCritical);
  let record: ReviewRecord & { perTx?: OfflineEvaluation['perTx'] };

  if (isOffchain) {
    const offMsg = evaluateOfflineMessage({
      messages: msg.offchainMessages ?? [],
      origin,
      profileId: settings.profileId,
      method: msg.method,
      pageTitle: msg.pageTitle,
    });
    const { verdict, evidence } = await issueLocalEvidence(offMsg.verdict).catch(() => ({
      verdict: offMsg.verdict,
      evidence: undefined,
    }));
    record = {
      id,
      requestId: msg.requestId,
      createdAtIso: new Date().toISOString(),
      origin,
      href: port.sender?.url ?? msg.href,
      host: offMsg.phishing.host,
      pageTitle: msg.pageTitle,
      method: msg.method,
      transport: msg.transport,
      payloadKind: msg.payloadKind,
      txCount: 0,
      offchainMessage: offMsg.offchainMessage,
      profileId: settings.profileId,
      hardDenyActive,
      phishing: offMsg.phishing,
      engineLatencyMs: offMsg.latencyMs,
      verdict,
      offlineVerdict: offMsg.verdict.verdict,
      localEvidence: evidence,
      live: { status: 'disabled' },
    };
  } else {
    const tokenUsdPrices = await resolveTokenUsdPrices(msg.txsBase64, PRICE_ORACLE_TIMEOUT_MS);
    const offline = evaluateOffline({
      txsBase64: msg.txsBase64,
      origin,
      profileId: settings.profileId,
      pageTitle: msg.pageTitle,
      tokenUsdPrices,
    });
    const { verdict, evidence } = await issueLocalEvidence(offline.verdict).catch(() => ({
      verdict: offline.verdict,
      evidence: undefined,
    }));
    const usdOut = verdict.estimatedUsdOutflow ?? 0;
    record = {
      id,
      requestId: msg.requestId,
      createdAtIso: new Date().toISOString(),
      origin,
      href: port.sender?.url ?? msg.href,
      host: offline.phishing.host,
      pageTitle: msg.pageTitle,
      method: msg.method,
      transport: msg.transport,
      payloadKind: 'transaction',
      txCount: msg.txsBase64.length,
      firstTxBase64: msg.txsBase64.find((t) => !!t),
      estimatedUsdOutflowFormatted: usdOut > 0 ? formatUsdCompact(usdOut) : undefined,
      profileId: settings.profileId,
      hardDenyActive,
      phishing: offline.phishing,
      engineLatencyMs: offline.latencyMs,
      verdict,
      offlineVerdict: offline.verdict.verdict,
      localEvidence: evidence,
      live: { status: settings.liveEnrichment ? 'pending' : 'disabled' },
      perTx: offline.perTx,
    };
  }

  const pending: PendingReview = { id, requestId: msg.requestId, port, record, settled: false };
  pendingById.set(id, pending);
  await storeRecord(record);

  try {
    const win = await chrome.windows.create({
      url: chrome.runtime.getURL(`review.html?id=${id}`),
      type: 'popup',
      width: REVIEW_WINDOW.width,
      height: REVIEW_WINDOW.height,
      focused: true,
    });
    if (win?.id !== undefined) {
      pending.windowId = win.id;
      pendingByWindow.set(win.id, id);
    }
  } catch (e) {
    settle(pending, false, 'fail-closed', `could not open review window (${(e as Error).message}) — fail-closed`);
    return;
  }

  if (!isOffchain) {
    void enrichLive(pending, settings, record.firstTxBase64);
  }
}

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== PORT_NAME) return;
  port.onMessage.addListener((msg: InterceptTxMessage) => {
    if (msg?.type !== MSG_INTERCEPT_TX || typeof msg.requestId !== 'string') return;
    handleIntercept(port, msg).catch((e) => {
      const reply: InterceptResultMessage = {
        type: MSG_INTERCEPT_RESULT,
        requestId: msg.requestId,
        approved: false,
        reason: `internal error (${(e as Error).message}) — fail-closed`,
        decidedBy: 'fail-closed',
      };
      try {
        port.postMessage(reply);
      } catch {
        /* ignore */
      }
    });
  });
  port.onDisconnect.addListener(() => {
    // Tab closed / navigated: abandon its pending reviews (nothing can be signed anymore).
    for (const p of Array.from(pendingById.values())) {
      if (p.port === port) settle(p, false, 'fail-closed', 'dApp tab closed or navigated away', { logDecision: 'ABANDONED' });
    }
  });
});

// ---------------------------------------------------------------------------------------------------
// Messages from extension pages (review / popup).
// ---------------------------------------------------------------------------------------------------
function fromExtensionPage(sender: chrome.runtime.MessageSender, page: string): boolean {
  return sender.id === chrome.runtime.id && typeof sender.url === 'string' && sender.url.startsWith(chrome.runtime.getURL(page));
}

chrome.runtime.onMessage.addListener((msg: { type?: string; id?: string }, sender, sendResponse) => {
  if (msg?.type === MSG_PING) {
    sendResponse({ ok: true, version: EXTENSION_VERSION, pending: pendingById.size });
    return false;
  }
  if (msg?.type === 'PROOFGATE_GET_REVIEW' && fromExtensionPage(sender, 'review.html')) {
    sendResponse({ record: msg.id ? pendingById.get(msg.id)?.record ?? null : null });
    return false;
  }
  if (msg?.type === MSG_DECISION && fromExtensionPage(sender, 'review.html')) {
    const d = msg as DecisionMessage;
    const p = pendingById.get(d.id);
    if (!p) {
      sendResponse({ ok: false, error: 'request already settled or expired' });
      return false;
    }
    const verdict: Verdict = p.record.verdict.verdict;
    const hasCritical = p.record.verdict.findings.some((f) => f.severity === 'CRITICAL');
    if (d.approved && p.record.hardDenyActive && verdict === 'REJECT' && hasCritical) {
      settle(p, false, 'fail-closed', 'Hard-Deny policy lock forbids overriding CRITICAL REJECT verdicts');
    } else if (d.approved && verdict === 'REJECT' && !d.acknowledgedRisk) {
      settle(p, false, 'fail-closed', 'REJECT verdict requires explicit risk acknowledgement');
    } else if (d.approved) {
      settle(
        p,
        true,
        'user',
        verdict === 'ALLOW' ? 'approved by user (policy passed)' : `user overrode ${verdict} verdict after explicit acknowledgement`
      );
    } else {
      settle(p, false, 'user', `user blocked the signature (${verdict} · ${p.record.verdict.riskScore}/100: ${p.record.verdict.headline})`);
    }
    sendResponse({ ok: true });
    return false;
  }
  return false;
});

chrome.runtime.onInstalled.addListener(async () => {
  const got = await chrome.storage.local.get(STORAGE_SETTINGS);
  await chrome.storage.local.set({ [STORAGE_SETTINGS]: normalizeSettings(got[STORAGE_SETTINGS]) });
  try {
    await chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
  } catch {
    /* ignore */
  }
});
