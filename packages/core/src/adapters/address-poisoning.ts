import { Connection, PublicKey } from '@solana/web3.js';
import {
  canonicalJson,
  computePolicyHash,
  evaluateVerdict,
  SCOPE_BOUNDARY,
  sha256Hex,
} from '../policy.js';
import type {
  AssetDelta,
  NormalizedVerdict,
  PolicyProfile,
  ThreatFinding,
  TraceNode,
} from '../schema.js';

/**
 * Deterministic Counterparty-History Address Poisoning & Dusting Detector (Track 03 Direction 2).
 * Catches vanity-mined lookalike addresses injected via micro-dust transfers (<10,000 lamports or 0-token)
 * that mimic an established outbound counterparty in the wallet's recent transaction history.
 */

export interface HistoricalTransferRecord {
  signature?: string;
  counterparty: string;
  direction: 'IN' | 'OUT';
  lamports: number;
  slot?: number;
}

// P2-H1: Genuine Base58 visually-confusable character folding (Base58 excludes 0, O, I, l).
// Folds visually similar Base58 glyphs (1↔i and symmetric case pairs c/C, k/K, p/P, s/S, u/U, v/V, w/W, x/X, z/Z).
const BASE58_CONFUSABLE_MAP: Record<string, string> = {
  '1': 'i',
  i: 'i',
  C: 'c',
  K: 'k',
  P: 'p',
  S: 's',
  U: 'u',
  V: 'v',
  W: 'w',
  X: 'x',
  Z: 'z',
};

function normalizeHomoglyph(s: string): string {
  return s
    .split('')
    .map((ch) => BASE58_CONFUSABLE_MAP[ch] ?? ch)
    .join('');
}

export function prefixSuffixSimilarity(
  a: string,
  b: string
): { prefixMatch: number; suffixMatch: number; homoglyphPrefix: number; homoglyphSuffix: number } {
  let prefixMatch = 0;
  const maxLen = Math.min(a.length, b.length, 12);
  while (prefixMatch < maxLen && a[prefixMatch] === b[prefixMatch]) prefixMatch++;

  let suffixMatch = 0;
  while (
    suffixMatch < maxLen &&
    a[a.length - 1 - suffixMatch] === b[b.length - 1 - suffixMatch]
  ) {
    suffixMatch++;
  }

  const na = normalizeHomoglyph(a);
  const nb = normalizeHomoglyph(b);
  let homoglyphPrefix = 0;
  while (homoglyphPrefix < maxLen && na[homoglyphPrefix] === nb[homoglyphPrefix]) {
    homoglyphPrefix++;
  }
  let homoglyphSuffix = 0;
  while (
    homoglyphSuffix < maxLen &&
    na[na.length - 1 - homoglyphSuffix] === nb[nb.length - 1 - homoglyphSuffix]
  ) {
    homoglyphSuffix++;
  }

  return { prefixMatch, suffixMatch, homoglyphPrefix, homoglyphSuffix };
}

export interface PoisoningDetectionMatch {
  suspectedSpoofAddress: string;
  legitimateCounterparty: string;
  prefixMatch: number;
  suffixMatch: number;
  dustLamportsReceived: number;
  legitimateOutboundLamports: number;
  establishedOutboundCount: number;
}

/**
 * Pure deterministic detector over wallet transfer history.
 */
export function detectAddressPoisoningFromHistory(
  walletAddress: string,
  candidateRecipient: string,
  recentTransfers: HistoricalTransferRecord[],
  profile: PolicyProfile
): { verdict: NormalizedVerdict; match: PoisoningDetectionMatch | null } {
  const started = performance.now();
  const policyHash = computePolicyHash(profile);
  const payloadHash = sha256Hex(
    canonicalJson({
      walletAddress,
      candidateRecipient,
      historyCount: recentTransfers.length,
    })
  );

  const findings: ThreatFinding[] = [];
  const trace: TraceNode[] = [];
  const assetDeltas: AssetDelta[] = [];

  // Aggregate per-counterparty stats
  const stats = new Map<
    string,
    { outCount: number; outLamports: number; inCount: number; inMaxLamports: number; inMinLamports: number }
  >();

  for (const tx of recentTransfers) {
    if (!tx.counterparty || tx.counterparty === walletAddress) continue;
    const prev = stats.get(tx.counterparty) ?? {
      outCount: 0,
      outLamports: 0,
      inCount: 0,
      inMaxLamports: 0,
      inMinLamports: Number.POSITIVE_INFINITY,
    };
    if (tx.direction === 'OUT') {
      prev.outCount++;
      prev.outLamports += tx.lamports;
    } else {
      prev.inCount++;
      prev.inMaxLamports = Math.max(prev.inMaxLamports, tx.lamports);
      prev.inMinLamports = Math.min(prev.inMinLamports, tx.lamports);
    }
    stats.set(tx.counterparty, prev);
  }

  const candidateStats = stats.get(candidateRecipient);
  const candidateHasRealOutbound = Boolean(
    candidateStats && candidateStats.outCount > 0 && candidateStats.outLamports >= 10_000
  );
  const candidateOnlyMicroDust = Boolean(
    !candidateHasRealOutbound &&
      (!candidateStats || (candidateStats.inCount > 0 && candidateStats.inMaxLamports <= 10_000))
  );

  let bestMatch: PoisoningDetectionMatch | null = null;

  if (!candidateHasRealOutbound) {
    for (const [counterparty, st] of stats.entries()) {
      if (counterparty === candidateRecipient) continue;
      if (st.outCount === 0 || st.outLamports < 1_000_000) continue; // >= 0.001 SOL established outbound

      const sim = prefixSuffixSimilarity(candidateRecipient, counterparty);
      const exactLookalike = sim.prefixMatch >= 3 && sim.suffixMatch >= 3;
      const strongHomoglyph = sim.homoglyphPrefix >= 4 && sim.homoglyphSuffix >= 3;
      const longPrefixSpoof = sim.prefixMatch >= 5 && sim.suffixMatch >= 2;

      if (exactLookalike || strongHomoglyph || longPrefixSpoof) {
        bestMatch = {
          suspectedSpoofAddress: candidateRecipient,
          legitimateCounterparty: counterparty,
          prefixMatch: Math.max(sim.prefixMatch, sim.homoglyphPrefix),
          suffixMatch: Math.max(sim.suffixMatch, sim.homoglyphSuffix),
          dustLamportsReceived: candidateStats?.inMaxLamports ?? 0,
          legitimateOutboundLamports: st.outLamports,
          establishedOutboundCount: st.outCount,
        };
        break;
      }
    }
  }

  // Also check if candidate mimics wallet's own address
  if (!bestMatch && candidateRecipient !== walletAddress) {
    const selfSim = prefixSuffixSimilarity(walletAddress, candidateRecipient);
    if (selfSim.prefixMatch >= 4 && selfSim.suffixMatch >= 4) {
      bestMatch = {
        suspectedSpoofAddress: candidateRecipient,
        legitimateCounterparty: walletAddress,
        prefixMatch: selfSim.prefixMatch,
        suffixMatch: selfSim.suffixMatch,
        dustLamportsReceived: candidateStats?.inMaxLamports ?? 0,
        legitimateOutboundLamports: 0,
        establishedOutboundCount: 0,
      };
    }
  }

  if (bestMatch) {
    findings.push({
      id: 'sol-address-poisoning-dust',
      ruleCode: 'SOL_ADDRESS_POISONING_DUST_SPOOF',
      severity: 'CRITICAL',
      title: `Address Poisoning Attack Detected (${bestMatch.prefixMatch}…${bestMatch.suffixMatch} Vanity Spoof)`,
      summary: `Recipient ${candidateRecipient.slice(0, 6)}…${candidateRecipient.slice(-6)} mimics established counterparty ${bestMatch.legitimateCounterparty.slice(0, 6)}…${bestMatch.legitimateCounterparty.slice(-6)} while having ${candidateOnlyMicroDust ? `only micro-dust (${bestMatch.dustLamportsReceived} lamports)` : 'zero prior outbound history'}.`,
      technicalDetail: `Established counterparty received ${bestMatch.establishedOutboundCount} outbound tx(s) totaling ${(bestMatch.legitimateOutboundLamports / 1e9).toFixed(4)} SOL. Candidate address shares prefix(${bestMatch.prefixMatch}) + suffix(${bestMatch.suffixMatch}) characters — classic clipboard/history poisoning.`,
      affectedAddress: candidateRecipient,
      mitigation: `STOP TRANSFER. Verify the middle characters of the recipient address and copy from an allowlisted address book instead of wallet activity history.`,
    });
    assetDeltas.push({
      asset: 'Intended Outbound Transfer',
      symbol: 'SOL / SPL',
      delta: 'MISDIRECTED TO VANITY POISONING ADDRESS',
      direction: 'UNLIMITED_EXPOSURE',
      hiddenRisk: `Lookalike spoof of ${bestMatch.legitimateCounterparty}`,
    });
    trace.push({
      depth: 0,
      program: 'Address Poisoning Guard',
      action: 'CounterpartyHistoryScan',
      target: candidateRecipient,
      risk: 'CRITICAL',
      detail: `Matched ${bestMatch.prefixMatch} prefix + ${bestMatch.suffixMatch} suffix against ${bestMatch.legitimateCounterparty.slice(0, 6)}…${bestMatch.legitimateCounterparty.slice(-6)} (dust=${bestMatch.dustLamportsReceived} lamports)`,
    });
  } else {
    trace.push({
      depth: 0,
      program: 'Address Poisoning Guard',
      action: 'CounterpartyHistoryScan',
      target: candidateRecipient,
      risk: 'SAFE',
      detail: `Scanned ${recentTransfers.length} recent transfer(s) across ${stats.size} counterparties — no vanity lookalike poisoning detected.`,
    });
  }

  const { verdict, riskScore } = evaluateVerdict(findings, profile);
  const verdictObj: NormalizedVerdict = {
    verdict,
    chain: 'solana',
    policyProfileId: profile.id,
    policyHash,
    payloadHash,
    headline: bestMatch
      ? `REJECTED: Address Poisoning Spoof Detected (${bestMatch.prefixMatch}…${bestMatch.suffixMatch} Lookalike)`
      : `ALLOWED: Recipient ${candidateRecipient.slice(0, 6)}…${candidateRecipient.slice(-4)} Cleared Counterparty History Check`,
    oneLineReason:
      findings[0]?.summary ??
      `Scanned ${recentTransfers.length} historical transfer(s); recipient does not spoof any established outbound counterparty.`,
    riskScore,
    offlineDeterministic: true,
    llmUsedInVerdict: false,
    failClosed: true,
    engineClassification: 'core-deterministic',
    latencyMs: Number((performance.now() - started).toFixed(3)),
    intentDiff: {
      displayedUiIntent: `Send to ${candidateRecipient.slice(0, 6)}…${candidateRecipient.slice(-6)}`,
      actualExecutedSummary: bestMatch
        ? `POISONED ADDRESS — Spoofs trusted counterparty ${bestMatch.legitimateCounterparty.slice(0, 6)}…${bestMatch.legitimateCounterparty.slice(-6)} (dust=${bestMatch.dustLamportsReceived} lamports)`
        : `Clean recipient verified against ${stats.size} recent counterparties`,
      mismatchDetected: Boolean(bestMatch),
      expectedActions: [
        bestMatch
          ? `Legitimate(${bestMatch.legitimateCounterparty.slice(0, 6)}…${bestMatch.legitimateCounterparty.slice(-6)})`
          : 'VerifiedCounterparty',
      ],
      actualActions: [
        `Recipient(${candidateRecipient.slice(0, 6)}…${candidateRecipient.slice(-6)})`,
      ],
      hiddenActions: bestMatch ? ['SOL_ADDRESS_POISONING_DUST_SPOOF'] : [],
    },
    assetDeltas,
    authorityChanges: [],
    findings,
    trace,
    programIds: ['11111111111111111111111111111111'],
    incidentMatches: [],
    actionableSummary: {
      refusalSentenceKo: bestMatch
        ? `송금 중단. 수신 주소(${candidateRecipient.slice(0, 6)}…${candidateRecipient.slice(-6)})는 기존 송금 상대(${bestMatch.legitimateCounterparty.slice(0, 6)}…${bestMatch.legitimateCounterparty.slice(-6)})의 앞·뒤 글자를 사칭한 주소 오염(Address Poisoning) 공격입니다.`
        : `수신 주소(${candidateRecipient.slice(0, 6)}…${candidateRecipient.slice(-6)}) 최근 거래 내역 대조 완료 — 주소 오염 흔적 없음.`,
      refusalSentenceEn: bestMatch
        ? `STOP TRANSFER. Recipient ${candidateRecipient.slice(0, 6)}…${candidateRecipient.slice(-6)} is a vanity address-poisoning spoof of your trusted counterparty ${bestMatch.legitimateCounterparty.slice(0, 6)}…${bestMatch.legitimateCounterparty.slice(-6)}.`
        : `Recipient ${candidateRecipient.slice(0, 6)}…${candidateRecipient.slice(-6)} cleared counterparty history check.`,
    },
    scopeBoundary: SCOPE_BOUNDARY,
  };

  return { verdict: verdictObj, match: bestMatch };
}

/**
 * Live Solana RPC Address Poisoning Scanner: fetches recent signatures for `walletAddress`,
 * extracts SOL transfer counterparties, and runs `detectAddressPoisoningFromHistory`.
 */
export async function inspectLiveAddressPoisoning(
  walletAddress: string,
  candidateRecipient: string | undefined,
  rpcUrl: string,
  profile: PolicyProfile,
  limit = 20
): Promise<{
  verdict: NormalizedVerdict;
  scannedTxCount: number;
  dustSuspects: Array<{ dustAddress: string; mimics: string; dustLamports: number }>;
}> {
  const conn = new Connection(rpcUrl, 'confirmed');
  const walletPubkey = new PublicKey(walletAddress);
  const sigs = await conn.getSignaturesForAddress(walletPubkey, { limit });

  const history: HistoricalTransferRecord[] = [];
  const batchSigs = sigs.slice(0, 12).map((s) => s.signature);
  if (batchSigs.length > 0) {
    const parsedTxs = await conn.getParsedTransactions(batchSigs, {
      maxSupportedTransactionVersion: 0,
    });
    for (let i = 0; i < parsedTxs.length; i++) {
      const tx = parsedTxs[i];
      if (!tx || !tx.meta) continue;
      const keys = tx.transaction.message.accountKeys.map((k) =>
        typeof k === 'string' ? k : k.pubkey.toBase58()
      );
      const walletIdx = keys.indexOf(walletAddress);
      if (walletIdx < 0) continue;
      const walletDelta =
        (tx.meta.postBalances[walletIdx] ?? 0) - (tx.meta.preBalances[walletIdx] ?? 0);

      for (let k = 0; k < keys.length; k++) {
        if (k === walletIdx) continue;
        const delta = (tx.meta.postBalances[k] ?? 0) - (tx.meta.preBalances[k] ?? 0);
        if (walletDelta < 0 && delta > 0) {
          history.push({
            signature: batchSigs[i],
            counterparty: keys[k],
            direction: 'OUT',
            lamports: delta,
            slot: tx.slot,
          });
        } else if (walletDelta > 0 && delta < 0) {
          history.push({
            signature: batchSigs[i],
            counterparty: keys[k],
            direction: 'IN',
            lamports: walletDelta,
            slot: tx.slot,
          });
        }
      }
    }
  }

  // If no explicit recipient given, scan all inbound micro-dust senders against outbound counterparties
  const dustSuspects: Array<{ dustAddress: string; mimics: string; dustLamports: number }> = [];
  const outboundSet = new Set(
    history.filter((h) => h.direction === 'OUT' && h.lamports >= 1_000_000).map((h) => h.counterparty)
  );
  const inboundDust = history.filter((h) => h.direction === 'IN' && h.lamports <= 10_000);
  for (const d of inboundDust) {
    for (const trusted of outboundSet) {
      if (d.counterparty === trusted) continue;
      const sim = prefixSuffixSimilarity(d.counterparty, trusted);
      if ((sim.prefixMatch >= 3 && sim.suffixMatch >= 3) || (sim.homoglyphPrefix >= 4 && sim.homoglyphSuffix >= 3)) {
        dustSuspects.push({
          dustAddress: d.counterparty,
          mimics: trusted,
          dustLamports: d.lamports,
        });
      }
    }
  }

  const targetToCheck = candidateRecipient ?? dustSuspects[0]?.dustAddress ?? walletAddress;
  const { verdict } = detectAddressPoisoningFromHistory(
    walletAddress,
    targetToCheck,
    history,
    profile
  );

  return {
    verdict,
    scannedTxCount: batchSigs.length,
    dustSuspects,
  };
}
