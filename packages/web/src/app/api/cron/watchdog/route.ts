/**
 * GET / POST /api/cron/watchdog
 *
 * Authenticated Squads v4 Multisig Watchdog Snapshot Cron worker.
 * - Strictly verifies `Authorization: Bearer ${process.env.CRON_SECRET}` via `timingSafeEqual`.
 *   Returns HTTP 401 if missing or mismatched.
 * - Loads all persisted subscriptions from Vercel Blob Private Store (or local fallback).
 * - Scans each subscribed multisig live on Mainnet/Devnet, detects ONLY new proposals
 *   (`transactionIndex > lastSeenTxIndex`), applies each subscription's `alertPolicy`
 *   (`payload-critical-only` by default to prevent alert fatigue), dispatches SSRF-guarded
 *   alerts, updates cursors, and persists both subscriptions and the RFC 6962 ledger snapshot.
 */
import { timingSafeEqual } from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import {
  loadWatchdogSubscriptions,
  saveWatchdogSubscriptions,
  type WatchdogSubscription,
} from '@/lib/persistent-store';
import { getServerState, persistLedgerSnapshot } from '@/lib/server-ledger';
import {
  dispatchWatchdogAlert,
  matchesAlertPolicy,
  redactWebhookUrl,
  scanSquadsWithFallback,
} from '@/lib/squads-watchdog-server';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 30;

const MAX_ALERTS_PER_SUB_PER_TICK = 3;

function isAuthorizedCron(req: NextRequest): boolean {
  const secret = process.env.CRON_SECRET?.trim();
  if (!secret) return false;
  const authHeader = req.headers.get('authorization')?.trim() ?? '';
  const expected = `Bearer ${secret}`;
  const a = Buffer.from(authHeader, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

interface CronSubscriptionOutcome {
  id: string;
  multisigPda: string;
  cluster: string;
  webhookMasked: string;
  previousTxIndex: string;
  latestTxIndex: string;
  newProposalsCount: number;
  alertsDispatched: number;
  alertsFailed: number;
  error?: string;
}

async function runWatchdogCron(req: NextRequest) {
  if (!isAuthorizedCron(req)) {
    return NextResponse.json(
      { error: 'Unauthorized: valid Authorization: Bearer <CRON_SECRET> header required.' },
      { status: 401 }
    );
  }

  const startedAt = Date.now();
  const loaded = await loadWatchdogSubscriptions();
  if (loaded.readFailed) {
    return NextResponse.json(
      { ok: false, error: 'Persistent store temporarily unavailable; aborting cron tick (fail-closed).' },
      { status: 503 }
    );
  }
  const { ledger } = getServerState();

  const updatedSubs: WatchdogSubscription[] = [];
  const results: CronSubscriptionOutcome[] = [];
  let totalNewProposals = 0;
  let totalAlertsDispatched = 0;

  for (const sub of loaded.subscriptions) {
    const nowIso = new Date().toISOString();
    const prevIdx = BigInt(sub.lastSeenTxIndex || '0');
    const nextSub: WatchdogSubscription = { ...sub, lastCheckedAt: nowIso, lastError: undefined };

    try {
      const report = await scanSquadsWithFallback({
        multisigPda: sub.multisigPda,
        cluster: sub.cluster,
        limit: 10,
        policyProfileId: 'institutional-multisig',
        ledger,
      });

      const latestIdx = BigInt(report.posture.transactionIndex || '0');
      const newProposals = report.proposals
        .filter((p) => {
          try {
            return BigInt(p.transactionIndex) > prevIdx;
          } catch {
            return false;
          }
        })
        .sort((a, b) => Number(BigInt(a.transactionIndex) - BigInt(b.transactionIndex)));

      totalNewProposals += newProposals.length;

      const matchingTargets = newProposals.filter((p) => matchesAlertPolicy(p, sub.alertPolicy));
      const alertTargets = matchingTargets.slice(0, MAX_ALERTS_PER_SUB_PER_TICK);
      const capped = matchingTargets.length > MAX_ALERTS_PER_SUB_PER_TICK;

      let dispatched = 0;
      let failed = 0;
      let lastDispatchErr: string | undefined;
      let safeCursor = prevIdx;

      // Track highest contiguous txIndex cleanly processed (never skip past a failed or capped alert!)
      let blockedBeforeIdx: bigint | null = null;
      for (const proposal of alertTargets) {
        const res = await dispatchWatchdogAlert({
          webhookUrl: sub.webhookUrl,
          report,
          proposal,
          format: sub.format,
          telegramChatId: sub.telegramChatId,
        });
        const pIdx = BigInt(proposal.transactionIndex);
        if (res.ok) {
          dispatched++;
          totalAlertsDispatched++;
          nextSub.totalAlertsSent = (nextSub.totalAlertsSent ?? 0) + 1;
          nextSub.lastAlertedAt = nowIso;
          if (blockedBeforeIdx === null && pIdx > safeCursor) {
            safeCursor = pIdx;
          }
        } else {
          failed++;
          lastDispatchErr = res.error ?? `HTTP ${res.status}`;
          if (blockedBeforeIdx === null) blockedBeforeIdx = pIdx;
        }
      }

      if (blockedBeforeIdx === null && !capped && latestIdx > safeCursor) {
        safeCursor = latestIdx;
      } else if (blockedBeforeIdx === null && capped) {
        // Advance only through the last dispatched proposal so remaining matching alerts fire on next tick.
        const lastHandled = alertTargets[alertTargets.length - 1];
        if (lastHandled) {
          const hIdx = BigInt(lastHandled.transactionIndex);
          if (hIdx > safeCursor) safeCursor = hIdx;
        }
      }

      if (safeCursor > prevIdx) {
        nextSub.lastSeenTxIndex = safeCursor.toString();
      }
      if (lastDispatchErr) {
        nextSub.lastError = lastDispatchErr;
      }

      results.push({
        id: sub.id,
        multisigPda: sub.multisigPda,
        cluster: sub.cluster,
        webhookMasked: redactWebhookUrl(sub.webhookUrl),
        previousTxIndex: prevIdx.toString(),
        latestTxIndex: latestIdx.toString(),
        newProposalsCount: newProposals.length,
        alertsDispatched: dispatched,
        alertsFailed: failed,
        ...(lastDispatchErr ? { error: lastDispatchErr } : {}),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      nextSub.lastError = msg;
      results.push({
        id: sub.id,
        multisigPda: sub.multisigPda,
        cluster: sub.cluster,
        webhookMasked: redactWebhookUrl(sub.webhookUrl),
        previousTxIndex: prevIdx.toString(),
        latestTxIndex: prevIdx.toString(),
        newProposalsCount: 0,
        alertsDispatched: 0,
        alertsFailed: 0,
        error: msg,
      });
    }

    updatedSubs.push(nextSub);
  }

  let saveBackend = loaded.backend;
  if (loaded.subscriptions.length > 0) {
    const saved = await saveWatchdogSubscriptions(updatedSubs);
    saveBackend = saved.backend;
  }

  const ledgerSnap = await persistLedgerSnapshot();

  return NextResponse.json({
    ok: true,
    version: 'proofgate-cron-watchdog-v1',
    ranAtIso: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    backend: saveBackend,
    subscriptionsChecked: loaded.subscriptions.length,
    newProposalsDetected: totalNewProposals,
    alertsDispatched: totalAlertsDispatched,
    ledgerSnapshot: {
      persisted: ledgerSnap.ok,
      backend: ledgerSnap.backend,
      treeSize: ledgerSnap.treeSize,
    },
    results,
  });
}

export async function GET(req: NextRequest) {
  return runWatchdogCron(req);
}

export async function POST(req: NextRequest) {
  return runWatchdogCron(req);
}
