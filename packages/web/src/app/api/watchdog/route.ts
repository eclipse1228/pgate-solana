/**
 * POST /api/watchdog — Squads v4 Multisig Proposal Watchdog (web twin of `proofgate watch-squads`).
 *
 * - Accepts a Squads v4 Multisig PDA *or* any VaultTransaction / ConfigTransaction / Batch / Proposal
 *   PDA (parent multisig auto-extracted from bytes 8..40), reads it LIVE from mainnet/devnet RPC and
 *   batch-audits the most recent proposals with `@proofgate/core`.
 * - Separates parent governance posture risk (`governancePostureRisk`) from per-proposal inner payload
 *   risk (`payloadRisk`) to prevent alert fatigue.
 * - Issues Ed25519 receipts from the server-only ProofGate ledger (`@/lib/server-ledger`).
 * - Optional real webhook dispatch behind strict SSRF + DNS-rebinding protection.
 */
import { NextRequest, NextResponse } from 'next/server';
import { PublicKey } from '@solana/web3.js';
import type { PolicyProfileId } from '@proofgate/core';
import { getPersistenceStatus, getServerState } from '@/lib/server-ledger';
import {
  ALERT_FORMATS,
  assertSafeWebhookUrl,
  buildDaemonCommand,
  buildWatchdogAlertPayload,
  dispatchWatchdogAlert,
  isAlertWorthy,
  POLICY_IDS,
  redactWebhookUrl,
  scanSquadsWithFallback,
  type AlertFormat,
  type SquadsCluster,
  type SquadsWatchdogReport,
} from '@/lib/squads-watchdog-server';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 30;

// Minimal per-IP throttle for real webhook dispatch so the endpoint can't be used as a spam relay.
const dispatchLog = new Map<string, number[]>();
function allowDispatch(ip: string): boolean {
  const now = Date.now();
  const recent = (dispatchLog.get(ip) ?? []).filter((t) => now - t < 60_000);
  if (recent.length >= 5) {
    dispatchLog.set(ip, recent);
    return false;
  }
  recent.push(now);
  dispatchLog.set(ip, recent);
  if (dispatchLog.size > 5000) dispatchLog.clear();
  return true;
}

interface WatchdogRequestBody {
  multisigPda?: unknown;
  cluster?: unknown;
  limit?: unknown;
  webhookUrl?: unknown;
  format?: unknown;
  telegramChatId?: unknown;
  dryRunAlert?: unknown;
  policyProfileId?: unknown;
}

function bad(message: string, status = 400) {
  return NextResponse.json({ error: message }, { status });
}

export async function POST(req: NextRequest) {
  let body: WatchdogRequestBody;
  try {
    body = (await req.json()) as WatchdogRequestBody;
  } catch {
    return bad('Request body must be JSON.');
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return bad('Request body must be a JSON object.');
  }

  const multisigPda = typeof body.multisigPda === 'string' ? body.multisigPda.trim() : '';
  if (!multisigPda) {
    return bad('Missing required field `multisigPda` (Squads v4 Multisig or VaultTransaction PDA).');
  }
  try {
    new PublicKey(multisigPda);
  } catch {
    return bad(`\`multisigPda\` is not a valid base58 Solana address: ${multisigPda.slice(0, 64)}`);
  }

  const clusterRaw = typeof body.cluster === 'string' ? body.cluster.toLowerCase() : 'mainnet-beta';
  const cluster: SquadsCluster = clusterRaw.startsWith('dev') ? 'devnet' : 'mainnet-beta';
  const limit =
    typeof body.limit === 'number' && Number.isFinite(body.limit)
      ? Math.max(1, Math.min(20, Math.floor(body.limit)))
      : 5;
  const format: AlertFormat =
    typeof body.format === 'string' && (ALERT_FORMATS as string[]).includes(body.format)
      ? (body.format as AlertFormat)
      : 'slack';
  const policyProfileId: PolicyProfileId =
    typeof body.policyProfileId === 'string' && (POLICY_IDS as string[]).includes(body.policyProfileId)
      ? (body.policyProfileId as PolicyProfileId)
      : 'institutional-multisig';
  const webhookUrl =
    typeof body.webhookUrl === 'string' && body.webhookUrl.trim() ? body.webhookUrl.trim() : undefined;
  const telegramChatId =
    typeof body.telegramChatId === 'string' &&
    /^-?[0-9]{1,20}$|^@[A-Za-z0-9_]{4,64}$/.test(body.telegramChatId.trim())
      ? body.telegramChatId.trim()
      : undefined;
  const dryRunAlert = body.dryRunAlert === true;

  const { ledger } = getServerState();
  let report: SquadsWatchdogReport;
  try {
    report = await scanSquadsWithFallback({
      multisigPda,
      cluster,
      limit,
      policyProfileId,
      ledger,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err ?? 'RPC lookup failed');
    const status = /not found|owned by|discriminator|Invalid base58|not a Squads/i.test(msg) ? 422 : 502;
    return bad(msg, status);
  }

  // Pick the proposal that would trigger an alert: highest-risk open payload threat first, then executableNow.
  const alertCandidate =
    [...report.proposals]
      .filter(isAlertWorthy)
      .sort(
        (a, b) =>
          Number(b.payloadRisk === 'CRITICAL') - Number(a.payloadRisk === 'CRITICAL') ||
          Number(b.executableNow) - Number(a.executableNow) ||
          (b.riskScore ?? 0) - (a.riskScore ?? 0)
      )[0] ??
    report.proposals.find((p) => p.accountKind !== 'closed') ??
    null;

  const alertPreviews = alertCandidate
    ? {
        transactionIndex: alertCandidate.transactionIndex,
        wouldAlert: isAlertWorthy(alertCandidate),
        generic: buildWatchdogAlertPayload('generic', report, alertCandidate),
        slack: buildWatchdogAlertPayload('slack', report, alertCandidate),
        discord: buildWatchdogAlertPayload('discord', report, alertCandidate),
        telegram: buildWatchdogAlertPayload(
          'telegram',
          report,
          alertCandidate,
          telegramChatId ?? '<TELEGRAM_CHAT_ID>'
        ),
      }
    : null;

  let dispatch:
    | { attempted: false; reason: string }
    | {
        attempted: true;
        target: string;
        format: AlertFormat;
        transactionIndex: string;
        ok: boolean;
        status: number;
        error?: string;
      } = {
    attempted: false,
    reason: webhookUrl
      ? dryRunAlert
        ? 'dryRunAlert=true (preview only)'
        : 'no proposal to alert on'
      : 'no webhookUrl supplied',
  };

  if (webhookUrl) {
    try {
      await assertSafeWebhookUrl(webhookUrl);
    } catch (e) {
      const errMsg = e instanceof Error ? e.message : String(e);
      if (!dryRunAlert) {
        return bad(errMsg, 400);
      }
      dispatch = { attempted: false, reason: errMsg };
    }
    if (!dryRunAlert && alertCandidate && !dispatch.reason.startsWith('SSRF')) {
      const ip =
        req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
        req.headers.get('x-real-ip') ||
        'unknown';
      if (format === 'telegram' && !telegramChatId) {
        dispatch = {
          attempted: false,
          reason: 'Telegram format requires a numeric telegramChatId (or @channel).',
        };
      } else if (!allowDispatch(ip)) {
        dispatch = { attempted: false, reason: 'Rate limited: max 5 webhook dispatches per minute.' };
      } else {
        const r = await dispatchWatchdogAlert({
          webhookUrl,
          report,
          proposal: alertCandidate,
          format,
          telegramChatId,
        });
        dispatch = {
          attempted: true,
          target: redactWebhookUrl(webhookUrl),
          format,
          transactionIndex: alertCandidate.transactionIndex,
          ...r,
        };
      }
    }
  }

  const ms = report.posture.multisigPda;
  const devFlag = cluster === 'devnet' ? ' --cluster devnet' : '';
  const shownWebhook = webhookUrl ? redactWebhookUrl(webhookUrl) : '<WEBHOOK_URL>';
  const daemonCommands = {
    once: `npx proofgate watch-squads ${ms} --once${devFlag}`,
    generic: `npx proofgate watch-squads ${ms} --webhook ${shownWebhook}${devFlag}`,
    slack: `npx proofgate watch-squads ${ms} --webhook https://hooks.slack.com/services/<T>/<B>/<X> --format slack${devFlag}`,
    discord: `npx proofgate watch-squads ${ms} --webhook https://discord.com/api/webhooks/<ID>/<TOKEN> --format discord${devFlag}`,
    telegram: `npx proofgate watch-squads ${ms} --webhook https://api.telegram.org/bot<TOKEN>/sendMessage --format telegram --telegram-chat-id <CHAT_ID>${devFlag}`,
  };

  return NextResponse.json({
    ...report,
    storageStatus: getPersistenceStatus(),
    daemonCommand: buildDaemonCommand(ms, cluster, shownWebhook, format),
    daemonCommands,
    alertPreviews,
    dispatch,
  });
}
