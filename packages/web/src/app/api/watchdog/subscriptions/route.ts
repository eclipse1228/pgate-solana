/**
 * GET / POST / DELETE /api/watchdog/subscriptions
 *
 * Hosted Squads v4 Watchdog snapshot subscription registry backed by Vercel Blob Private Store
 * (with automatic `.proofgate-store/` local file fallback during local dev/tests).
 *
 * Security invariants:
 * - Webhook URLs are strictly validated by `assertSafeWebhookUrl` (HTTPS only, DNS pinned, no private IPs).
 * - Raw webhook URLs are NEVER returned by `GET` (always redacted via `redactWebhookUrl`).
 * - Each subscription gets a one-time cryptographic `manageToken`; only its SHA-256 hash is stored.
 * - `DELETE` requires either the matching `manageToken` (timing-safe comparison) or admin `CRON_SECRET`.
 */
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import { PublicKey } from '@solana/web3.js';
import { sha256Hex } from '@proofgate/core';
import {
  getStoreBackendStatus,
  loadWatchdogSubscriptions,
  saveWatchdogSubscriptions,
  type WatchdogAlertPolicy,
  type WatchdogSubscription,
} from '@/lib/persistent-store';
import {
  ALERT_FORMATS,
  assertSafeWebhookUrl,
  redactWebhookUrl,
  resolveSquadsMultisigWithFallback,
  type AlertFormat,
  type SquadsCluster,
} from '@/lib/squads-watchdog-server';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 30;

const MAX_SUBSCRIPTIONS = 100;
const VALID_ALERT_POLICIES: WatchdogAlertPolicy[] = [
  'payload-critical-only',
  'all-risky',
  'all-proposals',
];

// Per-IP registration rate limit (5 registrations / minute) to prevent public capacity exhaustion.
const registerRateLog = new Map<string, number[]>();
function allowRegister(ip: string): boolean {
  const now = Date.now();
  const recent = (registerRateLog.get(ip) ?? []).filter((t) => now - t < 60_000);
  if (recent.length >= 5) {
    registerRateLog.set(ip, recent);
    return false;
  }
  recent.push(now);
  registerRateLog.set(ip, recent);
  if (registerRateLog.size > 5000) registerRateLog.clear();
  return true;
}

function bad(message: string, status = 400) {
  return NextResponse.json({ error: message }, { status });
}

function toPublicSubscription(s: WatchdogSubscription) {
  return {
    id: s.id,
    multisigPda: s.multisigPda,
    cluster: s.cluster,
    format: s.format,
    webhookMasked: redactWebhookUrl(s.webhookUrl),
    alertPolicy: s.alertPolicy,
    label: s.label,
    lastSeenTxIndex: s.lastSeenTxIndex,
    lastCheckedAt: s.lastCheckedAt ?? null,
    lastAlertedAt: s.lastAlertedAt ?? null,
    lastError: s.lastError ?? null,
    totalAlertsSent: s.totalAlertsSent,
    createdAt: s.createdAt,
  };
}

function safeEqualHex(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function isAuthorizedAdmin(req: NextRequest): boolean {
  const secret = process.env.CRON_SECRET?.trim();
  if (!secret) return false;
  const auth = req.headers.get('authorization')?.trim() ?? '';
  const expected = `Bearer ${secret}`;
  return safeEqualHex(auth, expected);
}

export async function GET() {
  const loaded = await loadWatchdogSubscriptions();
  const status = getStoreBackendStatus();
  return NextResponse.json({
    version: 'proofgate-watchdog-subscriptions-v1',
    backend: loaded.backend,
    storageStatus: status,
    updatedAt: loaded.updatedAt ?? null,
    count: loaded.subscriptions.length,
    maxSubscriptions: MAX_SUBSCRIPTIONS,
    cron: {
      endpoint: '/api/cron/watchdog',
      vercelSchedule: '0 0 * * *',
      githubActionsRecommended: '*/5 * * * *',
      authMode: 'Bearer CRON_SECRET',
    },
    subscriptions: loaded.subscriptions.map(toPublicSubscription),
    ...(loaded.error ? { diagnostic: loaded.error } : {}),
  });
}

interface CreateSubscriptionBody {
  multisigPda?: unknown;
  cluster?: unknown;
  webhookUrl?: unknown;
  format?: unknown;
  telegramChatId?: unknown;
  alertPolicy?: unknown;
  label?: unknown;
}

export async function POST(req: NextRequest) {
  const ip =
    req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    req.headers.get('x-real-ip') ||
    'unknown';
  if (!isAuthorizedAdmin(req) && !allowRegister(ip)) {
    return bad('Rate limited: max 5 subscription registrations per minute per IP.', 429);
  }

  let body: CreateSubscriptionBody;
  try {
    body = (await req.json()) as CreateSubscriptionBody;
  } catch {
    return bad('Request body must be JSON.');
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return bad('Request body must be a JSON object.');
  }

  const inputPda = typeof body.multisigPda === 'string' ? body.multisigPda.trim() : '';
  if (!inputPda) {
    return bad('Missing required field `multisigPda` (Squads v4 Multisig or VaultTransaction PDA).');
  }
  try {
    new PublicKey(inputPda);
  } catch {
    return bad(`\`multisigPda\` is not a valid base58 Solana address: ${inputPda.slice(0, 64)}`);
  }

  const clusterRaw = typeof body.cluster === 'string' ? body.cluster.toLowerCase() : 'mainnet-beta';
  const cluster: SquadsCluster = clusterRaw.startsWith('dev') ? 'devnet' : 'mainnet-beta';

  const webhookUrl = typeof body.webhookUrl === 'string' ? body.webhookUrl.trim() : '';
  if (!webhookUrl) {
    return bad('Missing required field `webhookUrl` (HTTPS Slack, Discord, Telegram, or SOC webhook).');
  }
  try {
    await assertSafeWebhookUrl(webhookUrl);
  } catch (e) {
    return bad(e instanceof Error ? e.message : String(e), 400);
  }

  const format: AlertFormat =
    typeof body.format === 'string' && (ALERT_FORMATS as string[]).includes(body.format)
      ? (body.format as AlertFormat)
      : 'slack';

  const telegramChatId =
    typeof body.telegramChatId === 'string' &&
    /^-?[0-9]{1,20}$|^@[A-Za-z0-9_]{4,64}$/.test(body.telegramChatId.trim())
      ? body.telegramChatId.trim()
      : undefined;

  if (format === 'telegram' && !telegramChatId) {
    return bad('Telegram subscriptions require a valid `telegramChatId` (numeric chat id or @channel).');
  }

  const alertPolicy: WatchdogAlertPolicy =
    typeof body.alertPolicy === 'string' &&
    (VALID_ALERT_POLICIES as string[]).includes(body.alertPolicy)
      ? (body.alertPolicy as WatchdogAlertPolicy)
      : 'payload-critical-only';

  const label =
    typeof body.label === 'string' && body.label.trim()
      ? body.label.trim().slice(0, 64)
      : undefined;

  // Verify the target is a real Squads v4 Multisig (or resolve parent Multisig from a VaultTx PDA)
  let resolved: Awaited<ReturnType<typeof resolveSquadsMultisigWithFallback>>;
  try {
    resolved = await resolveSquadsMultisigWithFallback(inputPda, cluster);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const status = /not found|owned by|discriminator|Invalid base58|not a Squads/i.test(msg) ? 422 : 502;
    return bad(msg, status);
  }

  const loaded = await loadWatchdogSubscriptions();
  if (loaded.readFailed) {
    return bad('Persistent store temporarily unavailable; refusing to overwrite subscriptions (fail-closed).', 503);
  }
  if (loaded.subscriptions.length >= MAX_SUBSCRIPTIONS) {
    return bad(`Subscription capacity reached (${MAX_SUBSCRIPTIONS} max). Delete an old entry first.`, 429);
  }

  const id = `sub_${randomBytes(8).toString('hex')}`;
  const manageToken = randomBytes(24).toString('hex');
  const nowIso = new Date().toISOString();

  const newSub: WatchdogSubscription = {
    id,
    multisigPda: resolved.multisigPda,
    cluster,
    webhookUrl,
    format,
    telegramChatId,
    alertPolicy,
    label,
    lastSeenTxIndex: resolved.decoded.transactionIndex.toString(),
    lastCheckedAt: nowIso,
    totalAlertsSent: 0,
    createdAt: nowIso,
    manageTokenHash: sha256Hex(manageToken),
  };

  const saved = await saveWatchdogSubscriptions([...loaded.subscriptions, newSub]);
  if (!saved.ok) {
    return bad(`Failed to persist subscription: ${saved.error ?? 'unknown error'}`, 500);
  }

  return NextResponse.json(
    {
      ok: true,
      backend: saved.backend,
      resolvedFrom: resolved.resolvedFrom ?? null,
      subscription: toPublicSubscription(newSub),
      /** Returned ONCE at creation time so the owner can delete this subscription later. */
      manageToken,
      ...(saved.error ? { diagnostic: saved.error } : {}),
    },
    { status: 201 }
  );
}

interface DeleteSubscriptionBody {
  id?: unknown;
  manageToken?: unknown;
}

export async function DELETE(req: NextRequest) {
  let id = req.nextUrl.searchParams.get('id')?.trim() ?? '';
  let manageToken = req.headers.get('x-manage-token')?.trim() ?? '';

  if (!id || !manageToken) {
    try {
      const body = (await req.json()) as DeleteSubscriptionBody;
      if (body && typeof body === 'object' && !Array.isArray(body)) {
        if (!id && typeof body.id === 'string') id = body.id.trim();
        if (!manageToken && typeof body.manageToken === 'string') manageToken = body.manageToken.trim();
      }
    } catch {
      // Optional JSON body when using query params + header
    }
  }

  if (!id) {
    return bad('Missing required subscription `id`.', 400);
  }

  const loaded = await loadWatchdogSubscriptions();
  const target = loaded.subscriptions.find((s) => s.id === id);
  if (!target) {
    return bad(`Subscription ${id} not found.`, 404);
  }

  const adminOk = isAuthorizedAdmin(req);
  const tokenOk = Boolean(manageToken && safeEqualHex(sha256Hex(manageToken), target.manageTokenHash));
  if (!adminOk && !tokenOk) {
    return bad('Forbidden: valid `manageToken` is required to delete this subscription.', 403);
  }

  const remaining = loaded.subscriptions.filter((s) => s.id !== id);
  const saved = await saveWatchdogSubscriptions(remaining);
  if (!saved.ok) {
    return bad(`Failed to persist deletion: ${saved.error ?? 'unknown error'}`, 500);
  }

  return NextResponse.json({
    ok: true,
    deletedId: id,
    remainingCount: remaining.length,
    backend: saved.backend,
  });
}
