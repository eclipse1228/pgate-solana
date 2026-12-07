import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { get as blobGet, put as blobPut } from '@vercel/blob';

/**
 * Server-only persistent JSON storage for ProofGate Hosted Services.
 *
 * Primary backend (Production / Vercel):
 *   Vercel Blob Private Store (`access: 'private'`, OIDC via `BLOB_STORE_ID` or `BLOB_READ_WRITE_TOKEN`).
 *   Private blobs require server-side authentication and are never publicly enumerable.
 *
 * Fallback backend (Local dev / offline tests):
 *   Local filesystem under `.proofgate-store/` (mode 0o600, gitignored), or `/tmp/.proofgate-store/`
 *   if running on a read-only filesystem without Blob credentials.
 */

export type StoreBackend = 'vercel-blob-private' | 'local-file' | 'memory-fallback';

export type WatchdogAlertPolicy = 'payload-critical-only' | 'all-risky' | 'all-proposals';

export interface WatchdogSubscription {
  id: string;
  multisigPda: string;
  cluster: 'mainnet-beta' | 'devnet';
  webhookUrl: string;
  format: 'generic' | 'slack' | 'discord' | 'telegram';
  telegramChatId?: string;
  alertPolicy: WatchdogAlertPolicy;
  label?: string;
  lastSeenTxIndex: string;
  lastCheckedAt?: string;
  lastAlertedAt?: string;
  lastError?: string;
  totalAlertsSent: number;
  createdAt: string;
  /** SHA-256 hex digest of the owner's manageToken (never stored in plaintext). */
  manageTokenHash: string;
}

export interface PersistedWatchdogState {
  version: 'proofgate-watchdog-store-v1';
  updatedAt: string;
  subscriptions: WatchdogSubscription[];
}

export interface PersistedLedgerSnapshot {
  version: 'proofgate-ledger-snapshot-v1';
  updatedAt: string;
  signerPubKeyHex: string;
  treeSize: number;
  rootHash: string;
  checkpointSignatureHex: string;
  recentReceipts: Array<{
    seq: number;
    receiptHash: string;
    payloadHash: string;
    verdict: string;
    chain: string;
    issuedAt: string;
  }>;
}

const WATCHDOG_BLOB_PATH = 'proofgate/watchdog-subscriptions.json';
const LEDGER_BLOB_PATH = 'proofgate/ledger-checkpoint.json';

const memoryStore = new Map<string, string>();

export function isVercelBlobConfigured(): boolean {
  const hasToken = Boolean(process.env.BLOB_READ_WRITE_TOKEN?.trim());
  const hasOidcStore = Boolean(
    process.env.BLOB_STORE_ID?.trim() &&
      (process.env.VERCEL === '1' || process.env.VERCEL_OIDC_TOKEN?.trim())
  );
  return hasToken || hasOidcStore;
}

export function getStoreBackendStatus(): {
  configured: StoreBackend;
  vercelBlobConfigured: boolean;
  storeIdPrefix?: string;
} {
  const vercelBlobConfigured = isVercelBlobConfigured();
  const rawStoreId = process.env.BLOB_STORE_ID?.trim();
  return {
    configured: vercelBlobConfigured ? 'vercel-blob-private' : 'local-file',
    vercelBlobConfigured,
    storeIdPrefix: rawStoreId ? `${rawStoreId.slice(0, 12)}…` : undefined,
  };
}

function localFilePath(pathname: string): string {
  const safeName = pathname.replace(/[^a-zA-Z0-9._-]/g, '_');
  const baseDir =
    process.env.VERCEL === '1'
      ? path.join('/tmp', '.proofgate-store')
      : path.join(process.cwd(), '.proofgate-store');
  return path.join(baseDir, safeName);
}

function isNotFoundBlobError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const name = 'name' in err ? String((err as { name?: unknown }).name) : '';
  const msg = 'message' in err ? String((err as { message?: unknown }).message) : '';
  return (
    name === 'BlobNotFoundError' ||
    /not[_\s-]?found|404|does not exist/i.test(msg)
  );
}

export async function readJsonBlob<T>(
  pathname: string,
  fallback: T
): Promise<{ data: T; backend: StoreBackend; readFailed?: boolean; error?: string }> {
  if (isVercelBlobConfigured()) {
    try {
      const res = await blobGet(pathname, { access: 'private', useCache: false });
      if (!res) {
        return { data: fallback, backend: 'vercel-blob-private' };
      }
      if (res.statusCode === 200 && res.stream) {
        const text = await new Response(res.stream).text();
        if (!text.trim()) {
          return { data: fallback, backend: 'vercel-blob-private' };
        }
        return {
          data: JSON.parse(text) as T,
          backend: 'vercel-blob-private',
        };
      }
      return { data: fallback, backend: 'vercel-blob-private' };
    } catch (err) {
      if (isNotFoundBlobError(err)) {
        return { data: fallback, backend: 'vercel-blob-private' };
      }
      // Transient Blob outage: mark readFailed=true so callers NEVER overwrite persisted state with an empty fallback!
      const blobErr = err instanceof Error ? err.message : String(err);
      const localRes = await readLocalFallback(pathname, fallback);
      return { ...localRes, readFailed: true, error: `Vercel Blob read fallback: ${blobErr}` };
    }
  }

  return readLocalFallback(pathname, fallback);
}

async function readLocalFallback<T>(
  pathname: string,
  fallback: T
): Promise<{ data: T; backend: StoreBackend }> {
  const filePath = localFilePath(pathname);
  try {
    const raw = await readFile(filePath, 'utf8');
    if (raw.trim()) {
      return { data: JSON.parse(raw) as T, backend: 'local-file' };
    }
    return { data: fallback, backend: 'local-file' };
  } catch (err) {
    const code = err && typeof err === 'object' && 'code' in err ? String((err as { code?: unknown }).code) : '';
    if (code === 'ENOENT') {
      const mem = memoryStore.get(pathname);
      if (mem) {
        return { data: JSON.parse(mem) as T, backend: 'memory-fallback' };
      }
      return { data: fallback, backend: 'local-file' };
    }
    const mem = memoryStore.get(pathname);
    if (mem) {
      return { data: JSON.parse(mem) as T, backend: 'memory-fallback' };
    }
    return { data: fallback, backend: 'memory-fallback' };
  }
}

export async function writeJsonBlob<T>(
  pathname: string,
  data: T
): Promise<{ ok: boolean; backend: StoreBackend; error?: string }> {
  const serialized = JSON.stringify(data, null, 2);

  if (isVercelBlobConfigured()) {
    try {
      await blobPut(pathname, serialized, {
        access: 'private',
        allowOverwrite: true,
        addRandomSuffix: false,
        contentType: 'application/json',
      });
      return { ok: true, backend: 'vercel-blob-private' };
    } catch (err) {
      const blobErr = err instanceof Error ? err.message : String(err);
      const localRes = await writeLocalFallback(pathname, serialized);
      return { ...localRes, error: `Vercel Blob write fallback: ${blobErr}` };
    }
  }

  return writeLocalFallback(pathname, serialized);
}

async function writeLocalFallback(
  pathname: string,
  serialized: string
): Promise<{ ok: boolean; backend: StoreBackend; error?: string }> {
  const filePath = localFilePath(pathname);
  try {
    await mkdir(path.dirname(filePath), { recursive: true, mode: 0o700 });
    await writeFile(filePath, serialized, { encoding: 'utf8', mode: 0o600 });
    memoryStore.set(pathname, serialized);
    return { ok: true, backend: 'local-file' };
  } catch (err) {
    memoryStore.set(pathname, serialized);
    return {
      ok: true,
      backend: 'memory-fallback',
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function loadWatchdogSubscriptions(): Promise<{
  subscriptions: WatchdogSubscription[];
  backend: StoreBackend;
  updatedAt?: string;
  readFailed?: boolean;
  error?: string;
}> {
  const fallback: PersistedWatchdogState = {
    version: 'proofgate-watchdog-store-v1',
    updatedAt: new Date(0).toISOString(),
    subscriptions: [],
  };
  const res = await readJsonBlob<PersistedWatchdogState>(WATCHDOG_BLOB_PATH, fallback);
  const subs = Array.isArray(res.data?.subscriptions) ? res.data.subscriptions : [];
  return {
    subscriptions: subs,
    backend: res.backend,
    updatedAt: res.data?.updatedAt,
    readFailed: res.readFailed,
    error: res.error,
  };
}

export async function saveWatchdogSubscriptions(
  subscriptions: WatchdogSubscription[]
): Promise<{ ok: boolean; backend: StoreBackend; error?: string }> {
  const payload: PersistedWatchdogState = {
    version: 'proofgate-watchdog-store-v1',
    updatedAt: new Date().toISOString(),
    subscriptions,
  };
  return writeJsonBlob(WATCHDOG_BLOB_PATH, payload);
}

export async function saveLedgerSnapshot(
  snapshot: PersistedLedgerSnapshot
): Promise<{ ok: boolean; backend: StoreBackend; error?: string }> {
  return writeJsonBlob(LEDGER_BLOB_PATH, snapshot);
}

export async function loadLedgerSnapshot(): Promise<{
  snapshot: PersistedLedgerSnapshot | null;
  backend: StoreBackend;
  error?: string;
}> {
  const res = await readJsonBlob<PersistedLedgerSnapshot | null>(LEDGER_BLOB_PATH, null);
  return {
    snapshot: res.data,
    backend: res.backend,
    error: res.error,
  };
}
