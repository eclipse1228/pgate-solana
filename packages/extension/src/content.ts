/**
 * ProofGate ISOLATED-world content bridge.
 *
 * Establishes a private CustomEvent channel with inject.js (MAIN world) using a random per-document secret,
 * forwards PROOFGATE_INTERCEPT_TX payloads to the service worker over a long-lived Port, and relays the
 * PROOFGATE_INTERCEPT_RESULT decision back. Every failure path resolves to `approved: false` (fail-closed).
 */
import {
  EVT_ACK,
  EVT_HANDSHAKE,
  EVT_HELLO,
  MAX_TXS_PER_REQUEST,
  MAX_TX_BASE64_LEN,
  MSG_INTERCEPT_RESULT,
  MSG_INTERCEPT_TX,
  PORT_NAME,
  STORAGE_SETTINGS,
  evtResult,
  evtState,
  evtTx,
  normalizeSettings,
  type InterceptResultMessage,
  type InterceptTxMessage,
  type OffchainMessagePayload,
  type SiwsInputPayload,
} from './shared';

(() => {
  const secretBytes = new Uint8Array(16);
  crypto.getRandomValues(secretBytes);
  const secret = Array.from(secretBytes, (b) => b.toString(16).padStart(2, '0')).join('');
  let linked = false;
  const inflight = new Set<string>();

  const send = (type: string, payload: unknown) => {
    window.dispatchEvent(new CustomEvent(type, { detail: JSON.stringify(payload) }));
  };

  const resultToPage = (r: InterceptResultMessage) => {
    inflight.delete(r.requestId);
    send(evtResult(secret), { kind: 'result', ...r });
    // Public mirror for dApps / test harnesses (non-authoritative).
    window.postMessage(
      { type: MSG_INTERCEPT_RESULT, requestId: r.requestId, approved: r.approved, reason: r.reason, verdict: r.verdict },
      '*'
    );
  };

  const failClosed = (requestId: string, reason: string): void =>
    resultToPage({
      type: MSG_INTERCEPT_RESULT,
      requestId,
      approved: false,
      reason,
      decidedBy: 'fail-closed',
    });

  // --- Background port (re-established lazily; MV3 workers can be torn down) -------------------------
  let port: chrome.runtime.Port | null = null;
  const getPort = (): chrome.runtime.Port => {
    if (port) return port;
    const p = chrome.runtime.connect({ name: PORT_NAME });
    p.onMessage.addListener((msg: InterceptResultMessage) => {
      if (msg?.type === MSG_INTERCEPT_RESULT && inflight.has(msg.requestId)) resultToPage(msg);
    });
    p.onDisconnect.addListener(() => {
      void chrome.runtime.lastError;
      port = null;
      for (const id of Array.from(inflight)) {
        failClosed(id, 'ProofGate service worker disconnected before a decision — fail-closed');
      }
    });
    port = p;
    return p;
  };

  // --- Handshake with MAIN world ---------------------------------------------------------------------
  const onAck = (ev: Event) => {
    if ((ev as CustomEvent).detail !== secret) return;
    linked = true;
    window.removeEventListener(EVT_ACK, onAck);
    void pushState();
  };
  window.addEventListener(EVT_ACK, onAck);
  window.addEventListener(EVT_HANDSHAKE, () => {
    if (!linked) window.dispatchEvent(new CustomEvent(EVT_HELLO, { detail: secret }));
  });
  // inject.js may already be listening (it normally runs first at document_start).
  window.dispatchEvent(new CustomEvent(EVT_HELLO, { detail: secret }));

  function sanitizeSiwsInput(raw: unknown): SiwsInputPayload | undefined {
    if (!raw || typeof raw !== 'object') return undefined;
    const r = raw as Record<string, unknown>;
    const out: SiwsInputPayload = {};
    const fields = [
      'domain',
      'address',
      'statement',
      'uri',
      'version',
      'chainId',
      'nonce',
      'issuedAt',
      'expirationTime',
      'notBefore',
      'requestId',
    ] as const;
    for (const k of fields) {
      if (typeof r[k] === 'string') out[k] = (r[k] as string).slice(0, 2000);
    }
    if (Array.isArray(r.resources)) {
      out.resources = r.resources
        .filter((x): x is string => typeof x === 'string')
        .slice(0, 32)
        .map((x) => x.slice(0, 500));
    }
    return out;
  }

  function sanitizeOffchainMessages(raw: unknown): OffchainMessagePayload[] | undefined {
    if (!Array.isArray(raw)) return undefined;
    return raw.slice(0, MAX_TXS_PER_REQUEST).map((item) => {
      const m = (item && typeof item === 'object' ? item : {}) as Partial<OffchainMessagePayload>;
      const kind: OffchainMessagePayload['kind'] = m.kind === 'signIn' ? 'signIn' : 'signMessage';
      return {
        kind,
        messageBase64:
          typeof m.messageBase64 === 'string' && m.messageBase64.length <= MAX_TX_BASE64_LEN
            ? m.messageBase64
            : undefined,
        display: typeof m.display === 'string' ? m.display.slice(0, 32) : undefined,
        siwsInput: sanitizeSiwsInput(m.siwsInput),
      };
    });
  }

  // --- Requests from MAIN world ----------------------------------------------------------------------
  window.addEventListener(evtTx(secret), (ev: Event) => {
    const raw = (ev as CustomEvent).detail;
    if (typeof raw !== 'string' || raw.length > MAX_TX_BASE64_LEN * 2) return;
    let msg: InterceptTxMessage;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (msg?.type !== MSG_INTERCEPT_TX || typeof msg.requestId !== 'string') return;
    if (inflight.has(msg.requestId)) return;
    inflight.add(msg.requestId);
    send(evtResult(secret), { kind: 'received', requestId: msg.requestId });

    const payloadKind: InterceptTxMessage['payloadKind'] =
      msg.payloadKind === 'message' || msg.payloadKind === 'siws' ? msg.payloadKind : 'transaction';
    const txs = Array.isArray(msg.txsBase64) ? msg.txsBase64.slice(0, MAX_TXS_PER_REQUEST) : [];
    const sanitized: InterceptTxMessage = {
      type: MSG_INTERCEPT_TX,
      requestId: msg.requestId,
      // Never trust page-reported origin: use the real document location.
      origin: location.origin,
      href: location.href,
      method: String(msg.method || 'unknown').slice(0, 64),
      transport: msg.transport,
      providerPath: String(msg.providerPath || '').slice(0, 120),
      payloadKind,
      txsBase64: txs.map((t) => (typeof t === 'string' && t.length <= MAX_TX_BASE64_LEN ? t : '')),
      offchainMessages: payloadKind !== 'transaction' ? sanitizeOffchainMessages(msg.offchainMessages) : undefined,
      pageTitle: String(msg.pageTitle || document.title || '').slice(0, 200),
    };
    try {
      getPort().postMessage(sanitized);
    } catch (e) {
      port = null;
      failClosed(msg.requestId, `extension unreachable (${(e as Error).message}) — fail-closed`);
    }
  });

  // --- Live settings → page marker -------------------------------------------------------------------
  async function pushState() {
    if (!linked) return;
    try {
      const got = await chrome.storage.local.get(STORAGE_SETTINGS);
      send(evtState(secret), { enabled: normalizeSettings(got[STORAGE_SETTINGS]).enabled });
    } catch {
      /* ignore */
    }
  }
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes[STORAGE_SETTINGS]) void pushState();
  });
})();
