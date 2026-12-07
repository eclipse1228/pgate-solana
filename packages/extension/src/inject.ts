/**
 * ProofGate MAIN-world interceptor (runs at document_start, before any page script).
 *
 * Wraps every Solana signing entry point a dApp can reach:
 *   • Legacy injected providers: window.solana, window.phantom.solana, window.solflare, window.backpack
 *       signTransaction / signAllTransactions / signAndSendTransaction / signAndSendAllTransactions
 *       signMessage / signIn
 *       + provider.request({ method: 'signTransaction' | 'signMessage' | 'signIn' | ... , params })
 *   • Wallet Standard: wallet-standard:register-wallet / wallet-standard:app-ready events and the legacy
 *       navigator.wallets queue → features['solana:signTransaction'], ['solana:signAndSendTransaction'],
 *       ['solana:signMessage'], ['solana:signIn'] …
 *
 * Before the wallet's own method runs, the serialized transaction(s) or off-chain message(s) are sent to the
 * extension and the call is suspended until the user decides in the ProofGate review window. `approved: false`
 * throws, so the wallet popup is never opened. Any bridge failure fails closed.
 */
import {
  EVT_ACK,
  EVT_HANDSHAKE,
  EVT_HELLO,
  EXTENSION_VERSION,
  MSG_INTERCEPT_TX,
  evtResult,
  evtState,
  evtTx,
  type InterceptResultMessage,
  type InterceptTxMessage,
  type OffchainMessagePayload,
  type SiwsInputPayload,
} from './shared';

type AnyFn = (...args: any[]) => any;
type Transport = InterceptTxMessage['transport'];

declare global {
  interface Window {
    __PROOFGATE_EXTENSION__?: { readonly version: string; readonly active: boolean };
  }
}

(() => {
  const W = window as any;
  if (W.__PROOFGATE_EXTENSION__) return; // already installed in this realm

  // ---------------------------------------------------------------------------
  // Primordials captured before any page script can tamper with them.
  // ---------------------------------------------------------------------------
  const _defineProperty = Object.defineProperty;
  const _defineProperties = Object.defineProperties;
  const _reflectDefineProperty = Reflect.defineProperty;
  const _getOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
  const _getPrototypeOf = Object.getPrototypeOf;
  const _apply = Reflect.apply;
  const _reflectGet = Reflect.get;
  const _ObjectProto = Object.prototype;
  const _FunctionProto = Function.prototype;
  const _addEventListener = EventTarget.prototype.addEventListener;
  const _removeEventListener = EventTarget.prototype.removeEventListener;
  const _dispatchEvent = EventTarget.prototype.dispatchEvent;
  const _CustomEvent = CustomEvent;
  const _postMessage = window.postMessage;
  const _stringify = JSON.stringify;
  const _parse = JSON.parse;
  const _btoa = window.btoa.bind(window);
  const _fromCharCode = String.fromCharCode;
  const _setTimeout = window.setTimeout.bind(window);
  const _clearTimeout = window.clearTimeout.bind(window);
  const _setInterval = window.setInterval.bind(window);
  const _clearInterval = window.clearInterval.bind(window);
  const _getRandomValues = crypto.getRandomValues.bind(crypto);
  const _Promise = Promise;
  const _Proxy = Proxy;
  const _Uint8Array = Uint8Array;
  const _isView = ArrayBuffer.isView;
  const _isArray = Array.isArray;
  const _Error = Error;
  const _location = window.location;
  const _document = document;
  const _textEncoder = new TextEncoder();
  const _encodeUtf8 = _textEncoder.encode.bind(_textEncoder);

  const WATCHED_WINDOW_KEYS = ['solana', 'solflare', 'backpack', 'phantom'] as const;
  const PROVIDER_METHODS = [
    'signTransaction',
    'signAllTransactions',
    'signAndSendTransaction',
    'signAndSendAllTransactions',
    'signMessage',
    'signIn',
    'request',
  ] as const;
  const REQUEST_SIGN_METHODS = new Set([
    'signTransaction',
    'signAllTransactions',
    'signAndSendTransaction',
    'signAndSendAllTransactions',
    'signMessage',
    'signIn',
  ]);
  const WS_REGISTER = 'wallet-standard:register-wallet';
  const WS_APP_READY = 'wallet-standard:app-ready';
  const BRIDGE_ACK_TIMEOUT_MS = 4000;

  // ---------------------------------------------------------------------------
  // Private bridge to the ISOLATED content script.
  // ---------------------------------------------------------------------------
  let secret: string | null = null;
  let active = true;
  let seq = 0;
  const pending = new Map<
    string,
    { resolve: () => void; reject: (e: Error) => void; ackTimer: number | undefined }
  >();

  const dispatch = (type: string, detail: string) => {
    _apply(_dispatchEvent, window, [new _CustomEvent(type, { detail })]);
  };

  const onResult = (ev: Event) => {
    const raw = (ev as CustomEvent).detail;
    if (typeof raw !== 'string') return;
    let msg: { kind?: string; requestId?: string } & Partial<InterceptResultMessage>;
    try {
      msg = _parse(raw);
    } catch {
      return;
    }
    const entry = msg.requestId ? pending.get(msg.requestId) : undefined;
    if (!entry) return;
    if (msg.kind === 'received') {
      if (entry.ackTimer !== undefined) _clearTimeout(entry.ackTimer);
      entry.ackTimer = undefined;
      return;
    }
    if (msg.kind !== 'result') return;
    pending.delete(msg.requestId!);
    if (entry.ackTimer !== undefined) _clearTimeout(entry.ackTimer);
    if (msg.approved === true) entry.resolve();
    else entry.reject(blockedError(msg.reason || 'Rejected by ProofGate policy'));
  };

  const onState = (ev: Event) => {
    const raw = (ev as CustomEvent).detail;
    if (typeof raw !== 'string') return;
    try {
      const s = _parse(raw) as { enabled?: unknown };
      if (typeof s.enabled === 'boolean') active = s.enabled;
    } catch {
      /* ignore */
    }
  };

  const onHello = (ev: Event) => {
    const d = (ev as CustomEvent).detail;
    if (secret || typeof d !== 'string' || !/^[0-9a-f]{32}$/.test(d)) return;
    secret = d;
    _apply(_removeEventListener, window, [EVT_HELLO, onHello]);
    _apply(_addEventListener, window, [evtResult(secret), onResult]);
    _apply(_addEventListener, window, [evtState(secret), onState]);
    dispatch(EVT_ACK, d);
  };
  _apply(_addEventListener, window, [EVT_HELLO, onHello]);
  dispatch(EVT_HANDSHAKE, '');

  function blockedError(reason: string): Error {
    const err = new _Error('ProofGate Firewall Blocked Signing: ' + reason);
    (err as any).code = 4001; // EIP-1193 / wallet-adapter "user rejected" convention
    err.name = 'ProofGateBlockedError';
    return err;
  }

  function newRequestId(): string {
    const b = new _Uint8Array(8);
    _getRandomValues(b);
    let h = '';
    for (let i = 0; i < b.length; i++) h += (b[i] + 0x100).toString(16).slice(1);
    return `pg-${++seq}-${h}`;
  }

  /**
   * Messages whose approved wallet call is *currently in flight* (keyed by message bytes, signatures stripped).
   * Wallets re-enter their own guarded entry points (e.g. Phantom's Wallet Standard signTransaction →
   * window.phantom.solana.signTransaction → request()). Such nested calls for the exact message the user just
   * approved pass through; the key is released as soon as the outer wallet call settles, so a later re-sign
   * of the same bytes is always reviewed again.
   */
  const inFlightApproved = new Map<string, number>();
  const IN_FLIGHT_MAX_MS = 120_000;

  function isNestedApproved(keys: string[]): boolean {
    return keys.length > 0 && keys.every((k) => !!k && inFlightApproved.has(k));
  }

  function guardedWithKeys(
    keys: string[],
    gatePromise: () => Promise<void>,
    invoke: () => unknown
  ): Promise<unknown> {
    if (isNestedApproved(keys)) {
      try {
        return _Promise.resolve(invoke());
      } catch (e) {
        return _Promise.reject(e);
      }
    }
    return gatePromise().then(() => {
      for (const k of keys) if (k) inFlightApproved.set(k, (inFlightApproved.get(k) ?? 0) + 1);
      let released = false;
      const release = () => {
        if (released) return;
        released = true;
        for (const k of keys) {
          if (!k) continue;
          const n = (inFlightApproved.get(k) ?? 1) - 1;
          if (n <= 0) inFlightApproved.delete(k);
          else inFlightApproved.set(k, n);
        }
      };
      const safety = _setTimeout(release, IN_FLIGHT_MAX_MS);
      const done = () => {
        _clearTimeout(safety);
        release();
      };
      let out: unknown;
      try {
        out = invoke();
      } catch (e) {
        done();
        throw e;
      }
      _Promise.resolve(out).then(done, done);
      return out;
    });
  }

  function guardedCall(
    method: string,
    transport: Transport,
    providerPath: string,
    txs: Array<Uint8Array | null>,
    invoke: () => unknown
  ): Promise<unknown> {
    const keys = txs.map((t) => (t ? messageKey(t) : ''));
    return guardedWithKeys(keys, () => gate(method, transport, providerPath, txs), invoke);
  }

  function offchainKey(m: OffchainMessagePayload): string {
    if (m.kind === 'signIn') {
      try {
        return `siws:${_stringify(m.siwsInput ?? {})}`;
      } catch {
        return 'siws:{}';
      }
    }
    return m.messageBase64 !== undefined ? `msg:${m.messageBase64}` : '';
  }

  function guardedOffchainCall(
    method: string,
    transport: Transport,
    providerPath: string,
    payloadKind: 'message' | 'siws',
    msgs: OffchainMessagePayload[],
    invoke: () => unknown
  ): Promise<unknown> {
    const keys = msgs.map(offchainKey);
    return guardedWithKeys(
      keys,
      () => gateOffchain(method, transport, providerPath, payloadKind, msgs),
      invoke
    );
  }

  function sendGateMessage(msg: InterceptTxMessage): Promise<void> {
    return new _Promise<void>((resolve, reject) => {
      if (!secret) {
        reject(blockedError('extension bridge unavailable — fail-closed (reload the page)'));
        return;
      }
      const requestId = msg.requestId;
      const ackTimer = _setTimeout(() => {
        if (!pending.has(requestId)) return;
        pending.delete(requestId);
        reject(blockedError('extension did not acknowledge the signing request — fail-closed'));
      }, BRIDGE_ACK_TIMEOUT_MS);
      pending.set(requestId, { resolve, reject, ackTimer });
      dispatch(evtTx(secret), _stringify(msg));
      // Public, non-authoritative notification (observability only; never trusted for decisions).
      try {
        _apply(_postMessage, window, [
          {
            type: MSG_INTERCEPT_TX,
            requestId,
            origin: msg.origin,
            href: msg.href,
            method: msg.method,
            payloadKind: msg.payloadKind,
            txsBase64: msg.txsBase64,
            pageTitle: msg.pageTitle,
          },
          '*',
        ]);
      } catch {
        /* ignore */
      }
    });
  }

  function gate(
    method: string,
    transport: Transport,
    providerPath: string,
    txs: Array<Uint8Array | null>
  ): Promise<void> {
    const txsBase64 = txs.map((t) => (t ? bytesToBase64(t) : ''));
    return sendGateMessage({
      type: MSG_INTERCEPT_TX,
      requestId: newRequestId(),
      origin: _location.origin,
      href: _location.href,
      method,
      transport,
      providerPath,
      payloadKind: 'transaction',
      txsBase64,
      pageTitle: String(_document.title || '').slice(0, 200),
    });
  }

  function gateOffchain(
    method: string,
    transport: Transport,
    providerPath: string,
    payloadKind: 'message' | 'siws',
    offchainMessages: OffchainMessagePayload[]
  ): Promise<void> {
    return sendGateMessage({
      type: MSG_INTERCEPT_TX,
      requestId: newRequestId(),
      origin: _location.origin,
      href: _location.href,
      method,
      transport,
      providerPath,
      payloadKind,
      txsBase64: [],
      offchainMessages,
      pageTitle: String(_document.title || '').slice(0, 200),
    });
  }

  // ---------------------------------------------------------------------------
  // Transaction serialization helpers.
  // ---------------------------------------------------------------------------
  function bytesToBase64(u8: Uint8Array): string {
    let s = '';
    for (let i = 0; i < u8.length; i += 0x8000) {
      s += _apply(_fromCharCode, null, u8.subarray(i, i + 0x8000) as unknown as number[]);
    }
    return _btoa(s);
  }

  function toBytes(v: unknown): Uint8Array | null {
    if (v instanceof _Uint8Array) return v;
    if (v && _isView(v)) {
      const view = v as ArrayBufferView;
      return new _Uint8Array(view.buffer, view.byteOffset, view.byteLength);
    }
    if (v instanceof ArrayBuffer) return new _Uint8Array(v);
    if (_isArray(v) && v.every((n) => typeof n === 'number')) return new _Uint8Array(v as number[]);
    return null;
  }

  /** Wrap a bare message as a wire transaction with empty signature slots. */
  function wrapMessage(msg: Uint8Array): Uint8Array {
    const versioned = (msg[0] & 0x80) !== 0;
    let numSigs = versioned ? msg[1] : msg[0];
    if (!Number.isFinite(numSigs)) numSigs = 0;
    const prefix: number[] = [];
    let n = numSigs;
    for (;;) {
      let b = n & 0x7f;
      n >>= 7;
      if (n) b |= 0x80;
      prefix.push(b);
      if (!n) break;
    }
    const out = new _Uint8Array(prefix.length + numSigs * 64 + msg.length);
    out.set(prefix, 0);
    out.set(msg, prefix.length + numSigs * 64);
    return out;
  }

  function readShortVec(u8: Uint8Array): { value: number; size: number } {
    let value = 0;
    let size = 0;
    for (;;) {
      const b = u8[size];
      if (b === undefined) return { value: -1, size };
      value |= (b & 0x7f) << (7 * size);
      size++;
      if ((b & 0x80) === 0 || size >= 3) break;
    }
    return { value, size };
  }

  /** Stable identity of a wire transaction: the message bytes with the signature section stripped. */
  function messageKey(wire: Uint8Array): string {
    const { value, size } = readShortVec(wire);
    if (value < 0) return '';
    const off = size + value * 64;
    if (off >= wire.length) return '';
    return bytesToBase64(wire.subarray(off));
  }

  /** Serialize a web3.js Transaction / VersionedTransaction / raw wire bytes. null = unserializable (fail-closed). */
  function serializeTx(tx: any): Uint8Array | null {
    try {
      const direct = toBytes(tx);
      if (direct) return direct.length ? direct : null;
      if (tx && typeof tx.serialize === 'function') {
        try {
          // Legacy Transaction accepts options; VersionedTransaction ignores them.
          const out = toBytes(tx.serialize({ requireAllSignatures: false, verifySignatures: false }));
          if (out && out.length) return out;
        } catch {
          /* fall through */
        }
      }
      if (tx && typeof tx.serializeMessage === 'function') {
        const m = toBytes(tx.serializeMessage());
        if (m && m.length) return wrapMessage(m);
      }
      if (tx && tx.message && typeof tx.message.serialize === 'function') {
        const m = toBytes(tx.message.serialize());
        if (m && m.length) return wrapMessage(m);
      }
    } catch {
      /* fail-closed below */
    }
    return null;
  }

  const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  function base58Decode(s: string): Uint8Array | null {
    if (typeof s !== 'string' || !s) return null;
    const bytes: number[] = [0];
    for (const ch of s) {
      const val = B58.indexOf(ch);
      if (val < 0) return null;
      let carry = val;
      for (let j = 0; j < bytes.length; j++) {
        carry += bytes[j] * 58;
        bytes[j] = carry & 0xff;
        carry >>= 8;
      }
      while (carry) {
        bytes.push(carry & 0xff);
        carry >>= 8;
      }
    }
    for (let k = 0; k < s.length && s[k] === '1'; k++) bytes.push(0);
    return new _Uint8Array(bytes.reverse());
  }

  /** provider.request() params carry a bs58-encoded serialized *message* (Phantom/Solflare convention). */
  function serializeRequestParam(p: unknown): Uint8Array | null {
    if (typeof p === 'string') {
      const msg = base58Decode(p);
      return msg && msg.length ? wrapMessage(msg) : null;
    }
    return serializeTx(p);
  }

  /** Serialize raw bytes or string passed to signMessage(). null = unserializable (fail-closed). */
  function serializeMessageBytes(v: unknown, display?: string): Uint8Array | null {
    try {
      if (v === null || v === undefined) return null;
      const direct = toBytes(v);
      if (direct) return direct;
      if (typeof v === 'string') {
        if (display === 'hex') {
          const hex = v.startsWith('0x') || v.startsWith('0X') ? v.slice(2) : v;
          if (hex.length > 0 && hex.length % 2 === 0 && /^[0-9a-f]+$/i.test(hex)) {
            const out = new _Uint8Array(hex.length / 2);
            for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
            return out;
          }
        }
        return _encodeUtf8(v);
      }
    } catch {
      /* fail-closed below */
    }
    return null;
  }

  function extractSiwsInput(raw: unknown): SiwsInputPayload {
    if (raw === null || raw === undefined) return {};
    if (typeof raw !== 'object') return { statement: String(raw) };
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
      try {
        const val = r[k];
        if (typeof val === 'string') out[k] = val;
      } catch {
        /* ignore getter errors */
      }
    }
    try {
      const res = r.resources;
      if (_isArray(res)) {
        out.resources = res.filter((x) => typeof x === 'string') as string[];
      }
    } catch {
      /* ignore */
    }
    return out;
  }

  // ---------------------------------------------------------------------------
  // Function wrapping (identity-stable, idempotent).
  // ---------------------------------------------------------------------------
  const wrappedFns = new WeakSet<AnyFn>();
  const boundCache = new WeakMap<object, WeakMap<AnyFn, AnyFn>>();
  function bindCached(fn: AnyFn, self: object): AnyFn {
    let m = boundCache.get(self);
    if (!m) {
      m = new WeakMap();
      boundCache.set(self, m);
    }
    let b = m.get(fn);
    if (!b) {
      b = fn.bind(self) as AnyFn;
      m.set(fn, b);
    }
    return b;
  }
  const wrapCache = new WeakMap<AnyFn, Map<string, AnyFn>>();

  type ExtractedRequest =
    | { kind: 'tx'; method: string; transport: Transport; txs: Array<Uint8Array | null> }
    | {
        kind: 'offchain';
        payloadKind: 'message' | 'siws';
        method: string;
        transport: Transport;
        msgs: OffchainMessagePayload[];
      };

  function extractProviderRequest(method: string, args: any[]): ExtractedRequest | null {
    switch (method) {
      case 'signTransaction':
      case 'signAndSendTransaction':
        return { kind: 'tx', method, transport: 'legacy-provider', txs: [serializeTx(args[0])] };
      case 'signAllTransactions':
      case 'signAndSendAllTransactions': {
        const list = args[0];
        if (!list || typeof list.length !== 'number') {
          return { kind: 'tx', method, transport: 'legacy-provider', txs: [null] };
        }
        const out: Array<Uint8Array | null> = [];
        for (let i = 0; i < list.length; i++) out.push(serializeTx(list[i]));
        return { kind: 'tx', method, transport: 'legacy-provider', txs: out.length ? out : [null] };
      }
      case 'signMessage': {
        const display = typeof args[1] === 'string' ? args[1] : undefined;
        const bytes = serializeMessageBytes(args[0], display);
        return {
          kind: 'offchain',
          payloadKind: 'message',
          method: 'signMessage',
          transport: 'legacy-provider',
          msgs: [{ kind: 'signMessage', messageBase64: bytes ? bytesToBase64(bytes) : undefined, display }],
        };
      }
      case 'signIn': {
        return {
          kind: 'offchain',
          payloadKind: 'siws',
          method: 'signIn',
          transport: 'legacy-provider',
          msgs: [{ kind: 'signIn', siwsInput: extractSiwsInput(args[0]) }],
        };
      }
      case 'request': {
        const a = args[0];
        const m = a && typeof a === 'object' ? a.method : undefined;
        if (typeof m !== 'string' || !REQUEST_SIGN_METHODS.has(m)) return null; // not a signing request
        const params = a.params;
        if (m === 'signMessage') {
          let rawMsg: unknown;
          let display: string | undefined;
          if (_isArray(params)) {
            rawMsg = params[0];
            display = typeof params[1] === 'string' ? params[1] : undefined;
          } else if (params && typeof params === 'object' && 'message' in params) {
            rawMsg = (params as any).message;
            display = typeof (params as any).display === 'string' ? (params as any).display : undefined;
          } else {
            rawMsg = params;
          }
          const bytes = serializeMessageBytes(rawMsg, display);
          return {
            kind: 'offchain',
            payloadKind: 'message',
            method: 'signMessage',
            transport: 'legacy-request',
            msgs: [{ kind: 'signMessage', messageBase64: bytes ? bytesToBase64(bytes) : undefined, display }],
          };
        }
        if (m === 'signIn') {
          const inObj = _isArray(params)
            ? params[0]
            : params && typeof params === 'object' && 'input' in params && typeof (params as any).input === 'object'
              ? (params as any).input
              : params;
          return {
            kind: 'offchain',
            payloadKind: 'siws',
            method: 'signIn',
            transport: 'legacy-request',
            msgs: [{ kind: 'signIn', siwsInput: extractSiwsInput(inObj) }],
          };
        }
        const p = params ?? {};
        const many = p.messages ?? p.transactions;
        if (many && typeof many.length === 'number') {
          const out: Array<Uint8Array | null> = [];
          for (let i = 0; i < many.length; i++) out.push(serializeRequestParam(many[i]));
          return { kind: 'tx', method: m, transport: 'legacy-request', txs: out.length ? out : [null] };
        }
        return {
          kind: 'tx',
          method: m,
          transport: 'legacy-request',
          txs: [serializeRequestParam(p.message ?? p.transaction)],
        };
      }
      default:
        return { kind: 'tx', method, transport: 'legacy-provider', txs: [null] };
    }
  }

  function wrapProviderMethod(orig: AnyFn, method: string, path: string): AnyFn {
    if (wrappedFns.has(orig)) return orig;
    let byKey = wrapCache.get(orig);
    const key = `${method}|${path}`;
    const cached = byKey?.get(key);
    if (cached) return cached;
    const wrapped = function (this: unknown, ...args: any[]) {
      const req = extractProviderRequest(method, args);
      if (req === null) return _apply(orig, this, args); // passthrough (e.g. request({method:'connect'}))
      if (req.kind === 'offchain') {
        return guardedOffchainCall(req.method, req.transport, path, req.payloadKind, req.msgs, () =>
          _apply(orig, this, args)
        );
      }
      return guardedCall(req.method, req.transport, path, req.txs, () => _apply(orig, this, args));
    };
    try {
      _defineProperty(wrapped, 'name', { value: orig.name || method });
      _defineProperty(wrapped, 'length', { value: orig.length });
    } catch {
      /* ignore */
    }
    wrappedFns.add(wrapped);
    if (!byKey) {
      byKey = new Map();
      wrapCache.set(orig, byKey);
    }
    byKey.set(key, wrapped);
    return wrapped;
  }

  // ---------------------------------------------------------------------------
  // Legacy provider patching (in place on the defining object, incl. prototype),
  // with a Proxy fallback for frozen providers.
  // ---------------------------------------------------------------------------
  /**
   * Proxy over a *shadow* target so wrapped values can be returned even when the real object is frozen
   * (a plain Proxy must return the identical value for non-configurable, non-writable properties).
   * Accessors run with the real object as receiver, so private fields (#x) keep working.
   */
  function shadowProxy(real: any, hook: (prop: PropertyKey, value: any) => any): object {
    const shadow = Object.create(_getPrototypeOf(real));
    return new _Proxy(shadow, {
      get(_t, prop) {
        return hook(prop, _reflectGet(real, prop, real));
      },
      set(_t, prop, value) {
        return Reflect.set(real, prop, value, real);
      },
      has(_t, prop) {
        return prop in real;
      },
      ownKeys() {
        return Reflect.ownKeys(real);
      },
      getOwnPropertyDescriptor(_t, prop) {
        const d = _getOwnPropertyDescriptor(real, prop);
        return d ? { ...d, configurable: true } : undefined;
      },
      defineProperty(_t, prop, desc) {
        return _reflectDefineProperty(real, prop, desc);
      },
      deleteProperty(_t, prop) {
        return Reflect.deleteProperty(real, prop);
      },
      getPrototypeOf() {
        return _getPrototypeOf(real);
      },
    });
  }

  const proxyFor = new WeakMap<object, object>();
  const proxies = new WeakSet<object>();

  /** Returns true when every present signing method is guarded in place. */
  function patchProviderInPlace(provider: any, path: string): boolean {
    let ok = true;
    for (const method of PROVIDER_METHODS) {
      let owner: any = provider;
      let desc: PropertyDescriptor | undefined;
      while (owner && owner !== _ObjectProto && owner !== _FunctionProto) {
        desc = _getOwnPropertyDescriptor(owner, method);
        if (desc) break;
        owner = _getPrototypeOf(owner);
      }
      if (!desc) continue;
      if ('value' in desc) {
        if (typeof desc.value !== 'function' || wrappedFns.has(desc.value)) continue;
        const wrapped = wrapProviderMethod(desc.value, method, path);
        let done = false;
        try {
          if (desc.configurable) {
            _defineProperty(owner, method, { ...desc, value: wrapped });
            done = true;
          } else if (desc.writable) {
            owner[method] = wrapped;
            done = owner[method] === wrapped;
          }
        } catch {
          done = false;
        }
        if (!done) {
          // Last resort: shadow on the instance itself.
          try {
            _defineProperty(provider, method, { value: wrapped, writable: true, configurable: true, enumerable: false });
            done = true;
          } catch {
            done = false;
          }
        }
        if (!done) ok = false;
      } else if (typeof desc.get === 'function' && desc.configurable) {
        const getter = desc.get;
        try {
          _defineProperty(owner, method, {
            ...desc,
            get(this: unknown) {
              const v = _apply(getter, this, []);
              return typeof v === 'function' ? wrapProviderMethod(v, method, path) : v;
            },
          });
        } catch {
          ok = false;
        }
      } else if (typeof desc.get === 'function') {
        ok = false;
      }
    }
    return ok;
  }

  function guardProvider(provider: any, path: string): any {
    if (!provider || (typeof provider !== 'object' && typeof provider !== 'function')) return provider;
    if (proxies.has(provider)) return provider;
    const inPlace = patchProviderInPlace(provider, path);
    if (inPlace) return provider;
    let p: object | undefined = proxyFor.get(provider);
    if (!p) {
      const proxy = shadowProxy(provider, (prop, v) => {
        if (typeof prop === 'string' && (PROVIDER_METHODS as readonly string[]).includes(prop) && typeof v === 'function') {
          const w = wrapProviderMethod(v, prop, path);
          return function (this: unknown, ...args: any[]) {
            return _apply(w, this === proxy ? provider : this, args);
          };
        }
        return typeof v === 'function' && !wrappedFns.has(v) ? bindCached(v, provider) : v;
      });
      proxyFor.set(provider, proxy);
      proxies.add(proxy);
      p = proxy;
    }
    return p;
  }

  const containerProxyFor = new WeakMap<object, object>();
  function guardWindowValue(key: string, v: any): any {
    if (key === 'phantom') {
      if (!v || typeof v !== 'object') return v;
      hookSubProvider(v, 'solana', 'window.phantom.solana');
      if (hookedContainers.has(v)) return v;
      // Frozen / non-configurable container: hand out a view whose .solana is guarded.
      let view = containerProxyFor.get(v);
      if (!view) {
        view = shadowProxy(v, (prop, val) => (prop === 'solana' ? guardProvider(val, 'window.phantom.solana') : val));
        containerProxyFor.set(v, view);
      }
      return view;
    }
    if (key === 'backpack' && v && typeof v === 'object' && 'solana' in v && v.solana) {
      hookSubProvider(v, 'solana', 'window.backpack.solana');
    }
    return guardProvider(v, `window.${key}`);
  }

  /** Hooks e.g. window.phantom.solana so later reassignment is guarded too. */
  const hookedContainers = new WeakSet<object>();
  function hookSubProvider(container: any, prop: string, path: string) {
    const current = container[prop];
    if (current) guardProvider(current, path);
    if (hookedContainers.has(container)) return;
    const desc = _getOwnPropertyDescriptor(container, prop);
    if (desc && !desc.configurable) return;
    let value = desc ? ('value' in desc ? desc.value : undefined) : undefined;
    try {
      _defineProperty(container, prop, {
        configurable: true,
        enumerable: desc ? desc.enumerable : true,
        get() {
          const v = desc && desc.get ? _apply(desc.get, container, []) : value;
          return guardProvider(v, path);
        },
        set(v) {
          if (desc && desc.set) _apply(desc.set, container, [v]);
          else value = v;
          guardProvider(v, path);
        },
      });
      hookedContainers.add(container);
    } catch {
      /* rely on in-place patching + polling */
    }
  }

  function installWindowHook(key: string) {
    const desc = _getOwnPropertyDescriptor(window, key);
    if (desc && !desc.configurable) {
      const v = 'value' in desc ? desc.value : desc.get ? _apply(desc.get, window, []) : undefined;
      guardWindowValue(key, v);
      return;
    }
    let value: any = desc && 'value' in desc ? desc.value : undefined;
    if (value !== undefined) guardWindowValue(key, value);
    try {
      _defineProperty(window, key, {
        configurable: true,
        enumerable: desc ? desc.enumerable : true,
        get() {
          const v = desc && desc.get ? _apply(desc.get, window, []) : value;
          return guardWindowValue(key, v);
        },
        set(v) {
          if (desc && desc.set) _apply(desc.set, window, [v]);
          else value = v;
          guardWindowValue(key, v);
        },
      });
    } catch {
      /* fall back to polling */
    }
  }

  function sweepWindowProviders() {
    for (const key of WATCHED_WINDOW_KEYS) {
      try {
        const d = _getOwnPropertyDescriptor(window, key);
        const v = d ? ('value' in d ? d.value : d.get ? _apply(d.get, window, []) : undefined) : undefined;
        if (v) guardWindowValue(key, v);
      } catch {
        /* ignore */
      }
    }
  }

  for (const key of WATCHED_WINDOW_KEYS) installWindowHook(key);

  // Wallets frequently install themselves with Object.defineProperty(window, 'solana', { value, configurable:false }).
  // Guard the provider synchronously at definition time so no page script ever sees an unguarded method.
  const watchedSet = new Set<PropertyKey>(WATCHED_WINDOW_KEYS);
  const afterDefine = (target: unknown, prop: PropertyKey) => {
    if (target !== window || !watchedSet.has(prop)) return;
    try {
      const d = _getOwnPropertyDescriptor(window, prop);
      const v = d ? ('value' in d ? d.value : d.get ? _apply(d.get, window, []) : undefined) : undefined;
      if (v) guardWindowValue(String(prop), v);
    } catch {
      /* ignore */
    }
  };
  /** For window.solana & co., guard the provider *before* it is (possibly non-configurably) defined. */
  const beforeDefine = (target: unknown, prop: PropertyKey, attributes: PropertyDescriptor): PropertyDescriptor => {
    if (target !== window || !watchedSet.has(prop) || !attributes || typeof attributes !== 'object') return attributes;
    const key = String(prop);
    try {
      if ('value' in attributes) return { ...attributes, value: guardWindowValue(key, attributes.value) };
      if (typeof attributes.get === 'function') {
        const g = attributes.get;
        return { ...attributes, get(this: unknown) { return guardWindowValue(key, _apply(g, this, [])); } };
      }
    } catch {
      /* fall through */
    }
    return attributes;
  };
  try {
    Object.defineProperty = function defineProperty<T>(o: T, p: PropertyKey, attributes: PropertyDescriptor & ThisType<any>): T {
      const r = _apply(_defineProperty, Object, [o, p, beforeDefine(o, p, attributes)]) as T;
      afterDefine(o, p);
      return r;
    } as typeof Object.defineProperty;
    Object.defineProperties = function defineProperties<T>(o: T, props: PropertyDescriptorMap & ThisType<any>): T {
      let next = props;
      if (o === (window as unknown) && props && typeof props === 'object') {
        next = {};
        for (const k of Reflect.ownKeys(props)) (next as any)[k] = beforeDefine(o, k, (props as any)[k]);
      }
      const r = _apply(_defineProperties, Object, [o, next]) as T;
      if (o === (window as unknown) && props) for (const k of Object.keys(props)) afterDefine(o, k);
      return r;
    } as typeof Object.defineProperties;
    Reflect.defineProperty = function defineProperty(o: object, p: PropertyKey, attributes: PropertyDescriptor): boolean {
      const r = _apply(_reflectDefineProperty, Reflect, [o, p, beforeDefine(o, p, attributes)]) as boolean;
      afterDefine(o, p);
      return r;
    };
  } catch {
    /* ignore */
  }

  // Safety-net sweep: catches providers attached by exotic means (e.g. prototype swaps).
  let sweeps = 0;
  const sweepTimer = _setInterval(() => {
    sweepWindowProviders();
    if (++sweeps > 200) _clearInterval(sweepTimer); // ~10s
  }, 50);
  _apply(_addEventListener, _document, ['DOMContentLoaded', sweepWindowProviders]);
  _apply(_addEventListener, window, ['load', sweepWindowProviders]);

  // ---------------------------------------------------------------------------
  // Wallet Standard interception.
  // ---------------------------------------------------------------------------
  const wrappedApis = new WeakSet<object>();
  const walletProxyFor = new WeakMap<object, object>();
  const walletProxies = new WeakSet<object>();
  const featuresCache = new WeakMap<object, object>();

  function wrapStandardFeatureFn(orig: AnyFn, featureKey: string, fnName: string, walletName: string): AnyFn {
    if (wrappedFns.has(orig)) return orig;
    const wrapped = function (this: unknown, ...inputs: any[]) {
      const flat: any[] = inputs.length === 1 && _isArray(inputs[0]) ? inputs[0] : inputs;
      const txs: Array<Uint8Array | null> = [];
      for (const input of flat) {
        const bytes = input && typeof input === 'object' ? input.transaction : undefined;
        txs.push(bytes !== undefined ? serializeTx(bytes) : null);
      }
      return guardedCall(fnName, 'wallet-standard', `${walletName} ▸ ${featureKey}`, txs.length ? txs : [null], () =>
        _apply(orig, this, inputs)
      );
    };
    wrappedFns.add(wrapped);
    return wrapped;
  }

  function wrapStandardMessageFn(orig: AnyFn, featureKey: string, fnName: string, walletName: string): AnyFn {
    if (wrappedFns.has(orig)) return orig;
    const wrapped = function (this: unknown, ...inputs: any[]) {
      const flat: any[] = inputs.length === 1 && _isArray(inputs[0]) ? inputs[0] : inputs;
      const msgs: OffchainMessagePayload[] = [];
      for (const input of flat) {
        const rawMsg = input && typeof input === 'object' ? input.message : undefined;
        const bytes = serializeMessageBytes(rawMsg);
        msgs.push({ kind: 'signMessage', messageBase64: bytes ? bytesToBase64(bytes) : undefined });
      }
      if (!msgs.length) msgs.push({ kind: 'signMessage' });
      return guardedOffchainCall(fnName, 'wallet-standard', `${walletName} ▸ ${featureKey}`, 'message', msgs, () =>
        _apply(orig, this, inputs)
      );
    };
    wrappedFns.add(wrapped);
    return wrapped;
  }

  function wrapStandardSignInFn(orig: AnyFn, featureKey: string, fnName: string, walletName: string): AnyFn {
    if (wrappedFns.has(orig)) return orig;
    const wrapped = function (this: unknown, ...inputs: any[]) {
      const flat: any[] = inputs.length === 1 && _isArray(inputs[0]) ? inputs[0] : inputs;
      const msgs: OffchainMessagePayload[] = flat.length
        ? flat.map((input) => ({ kind: 'signIn' as const, siwsInput: extractSiwsInput(input) }))
        : [{ kind: 'signIn' as const, siwsInput: {} }];
      return guardedOffchainCall(fnName, 'wallet-standard', `${walletName} ▸ ${featureKey}`, 'siws', msgs, () =>
        _apply(orig, this, inputs)
      );
    };
    wrappedFns.add(wrapped);
    return wrapped;
  }

  function wrapFeatures(features: any, walletName: string): any {
    if (!features || typeof features !== 'object') return features;
    const cached = featuresCache.get(features);
    if (cached) return cached;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(features)) {
      const feat = features[key];
      if (/^solana:sign/i.test(key) && /transaction/i.test(key) && feat && typeof feat === 'object') {
        const copy: Record<string, unknown> = {};
        for (const fk of Object.keys(feat)) {
          const fv = feat[fk];
          copy[fk] =
            typeof fv === 'function' && /transaction/i.test(fk)
              ? wrapStandardFeatureFn(fv.bind(feat), key, fk, walletName)
              : fv;
        }
        out[key] = copy;
      } else if (/^solana:signMessage$/i.test(key) && feat && typeof feat === 'object') {
        const copy: Record<string, unknown> = {};
        for (const fk of Object.keys(feat)) {
          const fv = feat[fk];
          copy[fk] =
            typeof fv === 'function' && /signMessage/i.test(fk)
              ? wrapStandardMessageFn(fv.bind(feat), key, fk, walletName)
              : fv;
        }
        out[key] = copy;
      } else if (/^solana:signIn$/i.test(key) && feat && typeof feat === 'object') {
        const copy: Record<string, unknown> = {};
        for (const fk of Object.keys(feat)) {
          const fv = feat[fk];
          copy[fk] =
            typeof fv === 'function' && /signIn/i.test(fk)
              ? wrapStandardSignInFn(fv.bind(feat), key, fk, walletName)
              : fv;
        }
        out[key] = copy;
      } else {
        out[key] = feat;
      }
    }
    featuresCache.set(features, out);
    return out;
  }

  function wrapWallet(wallet: any): any {
    if (!wallet || typeof wallet !== 'object') return wallet;
    if (walletProxies.has(wallet)) return wallet;
    const existing = walletProxyFor.get(wallet);
    if (existing) return existing;
    const proxy = shadowProxy(wallet, (prop, v) => {
      if (prop === 'features') {
        let name = 'Wallet Standard';
        try {
          name = String(_reflectGet(wallet, 'name', wallet) ?? name);
        } catch {
          /* ignore */
        }
        return wrapFeatures(v, name);
      }
      return typeof v === 'function' ? bindCached(v, wallet) : v;
    });
    walletProxyFor.set(wallet, proxy);
    walletProxies.add(proxy);
    return proxy;
  }

  function wrapApi(api: any): any {
    if (!api || typeof api !== 'object' || wrappedApis.has(api)) return api;
    const register = api.register;
    if (typeof register !== 'function') return api;
    const wrapped = Object.freeze({
      ...api,
      register: (...wallets: any[]) => _apply(register, api, wallets.map(wrapWallet)),
    });
    wrappedApis.add(wrapped);
    return wrapped;
  }

  function wrapRegisterCallback(cb: any): any {
    if (typeof cb !== 'function' || wrappedFns.has(cb)) return cb;
    const w = (api: any) => cb(wrapApi(api));
    wrappedFns.add(w);
    return w;
  }

  try {
    EventTarget.prototype.dispatchEvent = function dispatchEvent(this: EventTarget, ev: Event): boolean {
      if ((this === window || this == null) && ev && (ev.type === WS_REGISTER || ev.type === WS_APP_READY)) {
        let detail: unknown;
        try {
          detail = (ev as CustomEvent).detail;
        } catch {
          detail = undefined;
        }
        const replacement = new _CustomEvent(ev.type, {
          detail: ev.type === WS_REGISTER ? wrapRegisterCallback(detail) : wrapApi(detail),
          bubbles: ev.bubbles,
          cancelable: ev.cancelable,
          composed: ev.composed,
        });
        return _apply(_dispatchEvent, window, [replacement]);
      }
      return _apply(_dispatchEvent, this ?? window, [ev]);
    };
  } catch {
    /* ignore */
  }

  // Listener side: wallets that captured dispatchEvent before us still reach app listeners added after us,
  // and app-ready listeners registered by wallets receive a wrapped API.
  const wsListenerMap = new WeakMap<object, Map<string, EventListener>>();
  function wrapWsListener(type: string, listener: EventListenerOrEventListenerObject): EventListener {
    let byType = wsListenerMap.get(listener);
    const existing = byType?.get(type);
    if (existing) return existing;
    const w = function (this: unknown, ev: Event) {
      const proxied = new _Proxy(ev, {
        get(t, p) {
          if (p === 'detail') {
            const d = _reflectGet(t, 'detail', t);
            return type === WS_REGISTER ? wrapRegisterCallback(d) : wrapApi(d);
          }
          const v = _reflectGet(t, p, t);
          return typeof v === 'function' ? v.bind(t) : v;
        },
      });
      return typeof listener === 'function'
        ? _apply(listener, this, [proxied])
        : _apply(listener.handleEvent, listener, [proxied]);
    } as EventListener;
    if (!byType) {
      byType = new Map();
      wsListenerMap.set(listener, byType);
    }
    byType.set(type, w);
    return w;
  }
  try {
    EventTarget.prototype.addEventListener = function addEventListener(
      this: EventTarget,
      type: string,
      listener: EventListenerOrEventListenerObject | null,
      options?: boolean | AddEventListenerOptions
    ): void {
      if (this === window && listener && (type === WS_REGISTER || type === WS_APP_READY)) {
        return _apply(_addEventListener, this, [type, wrapWsListener(type, listener), options]);
      }
      return _apply(_addEventListener, this ?? window, [type, listener, options]);
    };
    EventTarget.prototype.removeEventListener = function removeEventListener(
      this: EventTarget,
      type: string,
      listener: EventListenerOrEventListenerObject | null,
      options?: boolean | EventListenerOptions
    ): void {
      const mapped = listener ? wsListenerMap.get(listener)?.get(type) : undefined;
      return _apply(_removeEventListener, this ?? window, [type, mapped ?? listener, options]);
    };
  } catch {
    /* ignore */
  }

  // Legacy navigator.wallets queue used by early Wallet Standard builds.
  try {
    const nav = navigator as any;
    const navDesc = _getOwnPropertyDescriptor(nav, 'wallets');
    if (!navDesc || navDesc.configurable) {
      let queue: any = navDesc && 'value' in navDesc ? navDesc.value : undefined;
      const queueProxies = new WeakMap<object, object>();
      const view = (q: any) => {
        if (!q || typeof q !== 'object' || typeof q.push !== 'function') return q;
        let p: object | undefined = queueProxies.get(q);
        if (!p) {
          const proxy: object = new _Proxy(q, {
            get(target, prop) {
              if (prop === 'push') {
                return (...cbs: any[]) => _apply(target.push, target, cbs.map(wrapRegisterCallback));
              }
              const v = _reflectGet(target, prop, target);
              return typeof v === 'function' ? v.bind(target) : v;
            },
          });
          queueProxies.set(q, proxy);
          p = proxy;
        }
        return p;
      };
      _defineProperty(nav, 'wallets', {
        configurable: true,
        enumerable: true,
        get: () => view(queue),
        set: (v) => {
          queue = v;
        },
      });
    }
  } catch {
    /* ignore */
  }

  // ---------------------------------------------------------------------------
  // Installation marker for dApps / demo pages.
  // ---------------------------------------------------------------------------
  const marker = Object.freeze({
    version: EXTENSION_VERSION,
    get active() {
      return active && secret !== null;
    },
  });
  try {
    _defineProperty(window, '__PROOFGATE_EXTENSION__', {
      value: marker,
      writable: false,
      configurable: false,
      enumerable: false,
    });
  } catch {
    /* ignore */
  }
})();
