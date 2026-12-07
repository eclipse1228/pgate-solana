import { ed25519 } from '@noble/curves/ed25519';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';

/**
 * C2SP Signed Note & tlog-checkpoint implementation (Zero external dependencies).
 * Spec references:
 * - https://c2sp.org/signed-note
 * - https://c2sp.org/tlog-checkpoint
 *
 * Fully interoperable with Go x/mod/sumdb/note and Sigstore Rekor v2 checkpoint verifiers:
 * - vkey format:   <keyName>+<8hex_keyId>+<base64(0x01 || 32B_ed25519_pubkey)>
 * - keyId:         SHA-256(UTF8(keyName) || 0x0a || 0x01 || 32B_ed25519_pubkey)[0..4]
 * - checkpoint:    <origin>\n<treeSize>\n<base64(32B_root)>\n[extLines...]\n— <keyName> <base64(4B_keyId || 64B_raw_ed25519_sig)>\n
 */

const EM_DASH = '\u2014';
const ED25519_ALG_ID = 0x01;

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export interface ParsedC2spVerifierKey {
  keyName: string;
  keyIdHex: string;
  keyIdBytes: Uint8Array;
  pubKeyHex: string;
  pubKeyBytes: Uint8Array;
}

export interface C2spCheckpointVerification {
  valid: boolean;
  origin?: string;
  treeSize?: number;
  rootHashHex?: string;
  extensionLines?: string[];
  keyName?: string;
  keyIdHex?: string;
  reason?: string;
}

/**
 * Computes the 4-byte C2SP signed-note key ID for an Ed25519 verifier key:
 *   SHA-256(keyName || "\n" || 0x01 || pubKeyBytes)[0..4]
 */
export function computeC2spKeyId(keyName: string, pubKeyBytes: Uint8Array): Uint8Array {
  const nameBytes = new TextEncoder().encode(`${keyName}\n`);
  const preimage = new Uint8Array(nameBytes.length + 1 + pubKeyBytes.length);
  preimage.set(nameBytes, 0);
  preimage[nameBytes.length] = ED25519_ALG_ID;
  preimage.set(pubKeyBytes, nameBytes.length + 1);
  return sha256(preimage).slice(0, 4);
}

/**
 * Formats a standard C2SP Ed25519 verifier key (`vkey`):
 *   <keyName>+<8hex_keyId>+<base64(0x01 || 32B_pubkey)>
 */
export function formatC2spVerifierKey(keyName: string, pubKeyHex: string): string {
  const cleanName = keyName.trim();
  const pubBytes = hexToBytes(pubKeyHex);
  if (pubBytes.length !== 32) {
    throw new Error(`Invalid Ed25519 public key length: expected 32 bytes, got ${pubBytes.length}`);
  }
  const keyId = computeC2spKeyId(cleanName, pubBytes);
  const keyMaterial = new Uint8Array(1 + 32);
  keyMaterial[0] = ED25519_ALG_ID;
  keyMaterial.set(pubBytes, 1);
  return `${cleanName}+${bytesToHex(keyId)}+${bytesToBase64(keyMaterial)}`;
}

/**
 * Parses and validates a C2SP Ed25519 verifier key (`vkey`).
 */
export function parseC2spVerifierKey(vkey: string): ParsedC2spVerifierKey | null {
  const trimmed = vkey.trim();
  // Base64 key material may contain '+' characters; split strictly on the first two '+' delimiters!
  const firstPlus = trimmed.indexOf('+');
  if (firstPlus <= 0) return null;
  const secondPlus = trimmed.indexOf('+', firstPlus + 1);
  if (secondPlus <= firstPlus + 1) return null;
  const keyName = trimmed.slice(0, firstPlus);
  const keyIdHex = trimmed.slice(firstPlus + 1, secondPlus);
  const b64Key = trimmed.slice(secondPlus + 1);
  if (!keyName || /\s/.test(keyName) || !/^[0-9a-f]{8}$/i.test(keyIdHex) || !b64Key) return null;
  try {
    const raw = base64ToBytes(b64Key);
    if (raw.length !== 33 || raw[0] !== ED25519_ALG_ID) return null;
    const pubKeyBytes = raw.slice(1);
    const expectedKeyId = computeC2spKeyId(keyName, pubKeyBytes);
    const expectedKeyIdHex = bytesToHex(expectedKeyId);
    if (expectedKeyIdHex !== keyIdHex.toLowerCase()) return null;
    return {
      keyName,
      keyIdHex: expectedKeyIdHex,
      keyIdBytes: expectedKeyId,
      pubKeyHex: bytesToHex(pubKeyBytes),
      pubKeyBytes,
    };
  } catch {
    return null;
  }
}

/**
 * Signs a C2SP `tlog-checkpoint` Signed Note using raw Ed25519 over the exact UTF-8 note body bytes.
 */
export function signC2spCheckpoint(params: {
  origin: string;
  treeSize: number;
  rootHashHex: string;
  privateKeyHex: string;
  keyName?: string;
  extensionLines?: string[];
}): { noteText: string; vkey: string; keyIdHex: string } {
  const origin = params.origin.trim();
  const keyName = (params.keyName ?? origin).trim();
  if (!origin || /\n/.test(origin)) {
    throw new Error('Invalid C2SP checkpoint origin.');
  }
  if (!Number.isInteger(params.treeSize) || params.treeSize < 0) {
    throw new Error(`Invalid treeSize: ${params.treeSize}`);
  }
  const rootBytes = hexToBytes(params.rootHashHex);
  if (rootBytes.length !== 32) {
    throw new Error(`Invalid Merkle root length: expected 32 bytes, got ${rootBytes.length}`);
  }

  const privBytes = hexToBytes(params.privateKeyHex);
  const pubBytes = ed25519.getPublicKey(privBytes);
  const pubHex = bytesToHex(pubBytes);
  const keyIdBytes = computeC2spKeyId(keyName, pubBytes);
  const keyIdHex = bytesToHex(keyIdBytes);
  const vkey = formatC2spVerifierKey(keyName, pubHex);

  const ext = (params.extensionLines ?? []).filter((l) => l.length > 0 && !l.includes('\n'));
  const bodyLines = [origin, String(params.treeSize), bytesToBase64(rootBytes), ...ext];
  const bodyText = `${bodyLines.join('\n')}\n`;
  const bodyBytes = new TextEncoder().encode(bodyText);

  const rawSig = ed25519.sign(bodyBytes, privBytes);
  const sigPayload = new Uint8Array(4 + rawSig.length);
  sigPayload.set(keyIdBytes, 0);
  sigPayload.set(rawSig, 4);

  const noteText = `${bodyText}\n${EM_DASH} ${keyName} ${bytesToBase64(sigPayload)}\n`;
  return { noteText, vkey, keyIdHex };
}

/**
 * Verifies a C2SP `tlog-checkpoint` Signed Note against a pinned `vkey`
 * (or optional raw Ed25519 `expectedPubKeyHex` + `expectedKeyName`).
 */
export function verifyC2spCheckpoint(
  noteText: string,
  vkey: string,
  expectedOrigin?: string
): C2spCheckpointVerification {
  const parsedKey = parseC2spVerifierKey(vkey);
  if (!parsedKey) {
    return { valid: false, reason: 'Malformed or invalid C2SP verifier key (vkey).' };
  }

  const sepIdx = noteText.indexOf('\n\n');
  if (sepIdx < 0) {
    return { valid: false, reason: 'C2SP signed note missing blank-line signature separator.' };
  }

  // Note body includes the single trailing newline before the blank separator line.
  const bodyText = noteText.slice(0, sepIdx + 1);
  const sigSection = noteText.slice(sepIdx + 2);
  const bodyLines = bodyText.slice(0, -1).split('\n');
  if (bodyLines.length < 3) {
    return { valid: false, reason: 'C2SP tlog-checkpoint body has fewer than 3 required lines.' };
  }

  const [origin, treeSizeStr, rootB64, ...extensionLines] = bodyLines;
  if (!origin || !/^(0|[1-9][0-9]*)$/.test(treeSizeStr)) {
    return { valid: false, reason: 'Invalid C2SP checkpoint origin or tree size.' };
  }
  const treeSize = Number(treeSizeStr);
  if (!Number.isSafeInteger(treeSize) || treeSize < 0) {
    return { valid: false, reason: 'C2SP checkpoint tree size out of safe integer range.' };
  }
  if (expectedOrigin && origin !== expectedOrigin) {
    return {
      valid: false,
      reason: `C2SP checkpoint origin (${origin}) != expected (${expectedOrigin}).`,
    };
  }

  let rootHashHex: string;
  try {
    const rootBytes = base64ToBytes(rootB64);
    if (rootBytes.length !== 32) {
      return { valid: false, reason: 'C2SP checkpoint root hash is not 32 bytes.' };
    }
    rootHashHex = bytesToHex(rootBytes);
  } catch {
    return { valid: false, reason: 'C2SP checkpoint root hash is invalid base64.' };
  }

  const sigLines = sigSection.split('\n').filter((l) => l.length > 0);
  if (sigLines.length === 0) {
    return { valid: false, reason: 'C2SP signed note contains no signature lines.' };
  }

  const bodyBytes = new TextEncoder().encode(bodyText);
  for (const line of sigLines) {
    if (!line.startsWith(`${EM_DASH} `)) continue;
    const rest = line.slice(2);
    const spaceIdx = rest.indexOf(' ');
    if (spaceIdx <= 0) continue;
    const sigName = rest.slice(0, spaceIdx);
    const sigB64 = rest.slice(spaceIdx + 1).trim();
    if (sigName !== parsedKey.keyName) continue;
    try {
      const sigPayload = base64ToBytes(sigB64);
      if (sigPayload.length !== 68) continue;
      const sigKeyIdHex = bytesToHex(sigPayload.slice(0, 4));
      if (sigKeyIdHex !== parsedKey.keyIdHex) continue;
      const rawSig = sigPayload.slice(4);
      const ok = ed25519.verify(rawSig, bodyBytes, parsedKey.pubKeyBytes);
      if (ok) {
        return {
          valid: true,
          origin,
          treeSize,
          rootHashHex,
          extensionLines,
          keyName: parsedKey.keyName,
          keyIdHex: parsedKey.keyIdHex,
        };
      }
      return { valid: false, reason: 'C2SP Ed25519 signature cryptographic verification failed.' };
    } catch {
      return { valid: false, reason: 'C2SP signature line failed base64/Ed25519 decoding.' };
    }
  }

  return {
    valid: false,
    reason: `No matching C2SP signature found for verifier key ${parsedKey.keyName}+${parsedKey.keyIdHex}.`,
  };
}
