// Dependency-free PNG renderer for the ProofGate shield icon (supersampled vector → RGBA → zlib PNG).
import { deflateSync } from 'node:zlib';

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}
function encodePng(size, rgba) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0;
    rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

// Shield geometry in unit space [0,1]².
function inShield(x, y, inset = 0) {
  const top = 0.1 + inset;
  const mid = 0.52;
  const bottom = 0.93 - inset * 1.2;
  const halfW = 0.38 - inset;
  const cx = 0.5;
  if (y < top || y > bottom) return false;
  // slight concave dip on top edge
  const dip = 0.035 * Math.cos(((x - cx) / halfW) * Math.PI * 0.5);
  if (y < top + 0.04 - dip) return false;
  if (y <= mid) return Math.abs(x - cx) <= halfW;
  // lower half: curved taper to point
  const t = (y - mid) / (bottom - mid);
  const w = halfW * Math.sqrt(Math.max(0, 1 - t * t * 0.98)) * (1 - 0.15 * t);
  return Math.abs(x - cx) <= w;
}
function distToSeg(px, py, ax, ay, bx, by) {
  const dx = bx - ax, dy = by - ay;
  const t = Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)));
  return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
}
function inCheck(x, y, stroke) {
  return distToSeg(x, y, 0.32, 0.5, 0.45, 0.63) < stroke || distToSeg(x, y, 0.45, 0.63, 0.7, 0.36) < stroke;
}

const C = {
  rim: [16, 185, 129],
  rimDark: [6, 95, 70],
  fillTop: [17, 24, 39],
  fillBot: [11, 14, 20],
  check: [52, 211, 153],
};
const lerp = (a, b, t) => a.map((v, i) => Math.round(v + (b[i] - v) * t));

export function renderShieldPng(size) {
  const SS = 4;
  const rgba = Buffer.alloc(size * size * 4);
  const rimW = size <= 16 ? 0.085 : 0.06;
  const stroke = size <= 16 ? 0.075 : size <= 48 ? 0.06 : 0.052;
  for (let py = 0; py < size; py++) {
    for (let px = 0; px < size; px++) {
      let r = 0, g = 0, b = 0, a = 0;
      for (let sy = 0; sy < SS; sy++) {
        for (let sx = 0; sx < SS; sx++) {
          const x = (px + (sx + 0.5) / SS) / size;
          const y = (py + (sy + 0.5) / SS) / size;
          let col = null;
          if (inShield(x, y)) {
            if (!inShield(x, y, rimW)) col = lerp(C.rim, C.rimDark, y);
            else if (inCheck(x, y, stroke)) col = C.check;
            else col = lerp(C.fillTop, C.fillBot, y);
          }
          if (col) {
            r += col[0]; g += col[1]; b += col[2]; a += 255;
          }
        }
      }
      const n = SS * SS;
      const i = (py * size + px) * 4;
      const cov = a / n;
      rgba[i] = cov ? Math.round((r / n) * (255 / cov)) : 0;
      rgba[i + 1] = cov ? Math.round((g / n) * (255 / cov)) : 0;
      rgba[i + 2] = cov ? Math.round((b / n) * (255 / cov)) : 0;
      rgba[i + 3] = Math.round(cov);
    }
  }
  return encodePng(size, rgba);
}

export const SHIELD_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><defs><linearGradient id="r" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#10b981"/><stop offset="1" stop-color="#065f46"/></linearGradient></defs><path d="M64 13 C82 18 98 18 112 15 V66 C112 92 90 110 64 119 C38 110 16 92 16 66 V15 C30 18 46 18 64 13Z" fill="url(#r)"/><path d="M64 22 C80 26 93 26 104 24 V66 C104 87 86 102 64 110 C42 102 24 87 24 66 V24 C35 26 48 26 64 22Z" fill="#0f141f"/><path d="M41 64 L58 81 L90 46" fill="none" stroke="#34d399" stroke-width="13" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
