import { crc32 } from '../src/crc32.js';

/** Concatenate byte arrays. */
export function cat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function bytes(...values: number[]): Uint8Array {
  return Uint8Array.from(values);
}

export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

function u16le(n: number): Uint8Array {
  return bytes(n & 0xff, (n >>> 8) & 0xff);
}

function u32le(n: number): Uint8Array {
  return bytes(n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff);
}

/** One TLV record for an extra field block. */
export function record(id: number, data: Uint8Array): Uint8Array {
  return cat(u16le(id), u16le(data.length), data);
}

/**
 * A well formed 0x7075 unicode path record whose CRC is computed over
 * `headerNameBytes`, the way a correct archiver writes it.
 */
export function unicodePathRecord(headerNameBytes: Uint8Array, claimedName: string | Uint8Array): Uint8Array {
  return unicodePathRecordRaw(crc32(headerNameBytes), claimedName);
}

/** A 0x7075 record with an explicit (possibly wrong) CRC and version. */
export function unicodePathRecordRaw(
  storedCrc: number,
  claimedName: string | Uint8Array,
  version = 1,
): Uint8Array {
  const nameBytes = typeof claimedName === 'string' ? utf8(claimedName) : claimedName;
  return record(0x7075, cat(bytes(version), u32le(storedCrc), nameBytes));
}
