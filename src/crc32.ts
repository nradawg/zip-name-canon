/**
 * CRC-32 (IEEE 802.3, polynomial 0xEDB88320), the checksum the zip format
 * uses everywhere, including inside the 0x7075 unicode path extra field.
 *
 * WHY NOT node:zlib: zlib.crc32 only landed in Node 20.15, and this
 * package supports Node 18. A hand rolled table implementation is thirty
 * lines, has no version cliff, and is fast enough that it will never be
 * the bottleneck next to actual archive IO.
 */

// Built once at module load. 256 entries, standard reflected algorithm.
const TABLE: Uint32Array = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    t[n] = c >>> 0;
  }
  return t;
})();

/**
 * CRC-32 of `bytes`, returned as an unsigned 32 bit integer.
 *
 * The `>>> 0` coercions matter: JavaScript bitwise operators produce
 * signed 32 bit results, and a negative CRC would never compare equal to
 * the unsigned value read out of the extra field.
 */
export function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = (TABLE[(c ^ (bytes[i] as number)) & 0xff] as number) ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}
