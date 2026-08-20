/**
 * IBM code page 437, the encoding the zip format specifies for entry names
 * when general purpose bit 11 is unset.
 *
 * WHY THIS FILE EXISTS AT ALL: Node has no CP437 decoder. The tempting
 * shortcut is Buffer.prototype.toString('utf8') or 'latin1', and both are
 * wrong in ways that matter:
 *
 *   'utf8' maps every byte above 0x7F that does not form a valid UTF-8
 *   sequence to U+FFFD. The bytes 0x82 (e acute in CP437) and 0x8A
 *   (e grave in CP437) both become the same replacement character, so
 *   two distinct entry names collapse into one string. Anything keyed on
 *   that string (deduplication, overwrite checks, allow lists) now treats
 *   two different files on disk as the same file.
 *
 *   'latin1' is a real 1:1 byte mapping, so at least nothing collides,
 *   but it produces the WRONG characters: 0x82 is a control code in
 *   latin1 and a lowercase e acute in CP437. The name you validate is not
 *   the name the extractor creates.
 *
 * So the table below is the full high half of CP437, transcribed from the
 * standard IBM PC mapping. Bytes 0x00 to 0x7F are identical to ASCII and
 * are handled without the table.
 */

/**
 * Unicode code points for CP437 bytes 0x80 through 0xFF, indexed by
 * (byte - 0x80). Kept as numbers rather than a string literal so a
 * missing or duplicated entry is a visible length error in tests instead
 * of a silent off by one.
 */
const CP437_HIGH: readonly number[] = [
  0x00c7, 0x00fc, 0x00e9, 0x00e2, 0x00e4, 0x00e0, 0x00e5, 0x00e7, // 0x80..0x87
  0x00ea, 0x00eb, 0x00e8, 0x00ef, 0x00ee, 0x00ec, 0x00c4, 0x00c5, // 0x88..0x8F
  0x00c9, 0x00e6, 0x00c6, 0x00f4, 0x00f6, 0x00f2, 0x00fb, 0x00f9, // 0x90..0x97
  0x00ff, 0x00d6, 0x00dc, 0x00a2, 0x00a3, 0x00a5, 0x20a7, 0x0192, // 0x98..0x9F
  0x00e1, 0x00ed, 0x00f3, 0x00fa, 0x00f1, 0x00d1, 0x00aa, 0x00ba, // 0xA0..0xA7
  0x00bf, 0x2310, 0x00ac, 0x00bd, 0x00bc, 0x00a1, 0x00ab, 0x00bb, // 0xA8..0xAF
  0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556, // 0xB0..0xB7
  0x2555, 0x2563, 0x2551, 0x2557, 0x255d, 0x255c, 0x255b, 0x2510, // 0xB8..0xBF
  0x2514, 0x2534, 0x252c, 0x251c, 0x2500, 0x253c, 0x255e, 0x255f, // 0xC0..0xC7
  0x255a, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256c, 0x2567, // 0xC8..0xCF
  0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256b, // 0xD0..0xD7
  0x256a, 0x2518, 0x250c, 0x2588, 0x2584, 0x258c, 0x2590, 0x2580, // 0xD8..0xDF
  0x03b1, 0x00df, 0x0393, 0x03c0, 0x03a3, 0x03c3, 0x00b5, 0x03c4, // 0xE0..0xE7
  0x03a6, 0x0398, 0x03a9, 0x03b4, 0x221e, 0x03c6, 0x03b5, 0x2229, // 0xE8..0xEF
  0x2261, 0x00b1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00f7, 0x2248, // 0xF0..0xF7
  0x00b0, 0x2219, 0x00b7, 0x221a, 0x207f, 0x00b2, 0x25a0, 0x00a0, // 0xF8..0xFF
];

/**
 * Decode a byte sequence as IBM code page 437.
 *
 * Every byte maps to exactly one code point and no two bytes map to the
 * same code point, so distinct inputs always produce distinct outputs.
 * That property is the whole point: it is what Buffer.toString('utf8')
 * loses when it folds unmappable bytes into U+FFFD.
 *
 * Control bytes 0x00 to 0x1F and 0x7F pass through unchanged. Real
 * extractors hand them to the filesystem as is (the filesystem may then
 * reject them, but that is the extractor's behavior and this function
 * reports it faithfully). The one exception this library makes for NUL
 * lives in decodeEntryName, not here, because this function's contract is
 * the raw byte for byte mapping.
 */
export function decodeCp437(bytes: Uint8Array): string {
  // WHY chunked String.fromCharCode instead of a per byte string concat:
  // names are short, but central directories hold tens of thousands of
  // them, and building one call frame per byte is the difference between
  // microseconds and milliseconds per archive. All CP437 code points sit
  // in the BMP, so fromCharCode (not fromCodePoint) is safe here.
  const out: number[] = new Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i] as number;
    out[i] = b < 0x80 ? b : (CP437_HIGH[b - 0x80] as number);
  }
  return String.fromCharCode(...out);
}
