/**
 * zip-name-canon: decode zip entry filenames to the exact string a real
 * extractor will create, before you validate, display, or trust them.
 *
 * The zip format stores names as bytes plus a flag, not as strings, and
 * the two easy decodings are both traps:
 *
 *   When general purpose bit 11 is unset the bytes are CP437, where 0x82
 *   is a lowercase e acute. Buffer.toString('utf8') turns 0x82 into
 *   U+FFFD, and it turns 0x8A into the same U+FFFD, so two different
 *   entries become the same string and one silently overwrites the other
 *   after extraction.
 *
 *   The unicode path extra field (0x7075) can rename an entry, but it is
 *   only bound to the entry through a CRC-32 of the raw header name
 *   bytes. Trust it without checking and an archive can show your
 *   validator an innocent header name while extracting under another.
 *
 * decodeEntryName handles both, and refuses with a full explanation
 * whenever real extractors would disagree about the resulting filename.
 */

export {
  decodeEntryName,
  UTF8_FLAG,
  type DecodeEntryNameInput,
  type DecodedEntryName,
  type NameSource,
} from './decode.js';
export { decodeCp437 } from './cp437.js';
export {
  ZipNameError,
  InvalidUtf8NameError,
  MalformedExtraFieldError,
  UnicodePathMismatchError,
  AmbiguousNameError,
  NulByteInNameError,
} from './errors.js';
