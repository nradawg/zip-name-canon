/**
 * The decision procedure: given the three header fields that determine an
 * entry's filename (raw name bytes, general purpose bit flag, extra field
 * block), produce the one string a spec following extractor will create,
 * or refuse with an explanation when extractors would disagree.
 *
 * The order of authority, matching Info-ZIP unzip and the APPNOTE:
 *
 *   1. A unicode path extra field (0x7075) whose stored CRC-32 matches
 *      the CRC-32 of the raw header name bytes. The CRC check is not
 *      optional: it is the only thing binding the field to the header
 *      name. Skip it and any archive can pass your safety checks with an
 *      innocent header name, then extract under a name the checks never
 *      saw.
 *   2. The header name bytes as UTF-8, when general purpose bit 11 says
 *      they are UTF-8.
 *   3. The header name bytes as CP437, the encoding the zip format
 *      defaults to. Not latin1, and never a lossy UTF-8 pass.
 */

import { decodeCp437 } from './cp437.js';
import { crc32 } from './crc32.js';
import { findUnicodePathField } from './extra.js';
import {
  AmbiguousNameError,
  InvalidUtf8NameError,
  NulByteInNameError,
  UnicodePathMismatchError,
  ZipNameError,
} from './errors.js';

/** Bit 11 of the general purpose bit flag: the name and comment are UTF-8. */
export const UTF8_FLAG = 0x0800;

/** Which decoding path produced the returned name. */
export type NameSource = 'unicode-path-extra' | 'utf8-flag' | 'cp437';

export interface DecodeEntryNameInput {
  /** The raw file name field from the local or central directory header. */
  nameBytes: Uint8Array;
  /** The 16 bit general purpose bit flag from the same header. */
  flags: number;
  /** The raw extra field block from the same header, if any. */
  extra?: Uint8Array;
  /**
   * What to do when a unicode path extra field is present but its stored
   * CRC-32 does not match the header name bytes.
   *
   * 'refuse' (the default) throws UnicodePathMismatchError, because
   * extractors disagree here: spec following tools drop the field, while
   * tools that skip the CRC check extract under the field's name, one
   * your validation never saw.
   *
   * 'ignore' drops the field and decodes the header name, which is what
   * the Info-ZIP specification prescribes. Choose it only when you know
   * every extractor downstream of you does the same.
   *
   * There is deliberately no 'trust' option. Honoring a field whose
   * binding to the entry failed verification is the vulnerability, not a
   * policy.
   */
  unicodePathMismatch?: 'refuse' | 'ignore';
}

export interface DecodedEntryName {
  /** The filename a spec following extractor will create for this entry. */
  name: string;
  /** Which decoding path produced `name`. */
  source: NameSource;
  /**
   * The header name bytes decoded on their own, ignoring any extra field.
   * Equal to `name` unless a unicode path field won. Kept so audit logs
   * can record both spellings of the entry when they differ.
   */
  headerName: string;
  /**
   * True when a unicode path field failed its CRC check and was dropped
   * under the 'ignore' policy. Surfaced so callers can log or count these
   * archives even while accepting them.
   */
  unicodePathIgnored: boolean;
}

/**
 * Decode one zip entry's filename to the exact string a real extractor
 * will create, or throw a ZipNameError explaining why no single such
 * string exists.
 *
 * Feed it the three fields straight out of the header you are reading
 * (central directory or local, the layout of these three is the same).
 * Then run every safety check you have on the returned `name`, because
 * that string, not the raw bytes and not a lossy re-decode, is what will
 * appear on disk.
 */
export function decodeEntryName(input: DecodeEntryNameInput): DecodedEntryName {
  const { nameBytes, flags, extra } = input;
  const mismatchPolicy = input.unicodePathMismatch ?? 'refuse';

  if (!(nameBytes instanceof Uint8Array)) {
    throw new ZipNameError(
      'INVALID_INPUT',
      'nameBytes must be a Uint8Array holding the raw file name field from the zip header. ' +
        'Passing an already decoded string here would hide the encoding question this library exists to answer. ' +
        'Read the name field as bytes and pass those bytes through untouched.',
    );
  }
  if (!Number.isInteger(flags) || flags < 0 || flags > 0xffff) {
    throw new ZipNameError(
      'INVALID_INPUT',
      `flags must be the 16 bit general purpose bit flag read from the zip header, an integer from 0 to 65535, but received ${String(flags)}. ` +
        'Without the real flag value there is no way to know whether the name bytes are UTF-8 or CP437. ' +
        'Read the two flag bytes at offset 6 of the central directory entry (or the local header) as an unsigned little endian value.',
    );
  }
  if (nameBytes.length === 0) {
    throw new ZipNameError(
      'EMPTY_NAME',
      'The entry has a zero length file name field. No extractor can create a file with an empty name, and archives that carry one are malformed. ' +
        'Reject the entry, or if the archive matters, inspect it by hand to see what the empty name was standing in for.',
    );
  }

  const utf8Flag = (flags & UTF8_FLAG) !== 0;
  const field = extra === undefined ? null : findUnicodePathField(extra);

  // Decode the header name first, under the encoding the flag declares.
  // Even when a unicode path field will win, this string is needed twice:
  // once for the result's headerName, and once to detect the field
  // agreeing or disagreeing with a UTF-8 flagged header.
  const headerName = utf8Flag
    ? decodeStrictUtf8(nameBytes, 'the header name field, which general purpose bit 11 declares to be UTF-8')
    : decodeCp437(nameBytes);

  let name = headerName;
  let source: NameSource = utf8Flag ? 'utf8-flag' : 'cp437';
  let unicodePathIgnored = false;

  if (field !== null) {
    const actualCrc = crc32(nameBytes);
    if (field.nameCrc32 === actualCrc) {
      const fieldName = decodeStrictUtf8(
        field.utf8NameBytes,
        'the unicode path extra field, whose payload is defined to be UTF-8',
      );
      if (utf8Flag && fieldName !== headerName) {
        // WHY this is fatal rather than picking one: with bit 11 set the
        // header name is already authoritative UTF-8, and the extra field
        // is redundant. When the redundant copy disagrees, extractors
        // split (some prefer the field, some the header), so the name on
        // disk depends on the tool. A CRC match does not resolve this:
        // the CRC binds the field to the header BYTES, and here both
        // spellings are bound and still different.
        throw new AmbiguousNameError(
          `This entry declares its name twice and the copies disagree: the UTF-8 flagged header says ${JSON.stringify(headerName)} while a CRC valid unicode path extra field says ${JSON.stringify(fieldName)}. ` +
            'Extractors split on which copy wins, so the file will land under different names depending on the tool. ' +
            'Treat the archive as hostile, or repackage it so both copies agree.',
        );
      }
      if (fieldName.length === 0) {
        throw new ZipNameError(
          'EMPTY_NAME',
          'The unicode path extra field passed its CRC check but carries an empty name, which would rename the entry to nothing. ' +
            'No extractor can create a file with an empty name, so the field is malformed despite the valid checksum. ' +
            'Reject the entry or strip the extra field explicitly before decoding.',
        );
      }
      // With bit 11 set the header already told the truth and the field
      // merely confirmed it, so the header stays the reported authority.
      // Without bit 11 the field is the only UTF-8 spelling and wins.
      if (!utf8Flag) {
        name = fieldName;
        source = 'unicode-path-extra';
      }
    } else if (mismatchPolicy === 'refuse') {
      throw new UnicodePathMismatchError(
        `A unicode path extra field claims this entry is named ${JSON.stringify(previewUtf8(field.utf8NameBytes))}, but its stored CRC-32 (0x${hex32(field.nameCrc32)}) does not match the CRC-32 of the raw header name bytes (0x${hex32(actualCrc)}). ` +
          'The field is stale or hostile, and extractors disagree about it: spec following tools ignore it while others honor it, so validating the header name and then extracting could put the file somewhere your checks never examined. ' +
          "Reject the archive, or pass unicodePathMismatch: 'ignore' to drop the field the way Info-ZIP does, once you are sure every downstream extractor does the same.",
      );
    } else {
      // Policy 'ignore': the spec prescribed fallback. The field is
      // dropped and the header name stands, but the result records that
      // it happened so the caller can log a signal that the archive was
      // touched by something that rewrote names without updating CRCs.
      unicodePathIgnored = true;
    }
  }

  // NUL is checked on the DECODED winner, not the raw bytes, because a
  // unicode path field can introduce a NUL that the header name never had.
  // A NUL is refused everywhere because extractors genuinely diverge: C
  // based tools truncate the name at the NUL, others keep it, and
  // validators that scan past it approve a path the filesystem never sees.
  const nulIndex = name.indexOf('\u0000');
  if (nulIndex !== -1) {
    throw new NulByteInNameError(
      `The decoded filename contains a NUL character at index ${nulIndex}. ` +
        'C based extractors truncate the name there while others keep the full string, so the entry extracts to different paths depending on the tool, and a validator that reads past the NUL is checking a path the filesystem will never create. ' +
        'Reject the entry; no legitimate archiver writes NUL bytes into filenames.',
    );
  }

  return { name, source, headerName, unicodePathIgnored };
}

/**
 * Strict UTF-8 decoding: any invalid sequence is a refusal, never U+FFFD.
 *
 * WHY fatal: a replacement character is not a decoding, it is a lossy
 * merge. Every invalid sequence becomes the same U+FFFD, so distinct byte
 * strings collapse into equal JavaScript strings and every downstream
 * comparison (dedup, overwrite detection, allow lists) is comparing the
 * wrong thing. TextDecoder with fatal also rejects overlong encodings and
 * surrogate halves, both classic smuggling encodings for path separators.
 *
 * WHY ignoreBOM: TextDecoder silently strips a leading U+FEFF by default.
 * Extractors do not; the bytes EF BB BF at the start of a name become a
 * real character in the created filename, so it must survive here too.
 */
function decodeStrictUtf8(bytes: Uint8Array, what: string): string {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new InvalidUtf8NameError(
      `Could not decode ${what}: the bytes are not valid UTF-8. ` +
        'Decoding them anyway would substitute U+FFFD for every broken sequence, which folds distinct names into identical strings and lets one entry silently overwrite another after extraction. ' +
        'The archive is lying about its encoding or is corrupt; reject it rather than guessing at the name.',
    );
  }
}

/**
 * Best effort rendering of claimed name bytes for use inside an error
 * message only. Lossy by design and never returned as a decoded name;
 * the U+FFFD substitutions that are forbidden in results are fine in a
 * log line that exists to show a human what the field roughly said.
 */
function previewUtf8(bytes: Uint8Array): string {
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

function hex32(n: number): string {
  return n.toString(16).padStart(8, '0');
}
