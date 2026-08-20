/**
 * Parsing for the zip extra field block, focused on the one field that can
 * change an entry's filename: the Info-ZIP Unicode Path field, id 0x7075.
 *
 * The block is a sequence of TLV records:
 *
 *   [ id: uint16 LE ][ dataSize: uint16 LE ][ data: dataSize bytes ]
 *
 * and the 0x7075 data payload is:
 *
 *   [ version: uint8 ][ nameCrc32: uint32 LE ][ utf8Name: rest ]
 *
 * where nameCrc32 is the CRC-32 of the RAW header name bytes, not of any
 * decoded string. That CRC is the only thing binding the pretty UTF-8 name
 * to the entry it claims to rename, which is why this module treats it as
 * load bearing rather than advisory.
 */

import { MalformedExtraFieldError, AmbiguousNameError } from './errors.js';

export const UNICODE_PATH_ID = 0x7075;

/** A parsed Info-ZIP Unicode Path extra field, structure only, not yet trusted. */
export interface UnicodePathField {
  /** Format version byte. Only version 1 is defined. */
  readonly version: number;
  /** CRC-32 the field claims for the raw header name bytes. */
  readonly nameCrc32: number;
  /** The raw bytes of the claimed UTF-8 name. Not yet validated as UTF-8. */
  readonly utf8NameBytes: Uint8Array;
}

/**
 * Walk the extra field block and return the single 0x7075 field, or null
 * when none is present.
 *
 * WHY refusal instead of tolerance for malformed blocks: several real
 * extractors skip records they cannot parse. But a block whose TLV
 * structure is broken cannot be searched reliably, so "there is no unicode
 * path field here" would be a guess, and a wrong guess changes the
 * filename. If an archive in the wild carries trailing garbage you have
 * decided to accept, strip it yourself before calling; that keeps the
 * policy decision in your code and visible, instead of buried in a
 * library default.
 *
 * WHY refusal for duplicates: with two 0x7075 records, Info-ZIP unzip
 * honors the first while other tools honor the last, so the extracted
 * name depends on the tool. There is no single correct answer to return.
 */
export function findUnicodePathField(extra: Uint8Array): UnicodePathField | null {
  let found: UnicodePathField | null = null;
  let offset = 0;

  while (offset < extra.length) {
    if (extra.length - offset < 4) {
      throw new MalformedExtraFieldError(
        `The extra field block has ${extra.length - offset} trailing byte(s) starting at offset ${offset}, which is too short to be a record header (4 bytes). ` +
          'A block this malformed cannot be searched for a unicode path field, so any answer about the filename would be a guess. ' +
          'If you trust the archive anyway, strip the trailing bytes before calling so the decision is explicit in your code.',
      );
    }

    const id = readU16le(extra, offset);
    const dataSize = readU16le(extra, offset + 2);
    const dataStart = offset + 4;
    const dataEnd = dataStart + dataSize;

    if (dataEnd > extra.length) {
      throw new MalformedExtraFieldError(
        `The extra field record with id 0x${id.toString(16).padStart(4, '0')} at offset ${offset} declares ${dataSize} data byte(s) but only ${extra.length - dataStart} remain in the block. ` +
          'A truncated block cannot be searched for a unicode path field, so decoding would have to guess at the filename. ' +
          'Re-read the extra field with the length stored in the header, or reject the archive as corrupt.',
      );
    }

    if (id === UNICODE_PATH_ID) {
      if (found !== null) {
        throw new AmbiguousNameError(
          'This entry carries more than one unicode path extra field (id 0x7075). ' +
            'Extractors disagree on which one wins (Info-ZIP honors the first, others honor the last), so the extracted filename depends on the tool. ' +
            'Treat the archive as hostile or repackage it with a single unicode path field.',
        );
      }
      found = parseUnicodePathField(extra.subarray(dataStart, dataEnd), offset);
    }

    offset = dataEnd;
  }

  return found;
}

/** Parse the payload of a single 0x7075 record. `recordOffset` is only for error messages. */
function parseUnicodePathField(data: Uint8Array, recordOffset: number): UnicodePathField {
  // Version byte plus 4 CRC bytes. An empty name after them is structurally
  // legal here; whether an empty name is acceptable is decided later, in
  // the same place header names are checked, so both paths get one policy.
  if (data.length < 5) {
    throw new MalformedExtraFieldError(
      `The unicode path extra field at offset ${recordOffset} holds only ${data.length} byte(s), but the format requires at least 5 (a version byte and a 4 byte CRC-32). ` +
        'A field too short to contain its checksum cannot be verified against the header name, so it cannot be allowed to rename the entry. ' +
        'Reject the archive or ignore its extra fields entirely by omitting them from the call.',
    );
  }

  const version = data[0] as number;
  if (version !== 1) {
    // WHY: the spec defines only version 1. A future version could change
    // the payload layout, in which case the bytes read as a CRC below
    // might not be a CRC at all. Verifying garbage against the header
    // name and acting on the result would be worse than stopping.
    throw new MalformedExtraFieldError(
      `The unicode path extra field at offset ${recordOffset} declares version ${version}, but only version 1 is defined by the Info-ZIP specification. ` +
        'An unknown version may lay out its bytes differently, so the checksum cannot be read with any confidence. ' +
        'Update this library if a newer version has been standardized, or reject the archive.',
    );
  }

  const nameCrc32 = readU32le(data, 1);
  return { version, nameCrc32, utf8NameBytes: data.subarray(5) };
}

// WHY hand rolled readers instead of DataView: callers hand in subarrays
// of larger buffers, and a DataView must be constructed with the
// subarray's byteOffset threaded through correctly. Two arithmetic
// helpers cannot get that wrong.
function readU16le(bytes: Uint8Array, offset: number): number {
  return (bytes[offset] as number) | ((bytes[offset + 1] as number) << 8);
}

function readU32le(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] as number) |
      ((bytes[offset + 1] as number) << 8) |
      ((bytes[offset + 2] as number) << 16) |
      ((bytes[offset + 3] as number) << 24)) >>>
    0
  );
}
