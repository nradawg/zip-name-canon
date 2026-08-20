import { describe, expect, it } from 'vitest';
import {
  AmbiguousNameError,
  decodeEntryName,
  InvalidUtf8NameError,
  MalformedExtraFieldError,
  NulByteInNameError,
  UnicodePathMismatchError,
  UTF8_FLAG,
  ZipNameError,
} from '../src/index.js';
import { crc32 } from '../src/crc32.js';
import { bytes, cat, record, unicodePathRecord, unicodePathRecordRaw, utf8 } from './helpers.js';

// A CP437 header name (r<e acute>sum<e acute>.txt as raw DOS bytes) used
// throughout: the case where the extra field legitimately carries the
// better spelling.
const DOS_NAME = bytes(0x72, 0x82, 0x73, 0x75, 0x6d, 0x82, 0x2e, 0x74, 0x78, 0x74);

describe('unicode path extra field, the honest cases', () => {
  it('lets a CRC valid field supply the UTF-8 name over a CP437 header', () => {
    const r = decodeEntryName({
      nameBytes: DOS_NAME,
      flags: 0,
      extra: unicodePathRecord(DOS_NAME, 'résumé.txt'),
    });
    expect(r.name).toBe('résumé.txt');
    expect(r.source).toBe('unicode-path-extra');
    expect(r.headerName).toBe('résumé.txt'); // CP437 decode happens to agree here
    expect(r.unicodePathIgnored).toBe(false);
  });

  it('reports headerName separately when the field renames the entry', () => {
    const header = utf8('RESUME~1.TXT');
    const r = decodeEntryName({
      nameBytes: header,
      flags: 0,
      extra: unicodePathRecord(header, 'résumé.txt'),
    });
    expect(r.name).toBe('résumé.txt');
    expect(r.headerName).toBe('RESUME~1.TXT');
    expect(r.source).toBe('unicode-path-extra');
  });

  it('finds the field among unrelated extra records', () => {
    const header = utf8('RESUME~1.TXT');
    const extra = cat(
      record(0x5455, bytes(0x03, 0x01, 0x02, 0x03, 0x04)), // extended timestamp
      unicodePathRecord(header, 'résumé.txt'),
      record(0x7875, bytes(0x01, 0x04, 0xe8, 0x03, 0x00, 0x00)), // unix uid/gid
    );
    const r = decodeEntryName({ nameBytes: header, flags: 0, extra });
    expect(r.name).toBe('résumé.txt');
  });

  it('falls back to CP437 when the extra block has only unrelated records', () => {
    const r = decodeEntryName({
      nameBytes: DOS_NAME,
      flags: 0,
      extra: record(0x5455, bytes(0x03, 0x01, 0x02, 0x03, 0x04)),
    });
    expect(r.name).toBe('résumé.txt');
    expect(r.source).toBe('cp437');
  });

  it('treats an empty extra block the same as no extra block', () => {
    const r = decodeEntryName({ nameBytes: DOS_NAME, flags: 0, extra: bytes() });
    expect(r.source).toBe('cp437');
  });

  it('accepts a field that agrees with a UTF-8 flagged header', () => {
    const header = utf8('résumé.txt');
    const r = decodeEntryName({
      nameBytes: header,
      flags: UTF8_FLAG,
      extra: unicodePathRecord(header, 'résumé.txt'),
    });
    expect(r.name).toBe('résumé.txt');
    expect(r.source).toBe('utf8-flag');
  });

  it('works on a subarray with a nonzero byteOffset', () => {
    // Real parsers hand out views into one big central directory buffer.
    // An implementation that forgets byteOffset reads CRCs from the wrong
    // place and rejects every valid archive.
    const header = utf8('RESUME~1.TXT');
    const extra = unicodePathRecord(header, 'résumé.txt');
    const padded = cat(bytes(0xaa, 0xbb, 0xcc), header, extra);
    const nameView = padded.subarray(3, 3 + header.length);
    const extraView = padded.subarray(3 + header.length);
    const r = decodeEntryName({ nameBytes: nameView, flags: 0, extra: extraView });
    expect(r.name).toBe('résumé.txt');
  });
});

describe('unicode path extra field, the hostile cases', () => {
  it('refuses a field whose CRC does not match the header name bytes', () => {
    const header = utf8('notes.txt');
    // The attack: the archive shows validators an innocent header name,
    // and a naive extractor that trusts 0x7075 unconditionally writes to
    // the field's path instead. The stored CRC is for some OTHER name,
    // which is exactly what a blind rewrite produces.
    const extra = unicodePathRecordRaw(crc32(utf8('other.txt')), '../../.ssh/authorized_keys');
    try {
      decodeEntryName({ nameBytes: header, flags: 0, extra });
      expect.unreachable('should have thrown');
    } catch (err) {
      expect(err).toBeInstanceOf(UnicodePathMismatchError);
      expect((err as ZipNameError).code).toBe('UNICODE_PATH_CRC_MISMATCH');
      // The message is ours (not a runtime string), so asserting on the
      // claimed name appearing in it is safe and proves the log line
      // shows a human what the field tried to do.
      expect((err as Error).message).toContain('authorized_keys');
    }
  });

  it('demonstrates what unconditional trust would have returned', () => {
    // The naive implementation reads the field payload without checking
    // the CRC. This test pins down concretely what that bug does: the
    // safety check sees notes.txt while the extraction path becomes the
    // traversal. Any implementation that returns a name here has it.
    const header = utf8('notes.txt');
    const claimed = '../../.ssh/authorized_keys';
    const extra = unicodePathRecordRaw(crc32(utf8('other.txt')), claimed);
    const naive = new TextDecoder().decode(extra.subarray(4 + 5)); // skip TLV header and version+crc
    expect(naive).toBe(claimed); // the payload really does say the evil path
    expect(() => decodeEntryName({ nameBytes: header, flags: 0, extra })).toThrow(
      UnicodePathMismatchError,
    );
  });

  it('drops a mismatched field under the ignore policy and says so', () => {
    const header = utf8('notes.txt');
    const extra = unicodePathRecordRaw(crc32(utf8('other.txt')), 'evil.txt');
    const r = decodeEntryName({
      nameBytes: header,
      flags: 0,
      extra,
      unicodePathMismatch: 'ignore',
    });
    expect(r.name).toBe('notes.txt');
    expect(r.source).toBe('cp437');
    expect(r.unicodePathIgnored).toBe(true);
  });

  it('still honors a CRC valid field under the ignore policy', () => {
    const header = utf8('RESUME~1.TXT');
    const r = decodeEntryName({
      nameBytes: header,
      flags: 0,
      extra: unicodePathRecord(header, 'résumé.txt'),
      unicodePathMismatch: 'ignore',
    });
    expect(r.name).toBe('résumé.txt');
    expect(r.unicodePathIgnored).toBe(false);
  });

  it('a CRC over the DECODED name instead of the raw bytes does not verify', () => {
    // Subtle wrong implementation: computing the check CRC over the
    // decoded string's UTF-8 bytes. For any header with high bytes the
    // two differ, and a field written that way must be treated as
    // unverified, not silently accepted.
    const wrongCrc = crc32(utf8('résumé.txt'));
    expect(wrongCrc).not.toBe(crc32(DOS_NAME));
    const extra = unicodePathRecordRaw(wrongCrc, 'résumé.txt');
    expect(() => decodeEntryName({ nameBytes: DOS_NAME, flags: 0, extra })).toThrow(
      UnicodePathMismatchError,
    );
  });

  it('refuses when a CRC valid field disagrees with a UTF-8 flagged header', () => {
    const header = utf8('report.txt');
    const extra = unicodePathRecord(header, 'invoice.txt');
    try {
      decodeEntryName({ nameBytes: header, flags: UTF8_FLAG, extra });
      expect.unreachable('should have thrown');
    } catch (err) {
      expect(err).toBeInstanceOf(AmbiguousNameError);
      expect((err as ZipNameError).code).toBe('AMBIGUOUS_NAME');
    }
  });

  it('refuses duplicate unicode path fields', () => {
    const header = utf8('a.txt');
    const extra = cat(unicodePathRecord(header, 'b.txt'), unicodePathRecord(header, 'c.txt'));
    expect(() => decodeEntryName({ nameBytes: header, flags: 0, extra })).toThrow(
      AmbiguousNameError,
    );
  });

  it('refuses a CRC valid field whose payload is not valid UTF-8', () => {
    const header = utf8('a.txt');
    const extra = unicodePathRecordRaw(crc32(header), bytes(0x61, 0x82, 0x62));
    expect(() => decodeEntryName({ nameBytes: header, flags: 0, extra })).toThrow(
      InvalidUtf8NameError,
    );
  });

  it('refuses a CRC valid field that smuggles a NUL into the name', () => {
    const header = utf8('a.txt');
    const extra = unicodePathRecordRaw(crc32(header), bytes(0x61, 0x00, 0x62));
    expect(() => decodeEntryName({ nameBytes: header, flags: 0, extra })).toThrow(
      NulByteInNameError,
    );
  });

  it('refuses a CRC valid field with an empty name payload', () => {
    const header = utf8('a.txt');
    const extra = unicodePathRecordRaw(crc32(header), '');
    try {
      decodeEntryName({ nameBytes: header, flags: 0, extra });
      expect.unreachable('should have thrown');
    } catch (err) {
      expect((err as ZipNameError).code).toBe('EMPTY_NAME');
    }
  });
});

describe('malformed extra field blocks', () => {
  const header = utf8('a.txt');

  it('refuses trailing bytes too short to be a record header', () => {
    const extra = cat(record(0x5455, bytes(0x03)), bytes(0x75));
    expect(() => decodeEntryName({ nameBytes: header, flags: 0, extra })).toThrow(
      MalformedExtraFieldError,
    );
  });

  it('refuses a record whose declared size overruns the block', () => {
    const extra = bytes(0x75, 0x70, 0xff, 0x00, 0x01); // id 0x7075, claims 255 bytes, has 1
    expect(() => decodeEntryName({ nameBytes: header, flags: 0, extra })).toThrow(
      MalformedExtraFieldError,
    );
  });

  it('refuses a unicode path record shorter than version plus CRC', () => {
    const extra = record(0x7075, bytes(0x01, 0xaa, 0xbb));
    expect(() => decodeEntryName({ nameBytes: header, flags: 0, extra })).toThrow(
      MalformedExtraFieldError,
    );
  });

  it('refuses unicode path versions other than 1', () => {
    for (const version of [0, 2, 0xff]) {
      const extra = unicodePathRecordRaw(crc32(header), 'a.txt', version);
      try {
        decodeEntryName({ nameBytes: header, flags: 0, extra });
        expect.unreachable('should have thrown');
      } catch (err) {
        expect(err).toBeInstanceOf(MalformedExtraFieldError);
        expect((err as ZipNameError).code).toBe('MALFORMED_EXTRA_FIELD');
      }
    }
  });

  it('does not let a malformed block that contains no 0x7075 pass silently', () => {
    // WHY: a truncated block might be hiding a unicode path record in the
    // bytes that were cut off. Skipping the parse and using the header
    // name would answer a question the bytes cannot actually answer.
    const extra = bytes(0x55, 0x54, 0x08, 0x00, 0x03); // timestamp record, truncated data
    expect(() => decodeEntryName({ nameBytes: header, flags: 0, extra })).toThrow(
      MalformedExtraFieldError,
    );
  });
});

describe('crc32', () => {
  it('matches the standard check value for "123456789"', () => {
    expect(crc32(utf8('123456789'))).toBe(0xcbf43926);
  });

  it('returns an unsigned value even when the sign bit is set', () => {
    // CRC of the empty string is 0; CRC values with the top bit set are
    // where a signed implementation goes negative and never matches the
    // unsigned value read from the field.
    expect(crc32(bytes())).toBe(0);
    const v = crc32(utf8('a'));
    expect(v).toBeGreaterThanOrEqual(0);
    expect(v).toBe(0xe8b7be43);
  });
});
