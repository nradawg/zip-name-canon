import { describe, expect, it } from 'vitest';
import {
  decodeEntryName,
  InvalidUtf8NameError,
  NulByteInNameError,
  UTF8_FLAG,
  ZipNameError,
} from '../src/index.js';
import { bytes, utf8 } from './helpers.js';

describe('decodeEntryName without extra fields', () => {
  it('decodes an ASCII name with no flags as CP437', () => {
    const r = decodeEntryName({ nameBytes: utf8('docs/readme.txt'), flags: 0 });
    expect(r.name).toBe('docs/readme.txt');
    expect(r.source).toBe('cp437');
    expect(r.headerName).toBe('docs/readme.txt');
    expect(r.unicodePathIgnored).toBe(false);
  });

  it('decodes an ASCII name with bit 11 set as UTF-8', () => {
    const r = decodeEntryName({ nameBytes: utf8('docs/readme.txt'), flags: UTF8_FLAG });
    expect(r.name).toBe('docs/readme.txt');
    expect(r.source).toBe('utf8-flag');
  });

  it('decodes CP437 high bytes when bit 11 is unset', () => {
    const r = decodeEntryName({
      nameBytes: bytes(0x72, 0x82, 0x73, 0x75, 0x6d, 0x82, 0x2e, 0x74, 0x78, 0x74),
      flags: 0,
    });
    expect(r.name).toBe('résumé.txt');
    expect(r.source).toBe('cp437');
  });

  it('keeps distinct CP437 names distinct where a naive utf8 decode collides', () => {
    const a = bytes(0x72, 0x82, 0x73, 0x75, 0x6d, 0x82, 0x2e, 0x74, 0x78, 0x74);
    const b = bytes(0x72, 0x8a, 0x73, 0x75, 0x6d, 0x82, 0x2e, 0x74, 0x78, 0x74);
    expect(Buffer.from(a).toString('utf8')).toBe(Buffer.from(b).toString('utf8'));
    const ra = decodeEntryName({ nameBytes: a, flags: 0 });
    const rb = decodeEntryName({ nameBytes: b, flags: 0 });
    expect(ra.name).not.toBe(rb.name);
  });

  it('never emits U+FFFD from the CP437 path', () => {
    const all = new Uint8Array(255);
    for (let i = 0; i < 255; i++) all[i] = i + 1; // skip NUL, refused separately
    const r = decodeEntryName({ nameBytes: all, flags: 0 });
    expect(r.name.includes('�')).toBe(false);
  });

  it('decodes multibyte UTF-8 when bit 11 is set', () => {
    const r = decodeEntryName({ nameBytes: utf8('résumé.txt'), flags: UTF8_FLAG });
    expect(r.name).toBe('résumé.txt');
    expect(r.source).toBe('utf8-flag');
  });

  it('refuses invalid UTF-8 when bit 11 is set instead of substituting U+FFFD', () => {
    // These are CP437 era bytes inside an archive that claims UTF-8. A
    // lossy decode would produce the exact collision this library refuses.
    const act = () =>
      decodeEntryName({ nameBytes: bytes(0x72, 0x82, 0x73, 0x75, 0x6d, 0x82), flags: UTF8_FLAG });
    expect(act).toThrow(InvalidUtf8NameError);
    try {
      act();
    } catch (err) {
      expect((err as ZipNameError).code).toBe('INVALID_UTF8_NAME');
    }
  });

  it('refuses overlong UTF-8 encodings', () => {
    // 0xC0 0xAF is an overlong encoding of "/", the classic smuggle of a
    // path separator past validators that scan the raw bytes.
    expect(() =>
      decodeEntryName({ nameBytes: bytes(0x61, 0xc0, 0xaf, 0x62), flags: UTF8_FLAG }),
    ).toThrow(InvalidUtf8NameError);
  });

  it('refuses CESU-8 style surrogate halves', () => {
    expect(() =>
      decodeEntryName({ nameBytes: bytes(0x61, 0xed, 0xa0, 0x80), flags: UTF8_FLAG }),
    ).toThrow(InvalidUtf8NameError);
  });

  it('refuses a truncated multibyte sequence at the end of the name', () => {
    expect(() => decodeEntryName({ nameBytes: bytes(0x61, 0xc3), flags: UTF8_FLAG })).toThrow(
      InvalidUtf8NameError,
    );
  });

  it('preserves a leading BOM instead of stripping it like TextDecoder defaults do', () => {
    const r = decodeEntryName({ nameBytes: bytes(0xef, 0xbb, 0xbf, 0x61), flags: UTF8_FLAG });
    expect(r.name).toBe('﻿a');
    expect(r.name.length).toBe(2);
  });

  it('ignores unrelated general purpose flag bits', () => {
    // Bit 3 (data descriptor) and bit 0 (encryption) say nothing about
    // the name encoding; only bit 11 does.
    const r = decodeEntryName({ nameBytes: bytes(0x82), flags: 0x0009 });
    expect(r.name).toBe('é');
    expect(r.source).toBe('cp437');
  });

  it('refuses an empty name field', () => {
    try {
      decodeEntryName({ nameBytes: bytes(), flags: 0 });
      expect.unreachable('should have thrown');
    } catch (err) {
      expect(err).toBeInstanceOf(ZipNameError);
      expect((err as ZipNameError).code).toBe('EMPTY_NAME');
    }
  });

  it('refuses a NUL byte in a CP437 name', () => {
    expect(() => decodeEntryName({ nameBytes: bytes(0x61, 0x00, 0x62), flags: 0 })).toThrow(
      NulByteInNameError,
    );
  });

  it('refuses a NUL byte in a UTF-8 flagged name', () => {
    expect(() => decodeEntryName({ nameBytes: bytes(0x61, 0x00, 0x62), flags: UTF8_FLAG })).toThrow(
      NulByteInNameError,
    );
  });

  it('refuses flags outside the 16 bit range', () => {
    for (const flags of [-1, 0x10000, 1.5, Number.NaN]) {
      try {
        decodeEntryName({ nameBytes: utf8('a'), flags });
        expect.unreachable('should have thrown');
      } catch (err) {
        expect(err).toBeInstanceOf(ZipNameError);
        expect((err as ZipNameError).code).toBe('INVALID_INPUT');
      }
    }
  });

  it('refuses a string passed where raw bytes are required', () => {
    try {
      decodeEntryName({ nameBytes: 'resume.txt' as unknown as Uint8Array, flags: 0 });
      expect.unreachable('should have thrown');
    } catch (err) {
      expect((err as ZipNameError).code).toBe('INVALID_INPUT');
    }
  });

  it('accepts nameBytes given as a Node Buffer, which is a Uint8Array', () => {
    const r = decodeEntryName({ nameBytes: Buffer.from([0x82]), flags: 0 });
    expect(r.name).toBe('é');
  });

  it('errors carry stable codes and readable full sentence messages', () => {
    try {
      decodeEntryName({ nameBytes: bytes(0xff, 0xfe), flags: UTF8_FLAG });
      expect.unreachable('should have thrown');
    } catch (err) {
      const e = err as ZipNameError;
      expect(e).toBeInstanceOf(InvalidUtf8NameError);
      expect(e.code).toBe('INVALID_UTF8_NAME');
      expect(e.name).toBe('InvalidUtf8NameError');
      // The message should explain the consequence and the remedy, not
      // just restate the condition.
      expect(e.message.length).toBeGreaterThan(80);
    }
  });
});
