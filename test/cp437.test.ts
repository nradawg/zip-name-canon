import { describe, expect, it } from 'vitest';
import { decodeCp437 } from '../src/index.js';
import { bytes, utf8 } from './helpers.js';

describe('decodeCp437', () => {
  it('decodes ASCII bytes to the identical ASCII string', () => {
    expect(decodeCp437(utf8('readme.txt'))).toBe('readme.txt');
  });

  it('decodes 0x82 to a lowercase e acute', () => {
    expect(decodeCp437(bytes(0x82))).toBe('\u00e9');
  });

  it('decodes the classic DOS era accented set correctly', () => {
    // Spot checks across the table: first entry, currency, Greek, box
    // drawing, last entry.
    expect(decodeCp437(bytes(0x80))).toBe('Ç');
    expect(decodeCp437(bytes(0x9e))).toBe('₧');
    expect(decodeCp437(bytes(0xe1))).toBe('ß');
    expect(decodeCp437(bytes(0xb0))).toBe('░');
    expect(decodeCp437(bytes(0xff))).toBe('\u00a0');
  });

  it('decodes r\\x82sum\\x82.txt to resume with accents', () => {
    expect(decodeCp437(bytes(0x72, 0x82, 0x73, 0x75, 0x6d, 0x82, 0x2e, 0x74, 0x78, 0x74))).toBe(
      'r\u00e9sum\u00e9.txt',
    );
  });

  it('is injective: all 256 bytes decode to 256 distinct characters', () => {
    const all = new Uint8Array(256);
    for (let i = 0; i < 256; i++) all[i] = i;
    const decoded = decodeCp437(all);
    expect(decoded.length).toBe(256);
    expect(new Set(decoded).size).toBe(256);
  });

  it('passes control bytes through unchanged', () => {
    expect(decodeCp437(bytes(0x09, 0x1b, 0x7f))).toBe('\t\u001b\u007f');
  });

  it('decodes the empty byte string to the empty string', () => {
    expect(decodeCp437(bytes())).toBe('');
  });

  it('disagrees with latin1 exactly where latin1 lies about DOS names', () => {
    // 0x82 in latin1 is the BREAK PERMITTED HERE control character, not a
    // letter. A latin1 decode never collides, but it names the wrong file.
    const latin1 = Buffer.from([0x82]).toString('latin1');
    expect(latin1).toBe('\u0082');
    expect(decodeCp437(bytes(0x82))).not.toBe(latin1);
  });

  it('demonstrates the naive utf8 collision that this decoder does not have', () => {
    // Two DIFFERENT archive entries: r<e acute>sum<e acute>.txt and
    // r<e grave>sum<e acute>.txt. Under Buffer.toString('utf8') both
    // lone high bytes become U+FFFD, the two names compare equal, and a
    // collision check keyed on the string waves through an overwrite.
    const a = bytes(0x72, 0x82, 0x73, 0x75, 0x6d, 0x82, 0x2e, 0x74, 0x78, 0x74);
    const b = bytes(0x72, 0x8a, 0x73, 0x75, 0x6d, 0x82, 0x2e, 0x74, 0x78, 0x74);

    const naiveA = Buffer.from(a).toString('utf8');
    const naiveB = Buffer.from(b).toString('utf8');
    expect(naiveA).toBe(naiveB); // the bug: distinct entries, one string

    expect(decodeCp437(a)).toBe('r\u00e9sum\u00e9.txt');
    expect(decodeCp437(b)).toBe('r\u00e8sum\u00e9.txt');
    expect(decodeCp437(a)).not.toBe(decodeCp437(b));
  });
});
