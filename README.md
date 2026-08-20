# zip-name-canon

Decode a zip entry's filename to the exact string a real extractor will create, before you validate, display, or trust it.

```ts
import { decodeEntryName } from 'zip-name-canon';

// The three header fields that determine the name, straight off the wire:
const { name, source, headerName } = decodeEntryName({
  nameBytes,          // raw file name field (Uint8Array), never a pre-decoded string
  flags,              // 16 bit general purpose bit flag from the same header
  extra: extraBytes,  // raw extra field block, optional
});
// name:   the string that will appear on disk, e.g. "résumé.txt"
// source: 'cp437' | 'utf8-flag' | 'unicode-path-extra'
```

Run every safety check you have on `name`. Not on the raw bytes, not on a lossy re-decode, and not on the extra field's claim.

## The bug the naive version has

The zip format stores names as bytes plus a flag. When general purpose bit 11 is unset, the bytes are IBM code page 437, the DOS encoding, and byte 0x82 is a lowercase e acute. Node has no CP437 decoder, so the naive version reaches for the one string conversion that is always in arm's reach:

```ts
const name = Buffer.from(nameBytes).toString('utf8'); // wrong, and quietly so
```

`toString('utf8')` maps every byte sequence that is not valid UTF-8 to U+FFFD, the replacement character. It maps 0x82 there. It also maps 0x8A there, and 0x8B, and every other lone high byte. So the two distinct entries

```
72 82 73 75 6d 82 2e 74 78 74   r é s u m é . t x t
72 8a 73 75 6d 82 2e 74 78 74   r è s u m é . t x t
```

both decode to `r�sum�.txt`. Two different files, one string. Deduplication keyed on that string sees one entry. An overwrite check sees no conflict. After extraction, the second file has silently replaced the first, and nothing anywhere logged a warning. Every test written against an ASCII-named archive passes, because ASCII is the one range where the naive decode happens to be right.

This library ships the full 256 entry CP437 table instead. The mapping is injective (256 bytes, 256 distinct characters), so distinct entries stay distinct, and the characters are the ones a real extractor produces, which `latin1` (the other tempting one-liner, lossless but mislabeled) does not give you: 0x82 in latin1 is an invisible control character, not a letter.

## The extra field that can rename an entry after your check ran

The Info-ZIP Unicode Path extra field (id 0x7075) exists so a DOS-encoded archive can carry a proper UTF-8 spelling of each name. Extractors that support it use the field's name instead of the header's. Its payload is:

```
version (1 byte) | crc32 of the RAW header name bytes (4 bytes LE) | utf8 name
```

That CRC is the only thing binding the field to the entry it claims to rename. The naive version reads the UTF-8 name and skips the checksum, and that skip is a vulnerability with a clean shape: an archive shows your validator an innocent header name like `notes.txt`, your path traversal check approves it, and the extractor that honors 0x7075 unconditionally writes to `../../.ssh/authorized_keys` from the field instead. The name that was checked and the name that hit the filesystem were never the same string.

`decodeEntryName` computes CRC-32 over the raw header name bytes and compares it to the stored value before the field is allowed to say anything:

- Match: the field's name wins, decoded as strict UTF-8, and the result reports `source: 'unicode-path-extra'` with the header spelling preserved in `headerName` for audit logs.
- Mismatch: the default policy throws `UnicodePathMismatchError`, because extractors genuinely disagree here (spec following tools drop the field, others honor it), so no single correct answer exists. If you know your downstream extractors all follow the spec, pass `unicodePathMismatch: 'ignore'` to drop the field the way Info-ZIP does; the result then carries `unicodePathIgnored: true` so the event is loggable.
- There is deliberately no `'trust'` option. Honoring a field whose binding failed verification is the bug, not a policy.

The CRC is computed over the raw bytes, not the decoded string. A plausible wrong implementation checks `crc32(utf8(decodedName))`, which differs for any name with high bytes; the test suite pins this down.

## Refusal instead of guessing, everywhere

The module throws a typed error (all subclasses of `ZipNameError`, each with a stable `code`) whenever real extractors would disagree about the resulting filename:

- Bit 11 says UTF-8 but the bytes are not valid UTF-8, including overlong encodings such as `C0 AF` (an overlong `/`) and CESU-8 surrogate halves. Substituting U+FFFD would recreate the collision described above.
- The extra field block's TLV structure is truncated or overruns itself. A block that cannot be parsed cannot be searched for a 0x7075 record, so "no field present" would be a guess.
- Duplicate 0x7075 records. Info-ZIP honors the first, other tools the last.
- A CRC valid field that disagrees with a UTF-8 flagged header name. Both spellings are bound to the entry and extractors split on which wins.
- A NUL byte anywhere in the decoded name. C based extractors truncate there, others keep the full string, and validators that read past it approve a path the filesystem never sees.
- An empty name, from the header or from a CRC valid field.

Every message states what was found, why it changes the filename, and what to do about it. Callers branch on the error class or `code`, never on message text.

## API

`decodeEntryName(input)` is the entry point. `decodeCp437(bytes)` is exported for callers that need the raw byte mapping (comments, for instance, follow the same encoding rule). `UTF8_FLAG` is bit 11 as a constant. The error classes are all exported.

## Known limitations

**CRC-32 is a consistency check, not authentication.** An attacker who writes both the header name and the extra field can trivially make the CRC match, since CRC-32 is not cryptographic. The check catches stale fields and blind tampering, and it guarantees the field you honor was written against the header you validated. It does not make the archive trustworthy; validate the returned `name` as hostile input regardless.

**The decoded name is returned exactly, with no path interpretation.** `..` segments, absolute paths, backslashes, Windows reserved device names, and Unicode normalization collisions (two distinct NFC/NFD spellings landing on the same file on macOS) all pass through untouched. Deciding which of those to reject is extraction policy, and the point of this library is that you now get to apply that policy to the true filename.

**Only the 0x7075 field is interpreted.** Other name-affecting conventions, such as the 0x6375 unicode comment field or vendor specific fields, are ignored. Unknown extra records are skipped structurally, but their contents are not understood.

**CP437 is the assumed fallback, per the specification.** Archives written by tools that stored names in a different local code page (Shift-JIS was common) without setting bit 11 or writing a 0x7075 field are undetectable; they decode as CP437 because the format offers no way to know better. The result is deterministic and injective, but it may not match what a localized extractor with encoding guessing enabled would produce.

## Test

```bash
npm install
npm test   # 52 tests: CP437 table integrity, strict UTF-8 refusal, CRC binding, malformed and hostile extra fields
```

## License

MIT
