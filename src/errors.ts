/**
 * Every refusal this module makes is one of these classes, and every class
 * carries a stable machine readable `code`. Callers should branch on the
 * class or the code, never on the message text: messages are written for
 * humans reading a log and may be reworded between versions.
 */

/** Base class for every error thrown by zip-name-canon. */
export class ZipNameError extends Error {
  /** Stable machine readable identifier for the failure. */
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.code = code;
    // WHY: when the compiled output targets an older ES level, subclassing
    // Error breaks instanceof unless the prototype is restored by hand.
    // Setting it explicitly keeps `err instanceof ZipNameError` reliable on
    // every runtime this package supports.
    Object.setPrototypeOf(this, new.target.prototype);
    this.name = new.target.name;
  }
}

/**
 * The general purpose bit flag said the name is UTF-8 (bit 11), or a
 * unicode path extra field claimed to hold UTF-8, but the bytes are not
 * valid UTF-8. Decoding anyway would replace the bad sequences with U+FFFD
 * and two different byte sequences would collapse into one string, which is
 * exactly the collision this library exists to prevent.
 */
export class InvalidUtf8NameError extends ZipNameError {
  constructor(message: string) {
    super('INVALID_UTF8_NAME', message);
  }
}

/**
 * The extra field block could not be parsed, so it is impossible to know
 * whether a unicode path field is present. Guessing either way could change
 * the filename, so the module refuses instead.
 */
export class MalformedExtraFieldError extends ZipNameError {
  constructor(message: string) {
    super('MALFORMED_EXTRA_FIELD', message);
  }
}

/**
 * A unicode path extra field (0x7075) is present but the CRC32 it stores
 * does not match the CRC32 of the raw header name bytes. The field is
 * either stale or hostile, and extractors disagree about what to do with
 * it, so the resulting filename depends on which extractor runs.
 */
export class UnicodePathMismatchError extends ZipNameError {
  constructor(message: string) {
    super('UNICODE_PATH_CRC_MISMATCH', message);
  }
}

/**
 * Two decodings that should agree do not, or the entry carries duplicate
 * unicode path fields. Different extractors will produce different
 * filenames for this entry, so there is no single correct answer to return.
 */
export class AmbiguousNameError extends ZipNameError {
  constructor(message: string) {
    super('AMBIGUOUS_NAME', message);
  }
}

/**
 * The decoded filename contains a NUL byte. C based extractors truncate the
 * name at the NUL while others keep it, so the entry extracts to different
 * paths depending on the tool. A NUL in a filename is also a classic
 * smuggling trick against validators that read past it.
 */
export class NulByteInNameError extends ZipNameError {
  constructor(message: string) {
    super('NUL_BYTE_IN_NAME', message);
  }
}
