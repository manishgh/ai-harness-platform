/**
 * Strict RFC 8259 JSON parser and bounded serializer.
 *
 * - Rejects UTF-8 BOM (RFC 8259 Section 8.1)
 * - Rejects invalid UTF-8 byte sequences and unpaired UTF-16 surrogates
 * - Enforces byte caps prior to parsing and after serialization
 * - Rejects duplicate object keys at ANY nesting depth (including `\uXXXX`-escaped keys)
 * - Prevents `__proto__` prototype pollution via `Object.defineProperty`
 * - Rejects non-standard constants (`NaN`, `Infinity`, `-Infinity`), leading zeros,
 *   trailing commas, unescaped control chars, and trailing tokens
 * - Never echoes raw payload text or secrets in exception messages
 */

import { TextDecoder } from "node:util";

import { HarnessTransportError, HarnessValidationError } from "./errors.ts";

export const MAX_REQUEST_BYTES = 32 * 1024; // 32 KiB
export const DEFAULT_MAX_RESPONSE_BYTES = 131_072; // 128 KiB
export const MAX_JSON_DEPTH = 64;

const STRICT_UTF8_DECODER = new TextDecoder("utf-8", {
  fatal: true,
  ignoreBOM: true,
});

function hasUnpairedSurrogate(str: string): boolean {
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= str.length) {
        return true;
      }
      const next = str.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        return true;
      }
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function isAsciiDigit(code: number): boolean {
  return code >= 0x30 && code <= 0x39;
}

function hexDigitValue(code: number): number {
  if (code >= 0x30 && code <= 0x39) {
    return code - 0x30;
  }
  if (code >= 0x41 && code <= 0x46) {
    return code - 0x41 + 10;
  }
  if (code >= 0x61 && code <= 0x66) {
    return code - 0x61 + 10;
  }
  return -1;
}

class Rfc8259StrictParser {
  readonly #text: string;
  readonly #len: number;
  #pos = 0;

  constructor(text: string) {
    this.#text = text;
    this.#len = text.length;
  }

  parseRootObject(): Record<string, unknown> {
    const value = this.#parseValue(0);
    this.#skipWhitespace();
    if (this.#pos !== this.#len) {
      throw new HarnessTransportError(
        `Unexpected trailing token in JSON at offset ${this.#pos}`,
      );
    }
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
      throw new HarnessTransportError("Expected top-level JSON object");
    }
    return value as Record<string, unknown>;
  }

  #skipWhitespace(): void {
    while (this.#pos < this.#len) {
      const ch = this.#text.charCodeAt(this.#pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        this.#pos++;
      } else {
        break;
      }
    }
  }

  #parseValue(depth: number): unknown {
    this.#skipWhitespace();
    if (this.#pos >= this.#len) {
      throw new HarnessTransportError(
        `Unexpected end of JSON input at offset ${this.#pos}`,
      );
    }
    const ch = this.#text.charCodeAt(this.#pos);
    switch (ch) {
      case 0x7b: // '{'
        return this.#parseObject(depth + 1);
      case 0x5b: // '['
        return this.#parseArray(depth + 1);
      case 0x22: // '"'
        return this.#parseString();
      case 0x74: // 't'
        return this.#parseTrue();
      case 0x66: // 'f'
        return this.#parseFalse();
      case 0x6e: // 'n'
        return this.#parseNull();
      default:
        if (ch === 0x2d || isAsciiDigit(ch)) {
          return this.#parseNumber();
        }
        throw new HarnessTransportError(
          `Unexpected JSON token at offset ${this.#pos}`,
        );
    }
  }

  #parseObject(depth: number): Record<string, unknown> {
    if (depth > MAX_JSON_DEPTH) {
      throw new HarnessTransportError("JSON nesting depth exceeded safe limit");
    }
    // Consume '{'
    this.#pos++;
    this.#skipWhitespace();

    const obj: Record<string, unknown> = {};
    const seenKeys = new Set<string>();

    if (this.#pos < this.#len && this.#text.charCodeAt(this.#pos) === 0x7d) {
      this.#pos++;
      return obj;
    }

    while (true) {
      this.#skipWhitespace();
      if (this.#pos >= this.#len || this.#text.charCodeAt(this.#pos) !== 0x22) {
        throw new HarnessTransportError(
          `Expected double-quoted property name in JSON object at offset ${this.#pos}`,
        );
      }
      const key = this.#parseString();
      if (seenKeys.has(key)) {
        throw new HarnessTransportError("Duplicate JSON object key rejected");
      }
      seenKeys.add(key);

      this.#skipWhitespace();
      if (this.#pos >= this.#len || this.#text.charCodeAt(this.#pos) !== 0x3a) {
        throw new HarnessTransportError(
          `Expected ':' after property name in JSON object at offset ${this.#pos}`,
        );
      }
      this.#pos++; // Consume ':'

      const val = this.#parseValue(depth);
      Object.defineProperty(obj, key, {
        value: val,
        enumerable: true,
        writable: true,
        configurable: true,
      });

      this.#skipWhitespace();
      if (this.#pos >= this.#len) {
        throw new HarnessTransportError("Unterminated JSON object");
      }
      const next = this.#text.charCodeAt(this.#pos);
      if (next === 0x7d) {
        this.#pos++;
        return obj;
      }
      if (next === 0x2c) {
        this.#pos++;
        continue;
      }
      throw new HarnessTransportError(
        `Expected ',' or '}' in JSON object at offset ${this.#pos}`,
      );
    }
  }

  #parseArray(depth: number): unknown[] {
    if (depth > MAX_JSON_DEPTH) {
      throw new HarnessTransportError("JSON nesting depth exceeded safe limit");
    }
    // Consume '['
    this.#pos++;
    this.#skipWhitespace();

    const arr: unknown[] = [];
    if (this.#pos < this.#len && this.#text.charCodeAt(this.#pos) === 0x5d) {
      this.#pos++;
      return arr;
    }

    while (true) {
      const item = this.#parseValue(depth);
      arr.push(item);

      this.#skipWhitespace();
      if (this.#pos >= this.#len) {
        throw new HarnessTransportError("Unterminated JSON array");
      }
      const next = this.#text.charCodeAt(this.#pos);
      if (next === 0x5d) {
        this.#pos++;
        return arr;
      }
      if (next === 0x2c) {
        this.#pos++;
        continue;
      }
      throw new HarnessTransportError(
        `Expected ',' or ']' in JSON array at offset ${this.#pos}`,
      );
    }
  }

  #readHex4(): number {
    if (this.#pos + 4 > this.#len) {
      throw new HarnessTransportError(
        `Incomplete Unicode escape in JSON string at offset ${this.#pos}`,
      );
    }
    let code = 0;
    for (let i = 0; i < 4; i++) {
      const digit = hexDigitValue(this.#text.charCodeAt(this.#pos + i));
      if (digit < 0) {
        throw new HarnessTransportError(
          `Invalid hex digit in JSON Unicode escape at offset ${this.#pos + i}`,
        );
      }
      code = (code << 4) | digit;
    }
    this.#pos += 4;
    return code;
  }

  #parseString(): string {
    // Consume opening '"'
    this.#pos++;
    let chunkStart = this.#pos;
    let parts: string[] | null = null;

    while (this.#pos < this.#len) {
      const ch = this.#text.charCodeAt(this.#pos);
      if (ch === 0x22) {
        const tail = this.#text.slice(chunkStart, this.#pos);
        this.#pos++;
        if (parts === null) {
          return tail;
        }
        if (tail.length > 0) {
          parts.push(tail);
        }
        return parts.join("");
      }

      if (ch <= 0x1f) {
        throw new HarnessTransportError(
          `Unescaped control character in JSON string at offset ${this.#pos}`,
        );
      }

      if (ch === 0x5c) {
        if (parts === null) {
          parts = [];
        }
        if (this.#pos > chunkStart) {
          parts.push(this.#text.slice(chunkStart, this.#pos));
        }
        this.#pos++; // Consume '\'
        if (this.#pos >= this.#len) {
          throw new HarnessTransportError("Unterminated escape sequence in JSON string");
        }
        const esc = this.#text.charCodeAt(this.#pos);
        this.#pos++;
        switch (esc) {
          case 0x22: // '"'
            parts.push('"');
            break;
          case 0x5c: // '\'
            parts.push("\\");
            break;
          case 0x2f: // '/'
            parts.push("/");
            break;
          case 0x62: // 'b'
            parts.push("\b");
            break;
          case 0x66: // 'f'
            parts.push("\f");
            break;
          case 0x6e: // 'n'
            parts.push("\n");
            break;
          case 0x72: // 'r'
            parts.push("\r");
            break;
          case 0x74: // 't'
            parts.push("\t");
            break;
          case 0x75: { // 'u'
            const unit = this.#readHex4();
            if (unit >= 0xd800 && unit <= 0xdbff) {
              if (
                this.#pos + 2 > this.#len ||
                this.#text.charCodeAt(this.#pos) !== 0x5c ||
                this.#text.charCodeAt(this.#pos + 1) !== 0x75
              ) {
                throw new HarnessTransportError(
                  "Unpaired high UTF-16 surrogate escape in JSON string",
                );
              }
              this.#pos += 2;
              const low = this.#readHex4();
              if (low < 0xdc00 || low > 0xdfff) {
                throw new HarnessTransportError(
                  "Invalid low UTF-16 surrogate escape in JSON string",
                );
              }
              parts.push(String.fromCharCode(unit, low));
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              throw new HarnessTransportError(
                "Unpaired low UTF-16 surrogate escape in JSON string",
              );
            } else {
              parts.push(String.fromCharCode(unit));
            }
            break;
          }
          default:
            throw new HarnessTransportError(
              `Invalid escape sequence in JSON string at offset ${this.#pos - 1}`,
            );
        }
        chunkStart = this.#pos;
        continue;
      }

      this.#pos++;
    }

    throw new HarnessTransportError("Unterminated JSON string");
  }

  #parseNumber(): number {
    const start = this.#pos;
    if (this.#pos < this.#len && this.#text.charCodeAt(this.#pos) === 0x2d) {
      this.#pos++;
    }
    if (this.#pos >= this.#len) {
      throw new HarnessTransportError(
        `Malformed JSON number at offset ${start}`,
      );
    }
    const first = this.#text.charCodeAt(this.#pos);
    if (first === 0x30) {
      this.#pos++;
      if (this.#pos < this.#len && isAsciiDigit(this.#text.charCodeAt(this.#pos))) {
        throw new HarnessTransportError(
          `Leading zeros are not permitted in JSON numbers at offset ${start}`,
        );
      }
    } else if (first >= 0x31 && first <= 0x39) {
      this.#pos++;
      while (this.#pos < this.#len && isAsciiDigit(this.#text.charCodeAt(this.#pos))) {
        this.#pos++;
      }
    } else {
      throw new HarnessTransportError(
        `Malformed JSON number at offset ${start}`,
      );
    }

    if (this.#pos < this.#len && this.#text.charCodeAt(this.#pos) === 0x2e) {
      this.#pos++;
      if (this.#pos >= this.#len || !isAsciiDigit(this.#text.charCodeAt(this.#pos))) {
        throw new HarnessTransportError(
          `Malformed fractional JSON number at offset ${start}`,
        );
      }
      while (this.#pos < this.#len && isAsciiDigit(this.#text.charCodeAt(this.#pos))) {
        this.#pos++;
      }
    }

    if (
      this.#pos < this.#len &&
      (this.#text.charCodeAt(this.#pos) === 0x65 ||
        this.#text.charCodeAt(this.#pos) === 0x45)
    ) {
      this.#pos++;
      if (
        this.#pos < this.#len &&
        (this.#text.charCodeAt(this.#pos) === 0x2b ||
          this.#text.charCodeAt(this.#pos) === 0x2d)
      ) {
        this.#pos++;
      }
      if (this.#pos >= this.#len || !isAsciiDigit(this.#text.charCodeAt(this.#pos))) {
        throw new HarnessTransportError(
          `Malformed exponent in JSON number at offset ${start}`,
        );
      }
      while (this.#pos < this.#len && isAsciiDigit(this.#text.charCodeAt(this.#pos))) {
        this.#pos++;
      }
    }

    const num = Number(this.#text.slice(start, this.#pos));
    if (!Number.isFinite(num)) {
      throw new HarnessTransportError(
        `JSON number overflowed finite IEEE-754 range at offset ${start}`,
      );
    }
    return num;
  }

  #parseTrue(): true {
    if (this.#text.startsWith("true", this.#pos)) {
      this.#pos += 4;
      return true;
    }
    throw new HarnessTransportError(
      `Invalid JSON literal at offset ${this.#pos}`,
    );
  }

  #parseFalse(): false {
    if (this.#text.startsWith("false", this.#pos)) {
      this.#pos += 5;
      return false;
    }
    throw new HarnessTransportError(
      `Invalid JSON literal at offset ${this.#pos}`,
    );
  }

  #parseNull(): null {
    if (this.#text.startsWith("null", this.#pos)) {
      this.#pos += 4;
      return null;
    }
    throw new HarnessTransportError(
      `Invalid JSON literal at offset ${this.#pos}`,
    );
  }
}

/**
 * Parse a UTF-8 JSON payload strictly into a top-level plain object,
 * enforcing an optional UTF-8 byte cap, rejecting UTF-8 BOM, and
 * rejecting duplicate keys at every nesting depth.
 */
export function parseStrictJsonObject(
  raw: Buffer | string,
  maxBytes?: number,
): Record<string, unknown> {
  if (maxBytes !== undefined) {
    if (typeof maxBytes !== "number" || !Number.isInteger(maxBytes) || maxBytes < 0) {
      throw new HarnessTransportError("maxBytes must be a non-negative integer");
    }
  }

  let text: string;
  if (Buffer.isBuffer(raw)) {
    if (maxBytes !== undefined && raw.byteLength > maxBytes) {
      throw new HarnessTransportError(
        `JSON payload length (${raw.byteLength} bytes) exceeds limit (${maxBytes} bytes)`,
      );
    }
    if (
      raw.byteLength >= 3 &&
      raw[0] === 0xef &&
      raw[1] === 0xbb &&
      raw[2] === 0xbf
    ) {
      throw new HarnessTransportError("UTF-8 BOM is not permitted in JSON payloads");
    }
    try {
      text = STRICT_UTF8_DECODER.decode(raw);
    } catch {
      throw new HarnessTransportError("Invalid UTF-8 encoding in JSON payload");
    }
  } else if (typeof raw === "string") {
    if (hasUnpairedSurrogate(raw)) {
      throw new HarnessTransportError("Invalid Unicode surrogate in JSON payload");
    }
    const byteLength = Buffer.byteLength(raw, "utf8");
    if (maxBytes !== undefined && byteLength > maxBytes) {
      throw new HarnessTransportError(
        `JSON payload length (${byteLength} bytes) exceeds limit (${maxBytes} bytes)`,
      );
    }
    if (raw.length > 0 && raw.charCodeAt(0) === 0xfeff) {
      throw new HarnessTransportError("UTF-8 BOM is not permitted in JSON payloads");
    }
    text = raw;
  } else {
    throw new HarnessTransportError("JSON input must be a Buffer or string");
  }

  return new Rfc8259StrictParser(text).parseRootObject();
}

function validateSerializableValue(
  value: unknown,
  seen: Set<object>,
  depth: number,
): void {
  if (depth > MAX_JSON_DEPTH) {
    throw new HarnessValidationError("Request payload nesting depth exceeded safe limit");
  }
  if (value === null || typeof value === "boolean") {
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new HarnessValidationError(
        "Non-finite numbers (NaN, Infinity, -Infinity) are prohibited in RFC 8259 JSON",
      );
    }
    return;
  }
  if (typeof value === "string") {
    if (hasUnpairedSurrogate(value)) {
      throw new HarnessValidationError(
        "Request string contains an invalid unpaired UTF-16 surrogate",
      );
    }
    return;
  }
  if (typeof value !== "object") {
    throw new HarnessValidationError(
      `Unsupported value type in JSON payload (${typeof value})`,
    );
  }

  if (seen.has(value)) {
    throw new HarnessValidationError("Circular reference detected in JSON payload");
  }
  seen.add(value);

  if (Array.isArray(value)) {
    for (const item of value) {
      if (item === undefined) {
        throw new HarnessValidationError("Array elements in JSON payload must not be undefined");
      }
      validateSerializableValue(item, seen, depth + 1);
    }
    seen.delete(value);
    return;
  }

  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new HarnessValidationError("JSON object values must be plain objects");
  }

  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (hasUnpairedSurrogate(k)) {
      throw new HarnessValidationError(
        "Object key contains an invalid unpaired UTF-16 surrogate",
      );
    }
    if (v !== undefined) {
      validateSerializableValue(v, seen, depth + 1);
    }
  }
  seen.delete(value);
}

/**
 * Serialize a payload to UTF-8 JSON bytes while enforcing strict RFC 8259
 * compatibility and rejecting payloads exceeding `maxBytes` (default 32 KiB).
 */
export function serializeBoundedJson(
  payload: unknown,
  maxBytes: number = MAX_REQUEST_BYTES,
): Buffer {
  if (typeof maxBytes !== "number" || !Number.isInteger(maxBytes) || maxBytes <= 0) {
    throw new HarnessValidationError("maxBytes must be a positive integer");
  }
  if (payload === undefined) {
    throw new HarnessValidationError("JSON payload must not be undefined");
  }

  validateSerializableValue(payload, new Set<object>(), 0);

  const serialized = JSON.stringify(payload);
  if (typeof serialized !== "string") {
    throw new HarnessValidationError("Failed to serialize request payload to JSON");
  }

  const encoded = Buffer.from(serialized, "utf8");
  if (encoded.byteLength > maxBytes) {
    throw new HarnessValidationError(
      `Serialized request payload (${encoded.byteLength} bytes) exceeds ${maxBytes} byte limit`,
    );
  }
  return encoded;
}
