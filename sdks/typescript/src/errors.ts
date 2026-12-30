/**
 * Fail-closed error hierarchy for the AI Harness TypeScript SDK.
 *
 * Security invariant: Error instances never echo or retain raw prompts,
 * action notes, or Bearer tokens in messages, details, or serialized output.
 */

const BEARER_PATTERN = /\bBearer\s+[^\s"',;]+/gi;
const CONTROL_CHAR_PATTERN = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;
const MAX_ERROR_MESSAGE_CHARS = 1024;
const MAX_SANITIZE_DEPTH = 8;

const SENSITIVE_DETAIL_KEYS = new Set<string>([
  "prompt",
  "note",
  "input",
  "token",
  "access_token",
  "refresh_token",
  "authorization",
  "secret",
  "password",
  "private_key",
  "key",
]);

export interface RedactionContext {
  readonly tokens?: readonly string[] | undefined;
  readonly payloads?: readonly string[] | undefined;
}

/**
 * Scrub Bearer credentials, control characters, and caller-supplied secrets
 * from an untrusted text string.
 */
export function redactSensitiveText(
  text: string,
  context?: RedactionContext,
): string {
  let cleaned = text.replace(BEARER_PATTERN, "Bearer [REDACTED]");

  if (context?.tokens !== undefined) {
    for (const tok of context.tokens) {
      if (typeof tok === "string" && tok.length > 0) {
        if (cleaned === tok || tok.length >= 4) {
          cleaned = cleaned.split(tok).join("[REDACTED]");
        }
      }
    }
  }

  if (context?.payloads !== undefined) {
    for (const secret of context.payloads) {
      if (typeof secret === "string" && secret.length > 0) {
        if (cleaned === secret) {
          cleaned = "[REDACTED]";
        } else if (secret.length >= 6 && cleaned.includes(secret)) {
          cleaned = cleaned.split(secret).join("[REDACTED]");
        }
      }
    }
  }

  cleaned = cleaned.replace(CONTROL_CHAR_PATTERN, "");
  if (cleaned.length > MAX_ERROR_MESSAGE_CHARS) {
    cleaned = `${cleaned.slice(0, MAX_ERROR_MESSAGE_CHARS)}...`;
  }
  return cleaned;
}

/**
 * Recursively sanitize an untrusted API error `detail` structure so raw
 * request inputs, prompts, notes, or credentials can never leak.
 */
export function sanitizeErrorDetail(
  detail: unknown,
  context?: RedactionContext,
  depth = 0,
): unknown {
  if (depth > MAX_SANITIZE_DEPTH) {
    return "[TRUNCATED]";
  }
  if (detail === null || detail === undefined) {
    return null;
  }
  if (typeof detail === "string") {
    return redactSensitiveText(detail, context);
  }
  if (typeof detail === "number") {
    return Number.isFinite(detail) ? detail : null;
  }
  if (typeof detail === "boolean") {
    return detail;
  }
  if (Array.isArray(detail)) {
    return detail.slice(0, 64).map((item) => sanitizeErrorDetail(item, context, depth + 1));
  }
  if (typeof detail === "object") {
    const out: Record<string, unknown> = {};
    const entries = Object.entries(detail as Record<string, unknown>).slice(0, 64);
    for (const [key, value] of entries) {
      if (SENSITIVE_DETAIL_KEYS.has(key.toLowerCase())) {
        continue;
      }
      const safeKey = redactSensitiveText(key, context);
      Object.defineProperty(out, safeKey, {
        value: sanitizeErrorDetail(value, context, depth + 1),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }
  return "[REDACTED]";
}

/**
 * Base error class for all AI Harness SDK exceptions.
 */
export class HarnessError extends Error {
  constructor(message: string, context?: RedactionContext) {
    super(redactSensitiveText(message, context));
    this.name = new.target.name;
    Object.setPrototypeOf(this, new.target.prototype);
  }

  toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      message: this.message,
    };
  }
}

/**
 * Raised when client configuration is invalid or insecure (e.g., plain HTTP,
 * placeholder hostname, embedded URL credentials, invalid TLS options, or
 * malformed token returned by `getToken()`).
 */
export class HarnessConfigError extends HarnessError {}

/**
 * Raised when client-side request parameters fail schema checks or exceed
 * the 32 KiB maximum serialized UTF-8 byte cap before network transmission.
 */
export class HarnessValidationError extends HarnessError {}

/**
 * Raised on transport, TLS verification, timeout/abort, rejected 3xx redirect,
 * missing `Cache-Control: no-store`, oversized response, duplicate JSON key,
 * or malformed response schema.
 */
export class HarnessTransportError extends HarnessError {
  readonly statusCode: number | null;

  constructor(
    message: string,
    statusCode: number | null = null,
    context?: RedactionContext,
  ) {
    super(message, context);
    this.statusCode = statusCode;
  }

  toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      message: this.message,
      statusCode: this.statusCode,
    };
  }
}

/**
 * Raised when the AI Harness HTTPS API returns a 4xx or 5xx error status.
 * Never retains or exposes raw prompts, notes, or Bearer tokens.
 */
export class HarnessAPIError extends HarnessError {
  readonly statusCode: number;
  readonly errorCode: string;
  readonly detail: unknown;

  constructor(
    statusCode: number,
    errorCode: string,
    detail: unknown,
    context?: RedactionContext,
  ) {
    const safeCode = redactSensitiveText(errorCode, context).trim() || `http_${statusCode}`;
    const safeDetail = sanitizeErrorDetail(detail, context);
    const detailSuffix =
      typeof safeDetail === "string" && safeDetail.length > 0 ? `: ${safeDetail}` : "";
    super(`Harness API error (${statusCode} ${safeCode})${detailSuffix}`, context);
    this.statusCode = statusCode;
    this.errorCode = safeCode;
    this.detail = safeDetail;
  }

  toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      statusCode: this.statusCode,
      errorCode: this.errorCode,
      detail: this.detail,
      message: this.message,
    };
  }
}
