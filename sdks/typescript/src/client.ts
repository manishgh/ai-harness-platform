/**
 * Zero-dependency HTTPS / mutual-TLS client for the AI Harness Platform (Release 1).
 *
 * Enforces:
 * - Strict `https://` base URLs (rejects `http://`, credentials, fragments, and placeholder hosts)
 * - TLS 1.2+ with `rejectUnauthorized: true`, custom CA support, and optional mTLS (`cert` + `key`)
 * - Fresh per-request Bearer token retrieval with strict visible-ASCII validation
 * - 32 KiB client-side request byte cap before network transmission
 * - Explicit 3xx redirect rejection (zero automatic redirects) and zero automatic retries
 * - Streaming response byte cap (`maxResponseBytes`, default 128 KiB)
 * - `Cache-Control: no-store` enforcement on `/v1/` 2xx responses when `requireNoStore` is enabled
 * - Strict RFC 8259 duplicate-key JSON rejection and fail-closed response schema validation
 */

import type { IncomingHttpHeaders, IncomingMessage } from "node:http";
import * as https from "node:https";
import * as tls from "node:tls";

import {
  HarnessAPIError,
  HarnessConfigError,
  HarnessTransportError,
  HarnessValidationError,
  type RedactionContext,
} from "./errors.ts";
import {
  DEFAULT_MAX_RESPONSE_BYTES,
  MAX_REQUEST_BYTES,
  parseStrictJsonObject,
  serializeBoundedJson,
} from "./strict_json.ts";
import {
  ACTION_STATUSES,
  INTERNAL_NOTE_ACTION,
  KNOWLEDGE_ROUTE,
  type ActionInspectionResponse,
  type ActionListOptions,
  type ActionListResponse,
  type ActionProposalRequest,
  type ActionProposalResponse,
  type ActionProposalResult,
  type ActionResolveRequest,
  type ActionResolveResponse,
  type ActionReviewRequest,
  type ActionReviewResponse,
  type ActionStatus,
  type ActionSummaryItem,
  type AuditEventItem,
  type AuditEventListOptions,
  type AuditEventListResponse,
  type HarnessClientOptions,
  type HealthResponse,
  type InferenceRequest,
  type InferenceResponse,
  type ReadinessResponse,
  type TokenProvider,
} from "./types.ts";

export const DEFAULT_TIMEOUT_MS = 10_000;

const MAX_IDENTIFIER_CHARS = 256;
const MAX_PROMPT_CHARS = 32_768;
const MAX_NOTE_CHARS = 32_768;
const MAX_REASON_CHARS = 2_048;
const MAX_OUTPUT_CHARS = 262_144;
const MAX_TOKEN_CHARS = 16_384;

const PLACEHOLDER_HOSTS = new Set<string>([
  "example.invalid",
  "invalid",
  "replace-me",
  "replace_me",
  "changeme",
  "placeholder",
  "todo",
  "tbd",
]);

const PLACEHOLDER_LABELS = new Set<string>([
  "replace-me",
  "replace_me",
  "changeme",
  "placeholder",
  "todo",
]);

const ACTION_STATUS_SET = new Set<string>(ACTION_STATUSES);

const INFERENCE_REQUEST_KEYS = new Set<string>(["run_id", "route", "prompt"]);
const INFERENCE_RESPONSE_KEYS = new Set<string>([
  "run_id",
  "route",
  "output",
  "policy_version",
  "provider",
  "model",
  "region",
  "data_classification",
  "cached",
]);

const ACTION_PROPOSAL_REQUEST_KEYS = new Set<string>([
  "run_id",
  "idempotency_key",
  "action_type",
  "target_id",
  "ticket_revision",
  "note",
]);
const ACTION_PROPOSAL_RESPONSE_KEYS = new Set<string>([
  "action_id",
  "idempotency_key",
  "status",
  "action_type",
  "target_id",
  "ticket_revision",
  "actor",
  "policy_version",
  "effect_fingerprint",
  "expires_at",
  "created_at",
]);

const ACTION_INSPECTION_RESPONSE_KEYS = new Set<string>([
  "action_id",
  "idempotency_key",
  "status",
  "action_type",
  "target_id",
  "ticket_revision",
  "note",
  "actor",
  "reviewer",
  "policy_version",
  "effect_fingerprint",
  "receipt_id",
  "reason",
  "expires_at",
  "created_at",
  "updated_at",
]);

const ACTION_REVIEW_REQUEST_KEYS = new Set<string>([
  "decision",
  "effect_fingerprint",
  "policy_version",
  "reason",
]);
const ACTION_REVIEW_RESPONSE_KEYS = new Set<string>([
  "action_id",
  "status",
  "reviewer",
  "policy_version",
  "effect_fingerprint",
  "reviewed_at",
]);

const ACTION_SUMMARY_ITEM_KEYS = new Set<string>([
  "action_id",
  "idempotency_key",
  "status",
  "action_type",
  "target_id",
  "ticket_revision",
  "actor",
  "reviewer",
  "policy_version",
  "effect_fingerprint",
  "receipt_id",
  "reason",
  "reconcile_attempts",
  "manual_resolver_1",
  "manual_resolver_2",
  "expires_at",
  "dispatch_expires_at",
  "created_at",
  "updated_at",
]);

const ACTION_LIST_RESPONSE_KEYS = new Set<string>(["items", "next_cursor"]);

const ACTION_RESOLVE_REQUEST_KEYS = new Set<string>([
  "outcome",
  "effect_fingerprint",
  "receipt_id",
  "resolution_note",
]);

const ACTION_RESOLVE_RESPONSE_KEYS = new Set<string>([
  "action_id",
  "status",
  "manual_resolver_1",
  "manual_resolver_2",
  "receipt_id",
  "resolution_note",
  "awaiting_second_operator",
  "updated_at",
]);

const AUDIT_EVENT_ITEM_KEYS = new Set<string>([
  "event_id",
  "event_uuid",
  "occurred_at",
  "tenant",
  "actor_role",
  "event_type",
  "run_id",
  "action_id",
  "subject",
  "policy_version",
  "effect_fingerprint",
  "outcome",
  "metadata",
]);

const AUDIT_EVENT_LIST_RESPONSE_KEYS = new Set<string>([
  "items",
  "next_since_event_id",
]);

/**
 * Validate and normalize an HTTPS base URL.
 *
 * Rejects plain `http://` (including loopback), embedded credentials, fragments,
 * query strings, whitespace/control characters, invalid ports, and placeholder hosts.
 * Permits `https://127.0.0.1` and `https://localhost` for local TLS/mTLS testing.
 */
export function validateHttpsBaseUrl(rawUrl: string): string {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    throw new HarnessConfigError("baseUrl must be a non-empty URL string");
  }
  if (rawUrl !== rawUrl.trim()) {
    throw new HarnessConfigError("baseUrl must not contain leading or trailing whitespace");
  }
  for (let i = 0; i < rawUrl.length; i++) {
    const code = rawUrl.charCodeAt(i);
    if (code <= 32 || code === 127) {
      throw new HarnessConfigError(
        "baseUrl must not contain whitespace or control characters",
      );
    }
  }

  if (rawUrl.includes("#")) {
    throw new HarnessConfigError("baseUrl must not contain a URL fragment");
  }
  if (rawUrl.includes("?")) {
    throw new HarnessConfigError("baseUrl must not contain query parameters");
  }

  // Check raw scheme and authority before WHATWG URL normalization so empty
  // credentials (`https://@host` or `https://:@host`) and `:0` ports are caught.
  const schemeSep = rawUrl.indexOf("://");
  if (schemeSep <= 0) {
    throw new HarnessConfigError("baseUrl must use https:// scheme");
  }
  const rawScheme = rawUrl.slice(0, schemeSep).toLowerCase();
  if (rawScheme === "http") {
    throw new HarnessConfigError("baseUrl must use https://; plain http:// is prohibited");
  }
  if (rawScheme !== "https") {
    throw new HarnessConfigError("baseUrl must use https:// scheme");
  }

  const afterScheme = rawUrl.slice(schemeSep + 3);
  const slashIdx = afterScheme.indexOf("/");
  const authority = slashIdx >= 0 ? afterScheme.slice(0, slashIdx) : afterScheme;
  if (authority.length === 0) {
    throw new HarnessConfigError("baseUrl must include a non-empty host");
  }
  if (authority.includes("@")) {
    throw new HarnessConfigError("baseUrl must not embed credentials in URL");
  }

  // Extract explicit port from authority (handling IPv6 `[::1]:8443` safely)
  let portSegment: string | undefined;
  if (authority.startsWith("[")) {
    const closeBracket = authority.indexOf("]");
    if (closeBracket < 0) {
      throw new HarnessConfigError("baseUrl contains an invalid IPv6 host literal");
    }
    const rest = authority.slice(closeBracket + 1);
    if (rest.startsWith(":")) {
      portSegment = rest.slice(1);
    } else if (rest.length > 0) {
      throw new HarnessConfigError("baseUrl contains an invalid host authority");
    }
  } else {
    const colonIdx = authority.indexOf(":");
    if (colonIdx >= 0) {
      if (authority.indexOf(":", colonIdx + 1) >= 0) {
        throw new HarnessConfigError("IPv6 literal in baseUrl must be enclosed in brackets");
      }
      portSegment = authority.slice(colonIdx + 1);
    }
  }

  if (portSegment !== undefined) {
    if (!/^\d+$/.test(portSegment)) {
      throw new HarnessConfigError("baseUrl contains an invalid TCP port");
    }
    const portNum = Number(portSegment);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new HarnessConfigError("baseUrl TCP port must be between 1 and 65535");
    }
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new HarnessConfigError("baseUrl is not a valid HTTPS URL");
  }

  if (parsed.protocol !== "https:") {
    throw new HarnessConfigError("baseUrl must use https:// scheme");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new HarnessConfigError("baseUrl must not embed credentials in URL");
  }
  if (parsed.hash !== "") {
    throw new HarnessConfigError("baseUrl must not contain a URL fragment");
  }

  const rawHostname = parsed.hostname;
  if (!rawHostname) {
    throw new HarnessConfigError("baseUrl must include a non-empty host");
  }

  const bareHost =
    rawHostname.startsWith("[") && rawHostname.endsWith("]")
      ? rawHostname.slice(1, -1)
      : rawHostname;
  const hostNorm = bareHost.toLowerCase().replace(/\.+$/, "");
  if (!hostNorm) {
    throw new HarnessConfigError("baseUrl must include a valid host");
  }

  const labels = hostNorm.split(".");
  if (
    PLACEHOLDER_HOSTS.has(hostNorm) ||
    hostNorm.endsWith(".invalid") ||
    labels.some((label) => PLACEHOLDER_LABELS.has(label))
  ) {
    throw new HarnessConfigError(
      `baseUrl uses an unconfigured placeholder host (${rawHostname})`,
    );
  }

  const cleanPath =
    parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${cleanPath}`;
}

function validatePemMaterial(value: string | Buffer, optionName: string): void {
  if (typeof value === "string") {
    if (value.trim().length === 0) {
      throw new HarnessConfigError(`${optionName} must not be empty`);
    }
    return;
  }
  if (Buffer.isBuffer(value)) {
    if (value.byteLength === 0) {
      throw new HarnessConfigError(`${optionName} Buffer must not be empty`);
    }
    return;
  }
  throw new HarnessConfigError(`${optionName} must be a PEM string or Buffer`);
}

function validateVisibleAsciiToken(token: unknown): string {
  if (typeof token !== "string" || token.length === 0) {
    throw new HarnessConfigError(
      "Token returned by getToken() must be a non-empty ASCII string",
    );
  }
  if (token.length > MAX_TOKEN_CHARS) {
    throw new HarnessConfigError(
      `Token returned by getToken() exceeds maximum length (${MAX_TOKEN_CHARS})`,
    );
  }
  for (let i = 0; i < token.length; i++) {
    const code = token.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) {
      throw new HarnessConfigError(
        "Token returned by getToken() must contain only visible ASCII characters without whitespace or control characters",
      );
    }
  }
  return token;
}

function assertPlainObject(
  value: unknown,
  label: string,
  ErrorClass: typeof HarnessValidationError | typeof HarnessTransportError,
): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new ErrorClass(`${label} must be a JSON object`);
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new ErrorClass(`${label} must be a plain object`);
  }
  return value as Record<string, unknown>;
}

function assertExactAllowedKeys(
  obj: Record<string, unknown>,
  allowedKeys: ReadonlySet<string>,
  label: string,
  ErrorClass: typeof HarnessValidationError | typeof HarnessTransportError,
): void {
  for (const key of Object.keys(obj)) {
    if (!allowedKeys.has(key)) {
      throw new ErrorClass(`Unexpected field '${key}' in ${label}`);
    }
  }
}

function validateIdentifierField(
  value: unknown,
  fieldName: string,
  ErrorClass: typeof HarnessValidationError | typeof HarnessTransportError,
): string {
  if (typeof value !== "string") {
    throw new ErrorClass(`${fieldName} must be a string`);
  }
  if (value.length < 1 || value.length > MAX_IDENTIFIER_CHARS) {
    throw new ErrorClass(
      `${fieldName} length must be between 1 and ${MAX_IDENTIFIER_CHARS} characters`,
    );
  }
  if (value.trim().length === 0) {
    throw new ErrorClass(`${fieldName} must not be blank`);
  }
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 32 || code === 127) {
      throw new ErrorClass(`${fieldName} must not contain control characters`);
    }
  }
  return value;
}

function validateTextField(
  value: unknown,
  fieldName: string,
  maxChars: number,
  requireNonBlank: boolean,
  ErrorClass: typeof HarnessValidationError | typeof HarnessTransportError,
): string {
  if (typeof value !== "string") {
    throw new ErrorClass(`${fieldName} must be a string`);
  }
  if (value.length < 1 || value.length > maxChars) {
    throw new ErrorClass(
      `${fieldName} length must be between 1 and ${maxChars} characters`,
    );
  }
  if (requireNonBlank && value.trim().length === 0) {
    throw new ErrorClass(`${fieldName} must not be blank`);
  }
  if (value.includes("\u0000")) {
    throw new ErrorClass(`${fieldName} must not contain NUL bytes`);
  }
  return value;
}

function validateActionIdParam(actionId: unknown): string {
  const id = validateIdentifierField(actionId, "actionId", HarnessValidationError);
  if (id.includes("/") || id.includes("\\")) {
    throw new HarnessValidationError("actionId must not contain path separators");
  }
  if (id === "." || id === "..") {
    throw new HarnessValidationError("actionId must not be a relative dot segment");
  }
  return encodeURIComponent(id);
}

function validateActionStatusField(
  value: unknown,
  ErrorClass: typeof HarnessValidationError | typeof HarnessTransportError,
): ActionStatus {
  if (typeof value !== "string" || !ACTION_STATUS_SET.has(value)) {
    throw new ErrorClass("Invalid action status in response");
  }
  return value as ActionStatus;
}

function hasNoStoreCacheControl(headerValue: string | string[] | undefined): boolean {
  if (headerValue === undefined) {
    return false;
  }
  const combined = Array.isArray(headerValue) ? headerValue.join(",") : headerValue;
  const directives = combined.split(",");
  for (const rawDirective of directives) {
    const token = rawDirective.trim().split("=")[0]?.trim().toLowerCase();
    if (token === "no-store") {
      return true;
    }
  }
  return false;
}

function validateInferenceResponse(obj: Record<string, unknown>): InferenceResponse {
  assertExactAllowedKeys(obj, INFERENCE_RESPONSE_KEYS, "InferenceResponse", HarnessTransportError);
  const run_id = validateIdentifierField(obj["run_id"], "run_id", HarnessTransportError);
  if (obj["route"] !== KNOWLEDGE_ROUTE) {
    throw new HarnessTransportError("InferenceResponse route did not match 'knowledge.v1'");
  }
  const output = validateTextField(
    obj["output"],
    "output",
    MAX_OUTPUT_CHARS,
    false,
    HarnessTransportError,
  );
  const policy_version = validateIdentifierField(
    obj["policy_version"],
    "policy_version",
    HarnessTransportError,
  );
  const provider = validateIdentifierField(obj["provider"], "provider", HarnessTransportError);
  const model = validateIdentifierField(obj["model"], "model", HarnessTransportError);
  const region = validateIdentifierField(obj["region"], "region", HarnessTransportError);
  const data_classification = validateIdentifierField(
    obj["data_classification"],
    "data_classification",
    HarnessTransportError,
  );
  const cached = obj["cached"];
  if (typeof cached !== "boolean") {
    throw new HarnessTransportError("InferenceResponse cached field must be a boolean");
  }

  return {
    run_id,
    route: KNOWLEDGE_ROUTE,
    output,
    policy_version,
    provider,
    model,
    region,
    data_classification,
    cached,
  };
}

function validateActionProposalResponse(
  obj: Record<string, unknown>,
): ActionProposalResponse {
  assertExactAllowedKeys(
    obj,
    ACTION_PROPOSAL_RESPONSE_KEYS,
    "ActionProposalResponse",
    HarnessTransportError,
  );
  return {
    action_id: validateIdentifierField(obj["action_id"], "action_id", HarnessTransportError),
    idempotency_key: validateIdentifierField(
      obj["idempotency_key"],
      "idempotency_key",
      HarnessTransportError,
    ),
    status: validateActionStatusField(obj["status"], HarnessTransportError),
    action_type: validateIdentifierField(
      obj["action_type"],
      "action_type",
      HarnessTransportError,
    ),
    target_id: validateIdentifierField(obj["target_id"], "target_id", HarnessTransportError),
    ticket_revision: validateIdentifierField(
      obj["ticket_revision"],
      "ticket_revision",
      HarnessTransportError,
    ),
    actor: validateIdentifierField(obj["actor"], "actor", HarnessTransportError),
    policy_version: validateIdentifierField(
      obj["policy_version"],
      "policy_version",
      HarnessTransportError,
    ),
    effect_fingerprint: validateIdentifierField(
      obj["effect_fingerprint"],
      "effect_fingerprint",
      HarnessTransportError,
    ),
    expires_at: validateIdentifierField(obj["expires_at"], "expires_at", HarnessTransportError),
    created_at: validateIdentifierField(obj["created_at"], "created_at", HarnessTransportError),
  };
}

function validateOptionalIdentifier(
  value: unknown,
  fieldName: string,
): string | null {
  if (value === undefined || value === null) {
    return null;
  }
  return validateIdentifierField(value, fieldName, HarnessTransportError);
}

function validateOptionalReason(value: unknown): string | null {
  if (value === undefined || value === null) {
    return null;
  }
  return validateTextField(value, "reason", MAX_REASON_CHARS, true, HarnessTransportError);
}

function validateActionInspectionResponse(
  obj: Record<string, unknown>,
): ActionInspectionResponse {
  assertExactAllowedKeys(
    obj,
    ACTION_INSPECTION_RESPONSE_KEYS,
    "ActionInspectionResponse",
    HarnessTransportError,
  );
  return {
    action_id: validateIdentifierField(obj["action_id"], "action_id", HarnessTransportError),
    idempotency_key: validateIdentifierField(
      obj["idempotency_key"],
      "idempotency_key",
      HarnessTransportError,
    ),
    status: validateActionStatusField(obj["status"], HarnessTransportError),
    action_type: validateIdentifierField(
      obj["action_type"],
      "action_type",
      HarnessTransportError,
    ),
    target_id: validateIdentifierField(obj["target_id"], "target_id", HarnessTransportError),
    ticket_revision: validateIdentifierField(
      obj["ticket_revision"],
      "ticket_revision",
      HarnessTransportError,
    ),
    note: validateTextField(obj["note"], "note", MAX_NOTE_CHARS, true, HarnessTransportError),
    actor: validateIdentifierField(obj["actor"], "actor", HarnessTransportError),
    reviewer: validateOptionalIdentifier(obj["reviewer"], "reviewer"),
    policy_version: validateIdentifierField(
      obj["policy_version"],
      "policy_version",
      HarnessTransportError,
    ),
    effect_fingerprint: validateIdentifierField(
      obj["effect_fingerprint"],
      "effect_fingerprint",
      HarnessTransportError,
    ),
    receipt_id: validateOptionalIdentifier(obj["receipt_id"], "receipt_id"),
    reason: validateOptionalReason(obj["reason"]),
    expires_at: validateIdentifierField(obj["expires_at"], "expires_at", HarnessTransportError),
    created_at: validateIdentifierField(obj["created_at"], "created_at", HarnessTransportError),
    updated_at: validateIdentifierField(obj["updated_at"], "updated_at", HarnessTransportError),
  };
}

function validateActionReviewResponse(obj: Record<string, unknown>): ActionReviewResponse {
  assertExactAllowedKeys(
    obj,
    ACTION_REVIEW_RESPONSE_KEYS,
    "ActionReviewResponse",
    HarnessTransportError,
  );
  return {
    action_id: validateIdentifierField(obj["action_id"], "action_id", HarnessTransportError),
    status: validateActionStatusField(obj["status"], HarnessTransportError),
    reviewer: validateIdentifierField(obj["reviewer"], "reviewer", HarnessTransportError),
    policy_version: validateIdentifierField(
      obj["policy_version"],
      "policy_version",
      HarnessTransportError,
    ),
    effect_fingerprint: validateIdentifierField(
      obj["effect_fingerprint"],
      "effect_fingerprint",
      HarnessTransportError,
    ),
    reviewed_at: validateIdentifierField(
      obj["reviewed_at"],
      "reviewed_at",
      HarnessTransportError,
    ),
  };
}

function validateNonNegativeInt(
  value: unknown,
  fieldName: string,
  ErrorClass: typeof HarnessValidationError | typeof HarnessTransportError,
): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new ErrorClass(`${fieldName} must be a non-negative integer`);
  }
  return value;
}

function validateActionSummaryItem(raw: unknown): ActionSummaryItem {
  const obj = assertPlainObject(raw, "ActionSummaryItem", HarnessTransportError);
  assertExactAllowedKeys(
    obj,
    ACTION_SUMMARY_ITEM_KEYS,
    "ActionSummaryItem",
    HarnessTransportError,
  );
  return {
    action_id: validateIdentifierField(obj["action_id"], "action_id", HarnessTransportError),
    idempotency_key: validateIdentifierField(
      obj["idempotency_key"],
      "idempotency_key",
      HarnessTransportError,
    ),
    status: validateActionStatusField(obj["status"], HarnessTransportError),
    action_type: validateIdentifierField(obj["action_type"], "action_type", HarnessTransportError),
    target_id: validateIdentifierField(obj["target_id"], "target_id", HarnessTransportError),
    ticket_revision: validateIdentifierField(
      obj["ticket_revision"],
      "ticket_revision",
      HarnessTransportError,
    ),
    actor: validateIdentifierField(obj["actor"], "actor", HarnessTransportError),
    reviewer: validateOptionalIdentifier(obj["reviewer"], "reviewer"),
    policy_version: validateIdentifierField(
      obj["policy_version"],
      "policy_version",
      HarnessTransportError,
    ),
    effect_fingerprint: validateIdentifierField(
      obj["effect_fingerprint"],
      "effect_fingerprint",
      HarnessTransportError,
    ),
    receipt_id: validateOptionalIdentifier(obj["receipt_id"], "receipt_id"),
    reason: validateOptionalReason(obj["reason"]),
    reconcile_attempts: validateNonNegativeInt(
      obj["reconcile_attempts"] ?? 0,
      "reconcile_attempts",
      HarnessTransportError,
    ),
    manual_resolver_1: validateOptionalIdentifier(obj["manual_resolver_1"], "manual_resolver_1"),
    manual_resolver_2: validateOptionalIdentifier(obj["manual_resolver_2"], "manual_resolver_2"),
    expires_at: validateIdentifierField(obj["expires_at"], "expires_at", HarnessTransportError),
    dispatch_expires_at: validateOptionalIdentifier(
      obj["dispatch_expires_at"],
      "dispatch_expires_at",
    ),
    created_at: validateIdentifierField(obj["created_at"], "created_at", HarnessTransportError),
    updated_at: validateIdentifierField(obj["updated_at"], "updated_at", HarnessTransportError),
  };
}

function validateActionListResponse(obj: Record<string, unknown>): ActionListResponse {
  assertExactAllowedKeys(
    obj,
    ACTION_LIST_RESPONSE_KEYS,
    "ActionListResponse",
    HarnessTransportError,
  );
  const rawItems = obj["items"];
  if (!Array.isArray(rawItems)) {
    throw new HarnessTransportError("ActionListResponse 'items' must be an array");
  }
  return {
    items: rawItems.map((it) => validateActionSummaryItem(it)),
    next_cursor: validateOptionalIdentifier(obj["next_cursor"], "next_cursor"),
  };
}

function validateActionResolveResponse(obj: Record<string, unknown>): ActionResolveResponse {
  assertExactAllowedKeys(
    obj,
    ACTION_RESOLVE_RESPONSE_KEYS,
    "ActionResolveResponse",
    HarnessTransportError,
  );
  const awaiting = obj["awaiting_second_operator"];
  if (typeof awaiting !== "boolean") {
    throw new HarnessTransportError(
      "ActionResolveResponse 'awaiting_second_operator' must be a boolean",
    );
  }
  const rawNote = obj["resolution_note"];
  const resolution_note =
    rawNote === undefined || rawNote === null
      ? null
      : validateTextField(rawNote, "resolution_note", MAX_REASON_CHARS, true, HarnessTransportError);
  return {
    action_id: validateIdentifierField(obj["action_id"], "action_id", HarnessTransportError),
    status: validateActionStatusField(obj["status"], HarnessTransportError),
    manual_resolver_1: validateIdentifierField(
      obj["manual_resolver_1"],
      "manual_resolver_1",
      HarnessTransportError,
    ),
    manual_resolver_2: validateOptionalIdentifier(obj["manual_resolver_2"], "manual_resolver_2"),
    receipt_id: validateOptionalIdentifier(obj["receipt_id"], "receipt_id"),
    resolution_note,
    awaiting_second_operator: awaiting,
    updated_at: validateIdentifierField(obj["updated_at"], "updated_at", HarnessTransportError),
  };
}

function validateAuditEventItem(raw: unknown): AuditEventItem {
  const obj = assertPlainObject(raw, "AuditEventItem", HarnessTransportError);
  assertExactAllowedKeys(obj, AUDIT_EVENT_ITEM_KEYS, "AuditEventItem", HarnessTransportError);
  const rawMeta = obj["metadata"] ?? {};
  const metadata = assertPlainObject(rawMeta, "AuditEventItem.metadata", HarnessTransportError);
  return {
    event_id: validateNonNegativeInt(obj["event_id"], "event_id", HarnessTransportError),
    event_uuid: validateIdentifierField(obj["event_uuid"], "event_uuid", HarnessTransportError),
    occurred_at: validateIdentifierField(obj["occurred_at"], "occurred_at", HarnessTransportError),
    tenant: validateIdentifierField(obj["tenant"], "tenant", HarnessTransportError),
    actor_role: validateIdentifierField(obj["actor_role"], "actor_role", HarnessTransportError),
    event_type: validateIdentifierField(obj["event_type"], "event_type", HarnessTransportError),
    run_id: validateOptionalIdentifier(obj["run_id"], "run_id"),
    action_id: validateOptionalIdentifier(obj["action_id"], "action_id"),
    subject: validateOptionalIdentifier(obj["subject"], "subject"),
    policy_version: validateOptionalIdentifier(obj["policy_version"], "policy_version"),
    effect_fingerprint: validateOptionalIdentifier(
      obj["effect_fingerprint"],
      "effect_fingerprint",
    ),
    outcome: validateIdentifierField(obj["outcome"], "outcome", HarnessTransportError),
    metadata,
  };
}

function validateAuditEventListResponse(obj: Record<string, unknown>): AuditEventListResponse {
  assertExactAllowedKeys(
    obj,
    AUDIT_EVENT_LIST_RESPONSE_KEYS,
    "AuditEventListResponse",
    HarnessTransportError,
  );
  const rawItems = obj["items"];
  if (!Array.isArray(rawItems)) {
    throw new HarnessTransportError("AuditEventListResponse 'items' must be an array");
  }
  const rawNext = obj["next_since_event_id"];
  const next_since_event_id =
    rawNext === undefined || rawNext === null
      ? null
      : validateNonNegativeInt(rawNext, "next_since_event_id", HarnessTransportError);
  return {
    items: rawItems.map((it) => validateAuditEventItem(it)),
    next_since_event_id,
  };
}

function validateHealthResponse(obj: Record<string, unknown>): HealthResponse {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v !== "string") {
      throw new HarnessTransportError(
        `HealthResponse field '${k}' must be a string`,
      );
    }
    Object.defineProperty(out, k, {
      value: v,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  const status = out["status"];
  if (typeof status !== "string" || status.trim().length === 0) {
    throw new HarnessTransportError("HealthResponse missing non-empty 'status' string");
  }
  return { ...out, status };
}

function validateReadinessResponse(obj: Record<string, unknown>): ReadinessResponse {
  const status = obj["status"];
  if (typeof status !== "string" || status.trim().length === 0) {
    throw new HarnessTransportError("ReadinessResponse missing non-empty 'status' string");
  }
  return { ...obj, status };
}

interface RawHttpResult {
  readonly statusCode: number;
  readonly headers: IncomingHttpHeaders;
  readonly body: Buffer;
}

interface RequestExecutionOptions {
  readonly method: "GET" | "POST";
  readonly path: string;
  readonly body?: Buffer | undefined;
  readonly isProtected: boolean;
  readonly expectedStatuses: readonly number[];
  readonly signal?: AbortSignal | undefined;
  readonly payloadSecrets?: readonly string[] | undefined;
}

/**
 * Hardened TypeScript HTTPS client for the AI Harness Platform (Release 1).
 */
export class HarnessClient {
  readonly #baseUrl: string;
  readonly #getToken: TokenProvider;
  readonly #timeoutMs: number;
  readonly #maxResponseBytes: number;
  readonly #requireNoStore: boolean;
  readonly #agent: https.Agent;

  constructor(options: HarnessClientOptions) {
    if (options === null || typeof options !== "object" || Array.isArray(options)) {
      throw new HarnessConfigError("HarnessClientOptions must be a configuration object");
    }

    this.#baseUrl = validateHttpsBaseUrl(options.baseUrl);

    if (typeof options.getToken !== "function") {
      throw new HarnessConfigError("getToken must be a function returning a Bearer JWT");
    }
    this.#getToken = options.getToken;

    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new HarnessConfigError("timeoutMs must be a finite positive number");
    }
    this.#timeoutMs = timeoutMs;

    const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    if (
      typeof maxResponseBytes !== "number" ||
      !Number.isInteger(maxResponseBytes) ||
      maxResponseBytes <= 0
    ) {
      throw new HarnessConfigError("maxResponseBytes must be a positive integer");
    }
    this.#maxResponseBytes = maxResponseBytes;

    const requireNoStore = options.requireNoStore ?? true;
    if (typeof requireNoStore !== "boolean") {
      throw new HarnessConfigError("requireNoStore must be a boolean");
    }
    this.#requireNoStore = requireNoStore;

    if (options.ca !== undefined) {
      validatePemMaterial(options.ca, "ca");
    }

    const hasCert = options.cert !== undefined;
    const hasKey = options.key !== undefined;
    if (hasCert !== hasKey) {
      throw new HarnessConfigError(
        "Mutual TLS configuration requires both 'cert' and 'key' to be provided together",
      );
    }
    if (options.cert !== undefined && options.key !== undefined) {
      validatePemMaterial(options.cert, "cert");
      validatePemMaterial(options.key, "key");
    }

    // Eagerly validate TLS credentials and enforce minimum TLS 1.2
    const secureCtxOpts: tls.SecureContextOptions = {
      minVersion: "TLSv1.2",
    };
    if (options.ca !== undefined) {
      secureCtxOpts.ca = options.ca;
    }
    if (options.cert !== undefined && options.key !== undefined) {
      secureCtxOpts.cert = options.cert;
      secureCtxOpts.key = options.key;
    }

    try {
      tls.createSecureContext(secureCtxOpts);
    } catch {
      throw new HarnessConfigError(
        "Failed to initialize TLS context: invalid CA, client certificate, or private key",
      );
    }

    const agentOpts: https.AgentOptions = {
      minVersion: "TLSv1.2",
      rejectUnauthorized: true,
      keepAlive: false,
    };
    if (options.ca !== undefined) {
      agentOpts.ca = options.ca;
    }
    if (options.cert !== undefined && options.key !== undefined) {
      agentOpts.cert = options.cert;
      agentOpts.key = options.key;
    }
    this.#agent = new https.Agent(agentOpts);
  }

  /** Normalized `https://` base URL without trailing slash. */
  get baseUrl(): string {
    return this.#baseUrl;
  }

  /** Destroy any underlying TLS agent sockets. */
  close(): void {
    this.#agent.destroy();
  }

  /**
   * `POST /v1/inference` — Run governed `knowledge.v1` inference with buffered
   * output release verification.
   */
  async infer(
    req: InferenceRequest,
    signal?: AbortSignal,
  ): Promise<InferenceResponse> {
    const obj = assertPlainObject(req, "InferenceRequest", HarnessValidationError);
    assertExactAllowedKeys(
      obj,
      INFERENCE_REQUEST_KEYS,
      "InferenceRequest",
      HarnessValidationError,
    );
    const run_id = validateIdentifierField(obj["run_id"], "run_id", HarnessValidationError);
    if (obj["route"] !== KNOWLEDGE_ROUTE) {
      throw new HarnessValidationError(
        `route must be '${KNOWLEDGE_ROUTE}'`,
      );
    }
    const prompt = validateTextField(
      obj["prompt"],
      "prompt",
      MAX_PROMPT_CHARS,
      true,
      HarnessValidationError,
    );

    const payloadBytes = serializeBoundedJson(
      { run_id, route: KNOWLEDGE_ROUTE, prompt },
      MAX_REQUEST_BYTES,
    );

    const { parsed } = await this.#requestJson({
      method: "POST",
      path: "/v1/inference",
      body: payloadBytes,
      isProtected: true,
      expectedStatuses: [200],
      signal,
      payloadSecrets: [prompt],
    });

    return validateInferenceResponse(parsed);
  }

  /**
   * `POST /v1/actions` — Propose a `helpdesk.internal_note.v1` write action for
   * independent review. Sets `created = true` on HTTP 201 and `created = false`
   * on HTTP 200 idempotent replay.
   */
  async proposeAction(
    req: ActionProposalRequest,
    signal?: AbortSignal,
  ): Promise<ActionProposalResult> {
    const obj = assertPlainObject(req, "ActionProposalRequest", HarnessValidationError);
    assertExactAllowedKeys(
      obj,
      ACTION_PROPOSAL_REQUEST_KEYS,
      "ActionProposalRequest",
      HarnessValidationError,
    );
    const run_id = validateIdentifierField(obj["run_id"], "run_id", HarnessValidationError);
    const idempotency_key = validateIdentifierField(
      obj["idempotency_key"],
      "idempotency_key",
      HarnessValidationError,
    );
    if (obj["action_type"] !== INTERNAL_NOTE_ACTION) {
      throw new HarnessValidationError(
        `action_type must be '${INTERNAL_NOTE_ACTION}'`,
      );
    }
    const target_id = validateIdentifierField(
      obj["target_id"],
      "target_id",
      HarnessValidationError,
    );
    const ticket_revision = validateIdentifierField(
      obj["ticket_revision"],
      "ticket_revision",
      HarnessValidationError,
    );
    const note = validateTextField(
      obj["note"],
      "note",
      MAX_NOTE_CHARS,
      true,
      HarnessValidationError,
    );

    const payloadBytes = serializeBoundedJson(
      {
        run_id,
        idempotency_key,
        action_type: INTERNAL_NOTE_ACTION,
        target_id,
        ticket_revision,
        note,
      },
      MAX_REQUEST_BYTES,
    );

    const { statusCode, parsed } = await this.#requestJson({
      method: "POST",
      path: "/v1/actions",
      body: payloadBytes,
      isProtected: true,
      expectedStatuses: [200, 201],
      signal,
      payloadSecrets: [note],
    });

    const validated = validateActionProposalResponse(parsed);
    return {
      ...validated,
      created: statusCode === 201,
    };
  }

  /**
   * `GET /v1/actions/{action_id}` — Inspect a governed action proposal,
   * decrypted note, and binding metadata.
   */
  async inspectAction(
    actionId: string,
    signal?: AbortSignal,
  ): Promise<ActionInspectionResponse> {
    const encodedId = validateActionIdParam(actionId);
    const { parsed } = await this.#requestJson({
      method: "GET",
      path: `/v1/actions/${encodedId}`,
      isProtected: true,
      expectedStatuses: [200],
      signal,
    });
    return validateActionInspectionResponse(parsed);
  }

  /**
   * `POST /v1/actions/{action_id}/reviews` — Submit an independent approval or
   * rejection bound to `effect_fingerprint` and `policy_version`.
   */
  async reviewAction(
    actionId: string,
    req: ActionReviewRequest,
    signal?: AbortSignal,
  ): Promise<ActionReviewResponse> {
    const encodedId = validateActionIdParam(actionId);
    const obj = assertPlainObject(req, "ActionReviewRequest", HarnessValidationError);
    assertExactAllowedKeys(
      obj,
      ACTION_REVIEW_REQUEST_KEYS,
      "ActionReviewRequest",
      HarnessValidationError,
    );

    const decision = obj["decision"];
    if (decision !== "approve" && decision !== "reject") {
      throw new HarnessValidationError("decision must be 'approve' or 'reject'");
    }
    const effect_fingerprint = validateIdentifierField(
      obj["effect_fingerprint"],
      "effect_fingerprint",
      HarnessValidationError,
    );
    const policy_version = validateIdentifierField(
      obj["policy_version"],
      "policy_version",
      HarnessValidationError,
    );

    const rawReason = obj["reason"];
    let reason: string | null | undefined;
    if (rawReason === undefined || rawReason === null) {
      reason = rawReason;
    } else {
      reason = validateTextField(
        rawReason,
        "reason",
        MAX_REASON_CHARS,
        true,
        HarnessValidationError,
      );
    }

    const bodyObj: Record<string, unknown> = {
      decision,
      effect_fingerprint,
      policy_version,
    };
    if (reason !== undefined) {
      bodyObj["reason"] = reason;
    }

    const payloadBytes = serializeBoundedJson(bodyObj, MAX_REQUEST_BYTES);
    const payloadSecrets = typeof reason === "string" ? [reason] : undefined;

    const { parsed } = await this.#requestJson({
      method: "POST",
      path: `/v1/actions/${encodedId}/reviews`,
      body: payloadBytes,
      isProtected: true,
      expectedStatuses: [200],
      signal,
      payloadSecrets,
    });
    return validateActionReviewResponse(parsed);
  }

  /**
   * `GET /v1/actions` — Keyset-paginated Reviewer Inbox (never returns decrypted note text).
   */
  async listActions(
    options?: ActionListOptions,
    signal?: AbortSignal,
  ): Promise<ActionListResponse> {
    const query = new URLSearchParams();
    if (options !== undefined) {
      if (options.status !== undefined) {
        query.set("status", validateActionStatusField(options.status, HarnessValidationError));
      }
      if (options.limit !== undefined) {
        const limit = validateNonNegativeInt(options.limit, "limit", HarnessValidationError);
        if (limit < 1 || limit > 200) {
          throw new HarnessValidationError("limit must be between 1 and 200");
        }
        query.set("limit", String(limit));
      }
      if (options.cursor !== undefined) {
        query.set("cursor", validateIdentifierField(options.cursor, "cursor", HarnessValidationError));
      }
    }
    const qs = query.toString();
    const { parsed } = await this.#requestJson({
      method: "GET",
      path: qs.length > 0 ? `/v1/actions?${qs}` : "/v1/actions",
      isProtected: true,
      expectedStatuses: [200],
      signal,
    });
    return validateActionListResponse(parsed);
  }

  /**
   * `POST /v1/actions/{action_id}/resolve` — Dual-control audited resolution for `manual` actions.
   */
  async resolveManualAction(
    actionId: string,
    req: ActionResolveRequest,
    signal?: AbortSignal,
  ): Promise<ActionResolveResponse> {
    const encodedId = validateActionIdParam(actionId);
    const obj = assertPlainObject(req, "ActionResolveRequest", HarnessValidationError);
    assertExactAllowedKeys(
      obj,
      ACTION_RESOLVE_REQUEST_KEYS,
      "ActionResolveRequest",
      HarnessValidationError,
    );
    const outcome = obj["outcome"];
    if (outcome !== "confirmed_applied" && outcome !== "confirmed_not_applied") {
      throw new HarnessValidationError(
        "outcome must be 'confirmed_applied' or 'confirmed_not_applied'",
      );
    }
    const effect_fingerprint = validateIdentifierField(
      obj["effect_fingerprint"],
      "effect_fingerprint",
      HarnessValidationError,
    );
    const resolution_note = validateTextField(
      obj["resolution_note"],
      "resolution_note",
      MAX_REASON_CHARS,
      true,
      HarnessValidationError,
    );
    const bodyObj: Record<string, unknown> = {
      outcome,
      effect_fingerprint,
      resolution_note,
    };
    const rawReceipt = obj["receipt_id"];
    if (rawReceipt !== undefined && rawReceipt !== null) {
      bodyObj["receipt_id"] = validateIdentifierField(
        rawReceipt,
        "receipt_id",
        HarnessValidationError,
      );
    }
    const payloadBytes = serializeBoundedJson(bodyObj, MAX_REQUEST_BYTES);
    const { parsed } = await this.#requestJson({
      method: "POST",
      path: `/v1/actions/${encodedId}/resolve`,
      body: payloadBytes,
      isProtected: true,
      expectedStatuses: [200],
      signal,
      payloadSecrets: [resolution_note],
    });
    return validateActionResolveResponse(parsed);
  }

  /**
   * `GET /v1/audit-events` — Read tenant-scoped paged append-only audit events.
   */
  async listAuditEvents(
    options?: AuditEventListOptions,
    signal?: AbortSignal,
  ): Promise<AuditEventListResponse> {
    const query = new URLSearchParams();
    if (options !== undefined) {
      if (options.since_event_id !== undefined) {
        query.set(
          "since_event_id",
          String(validateNonNegativeInt(options.since_event_id, "since_event_id", HarnessValidationError)),
        );
      }
      if (options.limit !== undefined) {
        const limit = validateNonNegativeInt(options.limit, "limit", HarnessValidationError);
        if (limit < 1 || limit > 500) {
          throw new HarnessValidationError("limit must be between 1 and 500");
        }
        query.set("limit", String(limit));
      }
      if (options.action_id !== undefined) {
        query.set(
          "action_id",
          validateIdentifierField(options.action_id, "action_id", HarnessValidationError),
        );
      }
    }
    const qs = query.toString();
    const { parsed } = await this.#requestJson({
      method: "GET",
      path: qs.length > 0 ? `/v1/audit-events?${qs}` : "/v1/audit-events",
      isProtected: true,
      expectedStatuses: [200],
      signal,
    });
    return validateAuditEventListResponse(parsed);
  }

  /**
   * `GET /healthz` — Liveness probe (independent of database readiness).
   */
  async healthz(signal?: AbortSignal): Promise<HealthResponse> {
    const { parsed } = await this.#requestJson({
      method: "GET",
      path: "/healthz",
      isProtected: false,
      expectedStatuses: [200],
      signal,
    });
    return validateHealthResponse(parsed);
  }

  /**
   * `GET /readyz` — Readiness probe (verifies database connectivity).
   */
  async readyz(signal?: AbortSignal): Promise<ReadinessResponse> {
    const { parsed } = await this.#requestJson({
      method: "GET",
      path: "/readyz",
      isProtected: false,
      expectedStatuses: [200],
      signal,
    });
    return validateReadinessResponse(parsed);
  }

  async #resolveBearerToken(): Promise<string> {
    let rawToken: unknown;
    try {
      rawToken = await this.#getToken();
    } catch (err) {
      if (err instanceof HarnessConfigError) {
        throw err;
      }
      throw new HarnessConfigError(
        "Token provider threw an error while obtaining access token",
      );
    }
    return validateVisibleAsciiToken(rawToken);
  }

  async #requestJson(
    opts: RequestExecutionOptions,
  ): Promise<{ readonly statusCode: number; readonly parsed: Record<string, unknown> }> {
    if (opts.signal?.aborted) {
      throw new HarnessTransportError("HTTPS request aborted before dispatch");
    }

    let token: string | undefined;
    if (opts.isProtected) {
      token = await this.#resolveBearerToken();
    }

    const redaction: RedactionContext = {
      tokens: token !== undefined ? [token] : undefined,
      payloads: opts.payloadSecrets,
    };

    const raw = await this.#dispatchHttps(opts, token, redaction);
    const { statusCode, headers, body } = raw;

    // Explicitly reject any 3xx redirect response without following
    if (statusCode >= 300 && statusCode < 400) {
      throw new HarnessTransportError(
        `HTTPS redirect rejected (status ${statusCode})`,
        statusCode,
        redaction,
      );
    }

    // Handle 4xx and 5xx API error responses
    if (statusCode >= 400) {
      if (body.byteLength === 0) {
        throw new HarnessAPIError(
          statusCode,
          `http_${statusCode}`,
          `HTTP ${statusCode} error`,
          redaction,
        );
      }

      const contentTypeHeader = headers["content-type"];
      const contentType = Array.isArray(contentTypeHeader)
        ? contentTypeHeader.join(";")
        : (contentTypeHeader ?? "");
      const declaresJson = contentType.toLowerCase().includes("json");

      let errObj: Record<string, unknown>;
      try {
        errObj = parseStrictJsonObject(body, this.#maxResponseBytes);
      } catch (parseErr) {
        if (
          declaresJson ||
          (parseErr instanceof HarnessTransportError &&
            parseErr.message.includes("Duplicate JSON object key"))
        ) {
          throw parseErr;
        }
        throw new HarnessAPIError(
          statusCode,
          `http_${statusCode}`,
          `HTTP ${statusCode} error`,
          redaction,
        );
      }

      const errorCode =
        typeof errObj["error"] === "string" && errObj["error"].trim().length > 0
          ? errObj["error"]
          : `http_${statusCode}`;
      const detail =
        "detail" in errObj ? errObj["detail"] : `HTTP ${statusCode} error`;

      throw new HarnessAPIError(statusCode, errorCode, detail, redaction);
    }

    // Enforce expected 2xx status code
    if (!opts.expectedStatuses.includes(statusCode)) {
      throw new HarnessTransportError(
        `Unexpected HTTP status ${statusCode}`,
        statusCode,
        redaction,
      );
    }

    // Enforce Cache-Control: no-store on protected /v1/ 2xx responses
    if (opts.isProtected && this.#requireNoStore) {
      if (!hasNoStoreCacheControl(headers["cache-control"])) {
        throw new HarnessTransportError(
          "Protected /v1/ response missing required Cache-Control: no-store header",
          statusCode,
          redaction,
        );
      }
    }

    const parsed = parseStrictJsonObject(body, this.#maxResponseBytes);
    return { statusCode, parsed };
  }

  #dispatchHttps(
    opts: RequestExecutionOptions,
    token: string | undefined,
    redaction: RedactionContext,
  ): Promise<RawHttpResult> {
    if (!opts.path.startsWith("/") || opts.path.startsWith("//")) {
      return Promise.reject(
        new HarnessTransportError("Internal request path must start with a single '/'"),
      );
    }

    const targetUrl = new URL(`${this.#baseUrl}${opts.path}`);
    if (targetUrl.protocol !== "https:") {
      return Promise.reject(
        new HarnessTransportError("Plain HTTP transport is strictly prohibited"),
      );
    }

    return new Promise<RawHttpResult>((resolve, reject) => {
      if (opts.signal?.aborted) {
        reject(new HarnessTransportError("HTTPS request aborted", null, redaction));
        return;
      }

      let settled = false;
      let req: ReturnType<typeof https.request> | undefined;
      let activeRes: IncomingMessage | undefined;

      const cleanup = (): void => {
        clearTimeout(deadlineTimer);
        if (opts.signal !== undefined) {
          opts.signal.removeEventListener("abort", onAbort);
        }
      };

      const fail = (error: HarnessTransportError): void => {
        if (settled) {
          return;
        }
        settled = true;
        cleanup();
        if (activeRes !== undefined && !activeRes.destroyed) {
          activeRes.destroy();
        }
        if (req !== undefined && !req.destroyed) {
          req.destroy();
        }
        reject(error);
      };

      const succeed = (result: RawHttpResult): void => {
        if (settled) {
          return;
        }
        settled = true;
        cleanup();
        resolve(result);
      };

      const onAbort = (): void => {
        fail(new HarnessTransportError("HTTPS request aborted", null, redaction));
      };

      const deadlineTimer = setTimeout(() => {
        fail(
          new HarnessTransportError(
            `HTTPS request timed out after ${this.#timeoutMs}ms`,
            null,
            redaction,
          ),
        );
      }, this.#timeoutMs);

      if (opts.signal !== undefined) {
        opts.signal.addEventListener("abort", onAbort, { once: true });
      }

      const headers: Record<string, string> = {
        Accept: "application/json",
        "Accept-Encoding": "identity",
        "User-Agent": "@ai-harness/sdk/1.0.0",
      };
      if (token !== undefined) {
        headers["Authorization"] = `Bearer ${token}`;
      }
      if (opts.body !== undefined) {
        headers["Content-Type"] = "application/json";
        headers["Content-Length"] = String(opts.body.byteLength);
      }

      const requestOptions: https.RequestOptions = {
        method: opts.method,
        agent: this.#agent,
        headers,
        timeout: this.#timeoutMs,
        minVersion: "TLSv1.2",
        rejectUnauthorized: true,
      };

      try {
        req = https.request(targetUrl, requestOptions, (res) => {
          activeRes = res;
          const statusCode = res.statusCode;
          if (typeof statusCode !== "number") {
            fail(
              new HarnessTransportError(
                "Missing HTTP status code in server response",
                null,
                redaction,
              ),
            );
            return;
          }

          // Fail closed immediately on 3xx redirects without reading unbounded body
          if (statusCode >= 300 && statusCode < 400) {
            fail(
              new HarnessTransportError(
                `HTTPS redirect rejected (status ${statusCode})`,
                statusCode,
                redaction,
              ),
            );
            return;
          }

          // Validate declared Content-Length up front when present
          const declaredCl = res.headers["content-length"];
          if (declaredCl !== undefined) {
            if (Array.isArray(declaredCl) || declaredCl.includes(",")) {
              fail(
                new HarnessTransportError(
                  "Ambiguous duplicate Content-Length header in server response",
                  statusCode,
                  redaction,
                ),
              );
              return;
            }
            const trimmedCl = declaredCl.trim();
            if (!/^\d+$/.test(trimmedCl)) {
              fail(
                new HarnessTransportError(
                  "Invalid Content-Length header in server response",
                  statusCode,
                  redaction,
                ),
              );
              return;
            }
            const clBytes = Number(trimmedCl);
            if (!Number.isSafeInteger(clBytes) || clBytes > this.#maxResponseBytes) {
              fail(
                new HarnessTransportError(
                  `Response Content-Length (${trimmedCl} bytes) exceeds maxResponseBytes (${this.#maxResponseBytes})`,
                  statusCode,
                  redaction,
                ),
              );
              return;
            }
          }

          const chunks: Buffer[] = [];
          let receivedBytes = 0;

          res.on("data", (chunk: Buffer | string) => {
            if (settled) {
              return;
            }
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
            receivedBytes += buf.byteLength;
            if (receivedBytes > this.#maxResponseBytes) {
              fail(
                new HarnessTransportError(
                  `Response body exceeded maxResponseBytes (${this.#maxResponseBytes})`,
                  statusCode,
                  redaction,
                ),
              );
              return;
            }
            chunks.push(buf);
          });

          res.on("error", (err: NodeJS.ErrnoException) => {
            const codeSuffix = typeof err.code === "string" ? ` (${err.code})` : "";
            fail(
              new HarnessTransportError(
                `HTTPS response stream failed${codeSuffix}: ${err.message}`,
                statusCode,
                redaction,
              ),
            );
          });

          res.on("aborted", () => {
            fail(
              new HarnessTransportError(
                "Server aborted HTTPS response prematurely",
                statusCode,
                redaction,
              ),
            );
          });

          res.on("end", () => {
            if (settled) {
              return;
            }
            if (!res.complete) {
              fail(
                new HarnessTransportError(
                  "Server closed connection before completing HTTP response",
                  statusCode,
                  redaction,
                ),
              );
              return;
            }
            succeed({
              statusCode,
              headers: res.headers,
              body: Buffer.concat(chunks, receivedBytes),
            });
          });

          res.on("close", () => {
            if (!settled && !res.complete) {
              fail(
                new HarnessTransportError(
                  "HTTPS connection closed before response completed",
                  statusCode,
                  redaction,
                ),
              );
            }
          });
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Failed to create HTTPS request";
        fail(new HarnessTransportError(`HTTPS dispatch error: ${msg}`, null, redaction));
        return;
      }

      req.on("timeout", () => {
        fail(
          new HarnessTransportError(
            `HTTPS socket timed out after ${this.#timeoutMs}ms`,
            null,
            redaction,
          ),
        );
      });

      req.on("error", (err: NodeJS.ErrnoException) => {
        const codeSuffix = typeof err.code === "string" ? ` (${err.code})` : "";
        fail(
          new HarnessTransportError(
            `HTTPS transport error${codeSuffix}: ${err.message}`,
            null,
            redaction,
          ),
        );
      });

      if (opts.body !== undefined) {
        req.end(opts.body);
      } else {
        req.end();
      }
    });
  }
}
