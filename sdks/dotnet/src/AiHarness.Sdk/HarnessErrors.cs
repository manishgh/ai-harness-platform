using System.Text;

namespace AiHarness.Sdk;

/// <summary>
/// Deterministic, linear-time redaction utility ensuring exception messages and API error
/// details never leak Bearer tokens, compact JWTs, URL credentials, prompts, notes, or control characters.
/// </summary>
public static class HarnessRedactor
{
    public const int MaxErrorCodeChars = 128;
    public const int MaxErrorDetailChars = 512;

    /// <summary>
    /// Scrubs sensitive caller values, Bearer tokens, compact JWS/JWT strings, embedded URL userinfo,
    /// and control characters, then bounds the result to <paramref name="maxChars"/> characters.
    /// </summary>
    public static string Sanitize(
        string? text,
        ReadOnlySpan<string?> sensitiveValues = default,
        int maxChars = MaxErrorDetailChars)
    {
        if (string.IsNullOrEmpty(text) || maxChars <= 0)
        {
            return string.Empty;
        }

        string current = text;

        // 1. Scrub explicit caller-supplied sensitive strings (Bearer token, prompt, note, reason).
        foreach (string? secret in sensitiveValues)
        {
            if (string.IsNullOrEmpty(secret))
            {
                continue;
            }

            if (string.Equals(current, secret, StringComparison.Ordinal) ||
                string.Equals(current.Trim(), secret, StringComparison.Ordinal))
            {
                current = "[REDACTED]";
                break;
            }

            if (secret.Length >= 4 && current.Contains(secret, StringComparison.Ordinal))
            {
                current = current.Replace(secret, "[REDACTED]", StringComparison.Ordinal);
            }

            string trimmedSecret = secret.Trim();
            if (trimmedSecret.Length >= 4 &&
                !string.Equals(trimmedSecret, secret, StringComparison.Ordinal) &&
                current.Contains(trimmedSecret, StringComparison.Ordinal))
            {
                current = current.Replace(trimmedSecret, "[REDACTED]", StringComparison.Ordinal);
            }
        }

        // 2. Replace control characters, replacement characters, and unpaired UTF-16 surrogates with spaces.
        var normalized = new StringBuilder(current.Length);
        bool lastWasSpace = true;
        for (int i = 0; i < current.Length; i++)
        {
            char ch = current[i];
            if (char.IsHighSurrogate(ch))
            {
                if (i + 1 < current.Length && char.IsLowSurrogate(current[i + 1]))
                {
                    normalized.Append(ch);
                    normalized.Append(current[i + 1]);
                    lastWasSpace = false;
                    i++;
                }
                else if (!lastWasSpace)
                {
                    normalized.Append(' ');
                    lastWasSpace = true;
                }
                continue;
            }

            if (char.IsLowSurrogate(ch) || ch == '\uFFFD' || ch <= 0x20 || ch == 0x7F || char.IsControl(ch) || char.IsWhiteSpace(ch))
            {
                if (!lastWasSpace)
                {
                    normalized.Append(' ');
                    lastWasSpace = true;
                }
                continue;
            }

            normalized.Append(ch);
            lastWasSpace = false;
        }

        string collapsed = normalized.ToString().Trim();
        if (collapsed.Length == 0)
        {
            return string.Empty;
        }

        // 3. Scrub embedded URL userinfo (scheme://user:pass@host -> scheme://[REDACTED]@host).
        collapsed = RedactUrlUserInfo(collapsed);

        // 4. Scrub Bearer tokens and compact JWTs ("eyJ...") across whitespace-delimited tokens.
        string[] tokens = collapsed.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        bool redactNext = false;
        for (int i = 0; i < tokens.Length; i++)
        {
            string tok = tokens[i];
            if (redactNext)
            {
                tokens[i] = "[REDACTED]";
                redactNext = false;
                continue;
            }

            ReadOnlySpan<char> unquoted = TrimPunctuation(tok.AsSpan());
            if (unquoted.Equals("bearer", StringComparison.OrdinalIgnoreCase))
            {
                redactNext = true;
                continue;
            }

            // Handle inline "Bearer=<tok>" or "Bearer:<tok>" without space.
            if (unquoted.StartsWith("bearer=", StringComparison.OrdinalIgnoreCase) ||
                unquoted.StartsWith("bearer:", StringComparison.OrdinalIgnoreCase))
            {
                tokens[i] = "Bearer=[REDACTED]";
                continue;
            }

            tokens[i] = RedactEmbeddedCompactJwts(tok);
        }

        string joined = string.Join(' ', tokens);
        return TruncateSafe(joined, maxChars);
    }

    private static string RedactUrlUserInfo(string input)
    {
        int searchFrom = 0;
        StringBuilder? sb = null;

        while (searchFrom < input.Length)
        {
            int schemeSep = input.IndexOf("://", searchFrom, StringComparison.Ordinal);
            if (schemeSep < 0)
            {
                break;
            }

            int authStart = schemeSep + 3;
            int authEnd = authStart;
            while (authEnd < input.Length)
            {
                char c = input[authEnd];
                if (c is '/' or '?' or '#' or ' ' or '"' or '\'' or ')' or ']')
                {
                    break;
                }
                authEnd++;
            }

            int atIdx = input.IndexOf('@', authStart, authEnd - authStart);
            if (atIdx >= authStart)
            {
                sb ??= new StringBuilder(input.Length);
                sb.Append(input, searchFrom, authStart - searchFrom);
                sb.Append("[REDACTED]@");
                searchFrom = atIdx + 1;
            }
            else
            {
                sb?.Append(input, searchFrom, authEnd - searchFrom);
                searchFrom = authEnd;
            }
        }

        if (sb is null)
        {
            return input;
        }

        if (searchFrom < input.Length)
        {
            sb.Append(input, searchFrom, input.Length - searchFrom);
        }

        return sb.ToString();
    }

    private static string RedactEmbeddedCompactJwts(string token)
    {
        int idx = token.IndexOf("eyJ", StringComparison.Ordinal);
        if (idx < 0)
        {
            return token;
        }

        var sb = new StringBuilder(token.Length);
        int cursor = 0;

        while (cursor < token.Length)
        {
            int match = token.IndexOf("eyJ", cursor, StringComparison.Ordinal);
            if (match < 0)
            {
                sb.Append(token, cursor, token.Length - cursor);
                break;
            }

            // Ensure "eyJ" starts at beginning of token or after non-Base64Url delimiter.
            if (match > 0 && IsBase64UrlChar(token[match - 1]))
            {
                sb.Append(token, cursor, (match + 3) - cursor);
                cursor = match + 3;
                continue;
            }

            int end = match;
            int dotCount = 0;
            int currentSegmentLen = 0;
            bool validSegments = true;

            while (end < token.Length)
            {
                char c = token[end];
                if (IsBase64UrlChar(c))
                {
                    currentSegmentLen++;
                    end++;
                }
                else if (c == '.' && dotCount < 2)
                {
                    if (currentSegmentLen < 4)
                    {
                        validSegments = false;
                        break;
                    }
                    dotCount++;
                    currentSegmentLen = 0;
                    end++;
                }
                else
                {
                    break;
                }
            }

            if (validSegments && (dotCount == 2 || dotCount == 1) && currentSegmentLen >= 4)
            {
                sb.Append(token, cursor, match - cursor);
                sb.Append("[REDACTED_JWT]");
                cursor = end;
            }
            else
            {
                sb.Append(token, cursor, (match + 3) - cursor);
                cursor = match + 3;
            }
        }

        return sb.ToString();
    }

    private static bool IsBase64UrlChar(char c) =>
        (c >= 'A' && c <= 'Z') ||
        (c >= 'a' && c <= 'z') ||
        (c >= '0' && c <= '9') ||
        c == '-' ||
        c == '_';

    private static ReadOnlySpan<char> TrimPunctuation(ReadOnlySpan<char> span) =>
        span.Trim("\"'(),;:[]{}<>");

    private static string TruncateSafe(string value, int maxChars)
    {
        if (value.Length <= maxChars)
        {
            return value;
        }

        int cut = maxChars;
        if (cut > 0 && char.IsHighSurrogate(value[cut - 1]))
        {
            cut--;
        }

        return string.Concat(value.AsSpan(0, cut), "...");
    }
}

/// <summary>
/// Base exception type for all AI Harness SDK failures.
/// Messages are always sanitized to prevent credential, prompt, or note leakage.
/// </summary>
public class HarnessException : Exception
{
    public HarnessException(string message, Exception? innerException = null)
        : base(HarnessRedactor.Sanitize(message), innerException)
    {
    }

    protected HarnessException(
        string message,
        ReadOnlySpan<string?> sensitiveValues,
        Exception? innerException = null)
        : base(HarnessRedactor.Sanitize(message, sensitiveValues), innerException)
    {
    }
}

/// <summary>
/// Thrown when client options, HTTPS base URLs, TLS/mTLS certificates, or token providers are misconfigured.
/// </summary>
public sealed class HarnessConfigException : HarnessException
{
    public string? Field { get; }

    public HarnessConfigException(string message, string? field = null, Exception? innerException = null)
        : base(FormatMessage(message, field), innerException)
    {
        Field = string.IsNullOrWhiteSpace(field)
            ? null
            : HarnessRedactor.Sanitize(field, maxChars: HarnessRedactor.MaxErrorCodeChars);
    }

    private static string FormatMessage(string message, string? field)
    {
        string cleanMsg = HarnessRedactor.Sanitize(message);
        string cleanField = HarnessRedactor.Sanitize(field, maxChars: HarnessRedactor.MaxErrorCodeChars);
        return string.IsNullOrEmpty(cleanField)
            ? $"Harness configuration error: {cleanMsg}"
            : $"Harness configuration error ({cleanField}): {cleanMsg}";
    }
}

/// <summary>
/// Thrown when a client request or strict JSON payload violates schema, size, or duplicate-key invariants.
/// </summary>
public sealed class HarnessValidationException : HarnessException
{
    public string? Field { get; }

    public HarnessValidationException(string message, string? field = null, Exception? innerException = null)
        : base(FormatMessage(message, field), innerException)
    {
        Field = string.IsNullOrWhiteSpace(field)
            ? null
            : HarnessRedactor.Sanitize(field, maxChars: HarnessRedactor.MaxErrorCodeChars);
    }

    private static string FormatMessage(string message, string? field)
    {
        string cleanMsg = HarnessRedactor.Sanitize(message);
        string cleanField = HarnessRedactor.Sanitize(field, maxChars: HarnessRedactor.MaxErrorCodeChars);
        return string.IsNullOrEmpty(cleanField)
            ? $"Harness validation error: {cleanMsg}"
            : $"Harness validation error ({cleanField}): {cleanMsg}";
    }
}

/// <summary>
/// Thrown on TLS/mTLS failures, network timeouts, cancellations, disallowed 3xx redirects,
/// missing <c>Cache-Control: no-store</c>, oversized responses, or server wire-schema violations.
/// </summary>
public sealed class HarnessTransportException : HarnessException
{
    public int? StatusCode { get; }
    public bool Retryable { get; }

    public HarnessTransportException(
        string message,
        int? statusCode = null,
        bool retryable = false,
        Exception? innerException = null,
        ReadOnlySpan<string?> sensitiveValues = default)
        : base(FormatMessage(message, statusCode, sensitiveValues), sensitiveValues, innerException)
    {
        StatusCode = statusCode;
        Retryable = retryable;
    }

    private static string FormatMessage(
        string message,
        int? statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        string cleanMsg = HarnessRedactor.Sanitize(message, sensitiveValues);
        return statusCode is int code
            ? $"Harness transport error (HTTP {code}): {cleanMsg}"
            : $"Harness transport error: {cleanMsg}";
    }
}

/// <summary>
/// Thrown when the AI Harness API returns a non-2xx error response (e.g., 401, 403, 404, 409, 413, 422, 429, 502).
/// Both <see cref="ErrorCode"/> and <see cref="Detail"/> are strictly redacted.
/// </summary>
public sealed class HarnessApiException : HarnessException
{
    public int StatusCode { get; }
    public string ErrorCode { get; }
    public string Detail { get; }
    public bool Retryable => StatusCode is 429 or 502 or 503 or 504;

    public HarnessApiException(
        int statusCode,
        string errorCode,
        string detail,
        ReadOnlySpan<string?> sensitiveValues = default)
        : base(FormatMessage(statusCode, errorCode, detail, sensitiveValues), sensitiveValues)
    {
        StatusCode = statusCode;
        string cleanCode = HarnessRedactor.Sanitize(errorCode, sensitiveValues, HarnessRedactor.MaxErrorCodeChars);
        ErrorCode = string.IsNullOrEmpty(cleanCode) ? $"http_{statusCode}" : cleanCode;
        Detail = HarnessRedactor.Sanitize(detail, sensitiveValues, HarnessRedactor.MaxErrorDetailChars);
    }

    private static string FormatMessage(
        int statusCode,
        string errorCode,
        string detail,
        ReadOnlySpan<string?> sensitiveValues)
    {
        string cleanCode = HarnessRedactor.Sanitize(errorCode, sensitiveValues, HarnessRedactor.MaxErrorCodeChars);
        if (string.IsNullOrEmpty(cleanCode))
        {
            cleanCode = $"http_{statusCode}";
        }

        string cleanDetail = HarnessRedactor.Sanitize(detail, sensitiveValues, HarnessRedactor.MaxErrorDetailChars);
        return string.IsNullOrEmpty(cleanDetail)
            ? $"Harness API error (HTTP {statusCode}, code={cleanCode})"
            : $"Harness API error (HTTP {statusCode}, code={cleanCode}): {cleanDetail}";
    }
}
