package io.aiharness.sdk;

import java.util.Collection;

/**
 * Deterministic, linear-time redaction utility ensuring exception messages and API error
 * details never leak Bearer tokens, compact JWTs, URL credentials, prompts, notes, or control characters.
 */
final class ErrorRedactor {

    static final int MAX_ERROR_CODE_CHARS = 128;
    static final int MAX_ERROR_DETAIL_CHARS = 512;

    private static final String PUNCTUATION_CHARS = "\"'(),;:[]{}<>";

    private ErrorRedactor() {
    }

    static String sanitize(String text) {
        return sanitize(text, null, MAX_ERROR_DETAIL_CHARS);
    }

    static String sanitize(String text, int maxChars) {
        return sanitize(text, null, maxChars);
    }

    static String sanitize(String text, Collection<String> sensitiveValues) {
        return sanitize(text, sensitiveValues, MAX_ERROR_DETAIL_CHARS);
    }

    static String sanitize(String text, Collection<String> sensitiveValues, int maxChars) {
        if (text == null || text.isEmpty() || maxChars <= 0) {
            return "";
        }

        String current = scrubSecrets(text, sensitiveValues, false);
        String collapsed = collapseWhitespaceAndControls(current);
        if (collapsed.isEmpty()) {
            return "";
        }

        // Also scrub whitespace-normalized versions of multiline prompts/notes/reasons.
        collapsed = scrubSecrets(collapsed, sensitiveValues, true);
        if (collapsed.isEmpty()) {
            return "";
        }

        // Scrub embedded URL userinfo (scheme://user:pass@host -> scheme://[REDACTED]@host).
        collapsed = redactUrlUserInfo(collapsed);

        // Scrub Bearer tokens and compact JWTs ("eyJ...") across space-delimited tokens.
        String[] tokens = collapsed.split(" ");
        boolean redactNext = false;
        for (int i = 0; i < tokens.length; i++) {
            String tok = tokens[i];
            if (tok.isEmpty()) {
                continue;
            }
            if (redactNext) {
                tokens[i] = "[REDACTED]";
                redactNext = false;
                continue;
            }

            String unquoted = trimPunctuation(tok);
            if ("bearer".equalsIgnoreCase(unquoted)) {
                redactNext = true;
                continue;
            }

            if (startsWithIgnoreCase(unquoted, "bearer=") || startsWithIgnoreCase(unquoted, "bearer:")) {
                tokens[i] = "Bearer=[REDACTED]";
                continue;
            }

            tokens[i] = redactEmbeddedCompactJwts(tok);
        }

        String joined = String.join(" ", tokens);
        return truncateSafe(joined, maxChars);
    }

    private static String scrubSecrets(String input, Collection<String> sensitiveValues, boolean normalizeSecret) {
        if (sensitiveValues == null || sensitiveValues.isEmpty()) {
            return input;
        }

        String current = input;
        for (String rawSecret : sensitiveValues) {
            if (rawSecret == null || rawSecret.isEmpty()) {
                continue;
            }
            String secret = normalizeSecret ? collapseWhitespaceAndControls(rawSecret) : rawSecret;
            if (secret.isEmpty()) {
                continue;
            }

            if (current.equals(secret) || current.trim().equals(secret)) {
                return "[REDACTED]";
            }

            if (secret.length() >= 4 && current.contains(secret)) {
                current = current.replace(secret, "[REDACTED]");
            }

            String trimmedSecret = secret.trim();
            if (trimmedSecret.length() >= 4
                    && !trimmedSecret.equals(secret)
                    && current.contains(trimmedSecret)) {
                current = current.replace(trimmedSecret, "[REDACTED]");
            }
        }
        return current;
    }

    private static String collapseWhitespaceAndControls(String value) {
        StringBuilder normalized = new StringBuilder(value.length());
        boolean lastWasSpace = true;

        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (Character.isHighSurrogate(ch)) {
                if (i + 1 < value.length() && Character.isLowSurrogate(value.charAt(i + 1))) {
                    normalized.append(ch);
                    normalized.append(value.charAt(i + 1));
                    lastWasSpace = false;
                    i++;
                } else if (!lastWasSpace) {
                    normalized.append(' ');
                    lastWasSpace = true;
                }
                continue;
            }

            if (Character.isLowSurrogate(ch)
                    || ch == '\uFFFD'
                    || ch <= 0x20
                    || ch == 0x7F
                    || Character.isISOControl(ch)
                    || Character.isWhitespace(ch)) {
                if (!lastWasSpace) {
                    normalized.append(' ');
                    lastWasSpace = true;
                }
                continue;
            }

            normalized.append(ch);
            lastWasSpace = false;
        }

        return normalized.toString().trim();
    }

    private static String redactUrlUserInfo(String input) {
        int searchFrom = 0;
        StringBuilder sb = null;

        while (searchFrom < input.length()) {
            int schemeSep = input.indexOf("://", searchFrom);
            if (schemeSep < 0) {
                break;
            }

            int authStart = schemeSep + 3;
            int authEnd = authStart;
            while (authEnd < input.length()) {
                char c = input.charAt(authEnd);
                if (c == '/' || c == '?' || c == '#' || c == ' ' || c == '"' || c == '\'' || c == ')' || c == ']') {
                    break;
                }
                authEnd++;
            }

            int atIdx = indexOfInRange(input, '@', authStart, authEnd);
            if (atIdx >= authStart) {
                if (sb == null) {
                    sb = new StringBuilder(input.length());
                }
                sb.append(input, searchFrom, authStart);
                sb.append("[REDACTED]@");
                searchFrom = atIdx + 1;
            } else {
                if (sb != null) {
                    sb.append(input, searchFrom, authEnd);
                }
                searchFrom = authEnd;
            }
        }

        if (sb == null) {
            return input;
        }
        if (searchFrom < input.length()) {
            sb.append(input, searchFrom, input.length());
        }
        return sb.toString();
    }

    private static int indexOfInRange(String s, char target, int start, int endExclusive) {
        for (int i = start; i < endExclusive; i++) {
            if (s.charAt(i) == target) {
                return i;
            }
        }
        return -1;
    }

    private static String redactEmbeddedCompactJwts(String token) {
        if (!token.contains("eyJ")) {
            return token;
        }

        StringBuilder sb = new StringBuilder(token.length());
        int cursor = 0;

        while (cursor < token.length()) {
            int match = token.indexOf("eyJ", cursor);
            if (match < 0) {
                sb.append(token, cursor, token.length());
                break;
            }

            if (match > 0 && isBase64UrlChar(token.charAt(match - 1))) {
                sb.append(token, cursor, match + 3);
                cursor = match + 3;
                continue;
            }

            int end = match;
            int dotCount = 0;
            int currentSegmentLen = 0;
            boolean validSegments = true;

            while (end < token.length()) {
                char c = token.charAt(end);
                if (isBase64UrlChar(c)) {
                    currentSegmentLen++;
                    end++;
                } else if (c == '.' && dotCount < 2) {
                    if (currentSegmentLen < 4) {
                        validSegments = false;
                        break;
                    }
                    dotCount++;
                    currentSegmentLen = 0;
                    end++;
                } else {
                    break;
                }
            }

            if (validSegments && (dotCount == 2 || dotCount == 1) && currentSegmentLen >= 4) {
                sb.append(token, cursor, match);
                sb.append("[REDACTED_JWT]");
                cursor = end;
            } else {
                sb.append(token, cursor, match + 3);
                cursor = match + 3;
            }
        }

        return sb.toString();
    }

    private static boolean isBase64UrlChar(char c) {
        return (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '-'
                || c == '_';
    }

    private static String trimPunctuation(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && PUNCTUATION_CHARS.indexOf(s.charAt(start)) >= 0) {
            start++;
        }
        while (end > start && PUNCTUATION_CHARS.indexOf(s.charAt(end - 1)) >= 0) {
            end--;
        }
        return s.substring(start, end);
    }

    private static boolean startsWithIgnoreCase(String s, String prefix) {
        if (s.length() < prefix.length()) {
            return false;
        }
        return s.regionMatches(true, 0, prefix, 0, prefix.length());
    }

    private static String truncateSafe(String value, int maxChars) {
        if (value.length() <= maxChars) {
            return value;
        }
        int cut = maxChars;
        if (cut > 0 && Character.isHighSurrogate(value.charAt(cut - 1))) {
            cut--;
        }
        return value.substring(0, cut) + "...";
    }
}
