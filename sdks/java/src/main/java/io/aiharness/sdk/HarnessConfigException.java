package io.aiharness.sdk;

/**
 * Thrown when client options, HTTPS base URLs, TLS/mTLS certificates, or token providers are misconfigured.
 */
public final class HarnessConfigException extends HarnessException {

    private static final long serialVersionUID = 1L;

    private final String field;

    public HarnessConfigException(String message) {
        this(message, null, null);
    }

    public HarnessConfigException(String message, String field) {
        this(message, field, null);
    }

    public HarnessConfigException(String message, String field, Throwable cause) {
        super(formatMessage(message, field), cause);
        this.field = normalizeField(field);
    }

    public String field() {
        return field;
    }

    public String getField() {
        return field;
    }

    private static String normalizeField(String rawField) {
        if (rawField == null || rawField.isBlank()) {
            return null;
        }
        String sanitized = ErrorRedactor.sanitize(rawField, ErrorRedactor.MAX_ERROR_CODE_CHARS);
        return sanitized.isEmpty() ? null : sanitized;
    }

    private static String formatMessage(String message, String field) {
        String cleanMsg = ErrorRedactor.sanitize(message);
        String cleanField = normalizeField(field);
        if (cleanField == null) {
            return "Harness configuration error: " + cleanMsg;
        }
        return "Harness configuration error (" + cleanField + "): " + cleanMsg;
    }
}
