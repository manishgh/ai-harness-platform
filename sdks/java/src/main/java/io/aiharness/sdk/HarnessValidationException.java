package io.aiharness.sdk;

/**
 * Thrown when a client request or strict JSON payload violates schema, size, UTF-8, BOM, or duplicate-key invariants.
 */
public final class HarnessValidationException extends HarnessException {

    private static final long serialVersionUID = 1L;

    private final String field;

    public HarnessValidationException(String message) {
        this(message, null, null);
    }

    public HarnessValidationException(String message, String field) {
        this(message, field, null);
    }

    public HarnessValidationException(String message, String field, Throwable cause) {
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
            return "Harness validation error: " + cleanMsg;
        }
        return "Harness validation error (" + cleanField + "): " + cleanMsg;
    }
}
