package io.aiharness.sdk;

import java.util.Collection;

/**
 * Thrown when the AI Harness API returns a non-2xx error response (e.g., 401, 403, 404, 409, 413, 422, 429, 502).
 * Both {@code errorCode} and {@code detail} are strictly redacted to prevent credential or payload reflection leaks.
 */
public final class HarnessApiException extends HarnessException {

    private static final long serialVersionUID = 1L;

    private final int statusCode;
    private final String errorCode;
    private final String detail;

    public HarnessApiException(int statusCode, String errorCode, String detail) {
        this(statusCode, errorCode, detail, null);
    }

    HarnessApiException(
            int statusCode,
            String errorCode,
            String detail,
            Collection<String> sensitiveValues) {
        super(formatMessage(statusCode, errorCode, detail, sensitiveValues), sensitiveValues, null);
        this.statusCode = statusCode;
        String cleanCode = ErrorRedactor.sanitize(errorCode, sensitiveValues, ErrorRedactor.MAX_ERROR_CODE_CHARS);
        this.errorCode = cleanCode.isEmpty() ? ("http_" + statusCode) : cleanCode;
        this.detail = ErrorRedactor.sanitize(detail, sensitiveValues, ErrorRedactor.MAX_ERROR_DETAIL_CHARS);
    }

    public int statusCode() {
        return statusCode;
    }

    public int getStatusCode() {
        return statusCode;
    }

    public String errorCode() {
        return errorCode;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public String detail() {
        return detail;
    }

    public String getDetail() {
        return detail;
    }

    public boolean retryable() {
        return statusCode == 429 || statusCode == 502 || statusCode == 503 || statusCode == 504;
    }

    public boolean isRetryable() {
        return retryable();
    }

    private static String formatMessage(
            int statusCode,
            String errorCode,
            String detail,
            Collection<String> sensitiveValues) {
        String cleanCode = ErrorRedactor.sanitize(errorCode, sensitiveValues, ErrorRedactor.MAX_ERROR_CODE_CHARS);
        if (cleanCode.isEmpty()) {
            cleanCode = "http_" + statusCode;
        }
        String cleanDetail = ErrorRedactor.sanitize(detail, sensitiveValues, ErrorRedactor.MAX_ERROR_DETAIL_CHARS);
        if (cleanDetail.isEmpty()) {
            return "Harness API error (HTTP " + statusCode + ", code=" + cleanCode + ")";
        }
        return "Harness API error (HTTP " + statusCode + ", code=" + cleanCode + "): " + cleanDetail;
    }
}
