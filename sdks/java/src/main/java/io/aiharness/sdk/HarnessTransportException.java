package io.aiharness.sdk;

import java.util.Collection;

/**
 * Thrown on TLS/mTLS handshake failures, network timeouts, interruptions, disallowed 3xx redirects,
 * compressed responses, missing {@code Cache-Control: no-store}, oversized responses, or server wire-schema violations.
 */
public final class HarnessTransportException extends HarnessException {

    private static final long serialVersionUID = 1L;

    private final Integer statusCode;
    private final boolean retryable;

    public HarnessTransportException(String message, Integer statusCode, boolean retryable) {
        this(message, statusCode, retryable, null, null);
    }

    public HarnessTransportException(String message, Integer statusCode, boolean retryable, Throwable cause) {
        this(message, statusCode, retryable, cause, null);
    }

    HarnessTransportException(
            String message,
            Integer statusCode,
            boolean retryable,
            Throwable cause,
            Collection<String> sensitiveValues) {
        super(formatMessage(message, statusCode, sensitiveValues), sensitiveValues, cause);
        this.statusCode = statusCode;
        this.retryable = retryable;
    }

    public Integer statusCode() {
        return statusCode;
    }

    public Integer getStatusCode() {
        return statusCode;
    }

    public boolean retryable() {
        return retryable;
    }

    public boolean isRetryable() {
        return retryable;
    }

    private static String formatMessage(
            String message,
            Integer statusCode,
            Collection<String> sensitiveValues) {
        String cleanMsg = ErrorRedactor.sanitize(message, sensitiveValues);
        if (statusCode != null) {
            return "Harness transport error (HTTP " + statusCode + "): " + cleanMsg;
        }
        return "Harness transport error: " + cleanMsg;
    }
}
