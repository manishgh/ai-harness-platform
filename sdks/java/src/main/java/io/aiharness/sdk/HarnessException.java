package io.aiharness.sdk;

import java.util.Collection;

/**
 * Base runtime exception for all AI Harness SDK failures.
 * Messages are always sanitized to prevent Bearer token, compact JWT, URL credential, prompt, or note leakage.
 */
public class HarnessException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public HarnessException(String message) {
        super(ErrorRedactor.sanitize(message));
    }

    public HarnessException(String message, Throwable cause) {
        super(ErrorRedactor.sanitize(message), cause);
    }

    HarnessException(String message, Collection<String> sensitiveValues, Throwable cause) {
        super(ErrorRedactor.sanitize(message, sensitiveValues), cause);
    }
}
