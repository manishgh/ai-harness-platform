package io.aiharness.sdk;

import java.time.Duration;

/**
 * Governed Release 1 protocol constants and payload bounds matching {@code docs/openapi.json}.
 */
public final class HarnessConstants {

    public static final String KNOWLEDGE_ROUTE = "knowledge.v1";
    public static final String INTERNAL_NOTE_ACTION = "helpdesk.internal_note.v1";

    public static final int MAX_REQUEST_BYTES = 32 * 1024;
    public static final int DEFAULT_MAX_RESPONSE_BYTES = 128 * 1024;

    public static final int MAX_IDENTIFIER_CHARS = 256;
    public static final int MAX_PROMPT_CHARS = 32768;
    public static final int MAX_NOTE_CHARS = 32768;
    public static final int MAX_REASON_CHARS = 2048;
    public static final int MAX_OUTPUT_CHARS = 262144;

    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(10);
    public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(3);

    private HarnessConstants() {
    }
}
