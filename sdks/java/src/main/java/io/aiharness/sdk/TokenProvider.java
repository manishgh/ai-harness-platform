package io.aiharness.sdk;

/**
 * Functional supplier of short-lived RS256 Bearer access tokens for protected {@code /v1/} endpoints.
 */
@FunctionalInterface
public interface TokenProvider {

    /**
     * Returns the current RS256 compact JWT access token (without {@code "Bearer "} prefix).
     *
     * @return compact JWT Bearer token string
     * @throws Exception if token acquisition fails
     */
    String getToken() throws Exception;
}
