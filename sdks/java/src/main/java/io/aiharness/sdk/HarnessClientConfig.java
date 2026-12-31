package io.aiharness.sdk;

import java.time.Duration;

/**
 * Immutable transport, TLS/mTLS, timeout, and authentication configuration for {@link HarnessClient}.
 */
public final class HarnessClientConfig {

    private final String baseUrl;
    private final TokenProvider tokenProvider;
    private final String caPem;
    private final String clientCertPem;
    private final String clientKeyPem;
    private final Duration timeout;
    private final Duration connectTimeout;
    private final int maxResponseBytes;
    private final boolean requireNoStore;

    private HarnessClientConfig(Builder builder) {
        this.baseUrl = HarnessClient.validateHttpsBaseUrl(builder.baseUrl);
        this.tokenProvider = builder.tokenProvider;
        this.caPem = builder.caPem;
        this.clientCertPem = builder.clientCertPem;
        this.clientKeyPem = builder.clientKeyPem;

        if ((this.clientCertPem != null) != (this.clientKeyPem != null)) {
            throw new HarnessConfigException(
                    "Both clientCertPem and clientKeyPem must be provided together for mutual TLS.",
                    "clientCertPem/clientKeyPem");
        }

        if (builder.timeout == null || builder.timeout.isZero() || builder.timeout.isNegative()) {
            throw new HarnessConfigException("timeout must be a positive finite duration.", "timeout");
        }
        this.timeout = builder.timeout;

        if (builder.connectTimeout == null || builder.connectTimeout.isZero() || builder.connectTimeout.isNegative()) {
            throw new HarnessConfigException("connectTimeout must be a positive finite duration.", "connectTimeout");
        }
        this.connectTimeout = builder.connectTimeout;

        if (builder.maxResponseBytes <= 0) {
            throw new HarnessConfigException("maxResponseBytes must be a positive integer.", "maxResponseBytes");
        }
        this.maxResponseBytes = builder.maxResponseBytes;
        this.requireNoStore = builder.requireNoStore;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static Builder builder(String baseUrl) {
        return new Builder().baseUrl(baseUrl);
    }

    public String baseUrl() {
        return baseUrl;
    }

    public TokenProvider tokenProvider() {
        return tokenProvider;
    }

    public String caPem() {
        return caPem;
    }

    public String clientCertPem() {
        return clientCertPem;
    }

    public String clientKeyPem() {
        return clientKeyPem;
    }

    public Duration timeout() {
        return timeout;
    }

    public Duration connectTimeout() {
        return connectTimeout;
    }

    public int maxResponseBytes() {
        return maxResponseBytes;
    }

    public boolean requireNoStore() {
        return requireNoStore;
    }

    public static final class Builder {
        private String baseUrl;
        private TokenProvider tokenProvider;
        private String caPem;
        private String clientCertPem;
        private String clientKeyPem;
        private Duration timeout = HarnessConstants.DEFAULT_TIMEOUT;
        private Duration connectTimeout = HarnessConstants.DEFAULT_CONNECT_TIMEOUT;
        private int maxResponseBytes = HarnessConstants.DEFAULT_MAX_RESPONSE_BYTES;
        private boolean requireNoStore = true;

        private Builder() {
        }

        public Builder baseUrl(String baseUrl) {
            this.baseUrl = baseUrl;
            return this;
        }

        public Builder tokenProvider(TokenProvider tokenProvider) {
            this.tokenProvider = tokenProvider;
            return this;
        }

        public Builder caPem(String caPem) {
            this.caPem = caPem;
            return this;
        }

        public Builder clientCertPem(String clientCertPem) {
            this.clientCertPem = clientCertPem;
            return this;
        }

        public Builder clientKeyPem(String clientKeyPem) {
            this.clientKeyPem = clientKeyPem;
            return this;
        }

        public Builder mtlsCredentials(String clientCertPem, String clientKeyPem) {
            this.clientCertPem = clientCertPem;
            this.clientKeyPem = clientKeyPem;
            return this;
        }

        public Builder timeout(Duration timeout) {
            this.timeout = timeout;
            return this;
        }

        public Builder connectTimeout(Duration connectTimeout) {
            this.connectTimeout = connectTimeout;
            return this;
        }

        public Builder maxResponseBytes(int maxResponseBytes) {
            this.maxResponseBytes = maxResponseBytes;
            return this;
        }

        public Builder requireNoStore(boolean requireNoStore) {
            this.requireNoStore = requireNoStore;
            return this;
        }

        public HarnessClientConfig build() {
            return new HarnessClientConfig(this);
        }
    }
}
