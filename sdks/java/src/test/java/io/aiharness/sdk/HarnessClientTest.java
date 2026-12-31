package io.aiharness.sdk;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

/**
 * Zero-dependency Java 21 verification suite for {@link HarnessClient}, {@link StrictJson},
 * and {@link ErrorRedactor}, including live local HTTPS/TLS 1.3 loopback tests.
 */
public final class HarnessClientTest {

    private static int passed = 0;

    private HarnessClientTest() {
    }

    public static void main(String[] args) throws Exception {
        testValidateHttpsBaseUrl();
        testConfigValidation();
        testStrictJsonParsingAndSerialization();
        testErrorRedactor();
        testClientSideValidation();
        testLiveHttpsServerInvariants();
        System.out.println("JAVA_SDK_TESTS_PASSED=" + passed);
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("Test failed: " + message);
        }
    }

    private static <T extends Throwable> T expectThrows(Class<T> expectedType, Runnable action, String label) {
        try {
            action.run();
        } catch (Throwable t) {
            if (expectedType.isInstance(t)) {
                return expectedType.cast(t);
            }
            throw new AssertionError(
                    label + ": expected " + expectedType.getSimpleName() + " but got " + t.getClass().getName() + ": " + t.getMessage(),
                    t);
        }
        throw new AssertionError(label + ": expected " + expectedType.getSimpleName() + " but nothing was thrown");
    }

    private static void testValidateHttpsBaseUrl() {
        check(
                "https://127.0.0.1:8443".equals(HarnessClient.validateHttpsBaseUrl("https://127.0.0.1:8443/")),
                "loopback https URL should normalize trailing slash");
        check(
                "https://harness.prod.internal/api".equals(HarnessClient.validateHttpsBaseUrl("https://HARNESS.PROD.INTERNAL/api/")),
                "hostname should lowercase");

        List<String> invalidUrls = List.of(
                "",
                "   ",
                "http://127.0.0.1:8443",
                "http://harness.prod.internal",
                "https://user:secret@harness.prod.internal",
                "https://harness.prod.internal?foo=bar",
                "https://harness.prod.internal#frag",
                "https://policy.example.invalid",
                "https://replace-me.corp.internal",
                "https://harness.prod.internal/../escape",
                "https://harness.prod.internal/%2e%2e/escape",
                "https://harness.prod.internal:99999",
                "https://harness.prod.internal/has space");
        for (String bad : invalidUrls) {
            expectThrows(HarnessConfigException.class, () -> HarnessClient.validateHttpsBaseUrl(bad), "bad URL " + bad);
        }
        passed++;
    }

    private static void testConfigValidation() {
        expectThrows(
                HarnessConfigException.class,
                () -> HarnessClientConfig.builder("https://127.0.0.1:8443").clientCertPem("cert-only").build(),
                "partial mTLS cert without key");
        expectThrows(
                HarnessConfigException.class,
                () -> HarnessClientConfig.builder("https://127.0.0.1:8443").timeout(Duration.ZERO).build(),
                "zero timeout");
        expectThrows(
                HarnessConfigException.class,
                () -> HarnessClientConfig.builder("https://127.0.0.1:8443").maxResponseBytes(0).build(),
                "zero maxResponseBytes");
        passed++;
    }

    private static void testStrictJsonParsingAndSerialization() {
        Map<String, Object> parsed = StrictJson.parseStrictObject("{\"a\":1,\"b\":\"ok\",\"c\":true}".getBytes(StandardCharsets.UTF_8));
        check(Long.valueOf(1L).equals(parsed.get("a")), "parsed integer");
        check("ok".equals(parsed.get("b")), "parsed string");
        check(Boolean.TRUE.equals(parsed.get("c")), "parsed boolean");

        // Duplicate keys (top-level, nested, and Unicode-escaped equivalent)
        expectThrows(
                HarnessValidationException.class,
                () -> StrictJson.parseStrictObject("{\"a\":1,\"a\":2}".getBytes(StandardCharsets.UTF_8)),
                "top-level duplicate key");
        expectThrows(
                HarnessValidationException.class,
                () -> StrictJson.parseStrictObject("{\"x\":{\"k\":1,\"k\":2}}".getBytes(StandardCharsets.UTF_8)),
                "nested duplicate key");
        expectThrows(
                HarnessValidationException.class,
                () -> StrictJson.parseStrictObject("{\"a\":1,\"\\u0061\":2}".getBytes(StandardCharsets.UTF_8)),
                "escaped duplicate key");

        // BOM, trailing tokens, non-object root, trailing comma, oversized cap
        byte[] bomJson = new byte[]{(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, '{', '}'};
        expectThrows(HarnessValidationException.class, () -> StrictJson.parseStrictObject(bomJson), "UTF-8 BOM");
        expectThrows(
                HarnessValidationException.class,
                () -> StrictJson.parseStrictObject("{\"a\":1} trailing".getBytes(StandardCharsets.UTF_8)),
                "trailing tokens");
        expectThrows(
                HarnessValidationException.class,
                () -> StrictJson.parseStrictObject("[1,2,3]".getBytes(StandardCharsets.UTF_8)),
                "non-object root");
        expectThrows(
                HarnessValidationException.class,
                () -> StrictJson.parseStrictObject("{\"a\":1,}".getBytes(StandardCharsets.UTF_8)),
                "trailing comma");
        expectThrows(
                HarnessValidationException.class,
                () -> StrictJson.parseStrictObject("{\"a\":\"1234567890\"}".getBytes(StandardCharsets.UTF_8), 8),
                "exceeds maxBytes");

        // Deep nesting > 64 rejected
        StringBuilder deep = new StringBuilder();
        for (int i = 0; i < 70; i++) {
            deep.append("{\"a\":");
        }
        deep.append("1");
        for (int i = 0; i < 70; i++) {
            deep.append('}');
        }
        byte[] deepBytes = deep.toString().getBytes(StandardCharsets.UTF_8);
        expectThrows(HarnessValidationException.class, () -> StrictJson.parseStrictObject(deepBytes), "nesting > 64");

        // Serializer byte cap and non-finite float rejection
        Map<String, Object> nanObj = new LinkedHashMap<>();
        nanObj.put("x", Double.NaN);
        expectThrows(HarnessValidationException.class, () -> StrictJson.serializeBounded(nanObj), "NaN float");

        Map<String, Object> bigObj = new LinkedHashMap<>();
        bigObj.put("note", "x".repeat(HarnessConstants.MAX_REQUEST_BYTES + 10));
        expectThrows(
                HarnessValidationException.class,
                () -> StrictJson.serializeBounded(bigObj, HarnessConstants.MAX_REQUEST_BYTES),
                "32 KiB serialize cap");
        passed++;
    }

    private static void testErrorRedactor() {
        String raw = "Failed for Bearer super-secret-tok eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig12345 "
                + "https://alice:hunter2@db.corp.internal/x prompt=TOP_SECRET_PROMPT_XYZ\n";
        String clean = ErrorRedactor.sanitize(raw, List.of("TOP_SECRET_PROMPT_XYZ", "super-secret-tok"));
        check(!clean.contains("super-secret-tok"), "bearer token must be redacted");
        check(!clean.contains("eyJhbGciOiJSUzI1NiJ9"), "compact JWT must be redacted");
        check(!clean.contains("hunter2"), "URL password must be redacted");
        check(!clean.contains("TOP_SECRET_PROMPT_XYZ"), "prompt secret must be redacted");
        check(!clean.contains("\n"), "control chars must be collapsed");
        passed++;
    }

    private static void testClientSideValidation() {
        HarnessClientConfig cfg = HarnessClientConfig.builder("https://127.0.0.1:8443")
                .tokenProvider(() -> "tok")
                .build();
        try (HarnessClient client = new HarnessClient(cfg)) {
            expectThrows(
                    HarnessValidationException.class,
                    () -> client.infer(new HarnessModels.InferenceRequest("r1", "wrong.route", "hi")),
                    "invalid route");
            expectThrows(
                    HarnessValidationException.class,
                    () -> client.proposeAction(new HarnessModels.ActionProposalRequest(
                            "r1", "idem-1", "wrong.action", "T-1", "rev-1", "note")),
                    "invalid action type");
            expectThrows(
                    HarnessValidationException.class,
                    () -> client.inspectAction("../etc/passwd"),
                    "path traversal action_id");
            expectThrows(
                    HarnessValidationException.class,
                    () -> client.inspectAction("act%2f123"),
                    "percent-encoded slash in action_id");
            expectThrows(
                    HarnessValidationException.class,
                    () -> client.infer(new HarnessModels.InferenceRequest("r1", "a".repeat(40_000))),
                    "oversized prompt");
        }
        passed++;
    }

    private static void testLiveHttpsServerInvariants() throws Exception {
        Path tempDir = Files.createTempDirectory("ai-harness-java-sdk-test");
        Path keystorePath = tempDir.resolve("server.p12");
        Path certPemPath = tempDir.resolve("server.crt");
        char[] storePass = "changeit".toCharArray();

        try {
            String keytoolBin = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
            runCommand(
                    keytoolBin,
                    "-genkeypair",
                    "-alias", "server",
                    "-keyalg", "RSA",
                    "-keysize", "2048",
                    "-dname", "CN=127.0.0.1",
                    "-ext", "SAN=ip:127.0.0.1,dns:localhost",
                    "-keystore", keystorePath.toString(),
                    "-storetype", "PKCS12",
                    "-storepass", "changeit",
                    "-validity", "2");
            runCommand(
                    keytoolBin,
                    "-exportcert",
                    "-rfc",
                    "-alias", "server",
                    "-keystore", keystorePath.toString(),
                    "-storetype", "PKCS12",
                    "-storepass", "changeit",
                    "-file", certPemPath.toString());

            String serverCaPem = Files.readString(certPemPath, StandardCharsets.UTF_8);

            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream is = Files.newInputStream(keystorePath)) {
                ks.load(is, storePass);
            }
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, storePass);
            SSLContext serverSsl = SSLContext.getInstance("TLS");
            serverSsl.init(kmf.getKeyManagers(), null, null);

            AtomicInteger inferenceCalls = new AtomicInteger(0);
            AtomicInteger actionCalls = new AtomicInteger(0);
            AtomicInteger mode = new AtomicInteger(0); // 0=normal, 1=redirect, 2=missing no-store, 3=dup key, 4=503, 5=403 echo secret

            HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.setHttpsConfigurator(new HttpsConfigurator(serverSsl) {
                @Override
                public void configure(HttpsParameters params) {
                    SSLParameters sslParams = getSSLContext().getDefaultSSLParameters();
                    sslParams.setProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
                    params.setSSLParameters(sslParams);
                }
            });

            server.createContext("/healthz", exchange -> {
                byte[] body = "{\"status\":\"ok\",\"role\":\"api\"}".getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(body);
                }
            });

            server.createContext("/readyz", exchange -> {
                byte[] body = "{\"status\":\"ready\"}".getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(body);
                }
            });

            server.createContext("/v1/inference", exchange -> {
                inferenceCalls.incrementAndGet();
                int m = mode.get();
                if (m == 1) {
                    exchange.getResponseHeaders().add("Location", "https://127.0.0.1/other");
                    exchange.sendResponseHeaders(302, -1);
                    exchange.close();
                    return;
                }
                if (m == 2) {
                    byte[] body = ("{\"run_id\":\"r1\",\"route\":\"knowledge.v1\",\"output\":\"ok\","
                            + "\"policy_version\":\"v1\",\"provider\":\"p\",\"model\":\"m\","
                            + "\"region\":\"eu\",\"data_classification\":\"internal\",\"cached\":false}")
                            .getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().add("Content-Type", "application/json");
                    exchange.sendResponseHeaders(200, body.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(body);
                    }
                    return;
                }
                if (m == 3) {
                    byte[] body = "{\"run_id\":\"r1\",\"run_id\":\"r2\"}".getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().add("Content-Type", "application/json");
                    exchange.getResponseHeaders().add("Cache-Control", "no-store");
                    exchange.sendResponseHeaders(200, body.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(body);
                    }
                    return;
                }
                if (m == 4) {
                    byte[] body = "{\"error\":\"policy_unavailable\",\"detail\":\"down\"}".getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().add("Content-Type", "application/json");
                    exchange.getResponseHeaders().add("Cache-Control", "no-store");
                    exchange.sendResponseHeaders(503, body.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(body);
                    }
                    return;
                }
                if (m == 5) {
                    byte[] body = ("{\"error\":\"policy_denied\",\"detail\":\"Denied prompt MY_SECRET_PROMPT_999 Bearer SECRET_JWT_TOKEN_888\"}")
                            .getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().add("Content-Type", "application/json");
                    exchange.getResponseHeaders().add("Cache-Control", "no-store");
                    exchange.sendResponseHeaders(403, body.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(body);
                    }
                    return;
                }

                byte[] body = ("{\"run_id\":\"run-java-1\",\"route\":\"knowledge.v1\",\"output\":\"Governed Java answer\","
                        + "\"policy_version\":\"pol-v1\",\"provider\":\"approved-llm\",\"model\":\"knowledge-large-v1\","
                        + "\"region\":\"eu-west-1\",\"data_classification\":\"internal\",\"cached\":false}")
                        .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.getResponseHeaders().add("Cache-Control", "no-store");
                exchange.sendResponseHeaders(200, body.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(body);
                }
            });

            server.createContext("/v1/actions", exchange -> {
                String path = exchange.getRequestURI().getPath();
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.getResponseHeaders().add("Cache-Control", "no-store");
                if ("POST".equals(exchange.getRequestMethod()) && "/v1/actions".equals(path)) {
                    int call = actionCalls.incrementAndGet();
                    int code = call == 1 ? 201 : 200;
                    byte[] body = ("{\"action_id\":\"act_java_1\",\"idempotency_key\":\"idem-j1\",\"status\":\"pending\","
                            + "\"action_type\":\"helpdesk.internal_note.v1\",\"target_id\":\"TICKET-99\",\"ticket_revision\":\"rev-1\","
                            + "\"actor\":\"actor-1\",\"policy_version\":\"pol-v1\",\"effect_fingerprint\":\"fp-java-1\","
                            + "\"expires_at\":\"2026-12-30T23:59:59Z\",\"created_at\":\"2026-12-30T23:44:59Z\"}")
                            .getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(code, body.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(body);
                    }
                    return;
                }
                if ("GET".equals(exchange.getRequestMethod()) && "/v1/actions/act_java_1".equals(path)) {
                    byte[] body = ("{\"action_id\":\"act_java_1\",\"idempotency_key\":\"idem-j1\",\"status\":\"pending\","
                            + "\"action_type\":\"helpdesk.internal_note.v1\",\"target_id\":\"TICKET-99\",\"ticket_revision\":\"rev-1\","
                            + "\"note\":\"Internal note from Java\",\"actor\":\"actor-1\",\"reviewer\":null,"
                            + "\"policy_version\":\"pol-v1\",\"effect_fingerprint\":\"fp-java-1\",\"receipt_id\":null,\"reason\":null,"
                            + "\"expires_at\":\"2026-12-30T23:59:59Z\",\"created_at\":\"2026-12-30T23:44:59Z\",\"updated_at\":\"2026-12-30T23:44:59Z\"}")
                            .getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(200, body.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(body);
                    }
                    return;
                }
                if ("POST".equals(exchange.getRequestMethod()) && "/v1/actions/act_java_1/reviews".equals(path)) {
                    byte[] body = ("{\"action_id\":\"act_java_1\",\"status\":\"queued\",\"reviewer\":\"reviewer-2\","
                            + "\"policy_version\":\"pol-v1\",\"effect_fingerprint\":\"fp-java-1\","
                            + "\"reviewed_at\":\"2026-12-30T23:45:10Z\"}")
                            .getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(200, body.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(body);
                    }
                    return;
                }
                if ("GET".equals(exchange.getRequestMethod()) && "/v1/actions".equals(path)) {
                    String query = exchange.getRequestURI().getQuery();
                    boolean leakNote = query != null && query.contains("cursor=leak_note");
                    String extra = leakNote ? ",\"note\":\"LEAKED\"" : "";
                    byte[] body = ("{\"items\":[{\"action_id\":\"act_java_m1\",\"idempotency_key\":\"idem-jm1\",\"status\":\"manual\","
                            + "\"action_type\":\"helpdesk.internal_note.v1\",\"target_id\":\"TICKET-99\",\"ticket_revision\":\"rev-1\","
                            + "\"actor\":\"actor-1\",\"reviewer\":\"reviewer-2\",\"policy_version\":\"pol-v1\","
                            + "\"effect_fingerprint\":\"fp-java-1\",\"receipt_id\":null,\"reason\":\"escalated\","
                            + "\"reconcile_attempts\":4,\"manual_resolver_1\":\"op-1\",\"manual_resolver_2\":null,"
                            + "\"expires_at\":\"2026-12-30T23:59:59Z\",\"dispatch_expires_at\":\"2026-12-31T00:15:00Z\","
                            + "\"created_at\":\"2026-12-30T23:44:59Z\",\"updated_at\":\"2026-12-30T23:50:00Z\"" + extra + "}],"
                            + "\"next_cursor\":\"cur_j2\"}")
                            .getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(200, body.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(body);
                    }
                    return;
                }
                if ("POST".equals(exchange.getRequestMethod()) && "/v1/actions/act_java_m1/resolve".equals(path)) {
                    String reqBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                    if (reqBody.contains("confirmed_not_applied")) {
                        byte[] body = ("{\"action_id\":\"act_java_m1\",\"status\":\"resolved_not_applied\","
                                + "\"manual_resolver_1\":\"op-1\",\"manual_resolver_2\":\"op-2\","
                                + "\"receipt_id\":null,\"resolution_note\":\"Verified absent in helpdesk\","
                                + "\"awaiting_second_operator\":false,\"updated_at\":\"2026-12-30T23:55:00Z\"}")
                                .getBytes(StandardCharsets.UTF_8);
                        exchange.sendResponseHeaders(200, body.length);
                        try (OutputStream os = exchange.getResponseBody()) {
                            os.write(body);
                        }
                        return;
                    }
                    byte[] err = "{\"error\":\"dual_control_violation\",\"detail\":\"Rejected SECRET_JAVA_RES_NOTE with SECRET_JWT_TOKEN_888\"}"
                            .getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(403, err.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(err);
                    }
                    return;
                }
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
            });

            server.createContext("/v1/audit-events", exchange -> {
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.getResponseHeaders().add("Cache-Control", "no-store");
                byte[] body = ("{\"items\":[{\"event_id\":55,\"event_uuid\":\"evt-j55\",\"occurred_at\":\"2026-12-30T23:55:00Z\","
                        + "\"tenant\":\"tenant-a\",\"actor_role\":\"api\",\"event_type\":\"action.manual_resolved\","
                        + "\"run_id\":null,\"action_id\":\"act_java_m1\",\"subject\":\"op-2\",\"policy_version\":\"pol-v1\","
                        + "\"effect_fingerprint\":\"fp-java-1\",\"outcome\":\"resolved_not_applied\","
                        + "\"metadata\":{\"resolver_2\":\"op-2\"}}],\"next_since_event_id\":55}")
                        .getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, body.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(body);
                }
            });

            ExecutorService serverExecutor = Executors.newFixedThreadPool(2);
            server.setExecutor(serverExecutor);
            server.start();
            try {
                int port = server.getAddress().getPort();
                String url = "https://127.0.0.1:" + port;

                HarnessClientConfig cfg = HarnessClientConfig.builder(url)
                        .caPem(serverCaPem)
                        .tokenProvider(() -> "SECRET_JWT_TOKEN_888")
                        .timeout(Duration.ofSeconds(5))
                        .build();

                try (HarnessClient client = new HarnessClient(cfg)) {
                    // 1. Probes + happy-path 4 operations + 201 vs 200 idempotent replay
                    HarnessModels.HealthResponse hz = client.healthz();
                    check("ok".equals(hz.status()) && "api".equals(hz.role()), "healthz");
                    HarnessModels.ReadinessResponse rz = client.readyz();
                    check("ready".equals(rz.status()), "readyz");

                    HarnessModels.InferenceResponse inf = client.infer(new HarnessModels.InferenceRequest("run-java-1", "Hello"));
                    check("Governed Java answer".equals(inf.output()) && !inf.cached(), "infer response");

                    HarnessModels.ActionProposalRequest propReq = new HarnessModels.ActionProposalRequest(
                            "run-java-2", "idem-j1", "TICKET-99", "rev-1", "Internal note from Java");
                    HarnessModels.ActionProposalResponse p1 = client.proposeAction(propReq);
                    check(p1.created() && p1.status() == ActionStatus.PENDING, "201 created=true");
                    HarnessModels.ActionProposalResponse p2 = client.proposeAction(propReq);
                    check(!p2.created() && "act_java_1".equals(p2.actionId()), "200 replay created=false");

                    HarnessModels.ActionInspectionResponse insp = client.inspectAction("act_java_1");
                    check("Internal note from Java".equals(insp.note()) && insp.reviewer() == null, "inspect action");

                    HarnessModels.ActionReviewResponse rev = client.reviewAction(
                            "act_java_1",
                            new HarnessModels.ActionReviewRequest(ReviewDecision.APPROVE, "fp-java-1", "pol-v1", "LGTM"));
                    check(rev.status() == ActionStatus.QUEUED && "reviewer-2".equals(rev.reviewer()), "review action");

                    // Release 2: Reviewer Inbox, fail-closed note-leak check, Dual-Control Resolution, Audit Events
                    HarnessModels.ActionListResponse inbox = client.listActions(
                            new HarnessModels.ListActionsOptions(ActionStatus.MANUAL, 25, "cur_j1"));
                    check(inbox.items().size() == 1 && inbox.items().get(0).status() == ActionStatus.MANUAL, "list actions");
                    check(inbox.items().get(0).reconcileAttempts() == 4 && "cur_j2".equals(inbox.nextCursor()), "inbox fields");
                    expectThrows(
                            HarnessTransportException.class,
                            () -> client.listActions(new HarnessModels.ListActionsOptions(ActionStatus.MANUAL, 10, "leak_note")),
                            "inbox rejects leaked note field");

                    HarnessModels.ActionResolveResponse res = client.resolveManualAction(
                            "act_java_m1",
                            new HarnessModels.ActionResolveRequest(
                                    ManualResolutionOutcome.CONFIRMED_NOT_APPLIED,
                                    "fp-java-1",
                                    "Verified absent in helpdesk"));
                    check(res.status() == ActionStatus.RESOLVED_NOT_APPLIED && !res.awaitingSecondOperator(), "resolve manual");

                    HarnessApiException res403 = expectThrows(
                            HarnessApiException.class,
                            () -> client.resolveManualAction(
                                    "act_java_m1",
                                    new HarnessModels.ActionResolveRequest(
                                            ManualResolutionOutcome.CONFIRMED_APPLIED,
                                            "fp-java-1",
                                            "rcpt-1",
                                            "SECRET_JAVA_RES_NOTE")),
                            "dual control 403");
                    check(res403.statusCode() == 403 && !res403.getMessage().contains("SECRET_JAVA_RES_NOTE"), "resolve note scrubbed");

                    HarnessModels.AuditEventListResponse audits = client.listAuditEvents(
                            new HarnessModels.ListAuditEventsOptions(10L, 50, "act_java_m1"));
                    check(audits.items().size() == 1 && audits.items().get(0).eventId() == 55L, "audit events");
                    check(Long.valueOf(55L).equals(audits.nextSinceEventId()), "audit next cursor");
                    passed++;

                    // 2. Reject 302 redirect (zero redirects)
                    mode.set(1);
                    HarnessTransportException redirEx = expectThrows(
                            HarnessTransportException.class,
                            () -> client.infer(new HarnessModels.InferenceRequest("r-redir", "hi")),
                            "302 redirect rejected");
                    check(Integer.valueOf(302).equals(redirEx.statusCode()), "redirect status 302");
                    passed++;

                    // 3. Reject missing Cache-Control: no-store
                    mode.set(2);
                    expectThrows(
                            HarnessTransportException.class,
                            () -> client.infer(new HarnessModels.InferenceRequest("r-nostore", "hi")),
                            "missing no-store rejected");
                    passed++;

                    // 4. Reject duplicate JSON keys from server
                    mode.set(3);
                    expectThrows(
                            HarnessTransportException.class,
                            () -> client.infer(new HarnessModels.InferenceRequest("r-dup", "hi")),
                            "duplicate JSON key from server rejected");
                    passed++;

                    // 5. Zero automatic retries on HTTP 503
                    mode.set(4);
                    int before = inferenceCalls.get();
                    HarnessApiException ex503 = expectThrows(
                            HarnessApiException.class,
                            () -> client.infer(new HarnessModels.InferenceRequest("r-503", "hi")),
                            "503 API error");
                    check(ex503.statusCode() == 503 && ex503.retryable(), "503 marked retryable");
                    check(inferenceCalls.get() == before + 1, "must not auto-retry on 503");
                    passed++;

                    // 6. Error redaction scrubs reflected prompt and Bearer token
                    mode.set(5);
                    HarnessApiException ex403 = expectThrows(
                            HarnessApiException.class,
                            () -> client.infer(new HarnessModels.InferenceRequest("r-403", "MY_SECRET_PROMPT_999")),
                            "403 policy denied");
                    check(ex403.statusCode() == 403 && "policy_denied".equals(ex403.errorCode()), "403 code");
                    check(!ex403.getMessage().contains("MY_SECRET_PROMPT_999"), "prompt redacted from error");
                    check(!ex403.getMessage().contains("SECRET_JWT_TOKEN_888"), "bearer redacted from error");
                    passed++;
                }

                // 7. Reject untrusted self-signed cert when no caPem is configured
                HarnessClientConfig untrustedCfg = HarnessClientConfig.builder(url)
                        .tokenProvider(() -> "tok")
                        .timeout(Duration.ofSeconds(5))
                        .build();
                try (HarnessClient untrustedClient = new HarnessClient(untrustedCfg)) {
                    expectThrows(
                            HarnessTransportException.class,
                            untrustedClient::healthz,
                            "untrusted TLS cert rejected");
                }
                passed++;
            } finally {
                server.stop(0);
                serverExecutor.shutdownNow();
            }
        } finally {
            Files.deleteIfExists(keystorePath);
            Files.deleteIfExists(certPemPath);
            Files.deleteIfExists(tempDir);
        }
    }

    private static void runCommand(String... command) throws IOException, InterruptedException {
        Process proc = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int exit = proc.waitFor();
        if (exit != 0) {
            throw new IOException("Command failed (exit " + exit + "): " + output);
        }
    }
}
