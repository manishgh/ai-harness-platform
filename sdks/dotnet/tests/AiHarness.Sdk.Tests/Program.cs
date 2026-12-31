using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using AiHarness.Sdk;

namespace AiHarness.Sdk.Tests;

internal static class Program
{
    public static async Task<int> Main()
    {
        Console.WriteLine("AI Harness .NET 10 SDK - Zero-Dependency Verification Suite");
        Console.WriteLine("===========================================================");

        using var pki = EphemeralPki.Create();

        var tests = new (string Name, Func<EphemeralPki, Task> Run)[]
        {
            ("1. URL & Configuration Validation", TestUrlAndConfigurationValidationAsync),
            ("2. >32 KiB Client Cap & Request Validation", TestClientRequestBoundsAndValidationAsync),
            ("3. Strict JSON (Duplicate Keys / BOM / Unknown Fields)", TestStrictJsonAndWireSchemaValidationAsync),
            ("4. All 4 Operations + 201/200 Replay + Health Probes", TestAllOperationsReplayAndHealthProbesAsync),
            ("5. Custom CA Pinning, Hostname Match & Mutual TLS", TestCustomCaPinningHostnameAndMutualTlsAsync),
            ("6. 3xx Redirect Rejection", TestRedirectRejectionAsync),
            ("7. Cache-Control: no-store Enforcement", TestCacheControlNoStoreEnforcementAsync),
            ("8. Oversized Response Rejection (Content-Length & Stream)", TestOversizedResponseRejectionAsync),
            ("9. Typed API Errors & Zero Secret/Prompt Leakage", TestTypedApiErrorsAndZeroSecretLeakageAsync),
            ("10. Timeout & Cancellation with Zero Retries", TestTimeoutAndCancellationWithZeroRetriesAsync),
            ("11. Release 2: Inbox, Dual-Control Resolution & Audit Events", TestRelease2EndpointsAsync),
        };

        int passed = 0;
        foreach ((string name, Func<EphemeralPki, Task> run) in tests)
        {
            Console.Write($"  [RUN ] {name} ... ");
            await run(pki);
            passed++;
            Console.WriteLine("PASS");
        }

        Console.WriteLine("===========================================================");
        Console.WriteLine($"All {passed}/{tests.Length} invariant suites passed.");
        return 0;
    }

    // -------------------------------------------------------------------------
    // 1. URL & Configuration Validation
    // -------------------------------------------------------------------------
    private static async Task TestUrlAndConfigurationValidationAsync(EphemeralPki pki)
    {
        // Valid local TLS/mTLS URLs normalize cleanly without trailing slash.
        AssertEqual("https://127.0.0.1:8443", HarnessClient.ValidateHttpsBaseUrl("https://127.0.0.1:8443/"));
        AssertEqual("https://localhost:9443", HarnessClient.ValidateHttpsBaseUrl("https://localhost:9443"));
        AssertEqual("https://harness.corp.example.com/gw", HarnessClient.ValidateHttpsBaseUrl("https://harness.corp.example.com/gw/"));
        AssertEqual("https://[::1]:8443", HarnessClient.ValidateHttpsBaseUrl("https://[::1]:8443/"));

        string[] invalidUrls =
        [
            "",
            "   ",
            "http://127.0.0.1:8443",
            "http://localhost:8443",
            "http://harness.corp.example.com",
            "ftp://harness.corp.example.com",
            "harness.corp.example.com",
            "https://",
            "https://user:superSecretPass123@harness.corp.example.com",
            "https://admin@127.0.0.1:8443",
            "https://@127.0.0.1:8443",
            "https://:@127.0.0.1:8443",
            "https://127.0.0.1:8443#frag",
            "https://127.0.0.1:8443?env=prod",
            " https://127.0.0.1:8443",
            "https://127.0.0.1:8443 ",
            "https://127.0.0.1:8443\r\n",
            "https://127.0.0.1:8443\t",
            "https://127.0.0.1:8443\\v1",
            "https://127.0.0.1:0",
            "https://127.0.0.1:65536",
            "https://127.0.0.1:99999",
            "https://127.0.0.1:abc",
            "https://127.0.0.1:",
            "https://::1:8443",
            "https://127.0.0.1:8443/v1/../admin",
            "https://127.0.0.1:8443/./v1",
            "https://127.0.0.1:8443/%2e%2e/admin",
            "https://127.0.0.1:8443/v1/%2f/admin",
            "https://example.invalid",
            "https://api.invalid:8443",
            "https://harness.invalid",
            "https://replace-me",
            "https://replace-me.corp.example.com",
            "https://replace_me",
            "https://api.replace_me.example.com",
            "https://placeholder",
            "https://placeholder.example.com",
            "https://todo",
            "https://todo.example.com",
            "https://changeme",
            "https://changeme.example.com",
        ];

        foreach (string badUrl in invalidUrls)
        {
            HarnessConfigException ex = AssertThrows<HarnessConfigException>(
                () => HarnessClient.ValidateHttpsBaseUrl(badUrl));
            AssertFalse(
                ex.Message.Contains("superSecretPass123", StringComparison.Ordinal),
                "Config error leaked URL password.");
        }

        // Null options
        AssertThrows<HarnessConfigException>(() => _ = new HarnessClient(null!));

        // Partial mTLS configurations rejected
        AssertThrows<HarnessConfigException>(() => _ = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = "https://127.0.0.1:8443",
            CaPem = pki.ServerCaPem,
            ClientCertPem = pki.ValidClientCertPem,
            ClientKeyPem = null,
        }));

        AssertThrows<HarnessConfigException>(() => _ = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = "https://127.0.0.1:8443",
            CaPem = pki.ServerCaPem,
            ClientCertPem = null,
            ClientKeyPem = pki.ValidClientKeyPem,
        }));

        // Mismatched client cert + key rejected
        AssertThrows<HarnessConfigException>(() => _ = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = "https://127.0.0.1:8443",
            CaPem = pki.ServerCaPem,
            ClientCertPem = pki.ValidClientCertPem,
            ClientKeyPem = pki.UntrustedClientKeyPem,
        }));

        // Invalid CaPem rejected (empty, garbage, or private key passed as CA)
        AssertThrows<HarnessConfigException>(() => _ = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = "https://127.0.0.1:8443",
            CaPem = "   ",
        }));
        AssertThrows<HarnessConfigException>(() => _ = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = "https://127.0.0.1:8443",
            CaPem = "not-a-pem-bundle",
        }));
        AssertThrows<HarnessConfigException>(() => _ = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = "https://127.0.0.1:8443",
            CaPem = pki.ValidClientKeyPem,
        }));

        // Invalid Timeouts & MaxResponseBytes
        AssertThrows<HarnessConfigException>(() => _ = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = "https://127.0.0.1:8443",
            Timeout = TimeSpan.Zero,
        }));
        AssertThrows<HarnessConfigException>(() => _ = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = "https://127.0.0.1:8443",
            ConnectTimeout = TimeSpan.FromSeconds(-1),
        }));
        AssertThrows<HarnessConfigException>(() => _ = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = "https://127.0.0.1:8443",
            MaxResponseBytes = 0,
        }));

        // Missing GetToken on protected /v1/ call throws HarnessConfigException without network traffic
        using (var noTokenClient = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = "https://127.0.0.1:8443",
            CaPem = pki.ServerCaPem,
        }))
        {
            await AssertThrowsAsync<HarnessConfigException>(
                () => noTokenClient.InferAsync(new InferenceRequest("run_1", "Hello")));
        }

        // Token containing whitespace / control chars rejected before sending
        using (var badTokenClient = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = "https://127.0.0.1:8443",
            CaPem = pki.ServerCaPem,
            GetToken = _ => ValueTask.FromResult("invalid token with spaces\r\n"),
        }))
        {
            await AssertThrowsAsync<HarnessConfigException>(
                () => badTokenClient.InferAsync(new InferenceRequest("run_1", "Hello")));
        }

        // Calling methods after Dispose throws ObjectDisposedException
        var disposableClient = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = "https://127.0.0.1:8443",
            CaPem = pki.ServerCaPem,
            GetToken = _ => ValueTask.FromResult(SampleJwt("user-1")),
        });
        disposableClient.Dispose();
        disposableClient.Dispose(); // idempotent
        await AssertThrowsAsync<ObjectDisposedException>(() => disposableClient.HealthzAsync());
    }

    // -------------------------------------------------------------------------
    // 2. >32 KiB Client Cap & Request Validation
    // -------------------------------------------------------------------------
    private static async Task TestClientRequestBoundsAndValidationAsync(EphemeralPki pki)
    {
        await using var server = new LoopbackTlsServer(
            pki.ServerCert,
            requireClientCert: false,
            trustedClientCa: null,
            handler: (_, _) => Task.FromResult(TestHttpResponse.Json(200, """{"status":"ok"}""")));

        using var client = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = server.BaseUrl,
            CaPem = pki.ServerCaPem,
            GetToken = _ => ValueTask.FromResult(SampleJwt("proposer-1")),
        });

        // 12,000 CJK characters = 12,000 chars (<= 32,768 char limit) but 36,000 UTF-8 bytes (> 32,768 byte limit!)
        string multibyteOversizedPrompt = new('漢', 12_000);
        await AssertThrowsAsync<HarnessValidationException>(
            () => client.InferAsync(new InferenceRequest("run_oversized_utf8", multibyteOversizedPrompt)));

        // > 32,768 ASCII chars in prompt
        string asciiOversizedPrompt = new('A', 32_769);
        await AssertThrowsAsync<HarnessValidationException>(
            () => client.InferAsync(new InferenceRequest("run_oversized_ascii", asciiOversizedPrompt)));

        // > 32 KiB serialized note in ProposeActionAsync (32,720 ASCII bytes + JSON envelope > 32,768 bytes)
        string nearLimitNote = new('N', 32_730);
        await AssertThrowsAsync<HarnessValidationException>(
            () => client.ProposeActionAsync(new ActionProposalRequest(
                "run_1",
                "idem_1",
                "ticket-1",
                "rev-1",
                nearLimitNote)));

        // Invalid route, action_type, review decision, blank strings, NUL bytes, control chars
        await AssertThrowsAsync<HarnessValidationException>(
            () => client.InferAsync(new InferenceRequest("run_1", "unsupported.route.v2", "Prompt")));
        await AssertThrowsAsync<HarnessValidationException>(
            () => client.InferAsync(new InferenceRequest("run\n1", "Prompt")));
        await AssertThrowsAsync<HarnessValidationException>(
            () => client.InferAsync(new InferenceRequest("run_1", "Prompt\0WithNul")));
        await AssertThrowsAsync<HarnessValidationException>(
            () => client.ProposeActionAsync(new ActionProposalRequest(
                "run_1",
                "idem_1",
                "wrong.action.v1",
                "ticket-1",
                "rev-1",
                "Valid note")));
        await AssertThrowsAsync<HarnessValidationException>(
            () => client.ReviewActionAsync(
                "act_1",
                new ActionReviewRequest("maybe", "fp_1", "pol_1")));

        // Path traversal actionId values rejected locally
        string[] invalidActionIds =
        [
            "",
            "   ",
            " act_1",
            "act_1 ",
            ".",
            "..",
            "../admin",
            "act..1",
            "act/1",
            "act\\1",
            "act?x=1",
            "act#frag",
            "act%2f1",
            "act%5C1",
            "act%2e1",
            "act%001",
        ];

        foreach (string badId in invalidActionIds)
        {
            await AssertThrowsAsync<HarnessValidationException>(
                () => client.InspectActionAsync(badId));
        }

        // Zero network requests were transmitted during any validation failure!
        AssertEqual(0, server.HttpRequestCount);
        AssertEqual(0, server.TlsConnectionCount);
    }

    // -------------------------------------------------------------------------
    // 3. Strict JSON (Duplicate Keys, BOM, Trailing Tokens, Unknown Fields)
    // -------------------------------------------------------------------------
    private static async Task TestStrictJsonAndWireSchemaValidationAsync(EphemeralPki pki)
    {
        // Direct StrictJson parser unit checks
        using (JsonDocument validDoc = StrictJson.ParseStrictObject("{\"a\":1,\"nested\":{\"b\":true}}"u8))
        {
            AssertEqual(1, validDoc.RootElement.GetProperty("a").GetInt32());
        }

        // UTF-8 BOM rejected
        byte[] utf8BomPayload = [0xEF, 0xBB, 0xBF, .. "{\"status\":\"ok\"}"u8];
        AssertThrows<HarnessValidationException>(() => StrictJson.ParseStrictObject(utf8BomPayload));

        // UTF-16 LE BOM rejected
        byte[] utf16BomPayload = [0xFF, 0xFE, 0x7B, 0x00, 0x7D, 0x00];
        AssertThrows<HarnessValidationException>(() => StrictJson.ParseStrictObject(utf16BomPayload));

        // Duplicate top-level key rejected
        AssertThrows<HarnessValidationException>(
            () => StrictJson.ParseStrictObject("{\"run_id\":\"a\",\"run_id\":\"b\"}"u8));

        // Duplicate nested key inside array element rejected
        AssertThrows<HarnessValidationException>(
            () => StrictJson.ParseStrictObject("{\"items\":[{\"k\":1,\"k\":2}]}"u8));

        // Duplicate key via unicode escape equivalence (\u0061 == "a") rejected!
        AssertThrows<HarnessValidationException>(
            () => StrictJson.ParseStrictObject("{\"a\":1,\"\\u0061\":2}"u8));

        // Trailing token, comments, trailing commas, top-level array rejected
        AssertThrows<HarnessValidationException>(
            () => StrictJson.ParseStrictObject("{\"a\":1}{\"b\":2}"u8));
        AssertThrows<HarnessValidationException>(
            () => StrictJson.ParseStrictObject("{\"a\":1,} "u8));
        AssertThrows<HarnessValidationException>(
            () => StrictJson.ParseStrictObject("{\"a\":1 /*comment*/}"u8));
        AssertThrows<HarnessValidationException>(
            () => StrictJson.ParseStrictObject("[1,2,3]"u8));
        AssertThrows<HarnessValidationException>(
            () => StrictJson.ParseStrictObject("{\"big\":\"1234567890\"}"u8, maxBytes: 8));

        // End-to-end wire schema & duplicate-key/BOM/unknown-field enforcement on server responses
        int scenario = 0;
        await using var server = new LoopbackTlsServer(
            pki.ServerCert,
            requireClientCert: false,
            trustedClientCa: null,
            handler: (_, _) =>
            {
                int current = Interlocked.Increment(ref scenario);
                return Task.FromResult(current switch
                {
                    // 1. Duplicate JSON key in 200 response
                    1 => TestHttpResponse.Json(
                        200,
                        """{"run_id":"r1","run_id":"r2","route":"knowledge.v1","output":"ok","policy_version":"p1","provider":"openai","model":"gpt","region":"us","data_classification":"internal","cached":false}"""),

                    // 2. UTF-8 BOM in 200 response
                    2 => new TestHttpResponse(
                        200,
                        "OK",
                        [("Content-Type", "application/json"), ("Cache-Control", "no-store")],
                        [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(ValidInferenceJson("r1", cached: false))]),

                    // 3. Unknown extra field ("unexpected_extra")
                    3 => TestHttpResponse.Json(
                        200,
                        """{"run_id":"r1","route":"knowledge.v1","output":"ok","policy_version":"p1","provider":"openai","model":"gpt","region":"us","data_classification":"internal","cached":false,"unexpected_extra":"rogue"}"""),

                    // 4. Non-boolean cached field ("false" string instead of boolean)
                    4 => TestHttpResponse.Json(
                        200,
                        """{"run_id":"r1","route":"knowledge.v1","output":"ok","policy_version":"p1","provider":"openai","model":"gpt","region":"us","data_classification":"internal","cached":"false"}"""),

                    // 5. Invalid ActionStatus enum value in ProposeAction
                    _ => TestHttpResponse.Json(
                        201,
                        """{"action_id":"a1","idempotency_key":"i1","status":"bogus_state","action_type":"helpdesk.internal_note.v1","target_id":"t1","ticket_revision":"rev1","actor":"u1","policy_version":"p1","effect_fingerprint":"fp1","expires_at":"2026-12-31T00:00:00Z","created_at":"2026-12-30T00:00:00Z"}"""),
                });
            });

        using var client = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = server.BaseUrl,
            CaPem = pki.ServerCaPem,
            GetToken = _ => ValueTask.FromResult(SampleJwt("proposer-1")),
        });

        for (int i = 0; i < 4; i++)
        {
            HarnessTransportException wireEx = await AssertThrowsAsync<HarnessTransportException>(
                () => client.InferAsync(new InferenceRequest("r1", "What is policy?")));
            AssertEqual(200, wireEx.StatusCode);
            AssertFalse(wireEx.Retryable, "Schema violation must not be retryable.");
        }

        HarnessTransportException statusEx = await AssertThrowsAsync<HarnessTransportException>(
            () => client.ProposeActionAsync(new ActionProposalRequest("r1", "i1", "t1", "rev1", "Note")));
        AssertEqual(201, statusEx.StatusCode);
    }

    // -------------------------------------------------------------------------
    // 4. All 4 Governed Operations + 201/200 Replay + 2 Health Probes
    // -------------------------------------------------------------------------
    private static async Task TestAllOperationsReplayAndHealthProbesAsync(EphemeralPki pki)
    {
        var seenAuthHeaders = new ConcurrentQueue<string>();
        int proposalCount = 0;

        await using var server = new LoopbackTlsServer(
            pki.ServerCert,
            requireClientCert: false,
            trustedClientCa: null,
            handler: (req, _) =>
            {
                AssertEqual("application/json", req.GetHeader("Accept"));
                AssertEqual("identity", req.GetHeader("Accept-Encoding"));

                if (req.Method == "GET" && req.Path == "/healthz")
                {
                    AssertNull(req.GetHeader("Authorization"));
                    return Task.FromResult(new TestHttpResponse(
                        200,
                        "OK",
                        [("Content-Type", "application/json")],
                        """{"status":"ok","role":"api"}"""u8.ToArray()));
                }

                if (req.Method == "GET" && req.Path == "/readyz")
                {
                    AssertNull(req.GetHeader("Authorization"));
                    return Task.FromResult(new TestHttpResponse(
                        200,
                        "OK",
                        [("Content-Type", "application/json")],
                        """{"status":"ready"}"""u8.ToArray()));
                }

                string? auth = req.GetHeader("Authorization");
                AssertTrue(auth is not null && auth.StartsWith("Bearer ", StringComparison.Ordinal), "Missing Bearer header.");
                seenAuthHeaders.Enqueue(auth!);

                if (req.Method == "POST" && req.Path == "/v1/inference")
                {
                    AssertEqual("application/json", req.GetHeader("Content-Type"));
                    using JsonDocument reqDoc = StrictJson.ParseStrictObject(req.Body, HarnessConstants.MaxRequestBytes);
                    AssertEqual("run_100", reqDoc.RootElement.GetProperty("run_id").GetString());
                    AssertEqual("knowledge.v1", reqDoc.RootElement.GetProperty("route").GetString());
                    return Task.FromResult(TestHttpResponse.Json(200, ValidInferenceJson("run_100", cached: true)));
                }

                if (req.Method == "POST" && req.Path == "/v1/actions")
                {
                    AssertEqual("application/json", req.GetHeader("Content-Type"));
                    using JsonDocument reqDoc = StrictJson.ParseStrictObject(req.Body, HarnessConstants.MaxRequestBytes);
                    AssertEqual("helpdesk.internal_note.v1", reqDoc.RootElement.GetProperty("action_type").GetString());
                    int callNum = Interlocked.Increment(ref proposalCount);
                    int status = callNum == 1 ? 201 : 200;
                    return Task.FromResult(TestHttpResponse.Json(status, """
                        {
                          "action_id":"act_9001",
                          "idempotency_key":"idem_9001",
                          "status":"pending",
                          "action_type":"helpdesk.internal_note.v1",
                          "target_id":"ticket-42",
                          "ticket_revision":"rev-3",
                          "actor":"agent-proposer",
                          "policy_version":"pol-2026-12",
                          "effect_fingerprint":"sha256:abcdef0123456789",
                          "expires_at":"2026-12-30T22:30:00Z",
                          "created_at":"2026-12-30T22:15:00Z"
                        }
                        """));
                }

                if (req.Method == "GET" && req.Path == "/v1/actions/act_9001")
                {
                    return Task.FromResult(TestHttpResponse.Json(200, """
                        {
                          "action_id":"act_9001",
                          "idempotency_key":"idem_9001",
                          "status":"pending",
                          "action_type":"helpdesk.internal_note.v1",
                          "target_id":"ticket-42",
                          "ticket_revision":"rev-3",
                          "note":"Internal triage note for tier-2.",
                          "actor":"agent-proposer",
                          "reviewer":null,
                          "policy_version":"pol-2026-12",
                          "effect_fingerprint":"sha256:abcdef0123456789",
                          "receipt_id":null,
                          "reason":null,
                          "expires_at":"2026-12-30T22:30:00Z",
                          "created_at":"2026-12-30T22:15:00Z",
                          "updated_at":"2026-12-30T22:15:00Z"
                        }
                        """));
                }

                if (req.Method == "POST" && req.Path == "/v1/actions/act_9001/reviews")
                {
                    AssertEqual("application/json", req.GetHeader("Content-Type"));
                    using JsonDocument reqDoc = StrictJson.ParseStrictObject(req.Body, HarnessConstants.MaxRequestBytes);
                    AssertEqual("approve", reqDoc.RootElement.GetProperty("decision").GetString());
                    AssertEqual("sha256:abcdef0123456789", reqDoc.RootElement.GetProperty("effect_fingerprint").GetString());
                    AssertEqual("pol-2026-12", reqDoc.RootElement.GetProperty("policy_version").GetString());
                    AssertEqual("Verified ticket revision.", reqDoc.RootElement.GetProperty("reason").GetString());

                    return Task.FromResult(TestHttpResponse.Json(200, """
                        {
                          "action_id":"act_9001",
                          "status":"queued",
                          "reviewer":"human-reviewer-7",
                          "policy_version":"pol-2026-12",
                          "effect_fingerprint":"sha256:abcdef0123456789",
                          "reviewed_at":"2026-12-30T22:16:00Z"
                        }
                        """));
                }

                return Task.FromResult(TestHttpResponse.Json(404, """{"error":"not_found","detail":"Unknown route"}"""));
            });

        // Healthz & Readyz succeed without GetToken configured
        using (var probeClient = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = server.BaseUrl,
            CaPem = pki.ServerCaPem,
        }))
        {
            HealthResponse health = await probeClient.HealthzAsync();
            AssertEqual("ok", health.Status);
            AssertEqual("api", health.Role);

            ReadinessResponse ready = await probeClient.ReadyzAsync();
            AssertEqual("ready", ready.Status);
        }

        int tokenSeq = 0;
        using var proposerClient = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = server.BaseUrl,
            CaPem = pki.ServerCaPem,
            GetToken = _ =>
            {
                int seq = Interlocked.Increment(ref tokenSeq);
                return ValueTask.FromResult(SampleJwt($"proposer-{seq}"));
            },
        });

        // 1. InferAsync
        InferenceResponse inf = await proposerClient.InferAsync(
            new InferenceRequest("run_100", "Summarize enterprise RMA runbook."));
        AssertEqual("run_100", inf.RunId);
        AssertEqual(HarnessConstants.KnowledgeRoute, inf.Route);
        AssertEqual("RMA escalation summary.", inf.Output);
        AssertTrue(inf.Cached, "Expected Cached == true.");

        // 2. ProposeActionAsync (first call -> 201 Created == true, replay -> 200 Created == false)
        var propReq = new ActionProposalRequest(
            "run_100",
            "idem_9001",
            "ticket-42",
            "rev-3",
            "Internal triage note for tier-2.");

        ActionProposalResponse createdProposal = await proposerClient.ProposeActionAsync(propReq);
        AssertEqual("act_9001", createdProposal.ActionId);
        AssertEqual(ActionStatus.Pending, createdProposal.Status);
        AssertTrue(createdProposal.Created, "HTTP 201 must set Created = true.");

        ActionProposalResponse replayedProposal = await proposerClient.ProposeActionAsync(propReq);
        AssertEqual("act_9001", replayedProposal.ActionId);
        AssertFalse(replayedProposal.Created, "HTTP 200 replay must set Created = false.");

        // 3. InspectActionAsync
        ActionInspectionResponse inspected = await proposerClient.InspectActionAsync("act_9001");
        AssertEqual("act_9001", inspected.ActionId);
        AssertEqual("Internal triage note for tier-2.", inspected.Note);
        AssertNull(inspected.Reviewer);
        AssertNull(inspected.ReceiptId);
        AssertNull(inspected.Reason);

        // 4. ReviewActionAsync (distinct reviewer client)
        using var reviewerClient = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = server.BaseUrl,
            CaPem = pki.ServerCaPem,
            GetToken = _ => ValueTask.FromResult(SampleJwt("human-reviewer-7")),
        });

        ActionReviewResponse reviewed = await reviewerClient.ReviewActionAsync(
            inspected.ActionId,
            new ActionReviewRequest(
                Decision: ReviewDecision.Approve,
                EffectFingerprint: inspected.EffectFingerprint,
                PolicyVersion: inspected.PolicyVersion,
                Reason: "Verified ticket revision."));

        AssertEqual("act_9001", reviewed.ActionId);
        AssertEqual(ActionStatus.Queued, reviewed.Status);
        AssertEqual("human-reviewer-7", reviewed.Reviewer);

        // Fresh GetToken was invoked on every single protected call (4 proposer calls + 1 reviewer call = 5)
        AssertEqual(4, tokenSeq);
        AssertEqual(5, seenAuthHeaders.Count);
    }

    // -------------------------------------------------------------------------
    // 5. Custom CA Pinning, Hostname Match & Mutual TLS Enforcement
    // -------------------------------------------------------------------------
    private static async Task TestCustomCaPinningHostnameAndMutualTlsAsync(EphemeralPki pki)
    {
        // 5a. Server with valid loopback SAN (127.0.0.1 + localhost) signed by ServerCa
        await using (var tlsServer = new LoopbackTlsServer(
            pki.ServerCert,
            requireClientCert: false,
            trustedClientCa: null,
            handler: (_, _) => Task.FromResult(TestHttpResponse.Json(200, """{"status":"ok","role":"api"}"""))))
        {
            // Default OS roots reject ephemeral ServerCa
            using (var defaultRootClient = new HarnessClient(new HarnessClientOptions
            {
                BaseUrl = tlsServer.BaseUrl,
            }))
            {
                await AssertThrowsAsync<HarnessTransportException>(() => defaultRootClient.HealthzAsync());
            }

            // Wrong pinned CA (UntrustedServerCaPem) rejects ServerCa
            using (var wrongCaClient = new HarnessClient(new HarnessClientOptions
            {
                BaseUrl = tlsServer.BaseUrl,
                CaPem = pki.UntrustedServerCaPem,
            }))
            {
                await AssertThrowsAsync<HarnessTransportException>(() => wrongCaClient.HealthzAsync());
            }

            // Correct pinned CA succeeds on BOTH https://127.0.0.1 and https://localhost
            using (var ipClient = new HarnessClient(new HarnessClientOptions
            {
                BaseUrl = tlsServer.BaseUrl,
                CaPem = pki.ServerCaPem,
            }))
            {
                HealthResponse h1 = await ipClient.HealthzAsync();
                AssertEqual("ok", h1.Status);
            }

            using (var localhostClient = new HarnessClient(new HarnessClientOptions
            {
                BaseUrl = tlsServer.LocalhostBaseUrl,
                CaPem = pki.ServerCaPem,
            }))
            {
                HealthResponse h2 = await localhostClient.HealthzAsync();
                AssertEqual("ok", h2.Status);
            }
        }

        // 5b. Server signed by trusted ServerCa, but SAN is wrong-host.corp.example.com -> hostname mismatch rejected!
        await using (var wrongHostServer = new LoopbackTlsServer(
            pki.WrongHostServerCert,
            requireClientCert: false,
            trustedClientCa: null,
            handler: (_, _) => Task.FromResult(TestHttpResponse.Json(200, """{"status":"ok"}"""))))
        {
            using var pinnedClient = new HarnessClient(new HarnessClientOptions
            {
                BaseUrl = wrongHostServer.BaseUrl,
                CaPem = pki.ServerCaPem,
            });

            await AssertThrowsAsync<HarnessTransportException>(() => pinnedClient.HealthzAsync());
            AssertEqual(0, wrongHostServer.HttpRequestCount);
        }

        // 5c. Mutual TLS Server requiring client certificate signed by ClientCa
        string? verifiedClientSubject = null;
        await using (var mtlsServer = new LoopbackTlsServer(
            pki.ServerCert,
            requireClientCert: true,
            trustedClientCa: pki.ClientCa,
            handler: (req, _) =>
            {
                verifiedClientSubject = req.ClientCertificateSubject;
                return Task.FromResult(TestHttpResponse.Json(200, ValidInferenceJson("run_mtls", cached: false)));
            }))
        {
            // Client WITHOUT client certificate rejected
            using (var noClientCert = new HarnessClient(new HarnessClientOptions
            {
                BaseUrl = mtlsServer.BaseUrl,
                CaPem = pki.ServerCaPem,
                GetToken = _ => ValueTask.FromResult(SampleJwt("user-1")),
            }))
            {
                await AssertThrowsAsync<HarnessTransportException>(
                    () => noClientCert.InferAsync(new InferenceRequest("run_mtls", "Hello mTLS")));
            }
            AssertEqual(0, mtlsServer.HttpRequestCount);

            // Client WITH untrusted client certificate rejected
            using (var untrustedClientCert = new HarnessClient(new HarnessClientOptions
            {
                BaseUrl = mtlsServer.BaseUrl,
                CaPem = pki.ServerCaPem,
                ClientCertPem = pki.UntrustedClientCertPem,
                ClientKeyPem = pki.UntrustedClientKeyPem,
                GetToken = _ => ValueTask.FromResult(SampleJwt("user-1")),
            }))
            {
                await AssertThrowsAsync<HarnessTransportException>(
                    () => untrustedClientCert.InferAsync(new InferenceRequest("run_mtls", "Hello mTLS")));
            }
            AssertEqual(0, mtlsServer.HttpRequestCount);

            // Client WITH valid ClientCa-signed certificate succeeds!
            using (var validMtlsClient = new HarnessClient(new HarnessClientOptions
            {
                BaseUrl = mtlsServer.BaseUrl,
                CaPem = pki.ServerCaPem,
                ClientCertPem = pki.ValidClientCertPem,
                ClientKeyPem = pki.ValidClientKeyPem,
                GetToken = _ => ValueTask.FromResult(SampleJwt("user-1")),
            }))
            {
                InferenceResponse resp = await validMtlsClient.InferAsync(
                    new InferenceRequest("run_mtls", "Hello mTLS"));
                AssertEqual("run_mtls", resp.RunId);
            }

            AssertEqual(1, mtlsServer.HttpRequestCount);
            AssertTrue(
                verifiedClientSubject is not null &&
                verifiedClientSubject.Contains("CN=harness-mtls-client", StringComparison.OrdinalIgnoreCase),
                $"Expected server to observe verified client certificate subject, got '{verifiedClientSubject}'.");
        }
    }

    // -------------------------------------------------------------------------
    // 6. 3xx Redirect Rejection
    // -------------------------------------------------------------------------
    private static async Task TestRedirectRejectionAsync(EphemeralPki pki)
    {
        await using var targetServer = new LoopbackTlsServer(
            pki.ServerCert,
            requireClientCert: false,
            trustedClientCa: null,
            handler: (_, _) => Task.FromResult(TestHttpResponse.Json(200, ValidInferenceJson("r_target", cached: false))));

        int[] redirectCodes = [301, 302, 307, 308];
        int idx = 0;

        await using var redirectServer = new LoopbackTlsServer(
            pki.ServerCert,
            requireClientCert: false,
            trustedClientCa: null,
            handler: (_, _) =>
            {
                int code = redirectCodes[Interlocked.Increment(ref idx) - 1];
                return Task.FromResult(new TestHttpResponse(
                    code,
                    "Redirect",
                    [
                        ("Location", $"{targetServer.BaseUrl}/v1/inference"),
                        ("Cache-Control", "no-store"),
                    ],
                    []));
            });

        using var client = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = redirectServer.BaseUrl,
            CaPem = pki.ServerCaPem,
            GetToken = _ => ValueTask.FromResult(SampleJwt("user-1")),
        });

        foreach (int expectedCode in redirectCodes)
        {
            HarnessTransportException ex = await AssertThrowsAsync<HarnessTransportException>(
                () => client.InferAsync(new InferenceRequest("r1", "Test redirect")));
            AssertEqual(expectedCode, ex.StatusCode);
            AssertFalse(ex.Retryable, "3xx redirect rejection must not be marked retryable.");
        }

        // Redirect target was NEVER contacted!
        AssertEqual(0, targetServer.HttpRequestCount);
        AssertEqual(0, targetServer.TlsConnectionCount);
    }

    // -------------------------------------------------------------------------
    // 7. Cache-Control: no-store Enforcement
    // -------------------------------------------------------------------------
    private static async Task TestCacheControlNoStoreEnforcementAsync(EphemeralPki pki)
    {
        int call = 0;
        await using var server = new LoopbackTlsServer(
            pki.ServerCert,
            requireClientCert: false,
            trustedClientCa: null,
            handler: (_, _) =>
            {
                int step = Interlocked.Increment(ref call);
                byte[] body = Encoding.UTF8.GetBytes(ValidInferenceJson("run_cc", cached: false));
                return Task.FromResult(step switch
                {
                    // 1. Missing Cache-Control header
                    1 => new TestHttpResponse(200, "OK", [("Content-Type", "application/json")], body),
                    // 2. Cache-Control present, but missing no-store
                    2 => new TestHttpResponse(
                        200,
                        "OK",
                        [("Content-Type", "application/json"), ("Cache-Control", "private, max-age=60")],
                        body),
                    // 3. Multi-directive Cache-Control including no-store -> allowed
                    3 => new TestHttpResponse(
                        200,
                        "OK",
                        [("Content-Type", "application/json"), ("Cache-Control", "private, no-store, max-age=0")],
                        body),
                    // 4. Missing Cache-Control when RequireNoStore = false -> allowed
                    _ => new TestHttpResponse(200, "OK", [("Content-Type", "application/json")], body),
                });
            });

        using (var strictClient = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = server.BaseUrl,
            CaPem = pki.ServerCaPem,
            RequireNoStore = true,
            GetToken = _ => ValueTask.FromResult(SampleJwt("user-1")),
        }))
        {
            HarnessTransportException ex1 = await AssertThrowsAsync<HarnessTransportException>(
                () => strictClient.InferAsync(new InferenceRequest("run_cc", "Check no-store 1")));
            AssertEqual(200, ex1.StatusCode);

            HarnessTransportException ex2 = await AssertThrowsAsync<HarnessTransportException>(
                () => strictClient.InferAsync(new InferenceRequest("run_cc", "Check no-store 2")));
            AssertEqual(200, ex2.StatusCode);

            InferenceResponse okResp = await strictClient.InferAsync(
                new InferenceRequest("run_cc", "Check no-store 3"));
            AssertEqual("run_cc", okResp.RunId);
        }

        using (var relaxedClient = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = server.BaseUrl,
            CaPem = pki.ServerCaPem,
            RequireNoStore = false,
            GetToken = _ => ValueTask.FromResult(SampleJwt("user-1")),
        }))
        {
            InferenceResponse okResp2 = await relaxedClient.InferAsync(
                new InferenceRequest("run_cc", "Check RequireNoStore=false"));
            AssertEqual("run_cc", okResp2.RunId);
        }
    }

    // -------------------------------------------------------------------------
    // 8. Oversized Response Rejection (Content-Length & Streaming Body)
    // -------------------------------------------------------------------------
    private static async Task TestOversizedResponseRejectionAsync(EphemeralPki pki)
    {
        const int smallCap = 1024;
        string oversizedOutput = new('X', 2048);
        byte[] oversizedJson = Encoding.UTF8.GetBytes(
            $$"""{"run_id":"r_big","route":"knowledge.v1","output":"{{oversizedOutput}}","policy_version":"p1","provider":"openai","model":"gpt","region":"us","data_classification":"internal","cached":false}""");

        int mode = 0;
        await using var server = new LoopbackTlsServer(
            pki.ServerCert,
            requireClientCert: false,
            trustedClientCa: null,
            handler: (_, _) =>
            {
                int current = Interlocked.Increment(ref mode);
                if (current == 1)
                {
                    // Mode 1: Upfront Content-Length header exceeds MaxResponseBytes
                    return Task.FromResult(new TestHttpResponse(
                        200,
                        "OK",
                        [("Content-Type", "application/json"), ("Cache-Control", "no-store")],
                        oversizedJson));
                }

                // Mode 2: Omit Content-Length header so client must enforce streaming byte cap
                return Task.FromResult(new TestHttpResponse(
                    200,
                    "OK",
                    [("Content-Type", "application/json"), ("Cache-Control", "no-store")],
                    oversizedJson,
                    OmitContentLength: true));
            });

        using var client = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = server.BaseUrl,
            CaPem = pki.ServerCaPem,
            MaxResponseBytes = smallCap,
            GetToken = _ => ValueTask.FromResult(SampleJwt("user-1")),
        });

        HarnessTransportException clEx = await AssertThrowsAsync<HarnessTransportException>(
            () => client.InferAsync(new InferenceRequest("r_big", "Test Content-Length cap")));
        AssertEqual(200, clEx.StatusCode);

        HarnessTransportException streamEx = await AssertThrowsAsync<HarnessTransportException>(
            () => client.InferAsync(new InferenceRequest("r_big", "Test streaming cap")));
        AssertEqual(200, streamEx.StatusCode);
    }

    // -------------------------------------------------------------------------
    // 9. Typed API Errors & Zero Secret / Prompt / Note / Reason Leakage
    // -------------------------------------------------------------------------
    private static async Task TestTypedApiErrorsAndZeroSecretLeakageAsync(EphemeralPki pki)
    {
        const string secretBearer = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtpZC05OSJ9.eyJzdWIiOiJzZWNyZXQtdXNlciJ9.SUPER_SECRET_SIG_9911";
        const string secretPrompt = "CONFIDENTIAL_PROMPT_SSN_999_88_7777";
        const string secretNote = "CONFIDENTIAL_HELPDESK_NOTE_TOKEN_445566";
        const string secretReason = "CONFIDENTIAL_REVIEW_REASON_887766";

        int step = 0;
        await using var server = new LoopbackTlsServer(
            pki.ServerCert,
            requireClientCert: false,
            trustedClientCa: null,
            handler: (_, _) =>
            {
                int current = Interlocked.Increment(ref step);
                return Task.FromResult(current switch
                {
                    // 1. 401 echoing Bearer token
                    1 => TestHttpResponse.Json(
                        401,
                        $$"""{"error":"invalid_token","detail":"Rejected Authorization: Bearer {{secretBearer}}"}"""),

                    // 2. 403 echoing prompt in detail
                    2 => TestHttpResponse.Json(
                        403,
                        $$"""{"error":"policy_denied","detail":"Blocked prompt {{secretPrompt}} under policy v1"}"""),

                    // 3. 422 FastAPI validation error echoing prompt inside "input" and "msg"
                    3 => TestHttpResponse.Json(
                        422,
                        $$"""{"detail":[{"loc":["body","prompt"],"msg":"Invalid input {{secretPrompt}}","type":"string_too_long","input":"{{secretPrompt}}"}]}"""),

                    // 4. 409 conflict echoing note in ProposeActionAsync
                    4 => TestHttpResponse.Json(
                        409,
                        $$"""{"error":"idempotency_conflict","detail":"Conflicting note {{secretNote}} for key"}"""),

                    // 5. 429 rate_limited echoing review reason (Retryable = true)
                    5 => TestHttpResponse.Json(
                        429,
                        $$"""{"error":"rate_limited","detail":"Throttled review with reason {{secretReason}}"}"""),

                    // 6. 502 non-JSON HTML error page echoing everything (Retryable = true)
                    _ => new TestHttpResponse(
                        502,
                        "Bad Gateway",
                        [("Content-Type", "text/html"), ("Cache-Control", "no-store")],
                        Encoding.UTF8.GetBytes($"<html><body>Gateway crashed on {secretBearer} and {secretPrompt}</body></html>")),
                });
            });

        using var client = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = server.BaseUrl,
            CaPem = pki.ServerCaPem,
            GetToken = _ => ValueTask.FromResult(secretBearer),
        });

        string[] allSecrets = [secretBearer, "SUPER_SECRET_SIG_9911", secretPrompt, secretNote, secretReason];

        // 1. 401 Unauthorized
        HarnessApiException ex401 = await AssertThrowsAsync<HarnessApiException>(
            () => client.InferAsync(new InferenceRequest("r1", secretPrompt)));
        AssertEqual(401, ex401.StatusCode);
        AssertEqual("invalid_token", ex401.ErrorCode);
        AssertFalse(ex401.Retryable, "401 must not be retryable.");
        AssertNoSecretsLeaked(ex401, allSecrets);

        // 2. 403 Forbidden
        HarnessApiException ex403 = await AssertThrowsAsync<HarnessApiException>(
            () => client.InferAsync(new InferenceRequest("r1", secretPrompt)));
        AssertEqual(403, ex403.StatusCode);
        AssertEqual("policy_denied", ex403.ErrorCode);
        AssertFalse(ex403.Retryable, "403 must not be retryable.");
        AssertNoSecretsLeaked(ex403, allSecrets);

        // 3. 422 FastAPI validation array
        HarnessApiException ex422 = await AssertThrowsAsync<HarnessApiException>(
            () => client.InferAsync(new InferenceRequest("r1", secretPrompt)));
        AssertEqual(422, ex422.StatusCode);
        AssertEqual("validation_error", ex422.ErrorCode);
        AssertTrue(ex422.Detail.Contains("body.prompt", StringComparison.Ordinal), "Expected sanitized loc summary.");
        AssertNoSecretsLeaked(ex422, allSecrets);

        // 4. 409 Conflict on ProposeActionAsync
        HarnessApiException ex409 = await AssertThrowsAsync<HarnessApiException>(
            () => client.ProposeActionAsync(new ActionProposalRequest("r1", "idem1", "t1", "rev1", secretNote)));
        AssertEqual(409, ex409.StatusCode);
        AssertEqual("idempotency_conflict", ex409.ErrorCode);
        AssertNoSecretsLeaked(ex409, allSecrets);

        // 5. 429 Too Many Requests on ReviewActionAsync
        HarnessApiException ex429 = await AssertThrowsAsync<HarnessApiException>(
            () => client.ReviewActionAsync("act_1", new ActionReviewRequest(ReviewDecision.Reject, "fp1", "pol1", secretReason)));
        AssertEqual(429, ex429.StatusCode);
        AssertEqual("rate_limited", ex429.ErrorCode);
        AssertTrue(ex429.Retryable, "429 must report Retryable == true.");
        AssertNoSecretsLeaked(ex429, allSecrets);

        // 6. 502 Bad Gateway with raw HTML body
        HarnessApiException ex502 = await AssertThrowsAsync<HarnessApiException>(
            () => client.InferAsync(new InferenceRequest("r1", secretPrompt)));
        AssertEqual(502, ex502.StatusCode);
        AssertEqual("bad_gateway", ex502.ErrorCode);
        AssertTrue(ex502.Retryable, "502 must report Retryable == true.");
        AssertNoSecretsLeaked(ex502, allSecrets);
    }

    // -------------------------------------------------------------------------
    // 10. Timeout & Cancellation with Zero Automatic Retries
    // -------------------------------------------------------------------------
    private static async Task TestTimeoutAndCancellationWithZeroRetriesAsync(EphemeralPki pki)
    {
        var requestStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var slowServer = new LoopbackTlsServer(
            pki.ServerCert,
            requireClientCert: false,
            trustedClientCa: null,
            handler: async (_, ct) =>
            {
                requestStarted.TrySetResult();
                await Task.Delay(TimeSpan.FromSeconds(2), ct);
                return TestHttpResponse.Json(200, ValidInferenceJson("r_slow", cached: false));
            });

        // 10a. Client timeout fires -> single attempt, zero automatic retries!
        using (var shortTimeoutClient = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = slowServer.BaseUrl,
            CaPem = pki.ServerCaPem,
            Timeout = TimeSpan.FromMilliseconds(200),
            ConnectTimeout = TimeSpan.FromSeconds(2),
            GetToken = _ => ValueTask.FromResult(SampleJwt("user-timeout")),
        }))
        {
            HarnessTransportException timeoutEx = await AssertThrowsAsync<HarnessTransportException>(
                () => shortTimeoutClient.InferAsync(new InferenceRequest("r_slow", "Timeout test")));
            AssertTrue(timeoutEx.Retryable, "Timeout transport exception must report Retryable == true.");
        }

        AssertEqual(1, slowServer.HttpRequestCount);

        // 10b. Caller CancellationToken cancelled mid-flight -> single attempt, zero retries!
        requestStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using (var normalClient = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = slowServer.BaseUrl,
            CaPem = pki.ServerCaPem,
            Timeout = TimeSpan.FromSeconds(10),
            GetToken = _ => ValueTask.FromResult(SampleJwt("user-cancel")),
        }))
        {
            using var cts = new CancellationTokenSource();
            Task<InferenceResponse> inflight = normalClient.InferAsync(
                new InferenceRequest("r_cancel", "Cancel mid-flight"),
                cts.Token);

            await requestStarted.Task.WaitAsync(TimeSpan.FromSeconds(3));
            cts.Cancel();

            HarnessTransportException cancelEx = await AssertThrowsAsync<HarnessTransportException>(() => inflight);
            AssertTrue(cancelEx.Retryable, "Canceled transport exception must report Retryable == true.");
            AssertEqual(2, slowServer.HttpRequestCount);

            // 10c. Pre-canceled CancellationToken aborts before touching the network!
            using var preCanceled = new CancellationTokenSource();
            preCanceled.Cancel();

            HarnessTransportException preEx = await AssertThrowsAsync<HarnessTransportException>(
                () => normalClient.InferAsync(new InferenceRequest("r_precancel", "Pre-canceled"), preCanceled.Token));
            AssertTrue(preEx.Retryable, "Pre-canceled transport exception must report Retryable == true.");
            AssertEqual(2, slowServer.HttpRequestCount);
        }
    }

    // -------------------------------------------------------------------------
    // 11. Release 2: Reviewer Inbox, Dual-Control Resolution & Audit Events
    // -------------------------------------------------------------------------
    private static async Task TestRelease2EndpointsAsync(EphemeralPki pki)
    {
        const string secretResNote = "CONFIDENTIAL_DOTNET_RESOLUTION_NOTE_5512";
        string secretToken = SampleJwt("op-2");
        bool leakNote = false;

        await using var server = new LoopbackTlsServer(
            pki.ServerCert,
            requireClientCert: false,
            trustedClientCa: null,
            handler: (req, _) =>
            {
                if (req.Method == "GET" && req.Path.StartsWith("/v1/actions", StringComparison.Ordinal))
                {
                    string extra = leakNote ? ",\"note\":\"LEAKED\"" : string.Empty;
                    string json = $$"""
                    {
                      "items": [
                        {
                          "action_id": "act_dn_m1",
                          "idempotency_key": "idem_dn_1",
                          "status": "manual",
                          "action_type": "helpdesk.internal_note.v1",
                          "target_id": "ticket_dn_1",
                          "ticket_revision": "rev_2",
                          "actor": "agent-dn",
                          "reviewer": "rev-dn",
                          "policy_version": "pv_2",
                          "effect_fingerprint": "fp_dn_1",
                          "receipt_id": null,
                          "reason": "reconciliation_inconclusive_escalated_to_manual",
                          "reconcile_attempts": 4,
                          "manual_resolver_1": "op-1",
                          "manual_resolver_2": null,
                          "expires_at": "2026-12-31T01:15:00Z",
                          "dispatch_expires_at": "2026-12-31T01:30:00Z",
                          "created_at": "2026-12-31T01:00:00Z",
                          "updated_at": "2026-12-31T01:05:00Z"{{extra}}
                        }
                      ],
                      "next_cursor": "cur_dn_2"
                    }
                    """;
                    return Task.FromResult(TestHttpResponse.Json(200, json));
                }

                if (req.Method == "POST" && req.Path == "/v1/actions/act_dn_m1/resolve")
                {
                    string bodyText = Encoding.UTF8.GetString(req.Body);
                    if (bodyText.Contains("confirmed_not_applied", StringComparison.Ordinal))
                    {
                        string json = $$"""
                        {
                          "action_id": "act_dn_m1",
                          "status": "resolved_not_applied",
                          "manual_resolver_1": "op-1",
                          "manual_resolver_2": "op-2",
                          "receipt_id": null,
                          "resolution_note": "{{secretResNote}}",
                          "awaiting_second_operator": false,
                          "updated_at": "2026-12-31T01:10:00Z"
                        }
                        """;
                        return Task.FromResult(TestHttpResponse.Json(200, json));
                    }
                    return Task.FromResult(TestHttpResponse.Json(
                        403,
                        $$"""{"error":"dual_control_violation","detail":"Rejected {{secretResNote}} with {{secretToken}}"}"""));
                }

                if (req.Method == "GET" && req.Path.StartsWith("/v1/audit-events", StringComparison.Ordinal))
                {
                    const string json = """
                    {
                      "items": [
                        {
                          "event_id": 88,
                          "event_uuid": "evt_dn_88",
                          "occurred_at": "2026-12-31T01:10:00Z",
                          "tenant": "tenant_a",
                          "actor_role": "api",
                          "event_type": "action.manual_resolved",
                          "run_id": null,
                          "action_id": "act_dn_m1",
                          "subject": "op-2",
                          "policy_version": "pv_2",
                          "effect_fingerprint": "fp_dn_1",
                          "outcome": "resolved_not_applied",
                          "metadata": { "resolver_2": "op-2" }
                        }
                      ],
                      "next_since_event_id": 88
                    }
                    """;
                    return Task.FromResult(TestHttpResponse.Json(200, json));
                }

                return Task.FromResult(TestHttpResponse.Json(404, """{"error":"not_found","detail":"Not found"}"""));
            });

        using var client = new HarnessClient(new HarnessClientOptions
        {
            BaseUrl = server.BaseUrl,
            CaPem = pki.ServerCaPem,
            GetToken = _ => ValueTask.FromResult(secretToken),
        });

        // 1. Paginated Reviewer Inbox
        ActionListResponse inbox = await client.ListActionsAsync(
            new ListActionsOptions(Status: ActionStatus.Manual, Limit: 25, Cursor: "cur_1"));
        AssertEqual(1, inbox.Items.Count);
        AssertEqual(ActionStatus.Manual, inbox.Items[0].Status);
        AssertEqual(4, inbox.Items[0].ReconcileAttempts);
        AssertEqual("cur_dn_2", inbox.NextCursor);

        // Fail-closed rejection if server leaks note into list view
        leakNote = true;
        await AssertThrowsAsync<HarnessTransportException>(() => client.ListActionsAsync());
        leakNote = false;

        // 2. Dual-control resolution
        ActionResolveResponse resolved = await client.ResolveManualActionAsync(
            "act_dn_m1",
            new ActionResolveRequest(
                Outcome: ManualResolutionOutcome.ConfirmedNotApplied,
                EffectFingerprint: "fp_dn_1",
                ResolutionNote: secretResNote));
        AssertEqual(ActionStatus.ResolvedNotApplied, resolved.Status);
        AssertFalse(resolved.AwaitingSecondOperator, "Second operator finalized resolution.");

        // 403 error scrubs resolution_note and Bearer token
        HarnessApiException err403 = await AssertThrowsAsync<HarnessApiException>(() =>
            client.ResolveManualActionAsync(
                "act_dn_m1",
                new ActionResolveRequest(
                    Outcome: ManualResolutionOutcome.ConfirmedApplied,
                    EffectFingerprint: "fp_dn_1",
                    ResolutionNote: secretResNote,
                    ReceiptId: "rcpt_1")));
        AssertEqual(403, err403.StatusCode);
        AssertNoSecretsLeaked(err403, [secretResNote, secretToken]);

        // 3. Paged audit events
        AuditEventListResponse auditPage = await client.ListAuditEventsAsync(
            new ListAuditEventsOptions(SinceEventId: 10, Limit: 50, ActionId: "act_dn_m1"));
        AssertEqual(1, auditPage.Items.Count);
        AssertEqual(88L, auditPage.Items[0].EventId);
        AssertEqual(88L, auditPage.NextSinceEventId);
    }

    // -------------------------------------------------------------------------
    // Helpers & Minimal Assertion Primitives
    // -------------------------------------------------------------------------

    private static string SampleJwt(string sub)
    {
        string payload = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{{\"sub\":\"{sub}\"}}"))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
        return $"eyJhbGciOiJSUzI1NiIsImtpZCI6ImtpZC0xIn0.{payload}.c2lnbmF0dXJlX3Rlc3RfMTIzNDU2";
    }

    private static string ValidInferenceJson(string runId, bool cached) =>
        $$"""
        {
          "run_id":"{{runId}}",
          "route":"knowledge.v1",
          "output":"RMA escalation summary.",
          "policy_version":"pol-2026-12",
          "provider":"azure-openai",
          "model":"gpt-4o-2026",
          "region":"eastus2",
          "data_classification":"internal",
          "cached":{{(cached ? "true" : "false")}}
        }
        """;

    private static void AssertNoSecretsLeaked(Exception ex, ReadOnlySpan<string> secrets)
    {
        string fullDump = string.Concat(
            ex.Message,
            "\n",
            ex.ToString(),
            ex is HarnessApiException api ? $"\n{api.ErrorCode}\n{api.Detail}" : string.Empty);

        foreach (string secret in secrets)
        {
            AssertFalse(
                fullDump.Contains(secret, StringComparison.Ordinal),
                $"Exception leaked sensitive value '{secret}': {fullDump}");
        }
    }

    private static void AssertTrue(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException($"Assertion failed: {message}");
        }
    }

    private static void AssertFalse(bool condition, string message) =>
        AssertTrue(!condition, message);

    private static void AssertNull(object? value)
    {
        if (value is not null)
        {
            throw new InvalidOperationException($"Expected null, but got '{value}'.");
        }
    }

    private static void AssertEqual<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new InvalidOperationException($"Expected '{expected}', but got '{actual}'.");
        }
    }

    private static TException AssertThrows<TException>(Action action)
        where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException ex)
        {
            return ex;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"Expected {typeof(TException).Name}, but {ex.GetType().Name} was thrown: {ex.Message}",
                ex);
        }

        throw new InvalidOperationException($"Expected {typeof(TException).Name}, but no exception was thrown.");
    }

    private static async Task<TException> AssertThrowsAsync<TException>(Func<Task> action)
        where TException : Exception
    {
        try
        {
            await action();
        }
        catch (TException ex)
        {
            return ex;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"Expected {typeof(TException).Name}, but {ex.GetType().Name} was thrown: {ex.Message}",
                ex);
        }

        throw new InvalidOperationException($"Expected {typeof(TException).Name}, but no exception was thrown.");
    }
}

// -----------------------------------------------------------------------------
// Ephemeral RFC 5280 Test PKI (CA SKI/AKI + SAN 127.0.0.1/localhost + mTLS)
// -----------------------------------------------------------------------------

internal sealed class EphemeralPki : IDisposable
{
    public required X509Certificate2 ServerCa { get; init; }
    public required string ServerCaPem { get; init; }
    public required X509Certificate2 ServerCert { get; init; }
    public required X509Certificate2 WrongHostServerCert { get; init; }

    public required X509Certificate2 UntrustedServerCa { get; init; }
    public required string UntrustedServerCaPem { get; init; }

    public required X509Certificate2 ClientCa { get; init; }
    public required string ValidClientCertPem { get; init; }
    public required string ValidClientKeyPem { get; init; }

    public required X509Certificate2 UntrustedClientCa { get; init; }
    public required string UntrustedClientCertPem { get; init; }
    public required string UntrustedClientKeyPem { get; init; }

    public static EphemeralPki Create()
    {
        X509Certificate2 serverCa = CreateRootCa("AI Harness Test Server Root CA");
        X509Certificate2 untrustedServerCa = CreateRootCa("Untrusted Rogue Server Root CA");

        X509Certificate2 serverCert = CreateServerCertificate(
            serverCa,
            commonName: "127.0.0.1",
            includeLoopbackSan: true);

        X509Certificate2 wrongHostCert = CreateServerCertificate(
            serverCa,
            commonName: "wrong-host.corp.example.com",
            includeLoopbackSan: false);

        X509Certificate2 clientCa = CreateRootCa("AI Harness Test Client Root CA");
        (string validClientCertPem, string validClientKeyPem) = CreateClientCertificatePem(
            clientCa,
            "harness-mtls-client");

        X509Certificate2 untrustedClientCa = CreateRootCa("Untrusted Client Root CA");
        (string untrustedClientCertPem, string untrustedClientKeyPem) = CreateClientCertificatePem(
            untrustedClientCa,
            "untrusted-mtls-client");

        return new EphemeralPki
        {
            ServerCa = serverCa,
            ServerCaPem = serverCa.ExportCertificatePem(),
            ServerCert = serverCert,
            WrongHostServerCert = wrongHostCert,
            UntrustedServerCa = untrustedServerCa,
            UntrustedServerCaPem = untrustedServerCa.ExportCertificatePem(),
            ClientCa = clientCa,
            ValidClientCertPem = validClientCertPem,
            ValidClientKeyPem = validClientKeyPem,
            UntrustedClientCa = untrustedClientCa,
            UntrustedClientCertPem = untrustedClientCertPem,
            UntrustedClientKeyPem = untrustedClientKeyPem,
        };
    }

    public void Dispose()
    {
        ServerCert.Dispose();
        WrongHostServerCert.Dispose();
        ServerCa.Dispose();
        UntrustedServerCa.Dispose();
        ClientCa.Dispose();
        UntrustedClientCa.Dispose();
    }

    private static X509Certificate2 CreateRootCa(string commonName)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            $"CN={commonName}, O=AI Harness Platform",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(
                certificateAuthority: true,
                hasPathLengthConstraint: true,
                pathLengthConstraint: 1,
                critical: true));

        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature,
                critical: true));

        var ski = new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false);
        request.CertificateExtensions.Add(ski);
        request.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(ski));

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 ephemeral = request.CreateSelfSigned(now.AddMinutes(-15), now.AddDays(2));
        return ReloadForSchannel(ephemeral);
    }

    private static X509Certificate2 CreateServerCertificate(
        X509Certificate2 issuerCa,
        string commonName,
        bool includeLoopbackSan)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            $"CN={commonName}, O=AI Harness Platform",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(
                certificateAuthority: false,
                hasPathLengthConstraint: false,
                pathLengthConstraint: 0,
                critical: true));

        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
                critical: true));

        var ekuOids = new OidCollection { new("1.3.6.1.5.5.7.3.1") }; // serverAuth
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(ekuOids, critical: false));

        var ski = new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false);
        request.CertificateExtensions.Add(ski);
        request.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromCertificate(
                issuerCa,
                includeKeyIdentifier: true,
                includeIssuerAndSerial: false));

        var sanBuilder = new SubjectAlternativeNameBuilder();
        if (includeLoopbackSan)
        {
            sanBuilder.AddIpAddress(IPAddress.Loopback);
            sanBuilder.AddDnsName("localhost");
        }
        else
        {
            sanBuilder.AddDnsName("wrong-host.corp.example.com");
        }
        request.CertificateExtensions.Add(sanBuilder.Build());

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 signedOnly = request.Create(
            issuerCa,
            now.AddMinutes(-10),
            now.AddDays(1),
            CreatePositiveSerial());

        using X509Certificate2 withKey = signedOnly.CopyWithPrivateKey(rsa);
        return ReloadForSchannel(withKey);
    }

    private static (string CertPem, string KeyPem) CreateClientCertificatePem(
        X509Certificate2 issuerCa,
        string commonName)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            $"CN={commonName}, O=AI Harness Platform",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(
                certificateAuthority: false,
                hasPathLengthConstraint: false,
                pathLengthConstraint: 0,
                critical: true));

        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
                critical: true));

        var ekuOids = new OidCollection { new("1.3.6.1.5.5.7.3.2") }; // clientAuth
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(ekuOids, critical: false));

        var ski = new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false);
        request.CertificateExtensions.Add(ski);
        request.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromCertificate(
                issuerCa,
                includeKeyIdentifier: true,
                includeIssuerAndSerial: false));

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 signed = request.Create(
            issuerCa,
            now.AddMinutes(-10),
            now.AddDays(1),
            CreatePositiveSerial());

        return (signed.ExportCertificatePem(), rsa.ExportPkcs8PrivateKeyPem());
    }

    private static byte[] CreatePositiveSerial()
    {
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        serial[0] |= 0x01;
        return serial;
    }

    private static X509Certificate2 ReloadForSchannel(X509Certificate2 certWithKey)
    {
        byte[] pfx = certWithKey.Export(X509ContentType.Pkcs12);
        try
        {
            return X509CertificateLoader.LoadPkcs12(
                pfx,
                password: null,
                keyStorageFlags: X509KeyStorageFlags.Exportable);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfx);
        }
    }
}

// -----------------------------------------------------------------------------
// Ephemeral Loopback TLS 1.2+ / mTLS HTTP/1.1 Server
// -----------------------------------------------------------------------------

internal sealed record TestHttpRequest(
    string Method,
    string Path,
    IReadOnlyDictionary<string, string> Headers,
    byte[] Body,
    string? ClientCertificateSubject)
{
    public string? GetHeader(string name) =>
        Headers.TryGetValue(name, out string? value) ? value : null;
}

internal sealed record TestHttpResponse(
    int StatusCode,
    string ReasonPhrase,
    IReadOnlyList<(string Name, string Value)> Headers,
    byte[] Body,
    bool OmitContentLength = false)
{
    public static TestHttpResponse Json(int statusCode, string jsonBody, bool includeNoStore = true)
    {
        var headers = new List<(string Name, string Value)>
        {
            ("Content-Type", "application/json"),
        };
        if (includeNoStore)
        {
            headers.Add(("Cache-Control", "no-store"));
        }

        return new TestHttpResponse(
            statusCode,
            ReasonForStatus(statusCode),
            headers,
            Encoding.UTF8.GetBytes(jsonBody));
    }

    private static string ReasonForStatus(int code) =>
        code switch
        {
            200 => "OK",
            201 => "Created",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            409 => "Conflict",
            413 => "Payload Too Large",
            422 => "Unprocessable Entity",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            _ => "Response",
        };
}

internal sealed class LoopbackTlsServer : IAsyncDisposable
{
    private readonly X509Certificate2 _serverCert;
    private readonly bool _requireClientCert;
    private readonly X509Certificate2? _trustedClientCa;
    private readonly Func<TestHttpRequest, CancellationToken, Task<TestHttpResponse>> _handler;
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly ConcurrentBag<Task> _connectionTasks = [];

    private int _tlsConnectionCount;
    private int _httpRequestCount;

    public int Port { get; }
    public string BaseUrl => $"https://127.0.0.1:{Port}";
    public string LocalhostBaseUrl => $"https://localhost:{Port}";
    public int TlsConnectionCount => Volatile.Read(ref _tlsConnectionCount);
    public int HttpRequestCount => Volatile.Read(ref _httpRequestCount);

    public LoopbackTlsServer(
        X509Certificate2 serverCert,
        bool requireClientCert,
        X509Certificate2? trustedClientCa,
        Func<TestHttpRequest, CancellationToken, Task<TestHttpResponse>> handler)
    {
        _serverCert = serverCert;
        _requireClientCert = requireClientCert;
        _trustedClientCa = trustedClientCa;
        _handler = handler;

        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token));
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync();
        _listener.Stop();

        try
        {
            await _acceptLoop;
        }
        catch
        {
            // Listener stopped during disposal.
        }

        try
        {
            await Task.WhenAll(_connectionTasks).WaitAsync(TimeSpan.FromSeconds(2));
        }
        catch
        {
            // In-flight test connections canceled cleanly.
        }

        _cts.Dispose();
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient tcpClient;
            try
            {
                tcpClient = await _listener.AcceptTcpClientAsync(ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (SocketException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            Interlocked.Increment(ref _tlsConnectionCount);
            _connectionTasks.Add(HandleConnectionAsync(tcpClient, ct));
        }
    }

    private async Task HandleConnectionAsync(TcpClient tcpClient, CancellationToken ct)
    {
        using (tcpClient)
        {
            tcpClient.NoDelay = true;
            await using var sslStream = new SslStream(tcpClient.GetStream(), leaveInnerStreamOpen: false);

            var sslOptions = new SslServerAuthenticationOptions
            {
                ServerCertificate = _serverCert,
                ClientCertificateRequired = _requireClientCert,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                ApplicationProtocols = [SslApplicationProtocol.Http11],
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                RemoteCertificateValidationCallback = ValidateClientCertificate,
            };

            try
            {
                await sslStream.AuthenticateAsServerAsync(sslOptions, ct);
            }
            catch
            {
                return;
            }

            try
            {
                TestHttpRequest? req = await ReadHttpRequestAsync(
                    sslStream,
                    sslStream.RemoteCertificate?.Subject,
                    ct);
                if (req is null)
                {
                    return;
                }

                Interlocked.Increment(ref _httpRequestCount);

                TestHttpResponse resp = await _handler(req, ct);
                await WriteHttpResponseAsync(sslStream, resp, ct);
                await sslStream.FlushAsync(ct);

                try
                {
                    await sslStream.ShutdownAsync();
                }
                catch
                {
                    // Peer may have already closed after reading full Content-Length.
                }
            }
            catch
            {
                // Connection aborted or timed out during negative test case.
            }
        }
    }

    private bool ValidateClientCertificate(
        object sender,
        X509Certificate? certificate,
        X509Chain? chain,
        SslPolicyErrors sslPolicyErrors)
    {
        if (!_requireClientCert)
        {
            return true;
        }

        if (certificate is null || _trustedClientCa is null)
        {
            return false;
        }

        X509Certificate2? ownedCopy = null;
        try
        {
            X509Certificate2 clientCert;
            if (certificate is X509Certificate2 cert2)
            {
                clientCert = cert2;
            }
            else
            {
                ownedCopy = X509CertificateLoader.LoadCertificate(certificate.Export(X509ContentType.Cert));
                clientCert = ownedCopy;
            }

            using var customChain = new X509Chain();
            customChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            customChain.ChainPolicy.CustomTrustStore.Add(_trustedClientCa);
            customChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            customChain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;

            if (!customChain.Build(clientCert) || customChain.ChainElements.Count == 0)
            {
                return false;
            }

            X509Certificate2 root = customChain.ChainElements[^1].Certificate;
            return root.RawDataMemory.Span.SequenceEqual(_trustedClientCa.RawDataMemory.Span);
        }
        finally
        {
            ownedCopy?.Dispose();
        }
    }

    private static async Task<TestHttpRequest?> ReadHttpRequestAsync(
        Stream stream,
        string? clientCertSubject,
        CancellationToken ct)
    {
        using var headerBuffer = new MemoryStream();
        byte[] scratch = new byte[4096];
        int headerEndIndex = -1;

        while (headerEndIndex < 0)
        {
            int n = await stream.ReadAsync(scratch.AsMemory(), ct);
            if (n == 0)
            {
                return null;
            }

            headerBuffer.Write(scratch, 0, n);
            if (headerBuffer.Length > 64 * 1024)
            {
                throw new InvalidOperationException("HTTP request header block exceeded 64 KiB.");
            }

            headerEndIndex = FindHeaderDelimiter(headerBuffer.GetBuffer().AsSpan(0, (int)headerBuffer.Length));
        }

        byte[] allRead = headerBuffer.ToArray();
        string headerText = Encoding.ASCII.GetString(allRead, 0, headerEndIndex);
        string[] lines = headerText.Split("\r\n", StringSplitOptions.None);
        if (lines.Length == 0 || string.IsNullOrWhiteSpace(lines[0]))
        {
            return null;
        }

        string[] requestLineParts = lines[0].Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        if (requestLineParts.Length < 2)
        {
            return null;
        }

        string method = requestLineParts[0];
        string path = requestLineParts[1];

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < lines.Length; i++)
        {
            string line = lines[i];
            if (line.Length == 0)
            {
                continue;
            }

            int colon = line.IndexOf(':');
            if (colon > 0)
            {
                string key = line[..colon].Trim();
                string val = line[(colon + 1)..].Trim();
                headers[key] = headers.TryGetValue(key, out string? existing)
                    ? $"{existing}, {val}"
                    : val;
            }
        }

        int bodyStart = headerEndIndex + 4;
        int alreadyBufferedBody = allRead.Length - bodyStart;
        int contentLength = 0;
        if (headers.TryGetValue("Content-Length", out string? clStr))
        {
            contentLength = int.Parse(clStr, CultureInfo.InvariantCulture);
        }

        byte[] body = new byte[contentLength];
        if (alreadyBufferedBody > 0 && contentLength > 0)
        {
            int toCopy = Math.Min(alreadyBufferedBody, contentLength);
            Buffer.BlockCopy(allRead, bodyStart, body, 0, toCopy);
        }

        int offset = Math.Min(alreadyBufferedBody, contentLength);
        while (offset < contentLength)
        {
            int n = await stream.ReadAsync(body.AsMemory(offset, contentLength - offset), ct);
            if (n == 0)
            {
                throw new EndOfStreamException("Unexpected EOF while reading HTTP request body.");
            }
            offset += n;
        }

        return new TestHttpRequest(method, path, headers, body, clientCertSubject);
    }

    private static int FindHeaderDelimiter(ReadOnlySpan<byte> buffer) =>
        buffer.IndexOf("\r\n\r\n"u8);

    private static async Task WriteHttpResponseAsync(
        Stream stream,
        TestHttpResponse response,
        CancellationToken ct)
    {
        var sb = new StringBuilder(256);
        sb.Append(CultureInfo.InvariantCulture, $"HTTP/1.1 {response.StatusCode} {response.ReasonPhrase}\r\n");
        sb.Append("Connection: close\r\n");
        if (!response.OmitContentLength)
        {
            sb.Append(CultureInfo.InvariantCulture, $"Content-Length: {response.Body.Length}\r\n");
        }

        foreach ((string name, string value) in response.Headers)
        {
            sb.Append(name).Append(": ").Append(value).Append("\r\n");
        }
        sb.Append("\r\n");

        byte[] headerBytes = Encoding.ASCII.GetBytes(sb.ToString());
        await stream.WriteAsync(headerBytes.AsMemory(), ct);
        if (response.Body.Length > 0)
        {
            await stream.WriteAsync(response.Body.AsMemory(), ct);
        }
    }
}
