# AI Harness Java 21 SDK (`io.aiharness:ai-harness-sdk`)

Hardened, **zero-external-dependency** Java 21 client SDK for the AI Harness Platform (supports plain LLM apps via `infer`, plus governed write proposals, Reviewer Inbox `listActions`, `inspectAction`, `reviewAction`, dual-control `resolveManualAction`, and paged `listAuditEvents`).

## Security & Protocol Guarantees

- **HTTPS-only & TLS 1.2/1.3**: Rejects plain `http://` (including loopback), embedded URL credentials, fragments, queries, and placeholder hosts. Supports custom CA pinning (`caPem`) and PKCS#8 mutual-TLS (`mtlsCredentials`).
- **Zero Redirects & Zero Automatic Retries**: Uses `HttpClient.Redirect.NEVER` and executes every call exactly once so side-effecting calls are never silently retried or redirected.
- **No Ambient Proxy Hijacking**: Installs an explicit direct `ProxySelector` ignoring ambient JVM proxy settings.
- **Strict RFC 8259 JSON & 32 KiB Request Cap**: Rejects BOMs, invalid UTF-8, trailing tokens, nesting > 64, and duplicate JSON object keys (including `\uXXXX` escaped equivalents) on both requests and responses.
- **Protected Response Hygiene**: Enforces `Cache-Control: no-store` on `/v1/*` responses, `Accept-Encoding: identity` (rejecting compressed bombs), and bounded streaming reads.
- **Zero Secret Leakage in Errors**: Redacts Bearer tokens, compact JWTs (`eyJ...`), URL userinfo, prompts, and internal notes from all exception messages.

## Quickstart

```java
import io.aiharness.sdk.*;
import java.time.Duration;

HarnessClientConfig config = HarnessClientConfig.builder("https://harness.corp.internal:8443")
    .tokenProvider(() -> fetchShortLivedRs256Jwt())
    .caPem(caBundlePem)
    .timeout(Duration.ofSeconds(10))
    .build();

try (HarnessClient client = new HarnessClient(config)) {
    HarnessModels.InferenceResponse inf = client.infer(
        new HarnessModels.InferenceRequest("run-101", "Summarize incident SLA")
    );

    HarnessModels.ActionProposalResponse prop = client.proposeAction(
        new HarnessModels.ActionProposalRequest(
            "run-102", "idem-ticket-42-1", "TICKET-42", "rev-7", "Verified billing ledger."
        )
    );

    HarnessModels.ActionInspectionResponse inspected = client.inspectAction(prop.actionId());
    // Submit review using an independent reviewer's JWT client:
    // reviewerClient.reviewAction(inspected.actionId(),
    //     new HarnessModels.ActionReviewRequest(ReviewDecision.APPROVE,
    //         inspected.effectFingerprint(), inspected.policyVersion(), "Verified"));
}
```

## Build & Test (JDK 21+)

```bash
mkdir -p target/classes target/test-classes
javac --release 21 -Xlint:all -Werror -d target/classes $(find src/main/java -name "*.java")
javac --release 21 -Xlint:all -Werror -cp target/classes -d target/test-classes $(find src/test/java -name "*.java")
java -ea -cp target/classes:target/test-classes io.aiharness.sdk.HarnessClientTest
```
