import * as assert from "node:assert/strict";
import * as crypto from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import * as https from "node:https";
import type { AddressInfo } from "node:net";
import { after, before, describe, it } from "node:test";

import {
  HarnessAPIError,
  HarnessClient,
  HarnessConfigError,
  HarnessError,
  HarnessTransportError,
  HarnessValidationError,
  INTERNAL_NOTE_ACTION,
  KNOWLEDGE_ROUTE,
  MAX_REQUEST_BYTES,
  parseStrictJsonObject,
  serializeBoundedJson,
  validateHttpsBaseUrl,
} from "../src/index.ts";

// ---------------------------------------------------------------------------
// Zero-dependency ASN.1 DER X.509 v3 Ephemeral Certificate Generator
// ---------------------------------------------------------------------------

function derEncodeLength(len: number): Buffer {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  if (len <= 0xff) {
    return Buffer.from([0x81, len]);
  }
  if (len <= 0xffff) {
    return Buffer.from([0x82, (len >> 8) & 0xff, len & 0xff]);
  }
  return Buffer.from([0x83, (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff]);
}

function derTlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derEncodeLength(content.byteLength), content]);
}

function derSeq(...items: Buffer[]): Buffer {
  return derTlv(0x30, Buffer.concat(items));
}

function derSet(...items: Buffer[]): Buffer {
  return derTlv(0x31, Buffer.concat(items));
}

function derBoolean(val: boolean): Buffer {
  return Buffer.from([0x01, 0x01, val ? 0xff : 0x00]);
}

function derOctetString(buf: Buffer): Buffer {
  return derTlv(0x04, buf);
}

function derBitString(buf: Buffer, unusedBits = 0): Buffer {
  return derTlv(0x03, Buffer.concat([Buffer.from([unusedBits]), buf]));
}

function derUtf8String(str: string): Buffer {
  return derTlv(0x0c, Buffer.from(str, "utf8"));
}

function derInteger(rawPositive: Buffer): Buffer {
  let start = 0;
  while (start < rawPositive.byteLength - 1 && rawPositive[start] === 0x00) {
    start++;
  }
  const trimmed = rawPositive.subarray(start);
  const first = trimmed[0] ?? 0;
  const content =
    (first & 0x80) !== 0 ? Buffer.concat([Buffer.from([0x00]), trimmed]) : trimmed;
  return derTlv(0x02, content);
}

function derOid(oid: string): Buffer {
  const arcs = oid.split(".").map((part) => Number(part));
  const first = arcs[0] ?? 0;
  const second = arcs[1] ?? 0;
  const out: number[] = [40 * first + second];
  for (let i = 2; i < arcs.length; i++) {
    let val = arcs[i] ?? 0;
    if (val === 0) {
      out.push(0);
      continue;
    }
    const bytes: number[] = [];
    while (val > 0) {
      bytes.push(val & 0x7f);
      val = Math.floor(val / 128);
    }
    bytes.reverse();
    for (let j = 0; j < bytes.length; j++) {
      const b = bytes[j] ?? 0;
      out.push(j < bytes.length - 1 ? b | 0x80 : b);
    }
  }
  return derTlv(0x06, Buffer.from(out));
}

function derX509Time(date: Date): Buffer {
  const pad2 = (n: number): string => String(n).padStart(2, "0");
  const year = date.getUTCFullYear();
  const month = pad2(date.getUTCMonth() + 1);
  const day = pad2(date.getUTCDate());
  const hours = pad2(date.getUTCHours());
  const mins = pad2(date.getUTCMinutes());
  const secs = pad2(date.getUTCSeconds());
  if (year >= 1950 && year < 2050) {
    const yy = pad2(year % 100);
    return derTlv(0x17, Buffer.from(`${yy}${month}${day}${hours}${mins}${secs}Z`, "ascii"));
  }
  return derTlv(
    0x18,
    Buffer.from(`${year}${month}${day}${hours}${mins}${secs}Z`, "ascii"),
  );
}

function derDistinguishedName(commonName: string): Buffer {
  return derSeq(derSet(derSeq(derOid("2.5.4.3"), derUtf8String(commonName))));
}

function derExtension(oid: string, critical: boolean, valueDer: Buffer): Buffer {
  return critical
    ? derSeq(derOid(oid), derBoolean(true), derOctetString(valueDer))
    : derSeq(derOid(oid), derOctetString(valueDer));
}

function toPem(label: string, der: Buffer): string {
  const b64 = der.toString("base64");
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

interface GeneratedCertBundle {
  readonly caCertPem: string;
  readonly serverCertPem: string;
  readonly serverKeyPem: string;
  readonly clientCaCertPem: string;
  readonly clientCertPem: string;
  readonly clientKeyPem: string;
  readonly untrustedCaCertPem: string;
}

function buildSignedEcCert(params: {
  readonly subjectCn: string;
  readonly issuerCn: string;
  readonly subjectPublicKey: crypto.KeyObject;
  readonly issuerPrivateKey: crypto.KeyObject;
  readonly issuerPublicKey: crypto.KeyObject;
  readonly isCa: boolean;
  readonly extKeyUsageOid?: string;
  readonly includeLoopbackSan?: boolean;
}): string {
  const ecdsaSha256Alg = derSeq(derOid("1.2.840.10045.4.3.2"));
  const serialBytes = crypto.randomBytes(16);
  serialBytes[0] = (serialBytes[0] ?? 1) & 0x7f || 1;

  const now = Date.now();
  const notBefore = new Date(now - 24 * 60 * 60 * 1000);
  const notAfter = new Date(now + 365 * 24 * 60 * 60 * 1000);

  const spkiDer = params.subjectPublicKey.export({ type: "spki", format: "der" });
  const issuerSpkiDer = params.issuerPublicKey.export({ type: "spki", format: "der" });
  const skiHash = crypto.createHash("sha1").update(spkiDer).digest();
  const akiHash = crypto.createHash("sha1").update(issuerSpkiDer).digest();

  const extensions: Buffer[] = [
    // basicConstraints
    derExtension(
      "2.5.29.19",
      true,
      params.isCa ? derSeq(derBoolean(true)) : derSeq(),
    ),
    // keyUsage: CA -> keyCertSign(5) | cRLSign(6) = 0x06 (1 unused bit); Leaf -> digitalSignature(0) = 0x80 (7 unused bits)
    derExtension(
      "2.5.29.15",
      true,
      params.isCa
        ? derBitString(Buffer.from([0x06]), 1)
        : derBitString(Buffer.from([0x80]), 7),
    ),
    // subjectKeyIdentifier
    derExtension("2.5.29.14", false, derOctetString(skiHash)),
    // authorityKeyIdentifier ([0] IMPLICIT KeyIdentifier)
    derExtension("2.5.29.35", false, derSeq(derTlv(0x80, akiHash))),
  ];

  if (params.extKeyUsageOid !== undefined) {
    extensions.push(
      derExtension("2.5.29.37", false, derSeq(derOid(params.extKeyUsageOid))),
    );
  }

  if (params.includeLoopbackSan === true) {
    const sanValue = derSeq(
      derTlv(0x82, Buffer.from("localhost", "ascii")), // dNSName: localhost
      derTlv(0x87, Buffer.from([127, 0, 0, 1])), // iPAddress: 127.0.0.1
    );
    extensions.push(derExtension("2.5.29.17", false, sanValue));
  }

  const tbs = derSeq(
    derTlv(0xa0, derInteger(Buffer.from([2]))), // version v3 (2)
    derInteger(serialBytes),
    ecdsaSha256Alg,
    derDistinguishedName(params.issuerCn),
    derSeq(derX509Time(notBefore), derX509Time(notAfter)),
    derDistinguishedName(params.subjectCn),
    spkiDer,
    derTlv(0xa3, derSeq(...extensions)),
  );

  const signature = crypto.sign("sha256", tbs, params.issuerPrivateKey);
  const certDer = derSeq(tbs, ecdsaSha256Alg, derBitString(signature, 0));
  return toPem("CERTIFICATE", certDer);
}

function generateTestPki(): GeneratedCertBundle {
  const serverCaKeys = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const serverKeys = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const clientCaKeys = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const clientKeys = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const otherCaKeys = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });

  const caCertPem = buildSignedEcCert({
    subjectCn: "Harness Test Root CA",
    issuerCn: "Harness Test Root CA",
    subjectPublicKey: serverCaKeys.publicKey,
    issuerPrivateKey: serverCaKeys.privateKey,
    issuerPublicKey: serverCaKeys.publicKey,
    isCa: true,
  });

  const serverCertPem = buildSignedEcCert({
    subjectCn: "127.0.0.1",
    issuerCn: "Harness Test Root CA",
    subjectPublicKey: serverKeys.publicKey,
    issuerPrivateKey: serverCaKeys.privateKey,
    issuerPublicKey: serverCaKeys.publicKey,
    isCa: false,
    extKeyUsageOid: "1.3.6.1.5.5.7.3.1", // serverAuth
    includeLoopbackSan: true,
  });

  const clientCaCertPem = buildSignedEcCert({
    subjectCn: "Harness Client mTLS CA",
    issuerCn: "Harness Client mTLS CA",
    subjectPublicKey: clientCaKeys.publicKey,
    issuerPrivateKey: clientCaKeys.privateKey,
    issuerPublicKey: clientCaKeys.publicKey,
    isCa: true,
  });

  const clientCertPem = buildSignedEcCert({
    subjectCn: "sdk-mtls-caller",
    issuerCn: "Harness Client mTLS CA",
    subjectPublicKey: clientKeys.publicKey,
    issuerPrivateKey: clientCaKeys.privateKey,
    issuerPublicKey: clientCaKeys.publicKey,
    isCa: false,
    extKeyUsageOid: "1.3.6.1.5.5.7.3.2", // clientAuth
  });

  const untrustedCaCertPem = buildSignedEcCert({
    subjectCn: "Unrelated Root CA",
    issuerCn: "Unrelated Root CA",
    subjectPublicKey: otherCaKeys.publicKey,
    issuerPrivateKey: otherCaKeys.privateKey,
    issuerPublicKey: otherCaKeys.publicKey,
    isCa: true,
  });

  // Self-verify X.509 signature integrity before starting tests
  assert.equal(new crypto.X509Certificate(serverCertPem).verify(serverCaKeys.publicKey), true);
  assert.equal(new crypto.X509Certificate(clientCertPem).verify(clientCaKeys.publicKey), true);

  return {
    caCertPem,
    serverCertPem,
    serverKeyPem: serverKeys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    clientCaCertPem,
    clientCertPem,
    clientKeyPem: clientKeys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    untrustedCaCertPem,
  };
}

function readRequestBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

// ---------------------------------------------------------------------------
// Test Suite
// ---------------------------------------------------------------------------

describe("AI Harness TypeScript SDK (Release 1)", () => {
  let pki: GeneratedCertBundle;
  let httpsServer: https.Server;
  let mtlsServer: https.Server;
  let baseUrl: string;
  let mtlsBaseUrl: string;

  type RouteHandler = (
    req: IncomingMessage,
    res: ServerResponse,
    rawBody: Buffer,
  ) => void | Promise<void>;

  let activeHandler: RouteHandler = (_req, res) => {
    res.writeHead(404, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    });
    res.end(JSON.stringify({ error: "not_found", detail: "Unhandled test route" }));
  };
  let serverRequestCount = 0;

  before(async () => {
    pki = generateTestPki();

    httpsServer = https.createServer(
      {
        key: pki.serverKeyPem,
        cert: pki.serverCertPem,
        minVersion: "TLSv1.2",
      },
      async (req, res) => {
        serverRequestCount++;
        const rawBody = await readRequestBody(req);
        await activeHandler(req, res, rawBody);
      },
    );

    await new Promise<void>((resolve) => {
      httpsServer.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = httpsServer.address() as AddressInfo;
    baseUrl = `https://127.0.0.1:${addr.port}`;

    mtlsServer = https.createServer(
      {
        key: pki.serverKeyPem,
        cert: pki.serverCertPem,
        ca: pki.clientCaCertPem,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: "TLSv1.2",
      },
      (_req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ok", role: "api", mtls: "verified" }));
      },
    );

    await new Promise<void>((resolve) => {
      mtlsServer.listen(0, "127.0.0.1", () => resolve());
    });
    const mtlsAddr = mtlsServer.address() as AddressInfo;
    mtlsBaseUrl = `https://127.0.0.1:${mtlsAddr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve) => httpsServer.close(() => resolve()));
    await new Promise<void>((resolve) => mtlsServer.close(() => resolve()));
  });

  describe("1. URL & Client Configuration Validation", () => {
    it("rejects plain http:// URLs including loopback", () => {
      for (const badUrl of [
        "http://127.0.0.1:8443",
        "http://localhost:8443",
        "http://harness.internal.example.com",
        "ws://localhost:8443",
        "ftp://harness.example.com",
      ]) {
        assert.throws(
          () => validateHttpsBaseUrl(badUrl),
          HarnessConfigError,
          `Expected ${badUrl} to fail closed`,
        );
      }
    });

    it("rejects placeholder hostnames and *.invalid domains", () => {
      for (const placeholderUrl of [
        "https://example.invalid",
        "https://api.tenant.invalid:8443",
        "https://replace-me.corp.example.com",
        "https://replace_me:8443",
        "https://placeholder.internal",
        "https://todo",
        "https://changeme.example.com",
      ]) {
        assert.throws(
          () => validateHttpsBaseUrl(placeholderUrl),
          HarnessConfigError,
          `Expected placeholder URL ${placeholderUrl} to be rejected`,
        );
      }
    });

    it("rejects embedded credentials without leaking password in error message", () => {
      const secretPass = "SuperSecretEmbeddedPass_9981";
      assert.throws(
        () => validateHttpsBaseUrl(`https://admin:${secretPass}@127.0.0.1:8443`),
        (err: unknown) => {
          assert.ok(err instanceof HarnessConfigError);
          assert.equal(err.message.includes(secretPass), false);
          return true;
        },
      );
      assert.throws(
        () => validateHttpsBaseUrl("https://@127.0.0.1:8443"),
        HarnessConfigError,
      );
    });

    it("rejects URL fragments, query parameters, control chars, and invalid ports", () => {
      for (const badUrl of [
        "https://127.0.0.1:8443/#fragment",
        "https://127.0.0.1:8443#",
        "https://127.0.0.1:8443?env=prod",
        " https://127.0.0.1:8443",
        "https://127.0.0.1:8443\n",
        "https://127.0.0.1:0",
        "https://127.0.0.1:70000",
      ]) {
        assert.throws(() => validateHttpsBaseUrl(badUrl), HarnessConfigError);
      }
    });

    it("accepts and normalizes https://127.0.0.1 and https://localhost", () => {
      assert.equal(validateHttpsBaseUrl("https://127.0.0.1:8443/"), "https://127.0.0.1:8443");
      assert.equal(validateHttpsBaseUrl("https://localhost:9443"), "https://localhost:9443");
      assert.equal(
        validateHttpsBaseUrl("https://harness.internal.acme.com/gateway/"),
        "https://harness.internal.acme.com/gateway",
      );
    });

    it("rejects half-configured mTLS or invalid PEM without echoing private key", () => {
      assert.throws(
        () =>
          new HarnessClient({
            baseUrl,
            getToken: () => "tok_valid_1234",
            ca: pki.caCertPem,
            cert: pki.clientCertPem,
          }),
        HarnessConfigError,
      );

      assert.throws(
        () =>
          new HarnessClient({
            baseUrl,
            getToken: () => "tok_valid_1234",
            ca: pki.caCertPem,
            key: pki.clientKeyPem,
          }),
        HarnessConfigError,
      );

      const fakeKeySecret = "NOT_A_VALID_PEM_PRIVATE_KEY_SECRET_7742";
      assert.throws(
        () =>
          new HarnessClient({
            baseUrl,
            getToken: () => "tok_valid_1234",
            ca: pki.caCertPem,
            cert: pki.clientCertPem,
            key: fakeKeySecret,
          }),
        (err: unknown) => {
          assert.ok(err instanceof HarnessConfigError);
          assert.equal(err.message.includes(fakeKeySecret), false);
          return true;
        },
      );
    });

    it("rejects malformed tokens returned by getToken() before sending", async () => {
      serverRequestCount = 0;
      for (const badToken of ["", "Bearer eyJhbGciOi...", "tok with space", "tok\r\nInjected: 1", "tok_π"]) {
        const client = new HarnessClient({
          baseUrl,
          getToken: () => badToken,
          ca: pki.caCertPem,
        });
        await assert.rejects(
          () =>
            client.infer({
              run_id: "run_1",
              route: KNOWLEDGE_ROUTE,
              prompt: "Valid prompt",
            }),
          HarnessConfigError,
        );
        client.close();
      }
      assert.equal(serverRequestCount, 0);
    });
  });

  describe("2. Strict RFC 8259 JSON & 32 KiB Bounded Serialization", () => {
    it("rejects duplicate keys at top level, nested objects, arrays, and Unicode escapes", () => {
      assert.throws(
        () => parseStrictJsonObject('{"status":"ok","status":"tampered"}'),
        HarnessTransportError,
      );
      assert.throws(
        () => parseStrictJsonObject('{"outer":{"nested":1,"nested":2}}'),
        HarnessTransportError,
      );
      assert.throws(
        () => parseStrictJsonObject('{"items":[{"k":1},{"k":1,"k":2}]}'),
        HarnessTransportError,
      );
      // '\u0061' unescapes to 'a', colliding with '"a"'
      assert.throws(
        () => parseStrictJsonObject('{"a":1,"\\u0061":2}'),
        HarnessTransportError,
      );
    });

    it("rejects UTF-8 BOM, invalid UTF-8, trailing commas, leading zeros, and non-objects", () => {
      assert.throws(
        () => parseStrictJsonObject(Buffer.from([0xef, 0xbb, 0xbf, 0x7b, 0x7d])),
        HarnessTransportError,
      );
      assert.throws(() => parseStrictJsonObject("\ufeff{}"), HarnessTransportError);
      assert.throws(
        () => parseStrictJsonObject(Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d])),
        HarnessTransportError,
      );
      assert.throws(() => parseStrictJsonObject('{"a":01}'), HarnessTransportError);
      assert.throws(() => parseStrictJsonObject('{"a":1,}'), HarnessTransportError);
      assert.throws(() => parseStrictJsonObject("[1, 2, 3]"), HarnessTransportError);
      assert.throws(() => parseStrictJsonObject('{"n":NaN}'), HarnessTransportError);
    });

    it("prevents __proto__ prototype pollution in parsed objects", () => {
      const parsed = parseStrictJsonObject('{"__proto__":{"polluted":true},"safe":"ok"}');
      assert.equal(Object.getPrototypeOf(parsed), Object.prototype);
      assert.equal(({} as Record<string, unknown>)["polluted"], undefined);
      assert.equal(parsed["safe"], "ok");
    });

    it("rejects >32 KiB payloads client-side before network dispatch", async () => {
      assert.throws(
        () => serializeBoundedJson({ note: "x".repeat(MAX_REQUEST_BYTES) }),
        HarnessValidationError,
      );

      let tokenCalled = false;
      serverRequestCount = 0;
      const client = new HarnessClient({
        baseUrl,
        getToken: () => {
          tokenCalled = true;
          return "jwt.rs256.token";
        },
        ca: pki.caCertPem,
      });

      // Multi-byte UTF-8 ('€' = 3 bytes): 12,000 chars < 32,768 char limit, but 36,000 UTF-8 bytes > 32 KiB!
      const oversizedUtf8Text = "€".repeat(12_000);
      await assert.rejects(
        () =>
          client.infer({
            run_id: "run_oversized",
            route: KNOWLEDGE_ROUTE,
            prompt: oversizedUtf8Text,
          }),
        HarnessValidationError,
      );

      await assert.rejects(
        () =>
          client.proposeAction({
            run_id: "run_oversized",
            idempotency_key: "idem_oversized",
            action_type: INTERNAL_NOTE_ACTION,
            target_id: "ticket_1",
            ticket_revision: "rev_1",
            note: oversizedUtf8Text,
          }),
        HarnessValidationError,
      );

      assert.equal(tokenCalled, false);
      assert.equal(serverRequestCount, 0);
      client.close();
    });
  });

  describe("3. Governed HTTPS Operations & Probes Over Real TLS 1.2+ / mTLS", () => {
    it("executes infer, proposeAction (201 & 200 replay), inspectAction, reviewAction, healthz, and readyz", async () => {
      let tokenCounter = 0;
      const seenAuthHeaders: string[] = [];
      let proposalCallCount = 0;

      activeHandler = (req, res, rawBody) => {
        const url = req.url ?? "";
        if (url === "/healthz" && req.method === "GET") {
          assert.equal(req.headers["authorization"], undefined);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "ok", role: "api" }));
          return;
        }
        if (url === "/readyz" && req.method === "GET") {
          assert.equal(req.headers["authorization"], undefined);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "ready" }));
          return;
        }

        if (typeof req.headers["authorization"] === "string") {
          seenAuthHeaders.push(req.headers["authorization"]);
        }

        if (url === "/v1/inference" && req.method === "POST") {
          const body = parseStrictJsonObject(rawBody);
          assert.equal(body["route"], KNOWLEDGE_ROUTE);
          res.writeHead(200, {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
          });
          res.end(
            JSON.stringify({
              run_id: body["run_id"],
              route: KNOWLEDGE_ROUTE,
              output: "Follow KB-2048 reset verification checklist.",
              policy_version: "pol_2026_04",
              provider: "azure-openai",
              model: "gpt-4.1",
              region: "eu-west-1",
              data_classification: "internal",
              cached: false,
            }),
          );
          return;
        }

        if (url === "/v1/actions" && req.method === "POST") {
          proposalCallCount++;
          const body = parseStrictJsonObject(rawBody);
          assert.equal(body["action_type"], INTERNAL_NOTE_ACTION);
          const status = proposalCallCount === 1 ? 201 : 200;
          res.writeHead(status, {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
          });
          res.end(
            JSON.stringify({
              action_id: "act_99887766",
              idempotency_key: body["idempotency_key"],
              status: "pending",
              action_type: INTERNAL_NOTE_ACTION,
              target_id: body["target_id"],
              ticket_revision: body["ticket_revision"],
              actor: "svc-agent-01",
              policy_version: "pol_2026_04",
              effect_fingerprint: "sha256:abcdef0123456789",
              expires_at: "2026-12-30T20:00:00Z",
              created_at: "2026-12-30T19:45:00Z",
            }),
          );
          return;
        }

        if (url === "/v1/actions/act_99887766%3Av1" && req.method === "GET") {
          res.writeHead(200, {
            "Content-Type": "application/json",
            "Cache-Control": "no-store, no-cache",
          });
          res.end(
            JSON.stringify({
              action_id: "act_99887766:v1",
              idempotency_key: "idem_42",
              status: "pending",
              action_type: INTERNAL_NOTE_ACTION,
              target_id: "ticket_42",
              ticket_revision: "rev_7",
              note: "Internal triage note ready for review.",
              actor: "svc-agent-01",
              reviewer: null,
              policy_version: "pol_2026_04",
              effect_fingerprint: "sha256:abcdef0123456789",
              receipt_id: null,
              reason: null,
              expires_at: "2026-12-30T20:00:00Z",
              created_at: "2026-12-30T19:45:00Z",
              updated_at: "2026-12-30T19:45:00Z",
            }),
          );
          return;
        }

        if (url === "/v1/actions/act_99887766%3Av1/reviews" && req.method === "POST") {
          const body = parseStrictJsonObject(rawBody);
          assert.equal(body["decision"], "approve");
          res.writeHead(200, {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
          });
          res.end(
            JSON.stringify({
              action_id: "act_99887766:v1",
              status: "queued",
              reviewer: "secops-reviewer-02",
              policy_version: body["policy_version"],
              effect_fingerprint: body["effect_fingerprint"],
              reviewed_at: "2026-12-30T19:46:12Z",
            }),
          );
          return;
        }

        res.writeHead(404, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        res.end(JSON.stringify({ error: "not_found", detail: `Unexpected route ${url}` }));
      };

      const client = new HarnessClient({
        baseUrl,
        getToken: async () => `rs256.jwt.token_${++tokenCounter}`,
        ca: pki.caCertPem,
      });

      const health = await client.healthz();
      assert.deepEqual(health, { status: "ok", role: "api" });

      const ready = await client.readyz();
      assert.deepEqual(ready, { status: "ready" });
      assert.equal(tokenCounter, 0);

      const inf = await client.infer({
        run_id: "run_100",
        route: KNOWLEDGE_ROUTE,
        prompt: "How do I verify an enterprise password reset?",
      });
      assert.equal(inf.run_id, "run_100");
      assert.equal(inf.route, KNOWLEDGE_ROUTE);
      assert.equal(inf.cached, false);

      const firstProposal = await client.proposeAction({
        run_id: "run_100",
        idempotency_key: "idem_42",
        action_type: INTERNAL_NOTE_ACTION,
        target_id: "ticket_42",
        ticket_revision: "rev_7",
        note: "Internal triage note ready for review.",
      });
      assert.equal(firstProposal.created, true);
      assert.equal(firstProposal.status, "pending");

      const replayProposal = await client.proposeAction({
        run_id: "run_100",
        idempotency_key: "idem_42",
        action_type: INTERNAL_NOTE_ACTION,
        target_id: "ticket_42",
        ticket_revision: "rev_7",
        note: "Internal triage note ready for review.",
      });
      assert.equal(replayProposal.created, false);
      assert.equal(replayProposal.action_id, "act_99887766");

      const inspected = await client.inspectAction("act_99887766:v1");
      assert.equal(inspected.action_id, "act_99887766:v1");
      assert.equal(inspected.note, "Internal triage note ready for review.");
      assert.equal(inspected.reviewer, null);

      const reviewed = await client.reviewAction("act_99887766:v1", {
        decision: "approve",
        effect_fingerprint: inspected.effect_fingerprint,
        policy_version: inspected.policy_version,
        reason: "Verified against ticket rev_7.",
      });
      assert.equal(reviewed.status, "queued");
      assert.equal(reviewed.reviewer, "secops-reviewer-02");

      assert.equal(seenAuthHeaders.length, 5);
      assert.equal(seenAuthHeaders[0], "Bearer rs256.jwt.token_1");
      assert.equal(seenAuthHeaders[4], "Bearer rs256.jwt.token_5");

      // Path traversal / empty actionId rejected client-side
      await assert.rejects(() => client.inspectAction(""), HarnessValidationError);
      await assert.rejects(() => client.inspectAction("act_1/../../admin"), HarnessValidationError);
      await assert.rejects(() => client.inspectAction(".."), HarnessValidationError);

      client.close();
    });

    it("enforces server CA verification and mutual TLS (mTLS) client certificates", async () => {
      // Untrusted server CA fails closed
      const untrustedClient = new HarnessClient({
        baseUrl,
        getToken: () => "rs256.jwt.token",
        ca: pki.untrustedCaCertPem,
      });
      await assert.rejects(() => untrustedClient.healthz(), HarnessTransportError);
      untrustedClient.close();

      // Mutual TLS server rejects client without client cert
      const noClientCert = new HarnessClient({
        baseUrl: mtlsBaseUrl,
        getToken: () => "rs256.jwt.token",
        ca: pki.caCertPem,
      });
      await assert.rejects(() => noClientCert.healthz(), HarnessTransportError);
      noClientCert.close();

      // Mutual TLS server accepts client presenting valid cert + key
      const mtlsClient = new HarnessClient({
        baseUrl: mtlsBaseUrl,
        getToken: () => "rs256.jwt.token",
        ca: pki.caCertPem,
        cert: pki.clientCertPem,
        key: pki.clientKeyPem,
      });
      const health = await mtlsClient.healthz();
      assert.equal(health.status, "ok");
      assert.equal(health["mtls"], "verified");
      mtlsClient.close();
    });
  });

  describe("4. Fail-Closed Transport Protections (Redirects, Duplicate Keys, Cache-Control, Size)", () => {
    it("rejects 3xx redirects immediately without following", async () => {
      let followedRedirect = false;
      activeHandler = (req, res) => {
        if (req.url === "/redirected-target") {
          followedRedirect = true;
          res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
          res.end("{}");
          return;
        }
        res.writeHead(307, {
          Location: `${baseUrl}/redirected-target`,
          "Cache-Control": "no-store",
        });
        res.end();
      };

      const client = new HarnessClient({
        baseUrl,
        getToken: () => "rs256.jwt.token",
        ca: pki.caCertPem,
      });

      await assert.rejects(
        () =>
          client.infer({
            run_id: "run_redir",
            route: KNOWLEDGE_ROUTE,
            prompt: "Test redirect rejection",
          }),
        (err: unknown) => {
          assert.ok(err instanceof HarnessTransportError);
          assert.equal(err.statusCode, 307);
          return true;
        },
      );
      assert.equal(followedRedirect, false);
      client.close();
    });

    it("rejects server responses containing duplicate JSON keys (top-level and nested)", async () => {
      const client = new HarnessClient({
        baseUrl,
        getToken: () => "rs256.jwt.token",
        ca: pki.caCertPem,
      });

      // Top-level duplicate key in 200 response
      activeHandler = (_req, res) => {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
        });
        res.end(
          '{"run_id":"r1","route":"knowledge.v1","output":"safe","output":"injected","policy_version":"p1","provider":"pr","model":"m","region":"eu","data_classification":"int","cached":false}',
        );
      };
      await assert.rejects(
        () => client.infer({ run_id: "r1", route: KNOWLEDGE_ROUTE, prompt: "Check" }),
        (err: unknown) =>
          err instanceof HarnessTransportError &&
          err.message.includes("Duplicate JSON object key rejected"),
      );

      // Nested duplicate key inside readyz object
      activeHandler = (_req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"status":"ready","checks":{"db":"ok","db":"down"}}');
      };
      await assert.rejects(
        () => client.readyz(),
        (err: unknown) =>
          err instanceof HarnessTransportError &&
          err.message.includes("Duplicate JSON object key rejected"),
      );

      client.close();
    });

    it("rejects malformed 2xx response schemas (extra unknown fields or invalid enums)", async () => {
      const client = new HarnessClient({
        baseUrl,
        getToken: () => "rs256.jwt.token",
        ca: pki.caCertPem,
      });

      // Unknown extra field on InferenceResponse (additionalProperties: false)
      activeHandler = (_req, res) => {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
        });
        res.end(
          JSON.stringify({
            run_id: "r1",
            route: KNOWLEDGE_ROUTE,
            output: "Answer",
            policy_version: "p1",
            provider: "azure",
            model: "gpt-4.1",
            region: "eu",
            data_classification: "internal",
            cached: false,
            unexpected_extra_field: true,
          }),
        );
      };
      await assert.rejects(
        () => client.infer({ run_id: "r1", route: KNOWLEDGE_ROUTE, prompt: "Check" }),
        (err: unknown) =>
          err instanceof HarnessTransportError &&
          err.message.includes("Unexpected field 'unexpected_extra_field'"),
      );

      client.close();
    });

    it("enforces Cache-Control: no-store on /v1/ 2xx responses when requireNoStore=true", async () => {
      activeHandler = (_req, res) => {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Cache-Control": "private, max-age=60",
        });
        res.end(
          JSON.stringify({
            run_id: "r_nostore",
            route: KNOWLEDGE_ROUTE,
            output: "Answer",
            policy_version: "p1",
            provider: "azure",
            model: "gpt-4.1",
            region: "us-east",
            data_classification: "internal",
            cached: false,
          }),
        );
      };

      const strictClient = new HarnessClient({
        baseUrl,
        getToken: () => "rs256.jwt.token",
        ca: pki.caCertPem,
        requireNoStore: true,
      });
      await assert.rejects(
        () =>
          strictClient.infer({
            run_id: "r_nostore",
            route: KNOWLEDGE_ROUTE,
            prompt: "Test missing no-store",
          }),
        (err: unknown) =>
          err instanceof HarnessTransportError &&
          err.message.includes("Cache-Control: no-store"),
      );
      strictClient.close();

      const relaxedClient = new HarnessClient({
        baseUrl,
        getToken: () => "rs256.jwt.token",
        ca: pki.caCertPem,
        requireNoStore: false,
      });
      const resp = await relaxedClient.infer({
        run_id: "r_nostore",
        route: KNOWLEDGE_ROUTE,
        prompt: "Test relaxed no-store",
      });
      assert.equal(resp.run_id, "r_nostore");
      relaxedClient.close();
    });

    it("rejects oversized streaming responses exceeding maxResponseBytes", async () => {
      activeHandler = (_req, res) => {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
        });
        res.write('{"status":"');
        res.write("A".repeat(4096));
        res.end('"}');
      };

      const boundedClient = new HarnessClient({
        baseUrl,
        getToken: () => "rs256.jwt.token",
        ca: pki.caCertPem,
        maxResponseBytes: 1024,
      });
      await assert.rejects(
        () => boundedClient.readyz(),
        (err: unknown) =>
          err instanceof HarnessTransportError &&
          err.message.includes("exceeded maxResponseBytes"),
      );
      boundedClient.close();
    });
  });

  describe("5. API Error Statuses (401, 403, 409, 429) & Zero Secret Leakage", () => {
    it("maps 401, 403, 409, 429 to HarnessAPIError and scrubs prompts, notes, and tokens", async () => {
      const secretToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.SUPER_SECRET_TOKEN_PAYLOAD";
      const secretPrompt = "CONFIDENTIAL_PROMPT_PATIENT_RECORD_88219";
      const secretNote = "CONFIDENTIAL_INTERNAL_HELPDESK_NOTE_55192";

      const client = new HarnessClient({
        baseUrl,
        getToken: () => secretToken,
        ca: pki.caCertPem,
      });

      const cases: Array<{
        readonly status: number;
        readonly error: string;
        readonly detail: unknown;
      }> = [
        {
          status: 401,
          error: "invalid_token",
          detail: `Rejected Bearer ${secretToken} signature`,
        },
        {
          status: 403,
          error: "policy_denied",
          detail: `Blocked prompt ${secretPrompt} by policy`,
        },
        {
          status: 409,
          error: "idempotency_conflict",
          detail: {
            reason: `Conflicting note ${secretNote}`,
            note: secretNote,
            prompt: secretPrompt,
            token: secretToken,
          },
        },
        {
          status: 429,
          error: "quota_exceeded",
          detail: "Daily per-tenant inference quota exhausted",
        },
      ];

      for (const testCase of cases) {
        activeHandler = (_req, res) => {
          res.writeHead(testCase.status, {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
          });
          res.end(JSON.stringify({ error: testCase.error, detail: testCase.detail }));
        };

        await assert.rejects(
          () =>
            testCase.status === 409
              ? client.proposeAction({
                  run_id: "run_err",
                  idempotency_key: "idem_err",
                  action_type: INTERNAL_NOTE_ACTION,
                  target_id: "ticket_9",
                  ticket_revision: "rev_1",
                  note: secretNote,
                })
              : client.infer({
                  run_id: "run_err",
                  route: KNOWLEDGE_ROUTE,
                  prompt: secretPrompt,
                }),
          (err: unknown) => {
            assert.ok(err instanceof HarnessError);
            assert.ok(err instanceof HarnessAPIError);
            assert.equal(err.statusCode, testCase.status);
            assert.equal(err.errorCode, testCase.error);

            const combined = `${err.message} ${JSON.stringify(err.toJSON())} ${JSON.stringify(err.detail)}`;
            assert.equal(combined.includes(secretToken), false, "Leaked JWT token!");
            assert.equal(combined.includes(secretPrompt), false, "Leaked prompt!");
            assert.equal(combined.includes(secretNote), false, "Leaked note!");
            return true;
          },
        );
      }

      client.close();
    });
  });

  describe("6. Timeout & AbortSignal Handling (Zero Automatic Retries)", () => {
    it("aborts stalled requests after timeoutMs without retrying", async () => {
      let attempts = 0;
      activeHandler = (_req, res) => {
        attempts++;
        setTimeout(() => {
          if (!res.destroyed) {
            res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
            res.end(JSON.stringify({ status: "ok" }));
          }
        }, 500);
      };

      const fastTimeoutClient = new HarnessClient({
        baseUrl,
        getToken: () => "rs256.jwt.token",
        ca: pki.caCertPem,
        timeoutMs: 80,
      });

      await assert.rejects(
        () =>
          fastTimeoutClient.infer({
            run_id: "run_timeout",
            route: KNOWLEDGE_ROUTE,
            prompt: "Will time out",
          }),
        HarnessTransportError,
      );
      assert.equal(attempts, 1, "SDK must never automatically retry timed-out requests");
      fastTimeoutClient.close();
    });

    it("supports pre-aborted and in-flight AbortSignal cancellation", async () => {
      const client = new HarnessClient({
        baseUrl,
        getToken: () => "rs256.jwt.token",
        ca: pki.caCertPem,
        timeoutMs: 5000,
      });

      // Pre-aborted signal never dispatches over network
      serverRequestCount = 0;
      const preAborted = new AbortController();
      preAborted.abort();
      await assert.rejects(() => client.healthz(preAborted.signal), HarnessTransportError);
      assert.equal(serverRequestCount, 0);

      // In-flight cancellation
      activeHandler = (_req, res) => {
        setTimeout(() => {
          if (!res.destroyed) {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ status: "ok" }));
          }
        }, 1000);
      };
      const inflight = new AbortController();
      setTimeout(() => inflight.abort(), 50);
      await assert.rejects(() => client.healthz(inflight.signal), HarnessTransportError);

      client.close();
    });
  });

  describe("7. Release 2: Reviewer Inbox, Dual-Control Resolution & Audit Events", () => {
    it("supports listActions, resolveManualAction, and listAuditEvents with fail-closed validation", async () => {
      const secretResNote = "CONFIDENTIAL_RESOLUTION_EVIDENCE_771";
      const secretToken = "rs256.jwt.release2_secret";
      let leakNoteInInbox = false;

      activeHandler = (req, res, rawBody) => {
        const url = new URL(req.url ?? "/", baseUrl);
        if (req.method === "GET" && url.pathname === "/v1/actions") {
          const item: Record<string, unknown> = {
            action_id: "act_manual_ts_1",
            idempotency_key: "idem_m_ts_1",
            status: "manual",
            action_type: INTERNAL_NOTE_ACTION,
            target_id: "ticket_88",
            ticket_revision: "rev_4",
            actor: "agent-ts",
            reviewer: "rev-ts",
            policy_version: "pv_2",
            effect_fingerprint: "sha256:ts1234",
            receipt_id: null,
            reason: "reconciliation_inconclusive_escalated_to_manual",
            reconcile_attempts: 4,
            manual_resolver_1: "op-1",
            manual_resolver_2: null,
            expires_at: "2026-12-31T01:15:00Z",
            dispatch_expires_at: "2026-12-31T01:30:00Z",
            created_at: "2026-12-31T01:00:00Z",
            updated_at: "2026-12-31T01:05:00Z",
          };
          if (leakNoteInInbox) {
            item["note"] = "LEAKED_NOTE";
          }
          res.writeHead(200, {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
          });
          res.end(JSON.stringify({ items: [item], next_cursor: "cur_ts_2" }));
          return;
        }

        if (req.method === "POST" && url.pathname === "/v1/actions/act_manual_ts_1/resolve") {
          const parsed = JSON.parse(rawBody.toString("utf8")) as Record<string, unknown>;
          if (parsed["outcome"] === "confirmed_not_applied") {
            res.writeHead(200, {
              "Content-Type": "application/json",
              "Cache-Control": "no-store",
            });
            res.end(
              JSON.stringify({
                action_id: "act_manual_ts_1",
                status: "resolved_not_applied",
                manual_resolver_1: "op-1",
                manual_resolver_2: "op-2",
                receipt_id: null,
                resolution_note: parsed["resolution_note"],
                awaiting_second_operator: false,
                updated_at: "2026-12-31T01:10:00Z",
              }),
            );
            return;
          }
          res.writeHead(403, {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
          });
          res.end(
            JSON.stringify({
              error: "dual_control_violation",
              detail: `Rejected ${secretResNote} with ${secretToken}`,
            }),
          );
          return;
        }

        if (req.method === "GET" && url.pathname === "/v1/audit-events") {
          res.writeHead(200, {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
          });
          res.end(
            JSON.stringify({
              items: [
                {
                  event_id: 99,
                  event_uuid: "evt_99",
                  occurred_at: "2026-12-31T01:10:00Z",
                  tenant: "tenant_a",
                  actor_role: "api",
                  event_type: "action.manual_resolved",
                  run_id: null,
                  action_id: "act_manual_ts_1",
                  subject: "op-2",
                  policy_version: "pv_2",
                  effect_fingerprint: "sha256:ts1234",
                  outcome: "resolved_not_applied",
                  metadata: { resolver_1: "op-1", resolver_2: "op-2" },
                },
              ],
              next_since_event_id: 99,
            }),
          );
          return;
        }

        res.writeHead(404, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        res.end(JSON.stringify({ error: "not_found", detail: "Not found" }));
      };

      const client = new HarnessClient({
        baseUrl,
        getToken: () => secretToken,
        ca: pki.caCertPem,
      });

      // 1. Paginated Reviewer Inbox
      const inbox = await client.listActions({ status: "manual", limit: 25, cursor: "cur_1" });
      assert.equal(inbox.items.length, 1);
      assert.equal(inbox.items[0]?.status, "manual");
      assert.equal(inbox.items[0]?.reconcile_attempts, 4);
      assert.equal(inbox.items[0]?.dispatch_expires_at, "2026-12-31T01:30:00Z");
      assert.equal(inbox.next_cursor, "cur_ts_2");

      // Fail closed if server leaks 'note' in list response
      leakNoteInInbox = true;
      await assert.rejects(() => client.listActions({ status: "manual" }), HarnessTransportError);
      leakNoteInInbox = false;

      // Client-side limit validation
      await assert.rejects(() => client.listActions({ limit: 201 }), HarnessValidationError);

      // 2. Dual-control resolution
      const resolved = await client.resolveManualAction("act_manual_ts_1", {
        outcome: "confirmed_not_applied",
        effect_fingerprint: "sha256:ts1234",
        resolution_note: secretResNote,
      });
      assert.equal(resolved.status, "resolved_not_applied");
      assert.equal(resolved.awaiting_second_operator, false);
      assert.equal(resolved.manual_resolver_2, "op-2");

      // Error redacts resolution_note and JWT
      await assert.rejects(
        () =>
          client.resolveManualAction("act_manual_ts_1", {
            outcome: "confirmed_applied",
            effect_fingerprint: "sha256:ts1234",
            receipt_id: "rcpt_ts_1",
            resolution_note: secretResNote,
          }),
        (err: unknown) => {
          assert.ok(err instanceof HarnessAPIError);
          assert.equal(err.statusCode, 403);
          const combined = `${err.message} ${JSON.stringify(err.detail)}`;
          assert.equal(combined.includes(secretResNote), false);
          assert.equal(combined.includes(secretToken), false);
          return true;
        },
      );

      // 3. Paged audit events
      const auditPage = await client.listAuditEvents({
        since_event_id: 10,
        limit: 50,
        action_id: "act_manual_ts_1",
      });
      assert.equal(auditPage.items.length, 1);
      assert.equal(auditPage.items[0]?.event_id, 99);
      assert.equal(auditPage.next_since_event_id, 99);

      client.close();
    });
  });
});
