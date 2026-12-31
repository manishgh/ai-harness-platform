package harness

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testSecretToken = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtpZC0wMSJ9.eyJzdWIiOiJhZ2VudC0xIiwidGVuYW50IjoidGVuYW50LWEifQ.SUPER_SECRET_SIGNATURE_DO_NOT_LEAK"

func serverCAPEM(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})
}

func staticTokenProvider(tok string) TokenProvider {
	return func(_ context.Context) (string, error) {
		return tok, nil
	}
}

func newTestClient(t *testing.T, srv *httptest.Server, mutate func(*Config)) *Client {
	t.Helper()
	cfg := Config{
		BaseURL:       srv.URL,
		TokenProvider: staticTokenProvider(testSecretToken),
		CAPEM:         serverCAPEM(srv),
		Timeout:       5 * time.Second,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed unexpectedly: %v", err)
	}
	t.Cleanup(client.Close)
	return client
}

type mtlsTestBundle struct {
	caPEM         []byte
	serverCert    tls.Certificate
	clientCertPEM []byte
	clientKeyPEM  []byte
	caPool        *x509.CertPool
}

func generateMTLSTestBundle(t *testing.T) mtlsTestBundle {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Harness Test Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	// Server certificate with 127.0.0.1 and localhost SANs
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})
	serverPair, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatalf("load server keypair: %v", err)
	}

	// Client certificate
	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "harness-sdk-client"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	cliKeyDER, err := x509.MarshalECPrivateKey(cliKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	clientCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER})
	clientKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER})

	return mtlsTestBundle{
		caPEM:         caPEM,
		serverCert:    serverPair,
		clientCertPEM: clientCertPEM,
		clientKeyPEM:  clientKeyPEM,
		caPool:        caPool,
	}
}

func TestValidateHTTPSBaseURLAndConfigRejection(t *testing.T) {
	t.Parallel()

	allowed := []struct {
		raw  string
		want string
	}{
		{"https://127.0.0.1:8443", "https://127.0.0.1:8443"},
		{"https://127.0.0.1:8443/", "https://127.0.0.1:8443"},
		{"https://localhost", "https://localhost"},
		{"https://localhost:9443/api/", "https://localhost:9443/api"},
		{"https://[::1]:8443", "https://[::1]:8443"},
		{"https://harness.prod.corp.example.com", "https://harness.prod.corp.example.com"},
	}
	for _, tc := range allowed {
		got, err := ValidateHTTPSBaseURL(tc.raw)
		if err != nil {
			t.Errorf("ValidateHTTPSBaseURL(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ValidateHTTPSBaseURL(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	rejectedURLs := []string{
		"",
		"   ",
		"http://127.0.0.1:8443",
		"http://localhost",
		"http://harness.corp.example.com",
		"ftp://harness.corp.example.com",
		"https://",
		"https://user:TOP_SECRET_CRED@harness.corp.example.com",
		"https://user@harness.corp.example.com",
		"https://user:TOP_SECRET_CRED@harness.corp.example.com/%zz",
		"https://harness.corp.example.com#frag",
		"https://harness.corp.example.com#",
		"https://harness.corp.example.com?env=prod",
		"https://harness.corp.example.com?",
		" https://harness.corp.example.com",
		"https://harness.corp.example.com ",
		"https://harness.corp.example.com/\x00",
		"https://harness.corp.example.com:0",
		"https://harness.corp.example.com:70000",
		"https://harness.corp.example.com:",
		"https://harness.corp.example.com/../admin",
		"https://example.invalid",
		"https://api.example.invalid:8443",
		"https://tenant.invalid",
		"https://replace-me",
		"https://replace_me",
		"https://placeholder",
		"https://todo",
		"https://changeme",
		"https://replace-me.corp.example.com",
		"https://api.placeholder.example.com",
	}

	for _, raw := range rejectedURLs {
		_, err := ValidateHTTPSBaseURL(raw)
		if err == nil {
			t.Errorf("ValidateHTTPSBaseURL(%q) succeeded; expected *ConfigError", raw)
			continue
		}
		var cfgErr *ConfigError
		if !errors.As(err, &cfgErr) {
			t.Errorf("ValidateHTTPSBaseURL(%q) returned %T, want *ConfigError", raw, err)
		}
		if strings.Contains(err.Error(), "TOP_SECRET_CRED") {
			t.Fatalf("ConfigError leaked embedded URL secret: %q", err.Error())
		}
	}

	// Partial mTLS client cert/key configs and malformed PEMs must fail closed.
	bundle := generateMTLSTestBundle(t)

	badConfigs := []struct {
		name string
		cfg  Config
	}{
		{
			name: "cert_without_key",
			cfg: Config{
				BaseURL:       "https://127.0.0.1:8443",
				ClientCertPEM: bundle.clientCertPEM,
			},
		},
		{
			name: "key_without_cert",
			cfg: Config{
				BaseURL:      "https://127.0.0.1:8443",
				ClientKeyPEM: bundle.clientKeyPEM,
			},
		},
		{
			name: "invalid_ca_pem",
			cfg: Config{
				BaseURL: "https://127.0.0.1:8443",
				CAPEM:   []byte("not-a-valid-pem"),
			},
		},
		{
			name: "invalid_client_keypair",
			cfg: Config{
				BaseURL:       "https://127.0.0.1:8443",
				ClientCertPEM: []byte("bad-cert"),
				ClientKeyPEM:  []byte("bad-key"),
			},
		},
		{
			name: "negative_timeout",
			cfg: Config{
				BaseURL: "https://127.0.0.1:8443",
				Timeout: -1 * time.Second,
			},
		},
		{
			name: "negative_connect_timeout",
			cfg: Config{
				BaseURL:        "https://127.0.0.1:8443",
				ConnectTimeout: -1 * time.Second,
			},
		},
		{
			name: "negative_max_response_bytes",
			cfg: Config{
				BaseURL:          "https://127.0.0.1:8443",
				MaxResponseBytes: -10,
			},
		},
	}

	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewClient(tc.cfg)
			if err == nil {
				t.Fatalf("expected *ConfigError for %s, got nil", tc.name)
			}
			var cfgErr *ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("expected *ConfigError for %s, got %T (%v)", tc.name, err, err)
			}
		})
	}
}

func TestMutualTLSHandshakeAndUntrustedCertRejection(t *testing.T) {
	t.Parallel()

	bundle := generateMTLSTestBundle(t)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","role":"api"}`))
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{bundle.serverCert},
		ClientCAs:    bundle.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	defer srv.Close()

	// 1. Valid mTLS client succeeds.
	mtlsClient, err := NewClient(Config{
		BaseURL:       srv.URL,
		CAPEM:         bundle.caPEM,
		ClientCertPEM: bundle.clientCertPEM,
		ClientKeyPEM:  bundle.clientKeyPEM,
	})
	if err != nil {
		t.Fatalf("NewClient mTLS failed: %v", err)
	}
	defer mtlsClient.Close()

	health, err := mtlsClient.Healthz(context.Background())
	if err != nil {
		t.Fatalf("mTLS Healthz failed: %v", err)
	}
	if health.Status != "ok" || health.Role != "api" {
		t.Fatalf("unexpected HealthResponse: %+v", health)
	}

	// 2. Untrusted server CA fails closed with *TransportError.
	otherBundle := generateMTLSTestBundle(t)
	untrustedClient, err := NewClient(Config{
		BaseURL:       srv.URL,
		CAPEM:         otherBundle.caPEM,
		ClientCertPEM: bundle.clientCertPEM,
		ClientKeyPEM:  bundle.clientKeyPEM,
	})
	if err != nil {
		t.Fatalf("NewClient untrusted CA failed: %v", err)
	}
	defer untrustedClient.Close()

	_, err = untrustedClient.Healthz(context.Background())
	var trErr *TransportError
	if !errors.As(err, &trErr) {
		t.Fatalf("expected *TransportError on untrusted server cert, got %T (%v)", err, err)
	}
}

func TestOversizedRequestRejectedClientSideBeforeSend(t *testing.T) {
	t.Parallel()

	var serverHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		serverHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	ctx := context.Background()

	// 11,000 three-byte UTF-8 runes ('€') => 11,000 runes (within 32,768 rune limit),
	// but 33,000 UTF-8 bytes > 32,768 MaxRequestBytes!
	bigUTF8Text := "SENSITIVE_MARKER_" + strings.Repeat("€", 11000)

	_, err := client.Infer(ctx, InferenceRequest{
		RunID:  "run-oversized-1",
		Route:  KnowledgeRoute,
		Prompt: bigUTF8Text,
	})
	var valErr *ValidationError
	if !errors.As(err, &valErr) {
		t.Fatalf("Infer >32 KiB: expected *ValidationError, got %T (%v)", err, err)
	}
	if strings.Contains(err.Error(), "SENSITIVE_MARKER_") {
		t.Fatalf("ValidationError leaked prompt content: %q", err.Error())
	}

	_, err = client.ProposeAction(ctx, ActionProposalRequest{
		RunID:          "run-oversized-2",
		IdempotencyKey: "idem-oversized-2",
		ActionType:     InternalNoteAction,
		TargetID:       "ticket-99",
		TicketRevision: "rev-1",
		Note:           bigUTF8Text,
	})
	if !errors.As(err, &valErr) {
		t.Fatalf("ProposeAction >32 KiB: expected *ValidationError, got %T (%v)", err, err)
	}
	if strings.Contains(err.Error(), "SENSITIVE_MARKER_") {
		t.Fatalf("ValidationError leaked note content: %q", err.Error())
	}

	if got := serverHits.Load(); got != 0 {
		t.Fatalf("server received %d requests; expected 0 (client-side rejection)", got)
	}
}

func TestStrictJSONDuplicateKeysBOMUnknownFieldsAndTrailingData(t *testing.T) {
	t.Parallel()

	type nestedSample struct {
		ID   string `json:"id"`
		Flag bool   `json:"flag"`
	}
	type samplePayload struct {
		Name   string         `json:"name"`
		Nested nestedSample   `json:"nested"`
		Items  []nestedSample `json:"items,omitempty"`
	}

	// Valid payload with a value equal to its own key name ("name": "name") must succeed.
	var okDst samplePayload
	validJSON := []byte(`{"name":"name","nested":{"id":"n1","flag":true},"items":[{"id":"i1","flag":false}]}`)
	if err := ValidateAndDecodeStrictObject(validJSON, 1024, &okDst); err != nil {
		t.Fatalf("valid strict JSON failed: %v", err)
	}
	if okDst.Name != "name" || !okDst.Nested.Flag || len(okDst.Items) != 1 {
		t.Fatalf("unexpected decoded payload: %+v", okDst)
	}

	invalidCases := []struct {
		name string
		raw  []byte
		cap  int64
	}{
		{
			name: "top_level_duplicate_key",
			raw:  []byte(`{"name":"first","name":"second","nested":{"id":"1","flag":true}}`),
			cap:  1024,
		},
		{
			name: "nested_object_duplicate_key",
			raw:  []byte(`{"name":"ok","nested":{"id":"1","id":"2","flag":true}}`),
			cap:  1024,
		},
		{
			name: "array_element_object_duplicate_key",
			raw:  []byte(`{"name":"ok","nested":{"id":"1","flag":true},"items":[{"id":"a","flag":true,"id":"b"}]}`),
			cap:  1024,
		},
		{
			name: "case_variant_duplicate_key_smuggling",
			raw:  []byte(`{"name":"first","NAME":"second","nested":{"id":"1","flag":true}}`),
			cap:  1024,
		},
		{
			name: "case_mismatch_field_name",
			raw:  []byte(`{"Name":"wrong-case","nested":{"id":"1","flag":true}}`),
			cap:  1024,
		},
		{
			name: "unknown_top_level_field",
			raw:  []byte(`{"name":"ok","nested":{"id":"1","flag":true},"unexpected":123}`),
			cap:  1024,
		},
		{
			name: "unknown_nested_field",
			raw:  []byte(`{"name":"ok","nested":{"id":"1","flag":true,"extra":"no"}}`),
			cap:  1024,
		},
		{
			name: "utf8_bom_prefix",
			raw:  append([]byte{0xEF, 0xBB, 0xBF}, `{"name":"ok","nested":{"id":"1","flag":true}}`...),
			cap:  1024,
		},
		{
			name: "trailing_second_object",
			raw:  []byte(`{"name":"ok","nested":{"id":"1","flag":true}}{"extra":true}`),
			cap:  1024,
		},
		{
			name: "trailing_comma_garbage",
			raw:  []byte(`{"name":"ok","nested":{"id":"1","flag":true}},`),
			cap:  1024,
		},
		{
			name: "top_level_array_rejected",
			raw:  []byte(`[{"name":"ok"}]`),
			cap:  1024,
		},
		{
			name: "null_on_non_nullable_scalar",
			raw:  []byte(`{"name":null,"nested":{"id":"1","flag":true}}`),
			cap:  1024,
		},
		{
			name: "exceeds_byte_cap",
			raw:  []byte(`{"name":"ok","nested":{"id":"1","flag":true}}`),
			cap:  10,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			var dst samplePayload
			err := ValidateAndDecodeStrictObject(tc.raw, tc.cap, &dst)
			if err == nil {
				t.Fatalf("expected *ValidationError for %s, got nil", tc.name)
			}
			var valErr *ValidationError
			if !errors.As(err, &valErr) {
				t.Fatalf("expected *ValidationError for %s, got %T (%v)", tc.name, err, err)
			}
		})
	}

	// Verify Client also rejects server responses containing duplicate keys or unknown fields.
	t.Run("server_response_duplicate_and_unknown_fields", func(t *testing.T) {
		mode := "dup"
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			if mode == "dup" {
				_, _ = w.Write([]byte(`{"run_id":"r1","run_id":"r2","route":"knowledge.v1","output":"ok","policy_version":"p1","provider":"prov","model":"m1","region":"us","data_classification":"internal","cached":false}`))
				return
			}
			_, _ = w.Write([]byte(`{"run_id":"r1","route":"knowledge.v1","output":"ok","policy_version":"p1","provider":"prov","model":"m1","region":"us","data_classification":"internal","cached":false,"rogue_field":"injected"}`))
		}))
		defer srv.Close()

		client := newTestClient(t, srv, nil)
		req := InferenceRequest{RunID: "r1", Route: KnowledgeRoute, Prompt: "Hello"}

		_, err := client.Infer(context.Background(), req)
		var trErr *TransportError
		var valErr *ValidationError
		if !errors.As(err, &trErr) || !errors.As(err, &valErr) {
			t.Fatalf("duplicate key response: expected *TransportError wrapping *ValidationError, got %T (%v)", err, err)
		}

		mode = "unknown"
		_, err = client.Infer(context.Background(), req)
		if !errors.As(err, &trErr) || !errors.As(err, &valErr) {
			t.Fatalf("unknown field response: expected *TransportError wrapping *ValidationError, got %T (%v)", err, err)
		}
	})
}

func TestRedirectRejectedWithoutFollowing(t *testing.T) {
	t.Parallel()

	var redirectTargetHits atomic.Int32
	targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			// 302 without Location header
			w.WriteHeader(http.StatusFound)
			return
		}
		http.Redirect(w, r, targetSrv.URL+"/v1/inference", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)

	_, err := client.Infer(context.Background(), InferenceRequest{
		RunID:  "run-redir-1",
		Route:  KnowledgeRoute,
		Prompt: "Test redirect rejection",
	})
	var trErr *TransportError
	if !errors.As(err, &trErr) {
		t.Fatalf("expected *TransportError on 307 redirect, got %T (%v)", err, err)
	}
	if trErr.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("expected StatusCode 307, got %d", trErr.StatusCode)
	}
	if redirectTargetHits.Load() != 0 {
		t.Fatalf("redirect target was followed %d times; expected 0", redirectTargetHits.Load())
	}

	// Also verify 302 without Location header fails closed with *TransportError.
	_, err = client.Healthz(context.Background())
	if !errors.As(err, &trErr) || trErr.StatusCode != http.StatusFound {
		t.Fatalf("expected *TransportError (status 302) without Location header, got %T (%v)", err, err)
	}
}

func TestMissingCacheControlNoStoreEnforcement(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Intentionally omit Cache-Control: no-store
		w.Header().Set("Cache-Control", "max-age=60")
		_, _ = w.Write([]byte(`{"run_id":"r1","route":"knowledge.v1","output":"answer","policy_version":"pol-1","provider":"openai","model":"gpt-4.1","region":"us-east-1","data_classification":"internal","cached":false}`))
	}))
	defer srv.Close()

	strictClient := newTestClient(t, srv, nil)
	_, err := strictClient.Infer(context.Background(), InferenceRequest{
		RunID:  "r1",
		Route:  KnowledgeRoute,
		Prompt: "Check cache-control enforcement",
	})
	var trErr *TransportError
	if !errors.As(err, &trErr) {
		t.Fatalf("expected *TransportError when Cache-Control: no-store is missing, got %T (%v)", err, err)
	}

	// Explicitly opting out with RequireNoStore = BoolPtr(false) permits missing no-store.
	relaxedClient := newTestClient(t, srv, func(cfg *Config) {
		cfg.RequireNoStore = BoolPtr(false)
	})
	resp, err := relaxedClient.Infer(context.Background(), InferenceRequest{
		RunID:  "r1",
		Route:  KnowledgeRoute,
		Prompt: "Check cache-control opt-out",
	})
	if err != nil {
		t.Fatalf("expected success when RequireNoStore=false, got: %v", err)
	}
	if resp.Output != "answer" {
		t.Fatalf("unexpected output %q", resp.Output)
	}
}

func TestOversizedServerResponseRejected(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		// Stream a response larger than the client's 1024-byte cap without Content-Length.
		flusher, _ := w.(http.Flusher)
		_, _ = w.Write([]byte(`{"run_id":"r1","route":"knowledge.v1","output":"`))
		_, _ = w.Write([]byte(strings.Repeat("A", 2048)))
		_, _ = w.Write([]byte(`","policy_version":"p1","provider":"pr","model":"m","region":"r","data_classification":"c","cached":false}`))
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, func(cfg *Config) {
		cfg.MaxResponseBytes = 1024
	})

	_, err := client.Infer(context.Background(), InferenceRequest{
		RunID:  "r1",
		Route:  KnowledgeRoute,
		Prompt: "Trigger oversized response",
	})
	var trErr *TransportError
	if !errors.As(err, &trErr) {
		t.Fatalf("expected *TransportError for oversized response, got %T (%v)", err, err)
	}
}

func TestAllFourOperationsAndHealthProbes(t *testing.T) {
	t.Parallel()

	var proposalCount atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/healthz":
			if got := r.Header.Get("Authorization"); got != "" {
				t.Errorf("/healthz should not receive Authorization header, got %q", got)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","role":"api"}`))
			return

		case r.Method == http.MethodGet && r.URL.Path == "/readyz":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ready"}`))
			return
		}

		if r.Header.Get("Authorization") != "Bearer "+testSecretToken {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_token","detail":"Missing or invalid RS256 token"}`))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store, no-cache")

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/inference":
			var req InferenceRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode inference request: %v", err)
			}
			_ = json.NewEncoder(w).Encode(InferenceResponse{
				RunID:              req.RunID,
				Route:              KnowledgeRoute,
				Output:             "Governed knowledge response.",
				PolicyVersion:      "pol-2026-12",
				Provider:           "azure-openai",
				Model:              "gpt-4.1",
				Region:             "eastus2",
				DataClassification: "confidential",
				Cached:             false,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/actions":
			var req ActionProposalRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode proposal request: %v", err)
			}
			callNum := proposalCount.Add(1)
			if callNum == 1 {
				w.WriteHeader(http.StatusCreated)
			} else {
				w.WriteHeader(http.StatusOK)
			}
			_ = json.NewEncoder(w).Encode(ActionProposalResponse{
				ActionID:          "act_01J9Z9ABCDEF",
				IdempotencyKey:    req.IdempotencyKey,
				Status:            StatusPending,
				ActionType:        InternalNoteAction,
				TargetID:          req.TargetID,
				TicketRevision:    req.TicketRevision,
				Actor:             "svc-helpdesk-triage",
				PolicyVersion:     "pol-2026-12",
				EffectFingerprint: "sha256:8f9c2a1b4d5e6f70",
				ExpiresAt:         "2026-12-30T19:52:08Z",
				CreatedAt:         "2026-12-30T19:37:08Z",
			})

		case r.Method == http.MethodGet && r.URL.EscapedPath() == "/v1/actions/act_01J9Z9ABCDEF%25v1":
			reviewer := "sec-reviewer-7"
			reason := "Verified ticket revision"
			_ = json.NewEncoder(w).Encode(ActionInspectionResponse{
				ActionID:          "act_01J9Z9ABCDEF%v1",
				IdempotencyKey:    "idem-42",
				Status:            StatusQueued,
				ActionType:        InternalNoteAction,
				TargetID:          "ticket-1001",
				TicketRevision:    "rev-3",
				Note:              "Internal triage summary for ticket 1001.",
				Actor:             "svc-helpdesk-triage",
				Reviewer:          &reviewer,
				PolicyVersion:     "pol-2026-12",
				EffectFingerprint: "sha256:8f9c2a1b4d5e6f70",
				ReceiptID:         nil,
				Reason:            &reason,
				ExpiresAt:         "2026-12-30T19:52:08Z",
				CreatedAt:         "2026-12-30T19:37:08Z",
				UpdatedAt:         "2026-12-30T19:38:00Z",
			})

		case r.Method == http.MethodPost && r.URL.EscapedPath() == "/v1/actions/act_01J9Z9ABCDEF/reviews":
			var req ActionReviewRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode review request: %v", err)
			}
			status := StatusQueued
			if req.Decision == DecisionReject {
				status = StatusRejected
			}
			_ = json.NewEncoder(w).Encode(ActionReviewResponse{
				ActionID:          "act_01J9Z9ABCDEF",
				Status:            status,
				Reviewer:          "sec-reviewer-7",
				PolicyVersion:     req.PolicyVersion,
				EffectFingerprint: req.EffectFingerprint,
				ReviewedAt:        "2026-12-30T19:38:00Z",
			})

		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found","detail":"Route not matched"}`))
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	ctx := context.Background()

	// Probes
	health, err := client.Healthz(ctx)
	if err != nil || health.Status != "ok" || health.Role != "api" {
		t.Fatalf("Healthz failed: resp=%+v err=%v", health, err)
	}
	ready, err := client.Readyz(ctx)
	if err != nil || ready.Status != "ready" {
		t.Fatalf("Readyz failed: resp=%+v err=%v", ready, err)
	}

	// 1. Infer
	inf, err := client.Infer(ctx, InferenceRequest{
		RunID:  "run-101",
		Route:  KnowledgeRoute,
		Prompt: "Explain enterprise RMA policy.",
	})
	if err != nil {
		t.Fatalf("Infer failed: %v", err)
	}
	if inf.RunID != "run-101" || inf.Route != KnowledgeRoute || inf.Cached {
		t.Fatalf("unexpected InferenceResponse: %+v", inf)
	}

	// 2. ProposeAction (first call -> 201 Created=true, second call -> 200 Created=false)
	propReq := ActionProposalRequest{
		RunID:          "run-101",
		IdempotencyKey: "idem-42",
		ActionType:     InternalNoteAction,
		TargetID:       "ticket-1001",
		TicketRevision: "rev-3",
		Note:           "Internal triage summary for ticket 1001.",
	}
	prop1, err := client.ProposeAction(ctx, propReq)
	if err != nil {
		t.Fatalf("ProposeAction (201) failed: %v", err)
	}
	if !prop1.Created || prop1.Status != StatusPending {
		t.Fatalf("expected Created=true and Status=pending, got %+v", prop1)
	}

	prop2, err := client.ProposeAction(ctx, propReq)
	if err != nil {
		t.Fatalf("ProposeAction (200 replay) failed: %v", err)
	}
	if prop2.Created {
		t.Fatalf("expected Created=false on HTTP 200 idempotent replay, got %+v", prop2)
	}

	// 3. InspectAction (verifies url.PathEscape on ':' and path traversal rejection)
	for _, badID := range []string{"", "   ", ".", "..", "../admin", "a/b", `a\b`, "act%2f1", "act%2e%2e", "act?x=1", "act#frag"} {
		if _, err := client.InspectAction(ctx, badID); err == nil {
			t.Fatalf("InspectAction(%q) succeeded; expected *ValidationError", badID)
		}
	}

	inspected, err := client.InspectAction(ctx, "act_01J9Z9ABCDEF%v1")
	if err != nil {
		t.Fatalf("InspectAction failed: %v", err)
	}
	if inspected.Status != StatusQueued || inspected.Reviewer == nil || *inspected.Reviewer != "sec-reviewer-7" {
		t.Fatalf("unexpected ActionInspectionResponse: %+v", inspected)
	}

	// 4. ReviewAction
	reviewReason := "Approved after independent check"
	reviewed, err := client.ReviewAction(ctx, "act_01J9Z9ABCDEF", ActionReviewRequest{
		Decision:          DecisionApprove,
		EffectFingerprint: prop1.EffectFingerprint,
		PolicyVersion:     prop1.PolicyVersion,
		Reason:            &reviewReason,
	})
	if err != nil {
		t.Fatalf("ReviewAction failed: %v", err)
	}
	if reviewed.Status != StatusQueued || reviewed.Reviewer != "sec-reviewer-7" {
		t.Fatalf("unexpected ActionReviewResponse: %+v", reviewed)
	}
}

func TestAPIErrorsTypedCleanlyWithZeroSensitiveLeakage(t *testing.T) {
	t.Parallel()

	const (
		secretPrompt = "CONFIDENTIAL_PROMPT_SSN_999_00_1234"
		secretNote   = "CONFIDENTIAL_HELPDESK_NOTE_API_KEY_XYZ"
	)

	var nextStatus int
	var nextBody string

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(nextStatus)
		_, _ = w.Write([]byte(nextBody))
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	ctx := context.Background()

	cases := []struct {
		name     string
		status   int
		body     string
		wantCode string
		run      func() error
	}{
		{
			name:     "401_unauthorized_with_accidental_token_in_detail",
			status:   http.StatusUnauthorized,
			body:     `{"error":"invalid_token","detail":"Rejected header Bearer ` + testSecretToken + `"}`,
			wantCode: "invalid_token",
			run: func() error {
				_, err := client.Infer(ctx, InferenceRequest{
					RunID:  "run-err-401",
					Route:  KnowledgeRoute,
					Prompt: secretPrompt,
				})
				return err
			},
		},
		{
			name:     "403_policy_denied",
			status:   http.StatusForbidden,
			body:     `{"error":"policy_denied","detail":"Action proposal denied by policy"}`,
			wantCode: "policy_denied",
			run: func() error {
				_, err := client.ProposeAction(ctx, ActionProposalRequest{
					RunID:          "run-err-403",
					IdempotencyKey: "idem-err-403",
					ActionType:     InternalNoteAction,
					TargetID:       "ticket-403",
					TicketRevision: "rev-1",
					Note:           secretNote,
				})
				return err
			},
		},
		{
			name:     "409_review_conflict",
			status:   http.StatusConflict,
			body:     `{"error":"policy_version_mismatch","detail":"Policy version changed since proposal; review rejected"}`,
			wantCode: "policy_version_mismatch",
			run: func() error {
				_, err := client.ReviewAction(ctx, "act_409", ActionReviewRequest{
					Decision:          DecisionApprove,
					EffectFingerprint: "sha256:abc",
					PolicyVersion:     "pol-old",
				})
				return err
			},
		},
		{
			name:     "429_quota_exceeded",
			status:   http.StatusTooManyRequests,
			body:     `{"error":"quota_exceeded","detail":"Daily per-tenant inference quota exhausted"}`,
			wantCode: "quota_exceeded",
			run: func() error {
				_, err := client.Infer(ctx, InferenceRequest{
					RunID:  "run-err-429",
					Route:  KnowledgeRoute,
					Prompt: secretPrompt,
				})
				return err
			},
		},
		{
			name:     "422_validation_array_strips_hostile_echoed_input",
			status:   http.StatusUnprocessableEntity,
			body:     `{"error":"validation_error","detail":[{"loc":["body","prompt"],"msg":"bad","type":"string_pattern","input":"` + secretPrompt + `"}]}`,
			wantCode: "validation_error",
			run: func() error {
				_, err := client.Infer(ctx, InferenceRequest{
					RunID:  "run-err-422",
					Route:  KnowledgeRoute,
					Prompt: secretPrompt,
				})
				return err
			},
		},
		{
			name:     "502_non_json_proxy_reflection_dropped",
			status:   http.StatusBadGateway,
			body:     "<html>Proxy Error echoing " + secretNote + " and " + testSecretToken + "</html>",
			wantCode: "bad_gateway",
			run: func() error {
				_, err := client.InspectAction(ctx, "act_502")
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nextStatus = tc.status
			nextBody = tc.body

			err := tc.run()
			if err == nil {
				t.Fatalf("expected *APIError for %s, got nil", tc.name)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("expected *APIError for %s, got %T (%v)", tc.name, err, err)
			}
			if apiErr.StatusCode != tc.status {
				t.Fatalf("StatusCode = %d, want %d", apiErr.StatusCode, tc.status)
			}
			if apiErr.Code != tc.wantCode {
				t.Fatalf("Code = %q, want %q", apiErr.Code, tc.wantCode)
			}

			combined := apiErr.Error() + " | " + apiErr.Code + " | " + apiErr.Detail
			for _, forbidden := range []string{secretPrompt, secretNote, testSecretToken, "SUPER_SECRET_SIGNATURE_DO_NOT_LEAK"} {
				if strings.Contains(combined, forbidden) {
					t.Fatalf("APIError leaked sensitive value %q in %q", forbidden, combined)
				}
			}
		})
	}
}

func TestMissingRequiredFieldsInResponseFailClosed(t *testing.T) {
	t.Parallel()

	// Omitted "cached" boolean in InferenceResponse must be rejected even though Go bool defaults to false.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(`{"run_id":"r1","route":"knowledge.v1","output":"hi","policy_version":"p1","provider":"pr","model":"m","region":"us","data_classification":"internal"}`))
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	_, err := client.Infer(context.Background(), InferenceRequest{
		RunID:  "r1",
		Route:  KnowledgeRoute,
		Prompt: "Test missing cached field",
	})
	var trErr *TransportError
	var valErr *ValidationError
	if !errors.As(err, &trErr) || !errors.As(err, &valErr) {
		t.Fatalf("expected *TransportError wrapping *ValidationError for omitted cached bool, got %T (%v)", err, err)
	}
}

func TestContextCancellationAndTimeoutZeroRetries(t *testing.T) {
	t.Parallel()

	var serverCalls atomic.Int32
	gate := make(chan struct{})

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverCalls.Add(1)
		select {
		case <-gate:
		case <-r.Context().Done():
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
	}))

	client := newTestClient(t, srv, func(cfg *Config) {
		cfg.Timeout = 2 * time.Second
	})
	defer srv.Close()
	defer client.Close()
	defer close(gate)

	// 1. Pre-canceled context does not even hit the server.
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()

	_, err := client.Infer(canceledCtx, InferenceRequest{
		RunID:  "run-cancel-1",
		Route:  KnowledgeRoute,
		Prompt: "Pre-canceled request",
	})
	var trErr *TransportError
	if !errors.As(err, &trErr) || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected *TransportError wrapping context.Canceled, got %T (%v)", err, err)
	}
	if serverCalls.Load() != 0 {
		t.Fatalf("expected 0 server calls on pre-canceled context, got %d", serverCalls.Load())
	}

	// 2. Deadline exceeded in-flight fails closed with *TransportError and zero automatic retries.
	shortCtx, cancelShort := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancelShort()

	_, err = client.Infer(shortCtx, InferenceRequest{
		RunID:  "run-timeout-1",
		Route:  KnowledgeRoute,
		Prompt: "In-flight timeout request",
	})
	if !errors.As(err, &trErr) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected *TransportError wrapping context.DeadlineExceeded, got %T (%v)", err, err)
	}
	if got := serverCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 server attempt (zero retries), got %d", got)
	}
}

func TestRequestValidationTokenProviderAndReadiness503(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"not_ready"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// 1. Missing TokenProvider rejects protected calls with *ConfigError, while Readyz 503 returns *APIError.
	noTokClient := newTestClient(t, srv, func(cfg *Config) {
		cfg.TokenProvider = nil
	})
	_, err := noTokClient.Readyz(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable || apiErr.Code != "not_ready" {
		t.Fatalf("expected 503 not_ready *APIError, got %T (%v)", err, err)
	}

	_, err = noTokClient.Infer(context.Background(), InferenceRequest{
		RunID:  "r1",
		Route:  KnowledgeRoute,
		Prompt: "hello",
	})
	var cfgErr *ConfigError
	if !errors.As(err, &cfgErr) {
		t.Fatalf("expected *ConfigError when TokenProvider is nil, got %T (%v)", err, err)
	}

	// 2. Malformed token with whitespace/newlines from TokenProvider fails closed without leaking token.
	badTokClient := newTestClient(t, srv, func(cfg *Config) {
		cfg.TokenProvider = staticTokenProvider("bad token\r\nX-Injected: 1")
	})
	_, err = badTokClient.Infer(context.Background(), InferenceRequest{
		RunID:  "r1",
		Route:  KnowledgeRoute,
		Prompt: "hello",
	})
	if !errors.As(err, &cfgErr) || strings.Contains(err.Error(), "X-Injected") {
		t.Fatalf("expected sanitized *ConfigError on bad token, got %T (%v)", err, err)
	}

	// 3. Client-side strict request validation & MarshalBoundedJSON checks.
	client := newTestClient(t, srv, nil)
	ctx := context.Background()

	var valErr *ValidationError
	if _, err := client.Infer(ctx, InferenceRequest{RunID: "r1", Route: "other.v1", Prompt: "hi"}); !errors.As(err, &valErr) {
		t.Fatalf("expected *ValidationError for invalid route, got %v", err)
	}
	if _, err := client.Infer(ctx, InferenceRequest{RunID: "r1", Route: KnowledgeRoute, Prompt: "hi\x00nul"}); !errors.As(err, &valErr) {
		t.Fatalf("expected *ValidationError for NUL byte in prompt, got %v", err)
	}
	if _, err := client.ProposeAction(ctx, ActionProposalRequest{
		RunID: "r1", IdempotencyKey: "i1", ActionType: "wrong.v1", TargetID: "t1", TicketRevision: "rev1", Note: "note",
	}); !errors.As(err, &valErr) {
		t.Fatalf("expected *ValidationError for invalid action_type, got %v", err)
	}
	if _, err := client.ReviewAction(ctx, "act_1", ActionReviewRequest{
		Decision: "maybe", EffectFingerprint: "fp1", PolicyVersion: "p1",
	}); !errors.As(err, &valErr) {
		t.Fatalf("expected *ValidationError for invalid decision, got %v", err)
	}
	if _, err := MarshalBoundedJSON(math.NaN(), MaxRequestBytes); !errors.As(err, &valErr) {
		t.Fatalf("expected *ValidationError for NaN JSON serialization, got %v", err)
	}
}

func TestRelease2ListActionsResolveManualAndAuditEvents(t *testing.T) {
	t.Parallel()

	const secretResNote = "CONFIDENTIAL_GO_RESOLUTION_NOTE_4412"
	leakNote := false

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/actions":
			if leakNote {
				_, _ = w.Write([]byte(`{"items":[{"action_id":"act_m1","idempotency_key":"i1","status":"manual","action_type":"helpdesk.internal_note.v1","target_id":"t1","ticket_revision":"r1","actor":"a1","policy_version":"p1","effect_fingerprint":"fp1","note":"LEAKED","expires_at":"2026-12-31T01:15:00Z","created_at":"2026-12-31T01:00:00Z","updated_at":"2026-12-31T01:00:00Z"}],"next_cursor":null}`))
				return
			}
			_, _ = w.Write([]byte(`{"items":[{"action_id":"act_m1","idempotency_key":"i1","status":"manual","action_type":"helpdesk.internal_note.v1","target_id":"t1","ticket_revision":"r1","actor":"a1","reviewer":"rev1","policy_version":"p1","effect_fingerprint":"fp1","receipt_id":null,"reason":"escalated","reconcile_attempts":4,"manual_resolver_1":"op-1","manual_resolver_2":null,"expires_at":"2026-12-31T01:15:00Z","dispatch_expires_at":"2026-12-31T01:30:00Z","created_at":"2026-12-31T01:00:00Z","updated_at":"2026-12-31T01:05:00Z"}],"next_cursor":"cur_next"}`))

		case r.Method == http.MethodPost && r.URL.Path == "/v1/actions/act_m1/resolve":
			var req ActionResolveRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Outcome == OutcomeConfirmedNotApplied {
				_, _ = w.Write([]byte(`{"action_id":"act_m1","status":"resolved_not_applied","manual_resolver_1":"op-1","manual_resolver_2":"op-2","receipt_id":null,"resolution_note":"` + req.ResolutionNote + `","awaiting_second_operator":false,"updated_at":"2026-12-31T01:10:00Z"}`))
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"dual_control_violation","detail":"Denied ` + secretResNote + ` with ` + testSecretToken + `"}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/audit-events":
			_, _ = w.Write([]byte(`{"items":[{"event_id":77,"event_uuid":"evt-77","occurred_at":"2026-12-31T01:10:00Z","tenant":"t1","actor_role":"api","event_type":"action.manual_resolved","action_id":"act_m1","subject":"op-2","policy_version":"p1","effect_fingerprint":"fp1","outcome":"resolved_not_applied","metadata":{"resolver_2":"op-2"}}],"next_since_event_id":77}`))

		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found","detail":"Not found"}`))
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, nil)
	ctx := context.Background()

	// 1. Paginated Reviewer Inbox
	inbox, err := client.ListActions(ctx, &ListActionsOptions{Status: StatusManual, Limit: 25, Cursor: "cur_0"})
	if err != nil {
		t.Fatalf("ListActions failed: %v", err)
	}
	if len(inbox.Items) != 1 || inbox.Items[0].Status != StatusManual || inbox.Items[0].ReconcileAttempts != 4 {
		t.Fatalf("unexpected ActionListResponse: %+v", inbox)
	}
	if inbox.NextCursor == nil || *inbox.NextCursor != "cur_next" {
		t.Fatalf("expected next_cursor=cur_next, got %+v", inbox.NextCursor)
	}

	// Reject unknown 'note' field in inbox response
	leakNote = true
	if _, err := client.ListActions(ctx, nil); err == nil {
		t.Fatal("expected ListActions to reject leaked 'note' field")
	}
	leakNote = false

	// 2. Dual-control resolution
	resolved, err := client.ResolveManualAction(ctx, "act_m1", ActionResolveRequest{
		Outcome:           OutcomeConfirmedNotApplied,
		EffectFingerprint: "fp1",
		ResolutionNote:    secretResNote,
	})
	if err != nil {
		t.Fatalf("ResolveManualAction failed: %v", err)
	}
	if resolved.Status != StatusResolvedNotApplied || resolved.AwaitingSecondOperator {
		t.Fatalf("unexpected ActionResolveResponse: %+v", resolved)
	}

	// 403 error scrubs resolution_note and Bearer token
	_, err = client.ResolveManualAction(ctx, "act_m1", ActionResolveRequest{
		Outcome:           OutcomeConfirmedApplied,
		EffectFingerprint: "fp1",
		ResolutionNote:    secretResNote,
	})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 *APIError, got %v", err)
	}
	if strings.Contains(apiErr.Error(), secretResNote) || strings.Contains(apiErr.Error(), testSecretToken) {
		t.Fatalf("APIError leaked sensitive values: %s", apiErr.Error())
	}

	// 3. Paged audit events
	auditPage, err := client.ListAuditEvents(ctx, &ListAuditEventsOptions{SinceEventID: 10, Limit: 50, ActionID: "act_m1"})
	if err != nil {
		t.Fatalf("ListAuditEvents failed: %v", err)
	}
	if len(auditPage.Items) != 1 || auditPage.Items[0].EventID != 77 || auditPage.NextSinceEventID == nil || *auditPage.NextSinceEventID != 77 {
		t.Fatalf("unexpected AuditEventListResponse: %+v", auditPage)
	}
}
