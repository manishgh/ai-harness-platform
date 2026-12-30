package harness

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	maxErrorCodeRunes   = 128
	maxErrorDetailRunes = 512
)

// ConfigError indicates invalid client, URL, TLS/mTLS, or authentication configuration.
// Error strings never contain raw keys, tokens, or embedded URL credentials.
type ConfigError struct {
	Field   string
	Message string
}

func (e *ConfigError) Error() string {
	if e == nil {
		return "<nil>"
	}
	msg := sanitizeErrorFragment(e.Message, maxErrorDetailRunes)
	field := sanitizeErrorFragment(e.Field, maxErrorCodeRunes)
	if field != "" {
		return fmt.Sprintf("harness config error (%s): %s", field, msg)
	}
	return fmt.Sprintf("harness config error: %s", msg)
}

// ValidationError indicates a client-side request validation failure or strict JSON violation.
// Error strings never echo raw prompt text, helpdesk notes, or tokens.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	if e == nil {
		return "<nil>"
	}
	msg := sanitizeErrorFragment(e.Message, maxErrorDetailRunes)
	field := sanitizeErrorFragment(e.Field, maxErrorCodeRunes)
	if field != "" {
		return fmt.Sprintf("harness validation error (%s): %s", field, msg)
	}
	return fmt.Sprintf("harness validation error: %s", msg)
}

// TransportError indicates a TLS, network, timeout, HTTP 3xx redirect, missing Cache-Control:
// no-store header, response size limit, or wire contract failure.
type TransportError struct {
	StatusCode int
	Message    string
	Retryable  bool
	Err        error
}

func (e *TransportError) Error() string {
	if e == nil {
		return "<nil>"
	}
	msg := sanitizeErrorFragment(e.Message, maxErrorDetailRunes)
	if e.StatusCode > 0 {
		return fmt.Sprintf("harness transport error (status %d): %s", e.StatusCode, msg)
	}
	return fmt.Sprintf("harness transport error: %s", msg)
}

// Unwrap returns the underlying safe cause (such as context.Canceled,
// context.DeadlineExceeded, or a sanitized *ValidationError), if any.
func (e *TransportError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// APIError represents a structured non-2xx HTTP error response from the AI Harness API.
// Error strings and fields are sanitized and bounded so raw prompts, notes, or Bearer
// tokens can never leak into logs or telemetry.
type APIError struct {
	StatusCode int
	Code       string
	Detail     string
}

func (e *APIError) Error() string {
	if e == nil {
		return "<nil>"
	}
	code := sanitizeErrorFragment(e.Code, maxErrorCodeRunes)
	detail := sanitizeErrorFragment(e.Detail, maxErrorDetailRunes)
	switch {
	case code != "" && detail != "":
		return fmt.Sprintf("harness api error (status %d, code %s): %s", e.StatusCode, code, detail)
	case code != "":
		return fmt.Sprintf("harness api error (status %d, code %s)", e.StatusCode, code)
	case detail != "":
		return fmt.Sprintf("harness api error (status %d): %s", e.StatusCode, detail)
	default:
		return fmt.Sprintf("harness api error (status %d)", e.StatusCode)
	}
}

// sanitizeErrorFragment strips ASCII control characters, redacts potential Bearer/JWT
// tokens, and truncates to maxRunes code points.
func sanitizeErrorFragment(s string, maxRunes int) string {
	if s == "" || maxRunes <= 0 {
		return ""
	}

	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\ufffd' || r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}

	cleaned := strings.TrimSpace(redactTokenPatterns(b.String()))
	if utf8.RuneCountInString(cleaned) <= maxRunes {
		return cleaned
	}

	var out strings.Builder
	count := 0
	for _, r := range cleaned {
		if count >= maxRunes {
			break
		}
		out.WriteRune(r)
		count++
	}
	out.WriteString("...")
	return out.String()
}

// redactTokenPatterns scrubs accidental "Bearer <token>" or compact JWS ("eyJ...") substrings.
func redactTokenPatterns(s string) string {
	if s == "" {
		return ""
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	redactNext := false
	for i, tok := range fields {
		if redactNext {
			fields[i] = "[REDACTED]"
			redactNext = false
			continue
		}
		trimmed := strings.Trim(tok, `"'(),;:[]{}`)
		if strings.EqualFold(trimmed, "bearer") {
			redactNext = true
			continue
		}
		if looksLikeCompactJWT(trimmed) {
			fields[i] = "[REDACTED_JWT]"
		}
	}
	return strings.Join(fields, " ")
}

func looksLikeCompactJWT(tok string) bool {
	if !strings.HasPrefix(tok, "eyJ") {
		return false
	}
	if strings.Count(tok, ".") != 2 {
		return false
	}
	parts := strings.Split(tok, ".")
	return len(parts) == 3 && len(parts[0]) >= 4 && len(parts[1]) >= 4 && len(parts[2]) >= 4
}
