package harness

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

const maxJSONNestingDepth = 64

var (
	jsonUnmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()
	textUnmarshalerType = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()
)

type jsonContainerKind uint8

const (
	containerObject jsonContainerKind = iota + 1
	containerArray
)

type jsonStackFrame struct {
	kind         jsonContainerKind
	expectingKey bool
	seenKeys     map[string]struct{}
}

// ValidateAndDecodeStrictObject strictly validates and decodes a UTF-8 JSON object into dst.
//
// It enforces:
//   - len(raw) <= maxBytes
//   - valid UTF-8 without a UTF-8/UTF-16 byte-order mark (BOM)
//   - a top-level JSON object ({...})
//   - zero duplicate object keys at ANY nesting depth (including objects inside arrays)
//   - zero trailing tokens or non-whitespace garbage after the top-level object
//   - exact case-sensitive field matching with DisallowUnknownFields()
//   - rejection of JSON null for non-nullable scalar/struct fields
func ValidateAndDecodeStrictObject(raw []byte, maxBytes int64, dst any) error {
	if dst == nil {
		return &ValidationError{Message: "decode destination must be a non-nil pointer"}
	}
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Ptr || rv.IsNil() {
		return &ValidationError{Message: "decode destination must be a non-nil pointer"}
	}
	if maxBytes <= 0 {
		return &ValidationError{Field: "maxBytes", Message: "maxBytes must be a positive integer"}
	}
	if int64(len(raw)) > maxBytes {
		return &ValidationError{
			Message: fmt.Sprintf("JSON payload length (%d bytes) exceeds %d byte limit", len(raw), maxBytes),
		}
	}

	if hasLeadingBOM(raw) {
		return &ValidationError{Message: "UTF-8 BOM is not permitted in JSON payloads"}
	}
	if !utf8.Valid(raw) {
		return &ValidationError{Message: "JSON payload is not valid UTF-8"}
	}
	if len(bytes.TrimLeft(raw, " \t\r\n")) == 0 {
		return &ValidationError{Message: "JSON payload is empty"}
	}

	// Pass 1: Walk the full json.Decoder token stream to enforce a top-level object,
	// bounded nesting depth, duplicate-key rejection at every depth, and zero trailing tokens.
	if err := walkStrictObjectTokens(raw); err != nil {
		return err
	}

	// Pass 2: Decode generic map representation for exact case-sensitive key and null checks.
	var genericObj map[string]any
	genericDec := json.NewDecoder(bytes.NewReader(raw))
	genericDec.UseNumber()
	if err := genericDec.Decode(&genericObj); err != nil {
		return &ValidationError{Message: "malformed JSON object"}
	}
	if genericObj == nil {
		return &ValidationError{Message: "expected top-level JSON object"}
	}

	// Pass 3: Unmarshal into dst with DisallowUnknownFields() enabled.
	dstDec := json.NewDecoder(bytes.NewReader(raw))
	dstDec.DisallowUnknownFields()
	if err := dstDec.Decode(dst); err != nil {
		return classifyJSONDecodeError(err)
	}
	if err := verifyOnlyTrailingWhitespace(raw, dstDec.InputOffset()); err != nil {
		return err
	}
	if extraTok, err := dstDec.Token(); err != io.EOF || extraTok != nil {
		return &ValidationError{Message: "trailing data after top-level JSON object is not permitted"}
	}

	// Pass 4: Enforce exact case-sensitive field names and non-nullable field constraints
	// (closing Go encoding/json's case-insensitive matching and silent-null-on-scalars behavior).
	return validateExactStructJSON(genericObj, rv.Elem().Type())
}

// MarshalBoundedJSON serializes v to UTF-8 JSON without HTML escaping and enforces len(b) <= maxBytes.
func MarshalBoundedJSON(v any, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, &ValidationError{Field: "maxBytes", Message: "maxBytes must be a positive integer"}
	}
	if v == nil {
		return nil, &ValidationError{Message: "JSON request payload must not be nil"}
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Ptr && rv.IsNil() {
		return nil, &ValidationError{Message: "JSON request payload must not be nil"}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, &ValidationError{Message: "payload cannot be serialized to strict RFC 8259 JSON"}
	}

	out := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	if int64(len(out)) > maxBytes {
		return nil, &ValidationError{
			Message: fmt.Sprintf("serialized JSON payload (%d bytes) exceeds %d byte limit", len(out), maxBytes),
		}
	}
	// Return a detached slice copy of exact length.
	result := make([]byte, len(out))
	copy(result, out)
	return result, nil
}

func hasLeadingBOM(raw []byte) bool {
	// UTF-8 BOM (EF BB BF) or UTF-16 BE/LE BOM (FE FF / FF FE)
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		return true
	}
	if bytes.HasPrefix(raw, []byte{0xFE, 0xFF}) || bytes.HasPrefix(raw, []byte{0xFF, 0xFE}) {
		return true
	}
	return false
}

func walkStrictObjectTokens(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	firstTok, err := dec.Token()
	if err != nil {
		return &ValidationError{Message: "malformed JSON payload"}
	}
	if firstTok != json.Delim('{') {
		return &ValidationError{Message: "expected top-level JSON object"}
	}

	stack := make([]jsonStackFrame, 0, 8)
	stack = append(stack, jsonStackFrame{
		kind:         containerObject,
		expectingKey: true,
		seenKeys:     make(map[string]struct{}),
	})

	for len(stack) > 0 {
		tok, err := dec.Token()
		if err != nil {
			return &ValidationError{Message: "malformed JSON payload"}
		}

		topIdx := len(stack) - 1
		top := &stack[topIdx]

		if top.kind == containerObject && top.expectingKey {
			if delim, isDelim := tok.(json.Delim); isDelim {
				if delim != '}' {
					return &ValidationError{Message: "malformed JSON object key"}
				}
				stack = stack[:topIdx]
				markParentObjectValueComplete(stack)
				continue
			}

			key, ok := tok.(string)
			if !ok {
				return &ValidationError{Message: "malformed JSON object key"}
			}
			if _, exists := top.seenKeys[key]; exists {
				return &ValidationError{Message: "duplicate JSON object key rejected"}
			}
			top.seenKeys[key] = struct{}{}
			top.expectingKey = false
			continue
		}

		if delim, isDelim := tok.(json.Delim); isDelim {
			switch delim {
			case '{':
				if len(stack) >= maxJSONNestingDepth {
					return &ValidationError{Message: "JSON nesting depth exceeds maximum allowed limit"}
				}
				stack = append(stack, jsonStackFrame{
					kind:         containerObject,
					expectingKey: true,
					seenKeys:     make(map[string]struct{}),
				})
			case '[':
				if len(stack) >= maxJSONNestingDepth {
					return &ValidationError{Message: "JSON nesting depth exceeds maximum allowed limit"}
				}
				stack = append(stack, jsonStackFrame{
					kind: containerArray,
				})
			case ']':
				if top.kind != containerArray {
					return &ValidationError{Message: "malformed JSON array delimiter"}
				}
				stack = stack[:topIdx]
				markParentObjectValueComplete(stack)
			default:
				return &ValidationError{Message: "unexpected JSON closing delimiter"}
			}
			continue
		}

		// Scalar value completed (string, json.Number, bool, or nil).
		if top.kind == containerObject {
			top.expectingKey = true
		}
	}

	if err := verifyOnlyTrailingWhitespace(raw, dec.InputOffset()); err != nil {
		return err
	}
	if extraTok, err := dec.Token(); err != io.EOF || extraTok != nil {
		return &ValidationError{Message: "trailing data after top-level JSON object is not permitted"}
	}
	return nil
}

func markParentObjectValueComplete(stack []jsonStackFrame) {
	if len(stack) == 0 {
		return
	}
	parent := &stack[len(stack)-1]
	if parent.kind == containerObject {
		parent.expectingKey = true
	}
}

func verifyOnlyTrailingWhitespace(raw []byte, offset int64) error {
	if offset < 0 || offset > int64(len(raw)) {
		return &ValidationError{Message: "invalid JSON decoder offset"}
	}
	for _, b := range raw[offset:] {
		switch b {
		case ' ', '\t', '\r', '\n':
		default:
			return &ValidationError{Message: "trailing data after top-level JSON object is not permitted"}
		}
	}
	return nil
}

func classifyJSONDecodeError(err error) error {
	var ute *json.UnmarshalTypeError
	if errors.As(err, &ute) {
		return &ValidationError{
			Field:   ute.Field,
			Message: fmt.Sprintf("JSON field type mismatch: expected %s", ute.Type.String()),
		}
	}
	var se *json.SyntaxError
	if errors.As(err, &se) {
		return &ValidationError{
			Message: fmt.Sprintf("malformed JSON syntax at byte offset %d", se.Offset),
		}
	}
	if strings.HasPrefix(err.Error(), "json: unknown field ") {
		return &ValidationError{Message: "unknown JSON field rejected"}
	}
	return &ValidationError{Message: "JSON payload failed strict schema decoding"}
}

func validateExactStructJSON(val any, t reflect.Type) error {
	if t == nil || t.Kind() == reflect.Interface {
		return nil
	}

	if val == nil {
		switch t.Kind() {
		case reflect.Ptr, reflect.Interface:
			return nil
		default:
			return &ValidationError{Message: "JSON null is not permitted for non-nullable field"}
		}
	}

	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	if t.Kind() == reflect.Interface {
		return nil
	}

	if implementsCustomUnmarshaler(t) {
		return nil
	}

	switch t.Kind() {
	case reflect.Struct:
		obj, ok := val.(map[string]any)
		if !ok {
			return &ValidationError{Message: "expected JSON object"}
		}
		fields := make(map[string]reflect.Type, t.NumField())
		collectExactJSONFields(t, fields)
		for k, v := range obj {
			ft, exists := fields[k]
			if !exists {
				return &ValidationError{Message: "unknown JSON field rejected"}
			}
			if err := validateExactStructJSON(v, ft); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		// []byte is encoded as a base64 JSON string by encoding/json.
		if t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8 {
			return nil
		}
		arr, ok := val.([]any)
		if !ok {
			return &ValidationError{Message: "expected JSON array"}
		}
		elemType := t.Elem()
		for _, item := range arr {
			if err := validateExactStructJSON(item, elemType); err != nil {
				return err
			}
		}
	case reflect.Map:
		obj, ok := val.(map[string]any)
		if !ok {
			return &ValidationError{Message: "expected JSON object for map"}
		}
		elemType := t.Elem()
		for _, item := range obj {
			if err := validateExactStructJSON(item, elemType); err != nil {
				return err
			}
		}
	}
	return nil
}

func implementsCustomUnmarshaler(t reflect.Type) bool {
	if t.Implements(jsonUnmarshalerType) || t.Implements(textUnmarshalerType) {
		return true
	}
	pt := reflect.PointerTo(t)
	return pt.Implements(jsonUnmarshalerType) || pt.Implements(textUnmarshalerType)
}

func collectExactJSONFields(t reflect.Type, out map[string]reflect.Type) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "" {
			if f.Anonymous {
				ft := f.Type
				for ft.Kind() == reflect.Ptr {
					ft = ft.Elem()
				}
				if ft.Kind() == reflect.Struct && !implementsCustomUnmarshaler(ft) {
					collectExactJSONFields(ft, out)
					continue
				}
			}
			name = f.Name
		}
		if _, exists := out[name]; !exists {
			out[name] = f.Type
		}
	}
}
