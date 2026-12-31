package io.aiharness.sdk;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Strict RFC 8259 UTF-8 JSON parser and bounded serializer enforcing byte caps,
 * BOM rejection, strict UTF-8 validity, duplicate object key rejection at every
 * nesting depth (including {@code \uXXXX} escaped equivalents), nesting depth cap (64),
 * and zero trailing tokens.
 */
public final class StrictJson {

    public static final int MAX_JSON_DEPTH = 64;

    private static final char[] HEX_LOWER = "0123456789abcdef".toCharArray();

    private StrictJson() {
    }

    public static Map<String, Object> parseStrictObject(byte[] raw) {
        return parseStrictObject(raw, HarnessConstants.DEFAULT_MAX_RESPONSE_BYTES);
    }

    public static Map<String, Object> parseStrictObject(byte[] raw, int maxBytes) {
        if (raw == null) {
            throw new HarnessValidationException("JSON payload must not be null.");
        }
        if (maxBytes <= 0) {
            throw new HarnessValidationException("maxBytes must be a positive integer.", "maxBytes");
        }
        if (raw.length > maxBytes) {
            throw new HarnessValidationException(
                    "JSON payload length (" + raw.length + " bytes) exceeds " + maxBytes + " byte limit.");
        }
        if (hasByteOrderMark(raw)) {
            throw new HarnessValidationException("Byte-order mark (BOM) is not permitted in JSON payloads.");
        }

        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);

        final String text;
        try {
            CharBuffer decoded = decoder.decode(ByteBuffer.wrap(raw));
            text = decoded.toString();
        } catch (CharacterCodingException ex) {
            throw new HarnessValidationException("JSON payload is not valid UTF-8.");
        }

        Parser parser = new Parser(text);
        return parser.parseRootObject();
    }

    public static byte[] serializeBounded(Map<String, Object> obj) {
        return serializeBounded(obj, HarnessConstants.MAX_REQUEST_BYTES);
    }

    public static byte[] serializeBounded(Map<String, Object> obj, int maxBytes) {
        if (obj == null) {
            throw new HarnessValidationException("JSON object must not be null.");
        }
        if (maxBytes <= 0) {
            throw new HarnessValidationException("maxBytes must be a positive integer.", "maxBytes");
        }

        StringBuilder sb = new StringBuilder(256);
        writeMap(sb, obj, 1);

        CharsetEncoder encoder = StandardCharsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);

        final byte[] utf8Bytes;
        try {
            ByteBuffer encoded = encoder.encode(CharBuffer.wrap(sb));
            utf8Bytes = new byte[encoded.remaining()];
            encoded.get(utf8Bytes);
        } catch (CharacterCodingException ex) {
            throw new HarnessValidationException("Payload cannot be encoded to strict UTF-8 JSON.");
        }

        if (utf8Bytes.length == 0) {
            throw new HarnessValidationException("Serialized JSON payload must not be empty.");
        }
        if (utf8Bytes.length > maxBytes) {
            throw new HarnessValidationException(
                    "Serialized JSON payload (" + utf8Bytes.length + " bytes) exceeds " + maxBytes + " byte limit.");
        }

        return utf8Bytes;
    }

    private static void writeMap(StringBuilder sb, Map<?, ?> map, int depth) {
        if (depth > MAX_JSON_DEPTH) {
            throw new HarnessValidationException("JSON nesting depth exceeds maximum allowed limit.");
        }

        sb.append('{');
        Set<String> seenKeys = new HashSet<>();
        boolean first = true;

        for (Map.Entry<?, ?> entry : map.entrySet()) {
            Object rawKey = entry.getKey();
            if (!(rawKey instanceof String key)) {
                throw new HarnessValidationException("JSON object keys must be non-null strings.");
            }
            if (!seenKeys.add(key)) {
                throw new HarnessValidationException("Duplicate JSON object key rejected.");
            }
            if (!first) {
                sb.append(',');
            }
            first = false;
            writeEscapedString(sb, key);
            sb.append(':');
            writeValue(sb, entry.getValue(), depth);
        }

        sb.append('}');
    }

    private static void writeCollection(StringBuilder sb, Collection<?> items, int depth) {
        if (depth > MAX_JSON_DEPTH) {
            throw new HarnessValidationException("JSON nesting depth exceeds maximum allowed limit.");
        }

        sb.append('[');
        boolean first = true;
        for (Object item : items) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            writeValue(sb, item, depth);
        }
        sb.append(']');
    }

    private static void writeValue(StringBuilder sb, Object value, int depth) {
        if (value == null) {
            sb.append("null");
        } else if (value instanceof String str) {
            writeEscapedString(sb, str);
        } else if (value instanceof Boolean boolVal) {
            sb.append(boolVal.booleanValue() ? "true" : "false");
        } else if (value instanceof Integer || value instanceof Long || value instanceof Short || value instanceof Byte || value instanceof BigInteger) {
            sb.append(value.toString());
        } else if (value instanceof BigDecimal bd) {
            sb.append(bd.toString());
        } else if (value instanceof Double dbl) {
            if (dbl.isNaN() || dbl.isInfinite()) {
                throw new HarnessValidationException("Non-finite floating-point values are not permitted in JSON.");
            }
            sb.append(dbl.toString());
        } else if (value instanceof Float flt) {
            if (flt.isNaN() || flt.isInfinite()) {
                throw new HarnessValidationException("Non-finite floating-point values are not permitted in JSON.");
            }
            sb.append(flt.toString());
        } else if (value instanceof Map<?, ?> nestedMap) {
            writeMap(sb, nestedMap, depth + 1);
        } else if (value instanceof Collection<?> nestedCol) {
            writeCollection(sb, nestedCol, depth + 1);
        } else {
            throw new HarnessValidationException("Unsupported value type for strict JSON serialization.");
        }
    }

    private static void writeEscapedString(StringBuilder sb, String value) {
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (Character.isHighSurrogate(ch)) {
                if (i + 1 >= value.length() || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    throw new HarnessValidationException("String contains unpaired UTF-16 high surrogate.");
                }
                sb.append(ch);
                sb.append(value.charAt(i + 1));
                i++;
                continue;
            }
            if (Character.isLowSurrogate(ch)) {
                throw new HarnessValidationException("String contains unpaired UTF-16 low surrogate.");
            }

            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (ch < 0x20 || ch == 0x7F) {
                        sb.append("\\u00");
                        sb.append(HEX_LOWER[(ch >>> 4) & 0x0F]);
                        sb.append(HEX_LOWER[ch & 0x0F]);
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        sb.append('"');
    }

    private static boolean hasByteOrderMark(byte[] raw) {
        // UTF-8 BOM (EF BB BF)
        if (raw.length >= 3
                && (raw[0] & 0xFF) == 0xEF
                && (raw[1] & 0xFF) == 0xBB
                && (raw[2] & 0xFF) == 0xBF) {
            return true;
        }
        // UTF-32 BE (00 00 FE FF) or UTF-32 LE (FF FE 00 00)
        if (raw.length >= 4
                && (((raw[0] & 0xFF) == 0x00
                        && (raw[1] & 0xFF) == 0x00
                        && (raw[2] & 0xFF) == 0xFE
                        && (raw[3] & 0xFF) == 0xFF)
                || ((raw[0] & 0xFF) == 0xFF
                        && (raw[1] & 0xFF) == 0xFE
                        && (raw[2] & 0xFF) == 0x00
                        && (raw[3] & 0xFF) == 0x00))) {
            return true;
        }
        // UTF-16 BE (FE FF) or UTF-16 LE (FF FE)
        if (raw.length >= 2
                && (((raw[0] & 0xFF) == 0xFE && (raw[1] & 0xFF) == 0xFF)
                || ((raw[0] & 0xFF) == 0xFF && (raw[1] & 0xFF) == 0xFE))) {
            return true;
        }
        return false;
    }

    private static final class Parser {
        private final String text;
        private int pos;

        Parser(String text) {
            this.text = text;
            this.pos = 0;
        }

        Map<String, Object> parseRootObject() {
            skipWhitespace();
            if (pos >= text.length()) {
                throw new HarnessValidationException("JSON payload must not be empty.");
            }
            if (text.charAt(pos) != '{') {
                throw new HarnessValidationException("Expected top-level JSON object.");
            }

            Map<String, Object> root = parseObject(1);
            skipWhitespace();
            if (pos != text.length()) {
                throw new HarnessValidationException("Trailing data after top-level JSON object is not permitted.");
            }
            return root;
        }

        private Map<String, Object> parseObject(int depth) {
            if (depth > MAX_JSON_DEPTH) {
                throw new HarnessValidationException("JSON nesting depth exceeds maximum allowed limit.");
            }
            expectChar('{');
            skipWhitespace();

            Map<String, Object> map = new LinkedHashMap<>();
            if (pos < text.length() && text.charAt(pos) == '}') {
                pos++;
                return Collections.unmodifiableMap(map);
            }

            while (true) {
                if (pos >= text.length() || text.charAt(pos) != '"') {
                    throw new HarnessValidationException("Expected double-quoted JSON object key.");
                }
                String key = parseString();
                if (map.containsKey(key)) {
                    throw new HarnessValidationException("Duplicate JSON object key rejected.");
                }

                skipWhitespace();
                expectChar(':');
                skipWhitespace();

                Object value = parseValue(depth);
                map.put(key, value);

                skipWhitespace();
                if (pos >= text.length()) {
                    throw new HarnessValidationException("Unexpected end of JSON object.");
                }
                char delim = text.charAt(pos);
                if (delim == ',') {
                    pos++;
                    skipWhitespace();
                } else if (delim == '}') {
                    pos++;
                    return Collections.unmodifiableMap(map);
                } else {
                    throw new HarnessValidationException("Expected ',' or '}' in JSON object.");
                }
            }
        }

        private List<Object> parseArray(int depth) {
            if (depth > MAX_JSON_DEPTH) {
                throw new HarnessValidationException("JSON nesting depth exceeds maximum allowed limit.");
            }
            expectChar('[');
            skipWhitespace();

            List<Object> list = new ArrayList<>();
            if (pos < text.length() && text.charAt(pos) == ']') {
                pos++;
                return Collections.unmodifiableList(list);
            }

            while (true) {
                Object elem = parseValue(depth);
                list.add(elem);

                skipWhitespace();
                if (pos >= text.length()) {
                    throw new HarnessValidationException("Unexpected end of JSON array.");
                }
                char delim = text.charAt(pos);
                if (delim == ',') {
                    pos++;
                    skipWhitespace();
                    if (pos < text.length() && text.charAt(pos) == ']') {
                        throw new HarnessValidationException("Trailing comma is not permitted in JSON array.");
                    }
                } else if (delim == ']') {
                    pos++;
                    return Collections.unmodifiableList(list);
                } else {
                    throw new HarnessValidationException("Expected ',' or ']' in JSON array.");
                }
            }
        }

        private Object parseValue(int depth) {
            if (pos >= text.length()) {
                throw new HarnessValidationException("Unexpected end of JSON payload.");
            }
            char ch = text.charAt(pos);
            return switch (ch) {
                case '{' -> parseObject(depth + 1);
                case '[' -> parseArray(depth + 1);
                case '"' -> parseString();
                case 't' -> {
                    expectLiteral("true");
                    yield Boolean.TRUE;
                }
                case 'f' -> {
                    expectLiteral("false");
                    yield Boolean.FALSE;
                }
                case 'n' -> {
                    expectLiteral("null");
                    yield null;
                }
                case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9' -> parseNumber();
                default -> throw new HarnessValidationException("Unexpected token in JSON payload.");
            };
        }

        private String parseString() {
            expectChar('"');
            StringBuilder sb = new StringBuilder();

            while (pos < text.length()) {
                char ch = text.charAt(pos++);
                if (ch == '"') {
                    return sb.toString();
                }
                if (ch <= 0x1F) {
                    throw new HarnessValidationException("Unescaped control character in JSON string.");
                }
                if (ch == '\\') {
                    if (pos >= text.length()) {
                        throw new HarnessValidationException("Unterminated escape sequence in JSON string.");
                    }
                    char esc = text.charAt(pos++);
                    switch (esc) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            char codeUnit = parseHex4();
                            if (Character.isLowSurrogate(codeUnit)) {
                                throw new HarnessValidationException("Unpaired UTF-16 low surrogate escape in JSON string.");
                            }
                            if (Character.isHighSurrogate(codeUnit)) {
                                if (pos + 1 >= text.length()
                                        || text.charAt(pos) != '\\'
                                        || text.charAt(pos + 1) != 'u') {
                                    throw new HarnessValidationException("Unpaired UTF-16 high surrogate escape in JSON string.");
                                }
                                pos += 2;
                                char lowUnit = parseHex4();
                                if (!Character.isLowSurrogate(lowUnit)) {
                                    throw new HarnessValidationException("Invalid UTF-16 surrogate pair escape in JSON string.");
                                }
                                sb.append(codeUnit);
                                sb.append(lowUnit);
                            } else {
                                sb.append(codeUnit);
                            }
                        }
                        default -> throw new HarnessValidationException("Invalid escape sequence in JSON string.");
                    }
                } else {
                    sb.append(ch);
                }
            }

            throw new HarnessValidationException("Unterminated JSON string.");
        }

        private char parseHex4() {
            if (pos + 4 > text.length()) {
                throw new HarnessValidationException("Incomplete \\uXXXX escape in JSON string.");
            }
            int code = 0;
            for (int i = 0; i < 4; i++) {
                char hex = text.charAt(pos++);
                int digit;
                if (hex >= '0' && hex <= '9') {
                    digit = hex - '0';
                } else if (hex >= 'a' && hex <= 'f') {
                    digit = 10 + (hex - 'a');
                } else if (hex >= 'A' && hex <= 'F') {
                    digit = 10 + (hex - 'A');
                } else {
                    throw new HarnessValidationException("Invalid hex digit in \\uXXXX escape.");
                }
                code = (code << 4) | digit;
            }
            return (char) code;
        }

        private Number parseNumber() {
            int start = pos;
            boolean isFloat = false;

            if (pos < text.length() && text.charAt(pos) == '-') {
                pos++;
            }
            if (pos >= text.length()) {
                throw new HarnessValidationException("Malformed JSON number.");
            }

            char firstDigit = text.charAt(pos);
            if (firstDigit == '0') {
                pos++;
                if (pos < text.length() && isAsciiDigit(text.charAt(pos))) {
                    throw new HarnessValidationException("Leading zeros are not permitted in JSON numbers.");
                }
            } else if (firstDigit >= '1' && firstDigit <= '9') {
                pos++;
                while (pos < text.length() && isAsciiDigit(text.charAt(pos))) {
                    pos++;
                }
            } else {
                throw new HarnessValidationException("Malformed JSON number.");
            }

            if (pos < text.length() && text.charAt(pos) == '.') {
                isFloat = true;
                pos++;
                if (pos >= text.length() || !isAsciiDigit(text.charAt(pos))) {
                    throw new HarnessValidationException("Expected digit after decimal point in JSON number.");
                }
                while (pos < text.length() && isAsciiDigit(text.charAt(pos))) {
                    pos++;
                }
            }

            if (pos < text.length() && (text.charAt(pos) == 'e' || text.charAt(pos) == 'E')) {
                isFloat = true;
                pos++;
                if (pos < text.length() && (text.charAt(pos) == '+' || text.charAt(pos) == '-')) {
                    pos++;
                }
                if (pos >= text.length() || !isAsciiDigit(text.charAt(pos))) {
                    throw new HarnessValidationException("Expected digit in JSON number exponent.");
                }
                while (pos < text.length() && isAsciiDigit(text.charAt(pos))) {
                    pos++;
                }
            }

            String slice = text.substring(start, pos);
            try {
                if (!isFloat) {
                    try {
                        return Long.valueOf(slice);
                    } catch (NumberFormatException ex) {
                        return new BigInteger(slice);
                    }
                }
                return new BigDecimal(slice);
            } catch (NumberFormatException ex) {
                throw new HarnessValidationException("Malformed JSON number.");
            }
        }

        private void expectLiteral(String literal) {
            if (pos + literal.length() > text.length()
                    || !text.regionMatches(pos, literal, 0, literal.length())) {
                throw new HarnessValidationException("Malformed JSON literal.");
            }
            pos += literal.length();
        }

        private void expectChar(char expected) {
            if (pos >= text.length() || text.charAt(pos) != expected) {
                throw new HarnessValidationException("Expected '" + expected + "' in JSON payload.");
            }
            pos++;
        }

        private void skipWhitespace() {
            while (pos < text.length()) {
                char c = text.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        private static boolean isAsciiDigit(char c) {
            return c >= '0' && c <= '9';
        }
    }
}
