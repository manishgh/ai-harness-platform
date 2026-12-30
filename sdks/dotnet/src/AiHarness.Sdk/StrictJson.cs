using System.Buffers;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;

namespace AiHarness.Sdk;

/// <summary>
/// Strict RFC 8259 UTF-8 JSON parser and bounded serializer enforcing byte caps,
/// BOM rejection, strict UTF-8 validity, duplicate object key rejection at every
/// nesting depth, and zero trailing tokens.
/// </summary>
public static class StrictJson
{
    public const int MaxJsonDepth = 64;

    /// <summary>
    /// Validates <paramref name="raw"/> against strict Release 1 JSON rules and returns
    /// a validated <see cref="JsonDocument"/> whose <see cref="JsonDocument.RootElement"/>
    /// is guaranteed to have <see cref="JsonValueKind.Object"/>.
    /// </summary>
    public static JsonDocument ParseStrictObject(
        ReadOnlySpan<byte> raw,
        int maxBytes = HarnessConstants.DefaultMaxResponseBytes)
    {
        if (maxBytes <= 0)
        {
            throw new HarnessValidationException("maxBytes must be a positive integer.", "maxBytes");
        }

        if (raw.Length > maxBytes)
        {
            throw new HarnessValidationException(
                $"JSON payload length ({raw.Length} bytes) exceeds {maxBytes} byte limit.");
        }

        if (HasByteOrderMark(raw))
        {
            throw new HarnessValidationException("Byte-order mark (BOM) is not permitted in JSON payloads.");
        }

        if (!Utf8.IsValid(raw))
        {
            throw new HarnessValidationException("JSON payload is not valid UTF-8.");
        }

        if (IsAllJsonWhitespace(raw))
        {
            throw new HarnessValidationException("JSON payload must not be empty.");
        }

        WalkStrictObjectTokens(raw);

        byte[] ownedBuffer = raw.ToArray();
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(
                ownedBuffer,
                new JsonDocumentOptions
                {
                    CommentHandling = JsonCommentHandling.Disallow,
                    AllowTrailingCommas = false,
                    MaxDepth = MaxJsonDepth,
                });
        }
        catch (JsonException)
        {
            throw new HarnessValidationException("Malformed strict JSON object payload.");
        }

        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            doc.Dispose();
            throw new HarnessValidationException("Expected top-level JSON object.");
        }

        return doc;
    }

    /// <summary>
    /// Writes strict UTF-8 JSON using <paramref name="writeAction"/> and enforces
    /// that the resulting payload is a valid top-level JSON object within <paramref name="maxBytes"/>.
    /// </summary>
    public static byte[] SerializeBounded(
        Action<Utf8JsonWriter> writeAction,
        int maxBytes = HarnessConstants.MaxRequestBytes)
    {
        if (writeAction is null)
        {
            throw new HarnessValidationException("JSON writeAction must not be null.", "writeAction");
        }

        if (maxBytes <= 0)
        {
            throw new HarnessValidationException("maxBytes must be a positive integer.", "maxBytes");
        }

        var buffer = new ArrayBufferWriter<byte>(256);
        var writerOptions = new JsonWriterOptions
        {
            Indented = false,
            SkipValidation = false,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        };

        try
        {
            using var writer = new Utf8JsonWriter(buffer, writerOptions);
            writeAction(writer);
            writer.Flush();
        }
        catch (HarnessException)
        {
            throw;
        }
        catch (Exception)
        {
            throw new HarnessValidationException("Payload cannot be serialized to strict RFC 8259 UTF-8 JSON.");
        }

        if (buffer.WrittenCount == 0)
        {
            throw new HarnessValidationException("Serialized JSON payload must not be empty.");
        }

        if (buffer.WrittenCount > maxBytes)
        {
            throw new HarnessValidationException(
                $"Serialized JSON payload ({buffer.WrittenCount} bytes) exceeds {maxBytes} byte limit.");
        }

        ReadOnlySpan<byte> written = buffer.WrittenSpan;
        if (!Utf8.IsValid(written))
        {
            throw new HarnessValidationException("Serialized JSON payload contains invalid UTF-8 sequences.");
        }

        // Verify the serialized output itself obeys every strict object invariant (no duplicate keys, top-level object).
        WalkStrictObjectTokens(written);

        return written.ToArray();
    }

    private static void WalkStrictObjectTokens(ReadOnlySpan<byte> raw)
    {
        var readerOptions = new JsonReaderOptions
        {
            CommentHandling = JsonCommentHandling.Disallow,
            AllowTrailingCommas = false,
            MaxDepth = MaxJsonDepth,
        };

        try
        {
            var reader = new Utf8JsonReader(raw, isFinalBlock: true, state: new JsonReaderState(readerOptions));

            if (!reader.Read())
            {
                throw new HarnessValidationException("JSON payload is empty or malformed.");
            }

            if (reader.TokenType != JsonTokenType.StartObject)
            {
                throw new HarnessValidationException("Expected top-level JSON object.");
            }

            // Object frames push a non-null HashSet<string>; array frames push null.
            var stack = new Stack<HashSet<string>?>(8);
            stack.Push(new HashSet<string>(StringComparer.Ordinal));

            while (stack.Count > 0)
            {
                if (!reader.Read())
                {
                    throw new HarnessValidationException("Unexpected end of JSON payload.");
                }

                switch (reader.TokenType)
                {
                    case JsonTokenType.PropertyName:
                    {
                        string key = reader.GetString()
                            ?? throw new HarnessValidationException("Malformed JSON object key.");
                        HashSet<string>? seenKeys = stack.Peek();
                        if (seenKeys is null)
                        {
                            throw new HarnessValidationException("Unexpected property name inside JSON array.");
                        }

                        if (!seenKeys.Add(key))
                        {
                            throw new HarnessValidationException("Duplicate JSON object key rejected.");
                        }
                        break;
                    }

                    case JsonTokenType.StartObject:
                    {
                        if (stack.Count >= MaxJsonDepth)
                        {
                            throw new HarnessValidationException("JSON nesting depth exceeds maximum allowed limit.");
                        }
                        stack.Push(new HashSet<string>(StringComparer.Ordinal));
                        break;
                    }

                    case JsonTokenType.EndObject:
                    {
                        if (stack.Count == 0 || stack.Pop() is null)
                        {
                            throw new HarnessValidationException("Mismatched JSON object closing delimiter.");
                        }
                        break;
                    }

                    case JsonTokenType.StartArray:
                    {
                        if (stack.Count >= MaxJsonDepth)
                        {
                            throw new HarnessValidationException("JSON nesting depth exceeds maximum allowed limit.");
                        }
                        stack.Push(null);
                        break;
                    }

                    case JsonTokenType.EndArray:
                    {
                        if (stack.Count == 0 || stack.Pop() is not null)
                        {
                            throw new HarnessValidationException("Mismatched JSON array closing delimiter.");
                        }
                        break;
                    }

                    case JsonTokenType.String:
                    {
                        // Force escape & surrogate-pair validation on string values.
                        _ = reader.GetString();
                        break;
                    }

                    case JsonTokenType.Number:
                    case JsonTokenType.True:
                    case JsonTokenType.False:
                    case JsonTokenType.Null:
                        break;

                    default:
                        throw new HarnessValidationException("Unsupported JSON token encountered.");
                }
            }

            int consumed = checked((int)reader.BytesConsumed);
            if (consumed < 0 || consumed > raw.Length)
            {
                throw new HarnessValidationException("Invalid JSON reader byte offset.");
            }

            if (!IsAllJsonWhitespace(raw[consumed..]))
            {
                throw new HarnessValidationException("Trailing data after top-level JSON object is not permitted.");
            }

            if (reader.Read())
            {
                throw new HarnessValidationException("Trailing JSON token after top-level object is not permitted.");
            }
        }
        catch (HarnessValidationException)
        {
            throw;
        }
        catch (JsonException)
        {
            throw new HarnessValidationException("Malformed strict JSON syntax.");
        }
        catch (InvalidOperationException)
        {
            throw new HarnessValidationException("Invalid UTF-8 or surrogate escape sequence in JSON payload.");
        }
    }

    private static bool HasByteOrderMark(ReadOnlySpan<byte> raw)
    {
        // UTF-8 BOM (EF BB BF)
        if (raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF)
        {
            return true;
        }

        // UTF-32 BE (00 00 FE FF) or UTF-32 LE (FF FE 00 00)
        if (raw.Length >= 4 &&
            ((raw[0] == 0x00 && raw[1] == 0x00 && raw[2] == 0xFE && raw[3] == 0xFF) ||
             (raw[0] == 0xFF && raw[1] == 0xFE && raw[2] == 0x00 && raw[3] == 0x00)))
        {
            return true;
        }

        // UTF-16 BE (FE FF) or UTF-16 LE (FF FE)
        if (raw.Length >= 2 &&
            ((raw[0] == 0xFE && raw[1] == 0xFF) ||
             (raw[0] == 0xFF && raw[1] == 0xFE)))
        {
            return true;
        }

        return false;
    }

    private static bool IsAllJsonWhitespace(ReadOnlySpan<byte> span)
    {
        foreach (byte b in span)
        {
            if (b is not ((byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n'))
            {
                return false;
            }
        }
        return true;
    }
}
