/*
 * CrimsonWebSocket - protocol-agnostic WebSocket frame capture and mutation for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonwebsocket.protocol;

import com.crimsonwall.crimsonwebsocket.JsonText;
import java.util.List;
import java.util.function.UnaryOperator;

/** Registry of the built-in WebSocket protocol decoders. */
public final class ProtocolDecoders {

    private static final List<ProtocolDecoder> DECODERS =
            List.of(
                    new SignalRDecoder(),
                    new StompDecoder(),
                    new SocketIoDecoder(),
                    new GraphQlWsDecoder(),
                    new JsonRpcDecoder());

    private ProtocolDecoders() {}

    /** Returns all built-in decoders. */
    public static List<ProtocolDecoder> all() {
        return DECODERS;
    }

    /** Returns the first decoder that supports a payload, or null. */
    public static ProtocolDecoder find(String payload) {
        if (payload == null) {
            return null;
        }
        for (ProtocolDecoder decoder : DECODERS) {
            try {
                if (decoder.supports(payload)) {
                    return decoder;
                }
            } catch (RuntimeException ignored) {
                // Try the next decoder.
            }
        }
        return null;
    }


    /** Returns true when one of the built-in protocol decoders recognises the payload. */
    public static boolean isKnownProtocol(String payload) {
        return decode(payload) != null;
    }

    /** Decodes a payload with the first matching decoder, or returns null. */
    public static DecodedMessage decode(String payload) {
        ProtocolDecoder decoder = find(payload);
        if (decoder == null) {
            return null;
        }
        try {
            return decoder.decode(payload);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * Returns a JSON object/array body for a payload, including framed protocols such as
     * Socket.IO and STOMP. Returns null when the payload has no JSON body.
     */
    public static String jsonPayload(String payload) {
        if (payload == null) {
            return null;
        }
        String trimmed = payload.trim();
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            return trimmed;
        }
        DecodedMessage decoded = decode(payload);
        if (decoded != null && decoded.getJsonBody() != null) {
            String body = decoded.getJsonBody().trim();
            if (body.startsWith("{") || body.startsWith("[")) {
                return body;
            }
        }
        return null;
    }

    /**
     * Edits the JSON body of a payload. The body is the same one that {@link #jsonPayload}
     * returns. Plain JSON keeps the text around it, such as the SignalR record separator. A
     * framed protocol keeps its outer frame.
     *
     * @param payload original payload
     * @param edit changes the JSON body, or returns null
     * @return the changed payload, or null when there is no change
     */
    public static String editJson(String payload, UnaryOperator<String> edit) {
        String body = jsonPayload(payload);
        if (body == null) {
            return null;
        }
        String changed = edit.apply(body);
        if (changed == null) {
            return null;
        }
        String trimmed = payload.trim();
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            // The body is the whole text. Do not pass it to an encoder.
            int start = payload.indexOf(trimmed);
            return payload.substring(0, start)
                    + changed
                    + payload.substring(start + trimmed.length());
        }
        return applyJsonBody(payload, changed);
    }

    /**
     * Applies a JSON path inside a framed protocol payload.
     *
     * @param template original framed payload
     * @param path JSON path inside the decoded body
     * @param encodedValue JSON text for the new value
     * @param createMissing create missing fields
     * @return the re-encoded payload, or null when no decoder body could be changed
     */
    public static String applyJsonPath(
            String template, String path, String encodedValue, boolean createMissing) {
        ProtocolDecoder decoder = find(template);
        if (decoder == null) {
            return null;
        }
        try {
            DecodedMessage decoded = decoder.decode(template);
            if (decoded == null || decoded.getJsonBody() == null) {
                return null;
            }
            String body = decoded.getJsonBody();
            if (!body.trim().startsWith("{") && !body.trim().startsWith("[")) {
                return null;
            }
            String changed = JsonText.set(body, path, encodedValue, createMissing);
            return decoder.encode(template, changed);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * Returns the correlation id carried by a protocol message or plain JSON object, or an
     * empty string when there is none. Plain JSON looks for common request id fields.
     */
    public static String correlationId(String payload) {
        if (payload == null || payload.isBlank()) {
            return "";
        }
        DecodedMessage decoded = decode(payload);
        if (decoded != null) {
            if ("socket.io".equals(decoded.getProtocol())) {
                String packetId = socketIoPacketId(payload);
                if (!packetId.isEmpty()) {
                    return packetId;
                }
            }
            String id = decoded.getCorrelationId();
            if (id != null && !id.isBlank()) {
                return id;
            }
        }
        String trimmed = payload.trim();
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            try {
                JsonText.Node root = JsonText.parse(trimmed);
                if (root.isObject()) {
                    for (String key :
                            List.of(
                                    "id",
                                    "requestId",
                                    "request_id",
                                    "correlationId",
                                    "correlation_id",
                                    "operationId")) {
                        String value = JsonText.scalarString(root.get(key));
                        if (value != null && !value.isBlank()) {
                            return value;
                        }
                    }
                }
            } catch (RuntimeException ignored) {
                // Not valid JSON; there is no correlation id.
            }
        }
        return "";
    }

    /**
     * Returns true when a text frame looks like an unsolicited event or protocol control
     * message rather than a reply to a request. This is used to avoid pairing notifications
     * with a waiting request.
     */
    public static boolean isUnsolicited(String payload) {
        if (payload == null || payload.isBlank()) {
            return false;
        }
        String trimmed = payload.trim();
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            try {
                JsonText.Node root = JsonText.parse(trimmed);
                if (root.isObject()) {
                    // JSON-RPC notification: method present and no id.
                    if (root.get("jsonrpc") != null
                            && root.get("method") != null
                            && root.get("id") == null) {
                        return true;
                    }
                    // SignalR ping, close and server invocation without invocationId.
                    String signalRType = JsonText.scalarString(root.get("type"));
                    if (root.get("id") == null
                            && ("6".equals(signalRType) || "7".equals(signalRType))) {
                        return true;
                    }
                    if (root.get("protocol") != null || root.get("target") != null) {
                        if ("1".equals(signalRType)
                                && (root.get("invocationId") == null
                                        || JsonText.scalarString(root.get("invocationId"))
                                                .isBlank())) {
                            return true;
                        }
                    }
                    String type = JsonText.scalarString(root.get("type"));
                    if (type != null
                            && root.get("id") == null
                            && (type.equals("connection_ack")
                                    || type.equals("connection_error")
                                    || type.equals("connection_keep_alive")
                                    || type.equals("ping")
                                    || type.equals("pong"))) {
                        return true;
                    }
                }
            } catch (RuntimeException ignored) {
                // Plain text is handled below.
            }
        }
        if (trimmed.length() > 1
                && trimmed.charAt(0) >= '0'
                && trimmed.charAt(0) <= '6'
                && trimmed.indexOf('[') >= 0) {
            char packetType = trimmed.charAt(1);
            if ((packetType == '2' || packetType == '5') && socketIoPacketId(trimmed).isEmpty()) {
                return true;
            }
        }
        return false;
    }

    private static String socketIoPacketId(String payload) {
        if (payload == null || payload.isEmpty()) {
            return "";
        }
        int arrayStart = payload.indexOf('[');
        if (arrayStart < 0) {
            return "";
        }
        String prefix = payload.substring(0, arrayStart);
        if (prefix.length() < 2
                || prefix.charAt(0) < '0'
                || prefix.charAt(0) > '6') {
            return "";
        }
        // prefix is engine.io "4", then the socket.io packet type, then an optional
        // namespace, then the ack id before '['.
        if (prefix.length() < 2) {
            return "";
        }
        String rest = prefix.substring(2);
        if (rest.startsWith("/")) {
            int comma = rest.indexOf(',');
            if (comma < 0) {
                return "";
            }
            rest = rest.substring(comma + 1);
        }
        if (rest.isEmpty()) {
            return "";
        }
        for (int i = 0; i < rest.length(); i++) {
            if (!Character.isDigit(rest.charAt(i))) {
                return "";
            }
        }
        return rest;
    }

    /**
     * Replaces the JSON body of a framed protocol payload and re-encodes the outer frame.
     * Returns null when the payload is not handled by a protocol decoder or the body is not JSON.
     *
     * @param template original payload
     * @param newJsonBody replacement JSON body
     * @return re-encoded payload, or null
     */
    public static String applyJsonBody(String template, String newJsonBody) {
        ProtocolDecoder decoder = find(template);
        if (decoder == null || newJsonBody == null) {
            return null;
        }
        try {
            return decoder.encode(template, newJsonBody);
        } catch (RuntimeException e) {
            return null;
        }
    }
}
