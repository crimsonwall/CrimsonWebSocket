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

import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** STOMP frames over WebSocket. */
public final class StompDecoder implements ProtocolDecoder {

    private static final Set<String> COMMANDS =
            Set.of(
                    "CONNECT",
                    "CONNECTED",
                    "STOMP",
                    "SEND",
                    "SUBSCRIBE",
                    "UNSUBSCRIBE",
                    "BEGIN",
                    "COMMIT",
                    "ABORT",
                    "ACK",
                    "NACK",
                    "DISCONNECT",
                    "MESSAGE",
                    "RECEIPT",
                    "ERROR");

    private static final Pattern CONTENT_LENGTH =
            Pattern.compile("(?im)^content-length:([0-9]{1,12})\\r?$");

    @Override
    public String name() {
        return "stomp";
    }

    @Override
    public boolean supports(String payload) {
        if (payload == null) {
            return false;
        }
        int lineEnd = payload.indexOf('\n');
        String command = (lineEnd < 0 ? payload : payload.substring(0, lineEnd)).trim();
        return COMMANDS.contains(command);
    }

    @Override
    public DecodedMessage decode(String payload) {
        if (payload == null) {
            return new DecodedMessage(name(), "", "", null, "");
        }
        String normalized = payload.replace("\r\n", "\n");
        int firstLine = normalized.indexOf('\n');
        String command = (firstLine < 0 ? normalized : normalized.substring(0, firstLine)).trim();
        int separator = normalized.indexOf("\n\n");
        String headers = separator < 0 ? "" : normalized.substring(firstLine + 1, separator);
        String body =
                separator < 0
                        ? (firstLine < 0 ? "" : normalized.substring(firstLine + 1))
                        : normalized.substring(separator + 2);
        String bodyTrim = body.trim();
        String jsonBody = bodyTrim.startsWith("{") || bodyTrim.startsWith("[") ? bodyTrim : null;
        String correlation = header(headers, "receipt");
        if (correlation.isEmpty()) {
            correlation = header(headers, "id");
        }
        if (correlation.isEmpty()) {
            correlation = header(headers, "destination");
        }
        return new DecodedMessage(name(), command, correlation, jsonBody, payload);
    }

    private static String header(String headers, String name) {
        for (String line : headers.split("\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim().equalsIgnoreCase(name)) {
                return line.substring(colon + 1).trim();
            }
        }
        return "";
    }

    @Override
    public String encode(String original, String newJsonBody) {
        if (original == null) {
            return newJsonBody;
        }
        int bodyStart = bodyStart(original);
        if (bodyStart < 0) {
            return original;
        }
        // Replace only the JSON text. Keep the spaces and the NUL end byte around it.
        String body = original.substring(bodyStart);
        String json = body.trim();
        int start = bodyStart + body.indexOf(json);
        String head = updateContentLength(original.substring(0, start), json, newJsonBody);
        return head + newJsonBody + original.substring(start + json.length());
    }

    /** Returns the index after the blank line, or after the command line, or -1. */
    private static int bodyStart(String frame) {
        int unix = frame.indexOf("\n\n");
        int windows = frame.indexOf("\r\n\r\n");
        if (windows >= 0 && (unix < 0 || windows < unix)) {
            return windows + 4;
        }
        if (unix >= 0) {
            return unix + 2;
        }
        int line = frame.indexOf('\n');
        return line < 0 ? -1 : line + 1;
    }

    /** Changes a content-length header by the size change of the body. */
    private static String updateContentLength(String head, String oldJson, String newJson) {
        Matcher matcher = CONTENT_LENGTH.matcher(head);
        if (!matcher.find()) {
            return head;
        }
        long change =
                (long) newJson.getBytes(StandardCharsets.UTF_8).length
                        - oldJson.getBytes(StandardCharsets.UTF_8).length;
        long length;
        try {
            length = Long.parseLong(matcher.group(1)) + change;
        } catch (NumberFormatException e) {
            return head;
        }
        return head.substring(0, matcher.start(1))
                + Math.max(0L, length)
                + head.substring(matcher.end(1));
    }
}
