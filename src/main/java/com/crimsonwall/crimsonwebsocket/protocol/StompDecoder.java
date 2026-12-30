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

import java.util.Set;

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
        String normalized = original == null ? "" : original.replace("\r\n", "\n");
        int separator = normalized.indexOf("\n\n");
        if (separator < 0) {
            return newJsonBody;
        }
        int bodyStart = separator + 2;
        return original.substring(0, Math.min(original.length(), bodyStart)) + newJsonBody;
    }
}
