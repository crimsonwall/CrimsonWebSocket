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
import java.util.Set;

/** graphql-ws / graphql-transport-ws messages. */
public final class GraphQlWsDecoder implements ProtocolDecoder {

    private static final Set<String> TYPES =
            Set.of(
                    "connection_init",
                    "connection_ack",
                    "connection_error",
                    "connection_keep_alive",
                    "ping",
                    "pong",
                    "subscribe",
                    "start",
                    "next",
                    "data",
                    "complete",
                    "error",
                    "stop");

    @Override
    public String name() {
        return "graphql-ws";
    }

    @Override
    public boolean supports(String payload) {
        if (payload == null || !payload.trim().startsWith("{")) {
            return false;
        }
        try {
            JsonText.Node root = JsonText.parse(payload.trim());
            if (!root.isObject()) {
                return false;
            }
            String type = JsonText.scalarString(root.get("type"));
            return type != null && TYPES.contains(type) && root.get("payload") != null
                    || type != null && TYPES.contains(type) && root.get("id") != null;
        } catch (RuntimeException e) {
            return false;
        }
    }

    @Override
    public DecodedMessage decode(String payload) {
        JsonText.Node root = JsonText.parse(payload.trim());
        String type = JsonText.scalarString(root.get("type"));
        String id = JsonText.scalarString(root.get("id"));
        JsonText.Node payloadNode = root.get("payload");
        String body =
                payloadNode != null && (payloadNode.isObject() || payloadNode.isArray())
                        ? payloadNode.getRaw()
                        : root.getRaw();
        return new DecodedMessage(name(), type, id, body, payload);
    }

    @Override
    public String encode(String original, String newJsonBody) {
        try {
            JsonText.Node root = JsonText.parse(original.trim());
            JsonText.Node payloadNode = root.get("payload");
            if (payloadNode != null
                    && (payloadNode.isObject() || payloadNode.isArray())) {
                return original.substring(0, payloadNode.getStart())
                        + newJsonBody
                        + original.substring(payloadNode.getEnd());
            }
        } catch (RuntimeException ignored) {
            // Fall through to a plain JSON body.
        }
        return newJsonBody;
    }
}
