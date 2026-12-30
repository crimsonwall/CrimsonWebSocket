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

/** ASP.NET SignalR JSON hub protocol. */
public final class SignalRDecoder implements ProtocolDecoder {

    @Override
    public String name() {
        return "signalr";
    }

    @Override
    public boolean supports(String payload) {
        if (payload == null) {
            return false;
        }
        String record = payload.replace("\u001e", "").trim();
        if (!record.startsWith("{")) {
            return false;
        }
        try {
            JsonText.Node root = JsonText.parse(record);
            return root.isObject()
                    && (root.get("target") != null
                            || root.get("invocationId") != null
                            || root.get("arguments") != null
                            || root.get("type") != null
                                    && root.get("protocol") != null);
        } catch (RuntimeException e) {
            return false;
        }
    }

    @Override
    public DecodedMessage decode(String payload) {
        String record = payload == null ? "" : payload.replace("\u001e", "").trim();
        JsonText.Node root = JsonText.parse(record);
        String type = JsonText.scalarString(root.get("target"));
        if (type == null || type.isBlank()) {
            type = JsonText.scalarString(root.get("type"));
        }
        String id = JsonText.scalarString(root.get("invocationId"));
        boolean hasSeparator = payload != null && payload.indexOf('\u001e') >= 0;
        String jsonBody = null;
        JsonText.Node arguments = root.get("arguments");
        if (arguments != null && arguments.isArray() && !arguments.getElements().isEmpty()) {
            JsonText.Node first = arguments.getElements().get(0);
            if (first.isObject() || first.isArray()) {
                jsonBody = first.getRaw();
            }
        }
        if (jsonBody == null && root.isObject()) {
            jsonBody = root.getRaw();
        }
        return new DecodedMessage(name(), type, id, jsonBody, payload == null ? "" : payload);
    }

    @Override
    public String encode(String original, String newJsonBody) {
        if (original == null) {
            return newJsonBody;
        }
        String record = original.replace("\u001e", "").trim();
        try {
            JsonText.Node root = JsonText.parse(record);
            JsonText.Node arguments = root.get("arguments");
            if (arguments != null && arguments.isArray() && !arguments.getElements().isEmpty()) {
                JsonText.Node first = arguments.getElements().get(0);
                if (first.isObject() || first.isArray()) {
                    return original.substring(0, first.getStart())
                            + newJsonBody
                            + original.substring(first.getEnd());
                }
            }
            JsonText.Node payloadNode = root.get("payload");
            if (payloadNode != null && (payloadNode.isObject() || payloadNode.isArray())) {
                return original.substring(0, payloadNode.getStart())
                        + newJsonBody
                        + original.substring(payloadNode.getEnd());
            }
        } catch (RuntimeException ignored) {
            // Fall through.
        }
        return newJsonBody;
    }
}
