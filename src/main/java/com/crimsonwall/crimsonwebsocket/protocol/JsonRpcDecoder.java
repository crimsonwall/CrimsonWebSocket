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

/** JSON-RPC 2.0 over WebSocket. */
public final class JsonRpcDecoder implements ProtocolDecoder {
    @Override
    public String name() {
        return "json-rpc";
    }

    @Override
    public boolean supports(String payload) {
        if (payload == null || !payload.trim().startsWith("{")) {
            return false;
        }
        try {
            JsonText.Node root = JsonText.parse(payload.trim());
            return root.isObject() && root.get("jsonrpc") != null;
        } catch (RuntimeException e) {
            return false;
        }
    }

    @Override
    public DecodedMessage decode(String payload) {
        JsonText.Node root = JsonText.parse(payload.trim());
        String type = JsonText.scalarString(root.get("method"));
        if (type == null) {
            type = root.get("result") != null ? "result" : "response";
        }
        String id = JsonText.scalarString(root.get("id"));
        return new DecodedMessage(name(), type, id, root.getRaw(), payload);
    }

    @Override
    public String encode(String original, String newJsonBody) {
        return newJsonBody;
    }
}
