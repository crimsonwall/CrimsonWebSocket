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

/** Socket.IO text engine frames such as 42["event",{"id":1}]. */
public final class SocketIoDecoder implements ProtocolDecoder {

    @Override
    public String name() {
        return "socket.io";
    }

    @Override
    public boolean supports(String payload) {
        if (payload == null || payload.isEmpty()) {
            return false;
        }
        char first = payload.charAt(0);
        if (first < '0' || first > '6') {
            return false;
        }
        return payload.indexOf('[') >= 0;
    }

    @Override
    public DecodedMessage decode(String payload) {
        int arrayStart = payload.indexOf('[');
        if (arrayStart < 0) {
            return new DecodedMessage(name(), "", "", null, payload);
        }
        try {
            JsonText.Node array = JsonText.parse(payload.substring(arrayStart).trim());
            if (!array.isArray() || array.getElements().isEmpty()) {
                return new DecodedMessage(name(), "", "", null, payload);
            }
            String type = JsonText.scalarString(array.getElements().get(0));
            JsonText.Node body =
                    array.getElements().size() > 1 ? array.getElements().get(1) : null;
            String jsonBody =
                    body != null && (body.isObject() || body.isArray()) ? body.getRaw() : null;
            String id =
                    body != null && body.isObject()
                            ? JsonText.scalarString(body.get("id"))
                            : null;
            return new DecodedMessage(name(), type, id, jsonBody, payload);
        } catch (RuntimeException e) {
            return new DecodedMessage(name(), "", "", null, payload);
        }
    }

    @Override
    public String encode(String original, String newJsonBody) {
        int arrayStart = original.indexOf('[');
        if (arrayStart < 0) {
            return original;
        }
        try {
            JsonText.Node array = JsonText.parse(original.substring(arrayStart).trim());
            if (!array.isArray() || array.getElements().size() <= 1) {
                return original;
            }
            JsonText.Node body = array.getElements().get(1);
            int start = arrayStart + body.getStart();
            int end = arrayStart + body.getEnd();
            return original.substring(0, start) + newJsonBody + original.substring(end);
        } catch (RuntimeException e) {
            return original;
        }
    }
}
