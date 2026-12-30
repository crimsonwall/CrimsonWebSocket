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

/** One decoded protocol message. Immutable. */
public final class DecodedMessage {

    private final String protocol;
    private final String type;
    private final String correlationId;
    private final String jsonBody;
    private final String raw;

    /**
     * Creates a decoded message.
     *
     * @param protocol protocol name
     * @param type message type or event name
     * @param correlationId correlation id, or empty
     * @param jsonBody the JSON object or array body, or null
     * @param raw original payload
     */
    public DecodedMessage(
            String protocol, String type, String correlationId, String jsonBody, String raw) {
        this.protocol = protocol == null ? "" : protocol;
        this.type = type == null ? "" : type;
        this.correlationId = correlationId == null ? "" : correlationId;
        this.jsonBody = jsonBody;
        this.raw = raw == null ? "" : raw;
    }

    public String getProtocol() {
        return protocol;
    }

    public String getType() {
        return type;
    }

    public String getCorrelationId() {
        return correlationId;
    }

    public String getJsonBody() {
        return jsonBody;
    }

    public String getRaw() {
        return raw;
    }
}
