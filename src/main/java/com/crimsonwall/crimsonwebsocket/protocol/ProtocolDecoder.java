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

/** Decodes and re-encodes one WebSocket application protocol. */
public interface ProtocolDecoder {

    /** Returns the short protocol name. */
    String name();

    /** Returns true when this decoder understands the payload. */
    boolean supports(String payload);

    /** Decodes a payload. */
    DecodedMessage decode(String payload);

    /**
     * Replaces the JSON body of an original frame and returns the encoded frame.
     *
     * @param original original payload
     * @param newJsonBody replacement JSON body
     * @return the encoded payload
     */
    default String encode(String original, String newJsonBody) {
        return newJsonBody;
    }
}
