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
package com.crimsonwall.crimsonwebsocket.ui;

import org.parosproxy.paros.Constant;

/** Reads user-facing text from the ZAP message bundle. */
public final class Msg {

    private Msg() {}

    /**
     * Returns the text for a key.
     *
     * @param key a {@code crimsonwebsocket.*} key
     * @return the text, or the key when the bundle is not loaded
     */
    public static String get(String key) {
        try {
            return Constant.messages.getString(key);
        } catch (RuntimeException e) {
            return key;
        }
    }

    /**
     * Returns the text for a key with values in the {0}, {1} places.
     *
     * @param key a {@code crimsonwebsocket.*} key
     * @param args the values to insert
     * @return the text, or the key when the bundle is not loaded
     */
    public static String get(String key, Object... args) {
        try {
            return Constant.messages.getString(key, args);
        } catch (RuntimeException e) {
            return key;
        }
    }
}
