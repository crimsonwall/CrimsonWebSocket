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
package com.crimsonwall.crimsonwebsocket.model;

/**
 * Finding confidence. The rank matches the ZAP alert confidence scale.
 *
 * <p>One is low. Three is high. The finding sink maps the rank to a ZAP alert.
 */
public enum Confidence {
    LOW(1),
    MEDIUM(2),
    HIGH(3);

    private final int rank;

    Confidence(int rank) {
        this.rank = rank;
    }

    /**
     * Returns the ZAP confidence rank.
     *
     * @return rank from one to three
     */
    public int rank() {
        return rank;
    }
}
