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
package com.crimsonwall.crimsonwebsocket.active;

/** The authorization verdict for one replayed client frame. */
public final class AuthorizationReplayResult {

    /** Whether the server enforced authorization for this frame. */
    public enum Status {
        ENFORCED,
        BYPASSED,
        UNCLEAR,
        SKIPPED
    }

    private final long frameId;
    private final Status status;
    private final String detail;

    /**
     * Creates a result.
     *
     * @param frameId captured frame id
     * @param status authorization verdict
     * @param detail short explanation
     */
    public AuthorizationReplayResult(long frameId, Status status, String detail) {
        this.frameId = frameId;
        this.status = status;
        this.detail = detail == null ? "" : detail;
    }

    public long getFrameId() {
        return frameId;
    }

    public Status getStatus() {
        return status;
    }

    public String getDetail() {
        return detail;
    }
}
