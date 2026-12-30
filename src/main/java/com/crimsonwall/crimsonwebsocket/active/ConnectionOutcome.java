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

/**
 * The result of one handshake attempt. It distinguishes an accepted handshake, an HTTP refusal
 * with a status code, and an error such as a timeout, DNS failure or bad header.
 */
public final class ConnectionOutcome implements AutoCloseable {

    /** Handshake outcome state. */
    public enum State {
        ACCEPTED,
        REFUSED,
        ERROR
    }

    private final State state;
    private final int statusCode;
    private final String reason;
    private final ActiveSession session;

    private ConnectionOutcome(
            State state, int statusCode, String reason, ActiveSession session) {
        this.state = state;
        this.statusCode = statusCode;
        this.reason = reason == null ? "" : reason;
        this.session = session;
    }

    /** Creates an accepted outcome with its open session. */
    public static ConnectionOutcome accepted(ActiveSession session) {
        return new ConnectionOutcome(State.ACCEPTED, 101, "accepted", session);
    }

    /** Creates a refused outcome with the HTTP status. */
    public static ConnectionOutcome refused(int statusCode, String reason) {
        return new ConnectionOutcome(State.REFUSED, statusCode, reason, null);
    }

    /** Creates an error outcome with a reason. */
    public static ConnectionOutcome error(String reason) {
        return new ConnectionOutcome(State.ERROR, -1, reason, null);
    }

    public State getState() {
        return state;
    }

    public boolean isAccepted() {
        return state == State.ACCEPTED;
    }

    public boolean isRefused() {
        return state == State.REFUSED;
    }

    public boolean isError() {
        return state == State.ERROR;
    }

    /** Returns the HTTP status code for a refusal, or -1 when none exists. */
    public int getStatusCode() {
        return statusCode;
    }

    /** Returns the open session for an accepted outcome, or null otherwise. */
    public ActiveSession getSession() {
        return session;
    }

    public String getReason() {
        return reason;
    }

    /** Returns a short text for warnings and matrix rows. */
    public String describe() {
        switch (state) {
            case ACCEPTED:
                return "Accepted";
            case REFUSED:
                return statusCode > 0
                        ? "Refused (HTTP " + statusCode + ")"
                        : "Refused";
            case ERROR:
            default:
                return "Error: " + reason;
        }
    }

    @Override
    public void close() {
        if (session != null) {
            session.close();
        }
    }
}
