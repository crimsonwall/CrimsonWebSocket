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
 * One reply to a sent frame. Immutable.
 *
 * <p>A reply carries the text or binary payload, the round-trip time, and whether the peer
 * closed the connection instead of replying.
 */
public final class Reply {

    private final String text;
    private final byte[] data;
    private final boolean closed;
    private final int closeCode;
    private final boolean timedOut;
    private final long elapsedMs;

    private Reply(
            String text, byte[] data, boolean closed, int closeCode, boolean timedOut, long elapsedMs) {
        this.text = text;
        this.data = data == null ? null : data.clone();
        this.closed = closed;
        this.closeCode = closeCode;
        this.timedOut = timedOut;
        this.elapsedMs = elapsedMs;
    }

    /** Creates a reply that carries a text payload. */
    public static Reply text(String text, long elapsedMs) {
        return new Reply(text, null, false, 0, false, elapsedMs);
    }

    /** Creates a reply that carries a binary payload. */
    public static Reply binary(byte[] data, long elapsedMs) {
        return new Reply(null, data, false, 0, false, elapsedMs);
    }

    /** Creates a reply that marks an early close instead of a payload. */
    public static Reply closed(int code, long elapsedMs) {
        return new Reply(null, null, true, code, false, elapsedMs);
    }

    /** Creates a reply that marks a timeout: no payload and no close arrived in time. */
    public static Reply timeout(long elapsedMs) {
        return new Reply(null, null, false, 0, true, elapsedMs);
    }

    /** Returns the text payload, or null when none arrived. */
    public String getText() {
        return text;
    }

    /** Returns the binary payload, or null when none arrived. */
    public byte[] getData() {
        return data == null ? null : data.clone();
    }

    /** Returns true when the peer closed the connection instead of replying. */
    public boolean isClosed() {
        return closed;
    }

    /** Returns the close code, valid only when {@link #isClosed()} is true. */
    public int getCloseCode() {
        return closeCode;
    }

    /** Returns true when no reply and no close arrived before the timeout. */
    public boolean isTimedOut() {
        return timedOut;
    }

    /** Returns the round-trip time in milliseconds. */
    public long getElapsedMs() {
        return elapsedMs;
    }
}
