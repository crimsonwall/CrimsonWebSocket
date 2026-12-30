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
 * One event seen on an active WebSocket session. Immutable.
 *
 * <p>The listener turns every callback into one event and queues it. A caller reads events in
 * order to build a reply.
 */
public final class FrameEvent {

    /** Kind of event. */
    public enum Kind {
        /** A text frame arrived. */
        TEXT,
        /** A binary frame arrived. */
        BINARY,
        /** The peer closed the connection. */
        CLOSE,
        /** The connection failed. */
        ERROR
    }

    private final Kind kind;
    private final String text;
    private final byte[] data;
    private final int closeCode;
    private final String closeReason;
    private final Throwable error;
    private final long timestampNanos;

    private FrameEvent(
            Kind kind,
            String text,
            byte[] data,
            int closeCode,
            String closeReason,
            Throwable error) {
        this.kind = kind;
        this.text = text;
        this.data = data == null ? null : data.clone();
        this.closeCode = closeCode;
        this.closeReason = closeReason;
        this.error = error;
        this.timestampNanos = System.nanoTime();
    }

    /** Creates a text event. */
    public static FrameEvent text(String text) {
        return new FrameEvent(Kind.TEXT, text, null, 0, null, null);
    }

    /** Creates a binary event. */
    public static FrameEvent binary(byte[] data) {
        return new FrameEvent(Kind.BINARY, null, data, 0, null, null);
    }

    /** Creates a close event. */
    public static FrameEvent close(int code, String reason) {
        return new FrameEvent(Kind.CLOSE, null, null, code, reason, null);
    }

    /** Creates an error event. */
    public static FrameEvent error(Throwable error) {
        return new FrameEvent(Kind.ERROR, null, null, 0, null, error);
    }

    /** Returns the event kind. */
    public Kind getKind() {
        return kind;
    }

    /** Returns the text payload, or null when this is not a text event. */
    public String getText() {
        return text;
    }

    /** Returns the binary payload, or null when this is not a binary event. */
    public byte[] getData() {
        return data == null ? null : data.clone();
    }

    /** Returns the close code, valid only for a close event. */
    public int getCloseCode() {
        return closeCode;
    }

    /** Returns the close reason, valid only for a close event. */
    public String getCloseReason() {
        return closeReason;
    }

    /** Returns the error, valid only for an error event. */
    public Throwable getError() {
        return error;
    }

    /** Returns the capture time in nanoseconds, from {@link System#nanoTime()}. */
    public long getTimestampNanos() {
        return timestampNanos;
    }
}
