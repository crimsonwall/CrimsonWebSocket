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
package com.crimsonwall.crimsonwebsocket.capture;

import java.util.concurrent.Callable;

/**
 * Reads the payload of one frame. It keeps the raw bytes of binary and unreadable frames.
 *
 * <p>A text frame gives a readable payload and no raw bytes. A binary frame gives raw bytes and
 * no readable payload. A text frame that cannot be read gives an error and the raw bytes.
 */
public final class FrameCapture {

    /** The WebSocket opcode of a binary frame (RFC 6455). */
    public static final int OPCODE_BINARY = 2;

    private FrameCapture() {}

    /** The data that one frame gives. Immutable. */
    public static final class Captured {

        private final String payload;
        private final byte[] raw;
        private final String error;

        Captured(String payload, byte[] raw, String error) {
            this.payload = payload;
            this.raw = raw;
            this.error = error;
        }

        /** Returns the readable payload, or null for a binary or unreadable frame. */
        public String getPayload() {
            return payload;
        }

        /** Returns the raw bytes, or null for a readable text frame. */
        public byte[] getRaw() {
            return raw == null ? null : raw.clone();
        }

        /** Returns the read error, or null. */
        public String getError() {
            return error;
        }
    }

    /**
     * Reads one frame.
     *
     * @param opcode frame opcode
     * @param rawSource gives the raw bytes of the frame
     * @param textSource gives the readable text of the frame
     * @return the captured data
     */
    public static Captured read(
            int opcode, Callable<byte[]> rawSource, Callable<String> textSource) {
        if (opcode == OPCODE_BINARY) {
            // A binary frame is not an error. Keep the bytes only.
            try {
                return new Captured(null, rawSource.call(), null);
            } catch (Exception e) {
                return new Captured(null, null, e.getClass().getSimpleName());
            }
        }
        try {
            return new Captured(textSource.call(), null, null);
        } catch (Exception e) {
            // The text is not readable. Keep the bytes, so the frame stays usable.
            byte[] raw = null;
            try {
                raw = rawSource.call();
            } catch (Exception ignored) {
                // No bytes are available. The error below tells the reader.
            }
            return new Captured(null, raw, e.getClass().getSimpleName());
        }
    }
}
