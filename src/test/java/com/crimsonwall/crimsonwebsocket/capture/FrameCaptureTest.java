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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.FrameStore;
import org.junit.jupiter.api.Test;

class FrameCaptureTest {

    private static final byte[] BYTES = {0, 1, 2, (byte) 0xff};

    @Test
    void binaryFrameKeepsRawBytesAndNoError() {
        FrameCapture.Captured captured =
                FrameCapture.read(
                        2,
                        () -> BYTES,
                        () -> {
                            throw new IllegalStateException("not text");
                        });

        assertNull(captured.getPayload());
        assertNull(captured.getError());
        assertArrayEquals(BYTES, captured.getRaw());
    }

    @Test
    void textFrameKeepsPayloadOnly() {
        FrameCapture.Captured captured = FrameCapture.read(1, () -> BYTES, () -> "CW-text");

        assertEquals("CW-text", captured.getPayload());
        assertNull(captured.getRaw());
        assertNull(captured.getError());
    }

    @Test
    void unreadableTextFrameKeepsBytesAndError() {
        FrameCapture.Captured captured =
                FrameCapture.read(
                        1,
                        () -> BYTES,
                        () -> {
                            throw new IllegalStateException("bad");
                        });

        assertNull(captured.getPayload());
        assertArrayEquals(BYTES, captured.getRaw());
        assertEquals("IllegalStateException", captured.getError());
    }

    @Test
    void storeKeepsRawBytesAndLength() {
        FrameStore store = new FrameStore(5);

        FrameRecord record = store.add(1, "s2c", 2, null, null, false, null, BYTES);

        assertEquals(BYTES.length, record.getLength());
        assertArrayEquals(BYTES, store.get(record.getId()).getRawPayload());
    }

    @Test
    void restoreMovesIdCounterPastRestoredIds() {
        FrameStore store = new FrameStore(5);
        store.restore(new FrameRecord(41, 1, "c2s", 1, 0L, 1, "a", "a", false, null));

        FrameRecord next = store.add(1, "c2s", 1, "b", "b", false, null);

        assertEquals(42, next.getId());
    }
}
