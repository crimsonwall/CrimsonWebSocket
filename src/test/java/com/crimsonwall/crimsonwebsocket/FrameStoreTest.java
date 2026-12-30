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
package com.crimsonwall.crimsonwebsocket;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

class FrameStoreTest {

    @Test
    void addListAndGet() {
        FrameStore store = new FrameStore(10);
        FrameRecord first = store.add(1, "c2s", 1, "one", "one", false, null);
        store.add(2, "s2c", 1, "two", "two", false, null);

        assertEquals(1, first.getId());
        assertEquals(2, store.size());
        List<FrameRecord> all = store.list(null, 0, 10);
        assertEquals(2, all.size());
        assertEquals("one", all.get(0).getPayload());
        assertNotNull(store.get(2));
        assertNull(store.get(99));
    }

    @Test
    void ringEvictsOldest() {
        FrameStore store = new FrameStore(2);
        store.add(1, "c2s", 1, "a", "a", false, null);
        store.add(1, "c2s", 1, "b", "b", false, null);
        store.add(1, "c2s", 1, "c", "c", false, null);

        assertEquals(2, store.size());
        List<FrameRecord> all = store.list(null, 0, 10);
        assertEquals("b", all.get(0).getPayload());
        assertEquals("c", all.get(1).getPayload());
    }

    @Test
    void channelAndSinceFilters() {
        FrameStore store = new FrameStore(10);
        store.add(1, "c2s", 1, "a", "a", false, null);
        store.add(2, "c2s", 1, "b", "b", false, null);
        store.add(1, "c2s", 1, "c", "c", false, null);

        List<FrameRecord> channelOne = store.list(1, 0, 10);
        assertEquals(2, channelOne.size());
        List<FrameRecord> afterFirst = store.list(null, 1, 10);
        assertEquals(2, afterFirst.size());
    }

    @Test
    void captureSwitchAndClear() {
        FrameStore store = new FrameStore(10);
        store.add(1, "c2s", 1, "a", "a", false, null);
        store.setCapturing(false);
        store.add(1, "c2s", 1, "b", "b", false, null);
        assertEquals(1, store.size());
        assertTrue(!store.isCapturing());
        store.setCapturing(true);
        store.clear();
        assertEquals(0, store.size());
    }

    @Test
    void tailReturnsNewestFramesInOrder() {
        FrameStore store = new FrameStore(10);
        store.add(1, "c2s", 1, "a", "a", false, null);
        store.add(1, "c2s", 1, "b", "b", false, null);
        store.add(1, "c2s", 1, "c", "c", false, null);

        List<FrameRecord> tail = store.tail(null, 2);

        assertEquals(2, tail.size());
        assertEquals("b", tail.get(0).getPayload());
        assertEquals("c", tail.get(1).getPayload());
    }

    @Test
    void clearAdvancesGeneration() {
        FrameStore store = new FrameStore(10);
        long before = store.getGeneration();
        store.clear();
        assertTrue(store.getGeneration() > before);
    }

    @Test
    void textLengthUsesUtf8Bytes() {
        FrameStore store = new FrameStore(10);
        FrameRecord record = store.add(1, "c2s", 1, "\u00e9", "\u00e9", false, null);
        assertEquals(2, record.getLength());
    }
}
