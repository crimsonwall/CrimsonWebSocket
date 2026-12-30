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

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Deque;
import java.util.Iterator;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/** Bounded thread-safe ring of captured frames. */
public final class FrameStore {

    /** Default byte limit for the frame ring. */
    private static final long DEFAULT_MAX_BYTES = 64L * 1024 * 1024;

    private final int maxFrames;
    private final long maxBytes;
    private final Deque<FrameRecord> frames = new ConcurrentLinkedDeque<>();
    private final AtomicLong ids = new AtomicLong();
    private final AtomicLong generation = new AtomicLong();
    private final AtomicInteger count = new AtomicInteger();
    private long totalBytes;
    private volatile boolean capturing = true;

    /**
     * Creates a store.
     *
     * @param maxFrames maximum number of frames to keep; values below one are raised to one
     */
    public FrameStore(int maxFrames) {
        this(maxFrames, DEFAULT_MAX_BYTES);
    }

    /**
     * Creates a store with a byte limit as well as a frame limit.
     *
     * @param maxFrames maximum number of frames to keep; values below one are raised to one
     * @param maxBytes maximum payload bytes to keep; values below one use the default
     */
    public FrameStore(int maxFrames, long maxBytes) {
        this.maxFrames = Math.max(1, maxFrames);
        this.maxBytes = maxBytes < 1 ? DEFAULT_MAX_BYTES : maxBytes;
    }

    /**
     * Adds a frame and evicts the oldest when the ring is full.
     *
     * @param channelId proxy channel id
     * @param direction {@code c2s} or {@code s2c}
     * @param opcode RFC 6455 opcode
     * @param payload original payload, or null
     * @param forwarded payload after mutation, or the original
     * @param mutated true when a rule changed the payload
     * @param error decoder or mutation error, or null
     * @return the stored record
     */
    public FrameRecord add(
            int channelId,
            String direction,
            int opcode,
            String payload,
            String forwarded,
            boolean mutated,
            String error) {
        return add(channelId, direction, opcode, payload, forwarded, mutated, error, null);
    }

    /**
     * Adds a frame with raw bytes and evicts the oldest when the ring is full.
     *
     * @param channelId proxy channel id
     * @param direction {@code c2s} or {@code s2c}
     * @param opcode RFC 6455 opcode
     * @param payload original payload, or null for a binary frame
     * @param forwarded payload after mutation, or the original
     * @param mutated true when a rule changed the payload
     * @param error decoder or mutation error, or null
     * @param rawPayload raw frame bytes, or null for a text frame
     * @return the stored record
     */
    public synchronized FrameRecord add(
            int channelId,
            String direction,
            int opcode,
            String payload,
            String forwarded,
            boolean mutated,
            String error,
            byte[] rawPayload) {
        int length = 0;
        if (rawPayload != null) {
            length = rawPayload.length;
        } else if (forwarded != null) {
            length = forwarded.getBytes(StandardCharsets.UTF_8).length;
        } else if (payload != null) {
            length = payload.getBytes(StandardCharsets.UTF_8).length;
        }
        FrameRecord record =
                new FrameRecord(
                        ids.incrementAndGet(),
                        channelId,
                        direction,
                        opcode,
                        System.currentTimeMillis(),
                        length,
                        payload,
                        forwarded,
                        mutated,
                        error,
                        rawPayload);
        if (capturing) {
            frames.addLast(record);
            count.incrementAndGet();
            totalBytes += frameSize(record);
            while (count.get() > 0 && (count.get() > maxFrames || totalBytes > maxBytes)) {
                FrameRecord removed = frames.pollFirst();
                if (removed == null) {
                    break;
                }
                count.decrementAndGet();
                totalBytes -= frameSize(removed);
            }
            if (totalBytes < 0) {
                totalBytes = 0;
            }
        }
        return record;
    }

    private static long frameSize(FrameRecord record) {
        long size = 64L;
        String payload = record.getPayload();
        String forwarded = record.getForwarded();
        if (payload != null) {
            size += payload.length() * 2L;
        }
        if (forwarded != null && forwarded != payload) {
            size += forwarded.length() * 2L;
        }
        if (record.getRawPayload() != null) {
            size += record.getRawPayload().length;
        }
        return size;
    }

    /**
     * Lists frames newer than an id.
     *
     * @param channelId optional channel filter
     * @param since return frames with an id greater than this value
     * @param count maximum number to return
     * @return matching frames in capture order
     */
    public List<FrameRecord> list(Integer channelId, long since, int count) {
        List<FrameRecord> out = new ArrayList<>();
        int limit = Math.max(1, count);
        for (FrameRecord record : frames) {
            if (record.getId() <= since) {
                continue;
            }
            if (channelId != null && record.getChannelId() != channelId) {
                continue;
            }
            out.add(record);
            if (out.size() >= limit) {
                break;
            }
        }
        return out;
    }

    /**
     * Returns one frame.
     *
     * @param id frame id
     * @return the frame, or null
     */
    public FrameRecord get(long id) {
        for (FrameRecord record : frames) {
            if (record.getId() == id) {
                return record;
            }
        }
        return null;
    }

    /**
     * Puts a stored record back in the ring. Use it to reload frames from the database.
     *
     * <p>The id counter moves past the id of the record. New frames then get unique ids.
     *
     * @param record the record to restore
     */
    public synchronized void restore(FrameRecord record) {
        long id = record.getId();
        ids.accumulateAndGet(id, Math::max);
        frames.addLast(record);
        count.incrementAndGet();
        totalBytes += frameSize(record);
        while (count.get() > 0 && (count.get() > maxFrames || totalBytes > maxBytes)) {
            FrameRecord removed = frames.pollFirst();
            if (removed == null) {
                break;
            }
            count.decrementAndGet();
            totalBytes -= frameSize(removed);
        }
        if (totalBytes < 0) {
            totalBytes = 0;
        }
    }

    /** Removes all captured frames. */
    public synchronized void clear() {
        frames.clear();
        count.set(0);
        totalBytes = 0L;
        generation.incrementAndGet();
    }

    /** Returns the current frame count. */
    public int size() {
        return count.get();
    }

    /** Returns the oldest frame id currently in the ring, or 0 when empty. */
    public long getOldestId() {
        FrameRecord first = frames.peekFirst();
        return first == null ? 0L : first.getId();
    }

    /** Returns the newest frame id currently in the ring, or 0 when empty. */
    public long getNewestId() {
        FrameRecord last = frames.peekLast();
        return last == null ? 0L : last.getId();
    }

    /** Returns a counter that rises on each clear. */
    public long getGeneration() {
        return generation.get();
    }

    /**
     * Returns the newest frames on a channel in capture order.
     *
     * @param channelId optional channel filter
     * @param maximum maximum number of frames to return
     * @return the newest matching frames in capture order
     */
    public List<FrameRecord> tail(Integer channelId, int maximum) {
        int limit = Math.max(1, maximum);
        List<FrameRecord> out = new ArrayList<>();
        Iterator<FrameRecord> iterator = frames.descendingIterator();
        while (iterator.hasNext() && out.size() < limit) {
            FrameRecord record = iterator.next();
            if (channelId != null && record.getChannelId() != channelId) {
                continue;
            }
            out.add(0, record);
        }
        return out;
    }

    /** Returns whether capture is on. */
    public boolean isCapturing() {
        return capturing;
    }

    /**
     * Turns capture on or off. Existing frames are kept.
     *
     * @param capturing new state
     */
    public void setCapturing(boolean capturing) {
        this.capturing = capturing;
    }

    /** Returns the ring size. */
    public int getMaxFrames() {
        return maxFrames;
    }

    /** Returns the ring byte limit. */
    public long getMaxBytes() {
        return maxBytes;
    }

    /** Returns the bytes currently held by the ring. */
    public synchronized long getTotalBytes() {
        return totalBytes;
    }
}
