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

/** One captured WebSocket frame. Immutable. */
public final class FrameRecord {

    private final long id;
    private final int channelId;
    private final String direction;
    private final int opcode;
    private final long timestamp;
    private final int length;
    private final String payload;
    private final String forwarded;
    private final boolean mutated;
    private final String error;
    private final byte[] rawPayload;

    /**
     * Creates a text frame record. The raw payload is null.
     *
     * @param id sequence id
     * @param channelId proxy channel id
     * @param direction {@code c2s} or {@code s2c}
     * @param opcode RFC 6455 opcode
     * @param timestamp capture time in milliseconds
     * @param length payload length
     * @param payload original payload, or null for a binary or unreadable frame
     * @param forwarded payload after mutation, or the original when no rule changed it
     * @param mutated true when a rule changed the payload
     * @param error decoder or mutation error, or null
     */
    public FrameRecord(
            long id,
            int channelId,
            String direction,
            int opcode,
            long timestamp,
            int length,
            String payload,
            String forwarded,
            boolean mutated,
            String error) {
        this(id, channelId, direction, opcode, timestamp, length, payload, forwarded, mutated,
                error, null);
    }

    /**
     * Creates a frame record with raw bytes.
     *
     * @param id sequence id
     * @param channelId proxy channel id
     * @param direction {@code c2s} or {@code s2c}
     * @param opcode RFC 6455 opcode
     * @param timestamp capture time in milliseconds
     * @param length payload length
     * @param payload original payload, or null for a binary or unreadable frame
     * @param forwarded payload after mutation, or the original when no rule changed it
     * @param mutated true when a rule changed the payload
     * @param error decoder or mutation error, or null
     * @param rawPayload raw frame bytes, or null for a text frame
     */
    public FrameRecord(
            long id,
            int channelId,
            String direction,
            int opcode,
            long timestamp,
            int length,
            String payload,
            String forwarded,
            boolean mutated,
            String error,
            byte[] rawPayload) {
        this.id = id;
        this.channelId = channelId;
        this.direction = direction;
        this.opcode = opcode;
        this.timestamp = timestamp;
        this.length = length;
        this.payload = payload;
        this.forwarded = forwarded;
        this.mutated = mutated;
        this.error = error;
        this.rawPayload = rawPayload == null ? null : rawPayload.clone();
    }

    public long getId() {
        return id;
    }

    public int getChannelId() {
        return channelId;
    }

    public String getDirection() {
        return direction;
    }

    public int getOpcode() {
        return opcode;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public int getLength() {
        return length;
    }

    public String getPayload() {
        return payload;
    }

    public String getForwarded() {
        return forwarded;
    }

    public boolean isMutated() {
        return mutated;
    }

    public String getError() {
        return error;
    }

    /**
     * Returns the raw frame bytes.
     *
     * @return the bytes, or null for a text frame
     */
    public byte[] getRawPayload() {
        return rawPayload == null ? null : rawPayload.clone();
    }
}
