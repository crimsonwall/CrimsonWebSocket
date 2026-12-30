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
package com.crimsonwall.crimsonwebsocket.ui.analyze;

/** Formats bytes as a hex dump. */
public final class HexDump {

    private static final int PER_LINE = 16;
    private static final int MAX_BYTES = 64 * 1024;

    private HexDump() {}

    /**
     * Formats bytes. Each line has an offset, hex values and printable characters.
     *
     * @param data the bytes
     * @return the dump text; the dump stops after 64 KiB
     */
    public static String of(byte[] data) {
        StringBuilder out = new StringBuilder();
        int limit = Math.min(data.length, MAX_BYTES);
        for (int offset = 0; offset < limit; offset += PER_LINE) {
            out.append(String.format("%08x  ", offset));
            StringBuilder chars = new StringBuilder();
            for (int i = 0; i < PER_LINE; i++) {
                if (offset + i < limit) {
                    int value = data[offset + i] & 0xff;
                    out.append(String.format("%02x ", value));
                    chars.append(value >= 32 && value < 127 ? (char) value : '.');
                } else {
                    out.append("   ");
                }
            }
            out.append(' ').append(chars).append('\n');
        }
        if (data.length > limit) {
            out.append("... ").append(data.length - limit).append(" more bytes\n");
        }
        return out.toString();
    }
}
