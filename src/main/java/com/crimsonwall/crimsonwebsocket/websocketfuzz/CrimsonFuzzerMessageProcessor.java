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
package com.crimsonwall.crimsonwebsocket.websocketfuzz;

import com.crimsonwall.crimsonwebsocket.mutation.MutationEngine;
import com.crimsonwall.crimsonwebsocket.mutation.MutationMode;
import java.nio.charset.StandardCharsets;
import org.zaproxy.zap.extension.websocket.WebSocketMessage;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;

/**
 * Pure mutation logic for the ZAP WebSocket Fuzzer processor. The restricted ZAP fuzzer
 * interfaces are adapted with dynamic proxies in {@link RestrictedFuzzerAdapter} because the
 * WebSocket add-on keeps its fuzzer package restricted from other add-on class loaders.
 */
public final class CrimsonFuzzerMessageProcessor {

    private final MutationMode mode;
    private final String path;

    /** Creates a processor with type confusion and the first scalar field auto-selected. */
    public CrimsonFuzzerMessageProcessor() {
        this(MutationMode.TYPE_CONFUSION, "");
    }

    /**
     * Creates a processor.
     *
     * @param mode mutation mode
     * @param path optional JSON path, or blank for auto-selection
     */
    public CrimsonFuzzerMessageProcessor(MutationMode mode, String path) {
        this.mode = mode == null ? MutationMode.TYPE_CONFUSION : mode;
        this.path = path == null ? "" : path.trim();
    }

    public MutationMode getMode() {
        return mode;
    }

    public String getPath() {
        return path;
    }

    public String getName() {
        return "Crimson WebSocket mutation (" + mode.getLabel() + ")";
    }

    public String getDescription() {
        String shownPath = path.isBlank() ? "first scalar field" : "path " + path;
        return mode.getLabel() + " on " + shownPath;
    }

    /**
     * Applies the configured structural mutation to a WebSocket message.
     *
     * @param message fuzzed message
     * @return the same message, mutated when the payload is JSON/protocol-framed
     */
    public WebSocketMessageDTO processMessage(WebSocketMessageDTO message) {
        if (message == null) {
            return null;
        }
        Integer opcode = message.getOpcode();
        if (opcode != null && opcode != WebSocketMessage.OPCODE_TEXT) {
            return message;
        }
        String payload = readable(message);
        if (payload == null || payload.isBlank()) {
            return message;
        }
        String mutated = MutationEngine.mutate(payload, path, mode);
        if (mutated == null || mutated.equals(payload)) {
            return message;
        }
        message.setPayload(mutated);
        message.setPayloadLength(mutated.getBytes(StandardCharsets.UTF_8).length);
        return message;
    }

    private static String readable(WebSocketMessageDTO message) {
        try {
            String value = message.getReadablePayload();
            if (value != null) {
                return value;
            }
        } catch (Exception ignored) {
            // Try the raw payload below.
        }
        Object payload = message.getPayload();
        if (payload instanceof String text) {
            return text;
        }
        if (payload instanceof byte[] bytes) {
            return new String(bytes, StandardCharsets.UTF_8);
        }
        return null;
    }
}
