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
package com.crimsonwall.crimsonwebsocket.analyze;

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** The data that a check reads. Immutable. */
public final class CheckContext {

    private final List<FrameRecord> frames;
    private final Map<Integer, String> channelUrls;

    /**
     * Creates a context.
     *
     * @param frames frames in capture order
     * @param channelUrls channel id to channel URL; may be empty
     */
    public CheckContext(List<FrameRecord> frames, Map<Integer, String> channelUrls) {
        this.frames = List.copyOf(frames);
        this.channelUrls =
                Collections.unmodifiableMap(
                        new LinkedHashMap<>(channelUrls == null ? Map.of() : channelUrls));
    }

    /** Returns the frames in capture order. */
    public List<FrameRecord> getFrames() {
        return frames;
    }

    /** Returns the channel URLs by channel id. */
    public Map<Integer, String> getChannelUrls() {
        return channelUrls;
    }
}
