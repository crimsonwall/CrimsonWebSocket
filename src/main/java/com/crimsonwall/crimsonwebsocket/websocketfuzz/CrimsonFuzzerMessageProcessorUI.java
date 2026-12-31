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

/** Pure UI model for one Crimson mutation processor configuration. */
public final class CrimsonFuzzerMessageProcessorUI {

    private final CrimsonFuzzerMessageProcessor processor;

    public CrimsonFuzzerMessageProcessorUI(CrimsonFuzzerMessageProcessor processor) {
        this.processor =
                processor == null ? new CrimsonFuzzerMessageProcessor() : processor;
    }

    public boolean isMutable() {
        return true;
    }

    public String getName() {
        return "Crimson WebSocket mutation";
    }

    public String getDescription() {
        return processor.getDescription();
    }

    public CrimsonFuzzerMessageProcessor getFuzzerMessageProcessor() {
        return processor;
    }

    public CrimsonFuzzerMessageProcessorUI copy() {
        return new CrimsonFuzzerMessageProcessorUI(processor);
    }
}
