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
package com.crimsonwall.crimsonwebsocket.core;

import com.crimsonwall.crimsonwebsocket.model.Finding;

/**
 * One place to send findings. Both workstreams emit findings here.
 *
 * <p>The real sink raises a ZAP alert and stores the finding. Workstream A builds that sink.
 * Tests use a sink that collects findings in a list.
 */
@FunctionalInterface
public interface FindingSink {

    /** A sink that drops every finding. Use it before the real sink is installed. */
    FindingSink NO_OP = finding -> {};

    /**
     * Accepts one finding.
     *
     * @param finding the finding to record
     */
    void add(Finding finding);
}
