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

import com.crimsonwall.crimsonwebsocket.core.FindingSink;

/** One check. It reads frames and sends findings to a sink. */
public interface Check {

    /**
     * Returns the id of this check. It comes from the profile.
     *
     * @return the check id
     */
    String id();

    /**
     * Runs the check.
     *
     * @param context the frames and channel data to read
     * @param sink the sink that gets each finding
     */
    void run(CheckContext context, FindingSink sink);
}
