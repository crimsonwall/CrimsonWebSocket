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
package com.crimsonwall.crimsonwebsocket.fuzz;

/**
 * What the response oracle decided about one payload.
 *
 * <p>The oracle can report more than one signal for a reply; see {@link ResponseOracle#evaluateSignals}.
 * A single verdict is still returned by {ResponseOracle#evaluate} for compatibility.
 */
public enum FuzzVerdict {
    /** The payload came back unchanged in the reply. */
    REFLECTED,
    /** The reply matched a known error string that the baseline did not contain. */
    ERROR_MATCH,
    /** The connection closed early instead of a normal reply. */
    CONNECTION_CLOSED,
    /** The reply took longer than the timing threshold past the baseline. */
    TIMING,
    /** The reply differs from the baseline reply, but matches no other signal. */
    DIFFERENTIAL,
    /** No reply and no close arrived before the timeout. */
    NO_REPLY,
    /** The reply matches the baseline. Nothing of note was seen. */
    NONE
}
