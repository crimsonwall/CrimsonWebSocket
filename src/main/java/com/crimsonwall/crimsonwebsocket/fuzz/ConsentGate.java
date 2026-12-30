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

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Guards destructive tests behind an explicit consent flag.
 *
 * <p>A destructive test can harm a live target: a frame flood, an oversized frame, or socket
 * exhaustion. This gate defaults to closed. Only a caller that builds a gate with
 * {@code destructiveAllowed} set to true can run a destructive test. There is no other way to
 * open the gate.
 */
public final class ConsentGate {

    private static final Logger LOGGER = LogManager.getLogger(ConsentGate.class);

    private final boolean destructiveAllowed;

    /**
     * Creates a gate.
     *
     * @param destructiveAllowed true only when the operator gave explicit consent for
     *     destructive tests
     */
    public ConsentGate(boolean destructiveAllowed) {
        this.destructiveAllowed = destructiveAllowed;
    }

    /** Returns a gate that refuses every destructive test. */
    public static ConsentGate closed() {
        return new ConsentGate(false);
    }

    /** Returns true when destructive tests may run. */
    public boolean isDestructiveAllowed() {
        return destructiveAllowed;
    }

    /**
     * Checks consent before a destructive test runs.
     *
     * <p>This logs the test name at warn level when it allows the test to proceed. It throws
     * when consent was not given.
     *
     * @param testName the destructive test about to run, for the log and the error
     * @throws IllegalStateException when the gate is closed
     */
    public void requireConsent(String testName) {
        if (!destructiveAllowed) {
            throw new IllegalStateException(
                    "destructive test '"
                            + testName
                            + "' needs explicit consent; the consent flag is off");
        }
        LOGGER.warn("running destructive test '{}' with explicit consent", testName);
    }
}
