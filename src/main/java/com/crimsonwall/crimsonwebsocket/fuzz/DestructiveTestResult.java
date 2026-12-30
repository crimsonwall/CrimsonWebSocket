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
 * The outcome of one destructive test run. Immutable.
 *
 * <p>A destructive test reports how many units it completed (frames sent, or connections made)
 * and a short note on what it observed.
 */
public final class DestructiveTestResult {

    private final String testName;
    private final int completedUnits;
    private final long elapsedMs;
    private final String note;

    /**
     * Creates a result.
     *
     * @param testName the destructive test that ran
     * @param completedUnits frames sent, or connections opened
     * @param elapsedMs time the run took in milliseconds
     * @param note a short note on what the run observed
     */
    public DestructiveTestResult(String testName, int completedUnits, long elapsedMs, String note) {
        this.testName = testName;
        this.completedUnits = completedUnits;
        this.elapsedMs = elapsedMs;
        this.note = note;
    }

    /** Returns the destructive test name. */
    public String getTestName() {
        return testName;
    }

    /** Returns the number of units completed. */
    public int getCompletedUnits() {
        return completedUnits;
    }

    /** Returns the run time in milliseconds. */
    public long getElapsedMs() {
        return elapsedMs;
    }

    /** Returns a short note on what the run observed. */
    public String getNote() {
        return note;
    }
}
