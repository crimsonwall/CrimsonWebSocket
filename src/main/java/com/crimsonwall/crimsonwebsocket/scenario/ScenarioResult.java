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
package com.crimsonwall.crimsonwebsocket.scenario;

import com.crimsonwall.crimsonwebsocket.active.AuthorizationReplayResult;
import com.crimsonwall.crimsonwebsocket.active.HandshakeMatrixRow;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzResult;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import java.util.ArrayList;
import java.util.List;

/**
 * The outcome of one {@link ScenarioRunner} run. Immutable.
 *
 * <p>A result holds every finding raised during the run, every fuzz payload result, the
 * handshake matrix rows and any warnings.
 */
public final class ScenarioResult {

    private final List<Finding> findings;
    private final List<FuzzResult> fuzzResults;
    private final List<String> warnings;
    private final List<HandshakeMatrixRow> matrixRows;
    private final List<AuthorizationReplayResult> authReplayResults;
    private final ScanCoverage coverage;

    /**
     * Creates a result.
     *
     * @param findings findings raised during the run
     * @param fuzzResults fuzz payload results from the run
     */
    public ScenarioResult(List<Finding> findings, List<FuzzResult> fuzzResults) {
        this(findings, fuzzResults, List.of());
    }

    /**
     * Creates a result with run warnings.
     *
     * @param findings findings raised during the run
     * @param fuzzResults fuzz payload results from the run
     * @param warnings conditions that made a check inconclusive or incomplete
     */
    public ScenarioResult(
            List<Finding> findings, List<FuzzResult> fuzzResults, List<String> warnings) {
        this(findings, fuzzResults, warnings, List.of());
    }

    /**
     * Creates a result with matrix rows.
     *
     * @param findings findings raised during the run
     * @param fuzzResults fuzz payload results from the run
     * @param warnings conditions that made a check inconclusive or incomplete
     * @param matrixRows handshake matrix rows with Vulnerable, Not vulnerable or Inconclusive
     */
    public ScenarioResult(
            List<Finding> findings,
            List<FuzzResult> fuzzResults,
            List<String> warnings,
            List<HandshakeMatrixRow> matrixRows) {
        this(findings, fuzzResults, warnings, matrixRows, List.of());
    }

    /**
     * Creates a result with authorization replay rows.
     *
     * @param findings findings raised during the run
     * @param fuzzResults fuzz payload results from the run
     * @param warnings conditions that made a check inconclusive or incomplete
     * @param matrixRows handshake matrix rows
     * @param authReplayResults per-frame two-user replay results
     */
    public ScenarioResult(
            List<Finding> findings,
            List<FuzzResult> fuzzResults,
            List<String> warnings,
            List<HandshakeMatrixRow> matrixRows,
            List<AuthorizationReplayResult> authReplayResults) {
        this(findings, fuzzResults, warnings, matrixRows, authReplayResults, ScanCoverage.empty());
    }

    /**
     * Creates a result with run coverage.
     *
     * @param findings findings raised during the run
     * @param fuzzResults fuzz payload results from the run
     * @param warnings conditions that made a check inconclusive or incomplete
     * @param matrixRows handshake matrix rows
     * @param authReplayResults per-frame two-user replay results
     * @param coverage coverage counters for the run
     */
    public ScenarioResult(
            List<Finding> findings,
            List<FuzzResult> fuzzResults,
            List<String> warnings,
            List<HandshakeMatrixRow> matrixRows,
            List<AuthorizationReplayResult> authReplayResults,
            ScanCoverage coverage) {
        this.findings = new ArrayList<>(findings);
        this.fuzzResults = new ArrayList<>(fuzzResults);
        this.warnings = new ArrayList<>(warnings);
        this.matrixRows = new ArrayList<>(matrixRows);
        this.authReplayResults = new ArrayList<>(authReplayResults);
        this.coverage = coverage == null ? ScanCoverage.empty() : coverage;
    }

    /** Returns the findings raised during the run. */
    public List<Finding> getFindings() {
        return new ArrayList<>(findings);
    }

    /** Returns the fuzz payload results from the run. */
    public List<FuzzResult> getFuzzResults() {
        return new ArrayList<>(fuzzResults);
    }

    /** Returns warnings about checks that could not run or were inconclusive. */
    public List<String> getWarnings() {
        return new ArrayList<>(warnings);
    }

    /** Returns the handshake matrix rows. */
    public List<HandshakeMatrixRow> getMatrixRows() {
        return new ArrayList<>(matrixRows);
    }

    /** Returns the per-frame two-user authorization replay results. */
    public List<AuthorizationReplayResult> getAuthReplayResults() {
        return new ArrayList<>(authReplayResults);
    }

    /** Returns coverage counters for the run. */
    public ScanCoverage getCoverage() {
        return coverage;
    }
}
