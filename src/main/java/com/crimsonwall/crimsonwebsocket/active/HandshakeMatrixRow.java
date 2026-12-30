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
package com.crimsonwall.crimsonwebsocket.active;

import com.crimsonwall.crimsonwebsocket.model.Finding;

/** One row of the handshake test matrix: the variant, the verdict and the observed outcome. */
public final class HandshakeMatrixRow {

    /** The verdict for one handshake variant. */
    public enum Verdict {
        VULNERABLE,
        NOT_VULNERABLE,
        INCONCLUSIVE
    }

    private final String variant;
    private final Verdict verdict;
    private final String detail;
    private final int statusCode;
    private final Finding finding;

    /**
     * Creates a matrix row.
     *
     * @param variant short variant name
     * @param verdict verdict
     * @param detail observed outcome text
     * @param statusCode HTTP status code when known, or -1
     * @param finding the finding for a vulnerable variant, or null
     */
    public HandshakeMatrixRow(
            String variant,
            Verdict verdict,
            String detail,
            int statusCode,
            Finding finding) {
        this.variant = variant;
        this.verdict = verdict;
        this.detail = detail == null ? "" : detail;
        this.statusCode = statusCode;
        this.finding = finding;
    }

    public String getVariant() {
        return variant;
    }

    public Verdict getVerdict() {
        return verdict;
    }

    public String getDetail() {
        return detail;
    }

    public int getStatusCode() {
        return statusCode;
    }

    public Finding getFinding() {
        return finding;
    }
}
