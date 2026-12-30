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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.fuzz.FuzzResult;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzVerdict;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Tests the conversion of fuzz verdicts into findings. */
class ScenarioRunnerTest {

    @Test
    void interestingVerdictBecomesAFinding() {
        List<FuzzResult> results =
                List.of(
                        new FuzzResult("CW-1", FuzzVerdict.REFLECTED, "CW-1", 5),
                        new FuzzResult("CW-2", FuzzVerdict.NONE, "ok", 5));

        List<Finding> findings = ScenarioRunner.fuzzFindings(results, 7);

        assertEquals(1, findings.size());
        Finding finding = findings.get(0);
        assertEquals("fuzz-reflected", finding.getCheckId());
        assertEquals(7, finding.getChannelId());
        assertTrue(finding.getEvidence().contains("CW-1"));
    }
}
