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

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.crimsonwall.crimsonwebsocket.active.Reply;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Tests every oracle verdict in isolation. */
class ResponseOracleTest {

    private static ResponseOracle oracleWith(List<String> errorStrings, long timingThresholdMs) {
        return new ResponseOracle(new Profile.OracleSettings(errorStrings, timingThresholdMs));
    }

    @Test
    void reflectionWinsWhenPayloadComesBackInTheReply() {
        ResponseOracle oracle = oracleWith(List.of(), 0);
        Reply baseline = Reply.text("ok", 10);
        Reply reply = Reply.text("echo: CW-<script>1</script>", 12);
        FuzzVerdict verdict = oracle.evaluate("CW-<script>1</script>", baseline, reply);
        assertEquals(FuzzVerdict.REFLECTED, verdict);
    }

    @Test
    void errorMatchWinsWhenAReplyCarriesAKnownErrorString() {
        ResponseOracle oracle = oracleWith(List.of("SQLException"), 0);
        Reply baseline = Reply.text("ok", 10);
        Reply reply = Reply.text("CW-SQLException: syntax error near CW-PAYLOAD", 11);
        FuzzVerdict verdict = oracle.evaluate("' OR '1'='1", baseline, reply);
        assertEquals(FuzzVerdict.ERROR_MATCH, verdict);
    }

    @Test
    void connectionClosedWinsWhenTheBaselineStayedOpen() {
        ResponseOracle oracle = oracleWith(List.of(), 0);
        Reply baseline = Reply.text("ok", 10);
        Reply reply = Reply.closed(1006, 5);
        FuzzVerdict verdict = oracle.evaluate("CW-OVERSIZED", baseline, reply);
        assertEquals(FuzzVerdict.CONNECTION_CLOSED, verdict);
    }

    @Test
    void timingWinsWhenTheDelayPassesTheThreshold() {
        ResponseOracle oracle = oracleWith(List.of(), 100);
        Reply baseline = Reply.text("ok", 10);
        Reply reply = Reply.text("ok", 180);
        FuzzVerdict verdict = oracle.evaluate("CW-DELAY", baseline, reply);
        assertEquals(FuzzVerdict.TIMING, verdict);
    }

    @Test
    void differentialWinsWhenTheReplyChangedForNoOtherReason() {
        ResponseOracle oracle = oracleWith(List.of(), 0);
        Reply baseline = Reply.text("ok", 10);
        Reply reply = Reply.text("not ok", 11);
        FuzzVerdict verdict = oracle.evaluate("CW-PAYLOAD", baseline, reply);
        assertEquals(FuzzVerdict.DIFFERENTIAL, verdict);
    }

    @Test
    void noneWhenTheReplyMatchesTheBaseline() {
        ResponseOracle oracle = oracleWith(List.of(), 0);
        Reply baseline = Reply.text("ok", 10);
        Reply reply = Reply.text("ok", 11);
        FuzzVerdict verdict = oracle.evaluate("CW-PAYLOAD", baseline, reply);
        assertEquals(FuzzVerdict.NONE, verdict);
    }

    @Test
    void reflectionIsIgnoredWhenTheBaselineAlsoHoldsThePayload() {
        ResponseOracle oracle = oracleWith(List.of(), 0);
        Reply baseline = Reply.text("{\"ok\":true}", 10);
        Reply reply = Reply.text("{\"ok\":true}", 11);
        assertEquals(FuzzVerdict.NONE, oracle.evaluate("true", baseline, reply));
    }

    @Test
    void changingBaselineCounterDoesNotGiveDifferential() {
        ResponseOracle oracle = oracleWith(List.of(), 1000);
        List<Reply> baselines =
                List.of(
                        Reply.text("{\"ok\":true,\"seq\":1}", 10),
                        Reply.text("{\"ok\":true,\"seq\":2}", 10),
                        Reply.text("{\"ok\":true,\"seq\":3}", 10));
        Reply reply = Reply.text("{\"ok\":true,\"seq\":4}", 10);
        assertEquals(
                java.util.Set.of(FuzzVerdict.NONE),
                oracle.evaluateSignals("a1", baselines, reply));
    }

    @Test
    void errorMarkerAlreadyInBaselineIsIgnoredWithoutCase() {
        ResponseOracle oracle = oracleWith(List.of("syntax error"), 0);
        Reply baseline = Reply.text("help: a Syntax Error shows here", 10);
        Reply reply = Reply.text("help: a Syntax Error shows here", 10);
        assertEquals(FuzzVerdict.NONE, oracle.evaluate("a1", baseline, reply));
    }

    @Test
    void reflectionAndDelayAreBothReported() {
        ResponseOracle oracle = oracleWith(List.of(), 100);
        Reply baseline = Reply.text("ok", 10);
        Reply reply = Reply.text("echo SLOW", 200);
        java.util.Set<FuzzVerdict> signals = oracle.evaluateSignals("SLOW", baseline, reply);
        assertEquals(
                java.util.Set.of(FuzzVerdict.TIMING, FuzzVerdict.REFLECTED, FuzzVerdict.DIFFERENTIAL),
                signals);
    }

    @Test
    void timeoutIsNoReplyNotTiming() {
        ResponseOracle oracle = oracleWith(List.of(), 100);
        Reply baseline = Reply.text("ok", 10);
        Reply reply = Reply.timeout(5000);
        java.util.Set<FuzzVerdict> signals = oracle.evaluateSignals("CW-PAYLOAD", baseline, reply);
        assertEquals(java.util.Set.of(FuzzVerdict.NO_REPLY), signals);
    }

    @Test
    void differentialAloneIsNotInteresting() {
        FuzzResult result =
                new FuzzResult("CW-1", FuzzVerdict.DIFFERENTIAL, "other", 5);
        org.junit.jupiter.api.Assertions.assertFalse(result.isInteresting());
    }
}
