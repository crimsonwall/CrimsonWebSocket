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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import java.util.List;
import org.junit.jupiter.api.Test;

class JsonSchemaInferrerTest {

    private static FrameRecord frame(long id, int channel, String direction, String payload) {
        return new FrameRecord(
                id, channel, direction, 1, 0L, payload.length(), payload, payload, false, null);
    }

    @Test
    void infersTypesRequiredAndOptionalFieldsWithoutKeepingValues() {
        List<FrameRecord> frames =
                List.of(
                        frame(
                                1,
                                2,
                                "c2s",
                                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"get\",\"params\":{\"q\":\"x\"}}"),
                        frame(
                                2,
                                2,
                                "c2s",
                                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"get\",\"params\":{\"q\":\"y\",\"limit\":5}}"),
                        frame(
                                3,
                                2,
                                "s2c",
                                "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}"),
                        frame(
                                4,
                                2,
                                "c2s",
                                "42[\"event\",{\"token\":\"CW-SECRET\",\"count\":1}]"));
        List<JsonSchemaInferrer.Schema> schemas = JsonSchemaInferrer.infer(frames);
        assertEquals(3, schemas.size());
        JsonSchemaInferrer.Schema request =
                schemas.stream()
                        .filter(schema -> "json-rpc".equals(schema.getProtocol()))
                        .filter(schema -> schema.getShape().contains("method=get"))
                        .findFirst()
                        .orElseThrow();
        assertEquals(2, request.getSamples());
        assertEquals(2, request.getDirections().get("c2s"));
        JsonSchemaInferrer.Field q =
                request.getFields().stream()
                        .filter(field -> field.getPath().equals("params.q"))
                        .findFirst()
                        .orElseThrow();
        assertTrue(q.isRequired());
        assertEquals(List.of("string"), q.getTypes());
        JsonSchemaInferrer.Field limit =
                request.getFields().stream()
                        .filter(field -> field.getPath().equals("params.limit"))
                        .findFirst()
                        .orElseThrow();
        assertFalse(limit.isRequired());
        assertEquals(List.of("number"), limit.getTypes());
        assertTrue(request.toJson().contains("\"required\":true"));
        assertFalse(request.toJson().contains("CW-SECRET"));
        assertFalse(request.toJson().contains("\"x\""));
        JsonSchemaInferrer.Schema socket =
                schemas.stream()
                        .filter(schema -> "socket.io".equals(schema.getProtocol()))
                        .findFirst()
                        .orElseThrow();
        assertTrue(socket.toJson().contains("\"token\""));
        assertFalse(socket.toJson().contains("CW-SECRET"));
    }

    @Test
    void ignoresNonJsonAndHandlesNullInput() {
        assertTrue(JsonSchemaInferrer.infer(null).isEmpty());
        assertTrue(
                JsonSchemaInferrer.infer(
                                List.of(
                                        frame(1, 1, "c2s", "plain text"),
                                        frame(2, 1, "c2s", "42[\"event\",oops]")))
                        .isEmpty());
    }

    @Test
    void arrayElementPathIsOptionalWhenAnotherSampleHasEmptyArray() {
        List<FrameRecord> frames =
                List.of(
                        frame(1, 1, "c2s", "{\"items\":[{\"a\":1},\"x\"]}"),
                        frame(2, 1, "c2s", "{\"items\":[]}"));
        JsonSchemaInferrer.Schema schema = JsonSchemaInferrer.infer(frames).get(0);
        assertEquals(2, schema.getSamples());
        JsonSchemaInferrer.Field item =
                schema.getFields().stream()
                        .filter(field -> field.getPath().equals("items[]"))
                        .findFirst()
                        .orElseThrow();
        assertFalse(item.isRequired());
        assertEquals(1, item.getCount());
        assertTrue(item.getTypes().contains("object"));
        assertTrue(item.getTypes().contains("string"));
    }
}
