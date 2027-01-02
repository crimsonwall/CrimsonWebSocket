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
package com.crimsonwall.crimsonwebsocket.mcp;

import com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket;
import java.util.List;
import java.util.Map;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import net.sf.json.JSONSerializer;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.Extension;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.zaproxy.addon.mcp.ExtensionMcp;

/** Loads only with the MCP add-on. It registers the tools of this add-on. */
public class ExtensionCrimsonWebSocketMcp extends ExtensionAdaptor {

    public static final String NAME = "ExtensionCrimsonWebSocketMcp";

    private McpBridge bridge;

    public ExtensionCrimsonWebSocketMcp() {
        super(NAME);
    }

    @Override
    public List<Class<? extends Extension>> getDependencies() {
        return List.of(ExtensionCrimsonWebSocket.class, ExtensionMcp.class);
    }

    private static <T extends Extension> T extension(Class<T> c) {
        return Control.getSingleton().getExtensionLoader().getExtension(c);
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);
        bridge = new McpBridge(extension(ExtensionMcp.class).getToolRegistry(), "websocket");
        bridge.add(
                "channels",
                "Lists the WebSocket channels.",
                "websocket",
                "read-only",
                Map.of(),
                List.of(),
                args -> McpBridge.view("crimsonwebsocket", "channels", Map.of()));
        bridge.add(
                "frames",
                "Lists the WebSocket frames of one channel.",
                "websocket",
                "read-only",
                Map.of("channelId", "Channel ID", "count", "Number of frames"),
                List.of(),
                args -> McpBridge.view("crimsonwebsocket", "frames", Map.of("channelId", args.getOrDefault("channelId", ""), "count", args.getOrDefault("count", "50"))));
        bridge.add(
                "replay",
                "Sends one captured frame again on its channel.",
                "websocket",
                "changes-state",
                Map.of("id", "Frame ID"),
                List.of("id"),
                args -> replay(args.get("id")));
    }

    /** Replays a frame after a scope check of its channel. */
    private static String replay(String id) throws Exception {
        JSONObject frame =
                find(McpBridge.view("crimsonwebsocket", "frame", Map.of("id", id)), "channelId", null);
        JSONObject channel =
                find(
                        McpBridge.view("crimsonwebsocket", "channels", Map.of()),
                        "url",
                        frame == null ? "" : frame.getString("channelId"));
        if (channel == null) {
            throw new IllegalArgumentException("The frame or its channel is not available");
        }
        // Scope uses the HTTP form of a WebSocket address.
        McpBridge.requireScope(channel.getString("url").replaceFirst("^ws", "http"));
        return McpBridge.action("crimsonwebsocket", "replay", Map.of("id", id));
    }

    /** Finds the first object with the key, and with the ID when one is given. */
    private static JSONObject find(String json, String key, String id) {
        return search(JSONSerializer.toJSON(json), key, id);
    }

    private static JSONObject search(Object node, String key, String id) {
        if (node instanceof JSONObject o) {
            if (o.containsKey(key) && (id == null || id.equals(o.optString("id")))) {
                return o;
            }
            for (Object value : o.values()) {
                JSONObject found = search(value, key, id);
                if (found != null) {
                    return found;
                }
            }
        } else if (node instanceof JSONArray a) {
            for (Object value : a) {
                JSONObject found = search(value, key, id);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        if (bridge != null) {
            bridge.removeAll();
        }
    }

    @Override
    public String getUIName() {
        return "CrimsonWebSocket MCP support";
    }

    @Override
    public String getDescription() {
        return "Gives AI clients the tools of CrimsonWebSocket.";
    }
}
