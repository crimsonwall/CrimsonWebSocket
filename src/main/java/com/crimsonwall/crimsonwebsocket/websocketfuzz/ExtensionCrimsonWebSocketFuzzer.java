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
package com.crimsonwall.crimsonwebsocket.websocketfuzz;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;

/**
 * Registers the CrimsonWebSocket mutation processor with ZAP's WebSocket Fuzzer. This extension
 * is loaded only when the Fuzzer add-on is present. The restricted WebSocket fuzzer interfaces
 * are implemented through {@link RestrictedFuzzerAdapter}.
 */
public class ExtensionCrimsonWebSocketFuzzer extends ExtensionAdaptor {

    public static final String NAME = "ExtensionCrimsonWebSocketFuzzer";
    private static final Logger LOGGER =
            LogManager.getLogger(ExtensionCrimsonWebSocketFuzzer.class);

    private RestrictedFuzzerAdapter adapter;

    public ExtensionCrimsonWebSocketFuzzer() {
        super(NAME);
        setI18nPrefix("crimsonwebsocket");
    }

    @Override
    public void hook(ExtensionHook hook) {
        super.hook(hook);
        attach();
    }

    @Override
    public void postInit() {
        super.postInit();
        attach();
    }

    private synchronized void attach() {
        if (adapter != null) {
            return;
        }
        adapter = RestrictedFuzzerAdapter.attach();
    }

    private synchronized void detach() {
        if (adapter == null) {
            return;
        }
        adapter.detach();
        adapter = null;
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        detach();
        super.unload();
    }

    @Override
    public String getUIName() {
        return "Crimson WebSocket Fuzzer";
    }

    @Override
    public String getDescription() {
        return "Adds the Crimson WebSocket structural mutation processor to the WebSocket Fuzzer.";
    }
}
