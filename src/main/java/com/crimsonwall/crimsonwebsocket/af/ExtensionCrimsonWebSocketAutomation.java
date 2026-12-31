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
package com.crimsonwall.crimsonwebsocket.af;

import com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket;
import java.util.List;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.Extension;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.zaproxy.addon.automation.ExtensionAutomation;

/**
 * Registers the scenario job with the Automation Framework.
 *
 * <p>ZAP loads this extension only when the automation add-on is present. The main extension
 * does not use any automation class. So CrimsonWebSocket loads without the automation add-on.
 */
public class ExtensionCrimsonWebSocketAutomation extends ExtensionAdaptor {

    private static final Logger LOGGER =
            LogManager.getLogger(ExtensionCrimsonWebSocketAutomation.class);

    /** Name of this extension. */
    public static final String NAME = "ExtensionCrimsonWebSocketAutomation";

    private ScenarioAutomationJob job;

    /** Creates the extension. */
    public ExtensionCrimsonWebSocketAutomation() {
        super(NAME);
    }

    @Override
    public List<Class<? extends Extension>> getDependencies() {
        return List.of(ExtensionAutomation.class, ExtensionCrimsonWebSocket.class);
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void postInit() {
        super.postInit();
        ExtensionAutomation automation =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionAutomation.class);
        ExtensionCrimsonWebSocket main =
                Control.getSingleton()
                        .getExtensionLoader()
                        .getExtension(ExtensionCrimsonWebSocket.class);
        // Do nothing when a needed extension is missing.
        if (automation == null || main == null) {
            LOGGER.warn("Automation Framework job is not registered: a needed extension is missing");
            return;
        }
        job = new ScenarioAutomationJob(main);
        automation.registerAutomationJob(job);
    }

    @Override
    public void unload() {
        ExtensionAutomation automation =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionAutomation.class);
        if (automation != null && job != null) {
            automation.unregisterAutomationJob(job);
        }
        job = null;
        super.unload();
    }

    @Override
    public String getDescription() {
        return "Automation Framework job for Crimson WebSocket scenarios.";
    }
}
