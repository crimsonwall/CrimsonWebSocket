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
package com.crimsonwall.crimsonwebsocket.core;

import java.awt.Component;
import javax.swing.Icon;

/**
 * Adds feature tabs to the main panel. Each workstream adds its own tabs.
 *
 * <p>The main panel implements this interface. No workstream edits the tab list of the other.
 */
@FunctionalInterface
public interface FeatureTabHost {

    /** A host that ignores every tab. Use it when ZAP runs without a view. */
    FeatureTabHost NO_OP = (title, icon, body) -> {};

    /**
     * Adds one tab to the panel.
     *
     * @param title tab title
     * @param icon tab icon, or null
     * @param body tab content
     */
    void addFeatureTab(String title, Icon icon, Component body);
}
