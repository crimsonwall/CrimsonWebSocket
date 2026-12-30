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
package com.crimsonwall.crimsonwebsocket.ui;

import java.io.File;
import java.util.prefs.Preferences;

/** Small persisted UI preferences: shared channel, profile, active tab and export folder. */
public final class UiPreferences {

    private static final Preferences PREFS =
            Preferences.userNodeForPackage(UiPreferences.class);

    private UiPreferences() {}

    public static int getSelectedChannel() {
        return PREFS.getInt("selectedChannel", -1);
    }

    public static void setSelectedChannel(int channelId) {
        PREFS.putInt("selectedChannel", channelId);
    }

    public static String getProfile() {
        return PREFS.get("profile", "");
    }

    public static void setProfile(String name) {
        if (name != null) {
            PREFS.put("profile", name);
        }
    }

    public static int getTabIndex() {
        return PREFS.getInt("tabIndex", 0);
    }

    public static void setTabIndex(int index) {
        PREFS.putInt("tabIndex", index);
    }

    public static File getExportDirectory() {
        String path = PREFS.get("exportDir", "");
        return path.isBlank() ? null : new File(path);
    }

    public static void setExportDirectory(File directory) {
        if (directory != null) {
            PREFS.put("exportDir", directory.getAbsolutePath());
        }
    }
}
