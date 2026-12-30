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

import com.crimsonwall.crimsonwebsocket.analyze.ProfilePaths;
import com.crimsonwall.crimsonwebsocket.fuzz.ConsentGate;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import com.crimsonwall.crimsonwebsocket.profile.ProfileLoader;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioOptions;
import java.io.IOException;

/**
 * Plain helpers for the Automation Framework job.
 *
 * <p>This class has no import of the automation add-on. So it loads and tests without that
 * add-on.
 */
public final class ScenarioJobSupport {

    /** Name of the bundled default profile. */
    public static final String DEFAULT_PROFILE = "owasp-default";

    private ScenarioJobSupport() {}

    /**
     * Loads a profile for a job.
     *
     * @param profile a file name in the profile directory, or null or blank for the default
     * @return the profile
     * @throws IOException when the profile cannot be read
     * @throws IllegalArgumentException when the path leaves the profile directory
     */
    public static Profile loadProfile(String profile) throws IOException {
        if (profile == null || profile.isBlank()) {
            return ProfileLoader.fromResource(DEFAULT_PROFILE);
        }
        return ProfileLoader.fromFile(ProfilePaths.resolve(ProfilePaths.defaultRoot(), profile));
    }

    /**
     * Builds the scenario options from the job parameters. A null value uses the default.
     *
     * @param runCswsh true to run the handshake matrix
     * @param runTransport true to run the transport check
     * @param runAuthReplay true to run the authorization replay
     * @param sensitiveDataExpected true when the channel carries sensitive data
     * @param destructiveConsent true only when the plan gives consent for destructive tests
     * @param credentialHeader the header that carries the credential
     * @param foreignCredentialValue the test credential of another user
     * @return the options
     */
    public static ScenarioOptions buildOptions(
            Boolean runCswsh,
            Boolean runTransport,
            Boolean runAuthReplay,
            Boolean sensitiveDataExpected,
            Boolean destructiveConsent,
            String credentialHeader,
            String foreignCredentialValue) {
        ScenarioOptions.Builder builder =
                ScenarioOptions.builder()
                        .runCswsh(runCswsh == null || runCswsh)
                        .runTransport(runTransport == null || runTransport)
                        .runAuthReplay(runAuthReplay == null || runAuthReplay)
                        .sensitiveDataExpected(Boolean.TRUE.equals(sensitiveDataExpected))
                        .consentGate(new ConsentGate(Boolean.TRUE.equals(destructiveConsent)));
        if (credentialHeader != null && !credentialHeader.isBlank()) {
            builder.credentialHeader(credentialHeader);
        }
        if (foreignCredentialValue != null && !foreignCredentialValue.isEmpty()) {
            builder.foreignCredentialValue(foreignCredentialValue);
        }
        return builder.build();
    }
}
