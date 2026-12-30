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

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.core.FindingSink;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

/**
 * A registry of check kinds. It runs the checks that a profile selects.
 *
 * <p>A profile check has a kind. The engine looks up the kind and builds the check. The checks
 * do not know any target protocol. A profile carries the target data.
 */
public final class CheckEngine {

    /** Builds a check from a profile definition. It may throw {@link IllegalArgumentException}. */
    public interface Factory extends Function<Profile.CheckDef, Check> {}

    private final Map<String, Factory> factories = new ConcurrentHashMap<>();

    /** Creates an engine with no kinds. */
    public CheckEngine() {}

    /**
     * Creates an engine with the generic kinds.
     *
     * @return a new engine
     */
    public static CheckEngine withDefaults() {
        CheckEngine engine = new CheckEngine();
        GenericChecks.registerAll(engine);
        JsonChecks.registerAll(engine);
        return engine;
    }

    /**
     * Adds a check kind. An existing kind with the same name is replaced.
     *
     * @param kind the kind name
     * @param factory the factory for the kind
     */
    public void register(String kind, Factory factory) {
        factories.put(kind, factory);
    }

    /**
     * Returns whether a kind is known.
     *
     * @param kind the kind name
     * @return true when a factory exists
     */
    public boolean supports(String kind) {
        return factories.containsKey(kind);
    }

    /**
     * Builds one check from a definition.
     *
     * @param def the check definition
     * @return the check, or null when the kind is not known
     * @throws IllegalArgumentException when the definition is not valid
     */
    public Check build(Profile.CheckDef def) {
        Factory factory = factories.get(def.getKind());
        return factory == null ? null : factory.apply(def);
    }

    /**
     * Runs the checks of a profile.
     *
     * @param profile the profile that selects the checks
     * @param frames frames in capture order
     * @param channelUrls channel id to URL; may be empty
     * @param sink the sink that gets each finding
     * @return one result for each check definition
     */
    public List<CheckResult> run(
            Profile profile,
            List<FrameRecord> frames,
            Map<Integer, String> channelUrls,
            FindingSink sink) {
        CheckContext context = new CheckContext(frames, channelUrls);
        List<CheckResult> results = new ArrayList<>();
        for (Profile.CheckDef def : profile.getChecks()) {
            results.add(runOne(def, context, sink));
        }
        return results;
    }

    private CheckResult runOne(Profile.CheckDef def, CheckContext context, FindingSink sink) {
        Factory factory = factories.get(def.getKind());
        if (factory == null) {
            return new CheckResult(
                    def.getId(),
                    def.getKind(),
                    CheckResult.SKIP,
                    "unknown check kind " + def.getKind(),
                    List.of());
        }
        List<Finding> found = new ArrayList<>();
        try {
            Check check = factory.apply(def);
            check.run(
                    context,
                    finding -> {
                        found.add(finding);
                        sink.add(finding);
                    });
        } catch (RuntimeException e) {
            return new CheckResult(
                    def.getId(), def.getKind(), CheckResult.ERROR, e.getMessage(), found);
        }
        return new CheckResult(def.getId(), def.getKind(), statusOf(found), detailOf(found), found);
    }

    private static String statusOf(List<Finding> found) {
        if (found.isEmpty()) {
            return CheckResult.PASS;
        }
        for (Finding finding : found) {
            if (finding.getSeverity() != Severity.INFO) {
                return CheckResult.FAIL;
            }
        }
        return CheckResult.OBSERVE;
    }

    private static String detailOf(List<Finding> found) {
        if (found.isEmpty()) {
            return "no finding";
        }
        return found.size() + " finding(s), first: " + found.get(0).getTitle();
    }
}
