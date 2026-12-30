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
package com.crimsonwall.crimsonwebsocket.profile;

import com.crimsonwall.crimsonwebsocket.JsonText;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Reads a {@link Profile} from JSON. The source is a file or a bundled resource.
 *
 * <p>The loader validates the shape and throws a clear error on a bad profile.
 */
public final class ProfileLoader {

    /** Folder of bundled profiles on the class path. */
    private static final String RESOURCE_DIR =
            "/com/crimsonwall/crimsonwebsocket/resources/profiles/";

    /** Allowed characters in a bundled profile name. */
    private static final java.util.regex.Pattern RESOURCE_NAME =
            java.util.regex.Pattern.compile("[A-Za-z0-9._-]+");

    /** Current profile schema version. */
    public static final int SCHEMA_VERSION = 1;

    private static final Set<String> TOP_LEVEL_FIELDS =
            Set.of(
                    "name",
                    "schemaVersion",
                    "payloadSets",
                    "checks",
                    "oracle",
                    "include",
                    "includes");

    private static final Map<String, Set<String>> CHECK_PARAMS = new LinkedHashMap<>();

    static {
        Set<String> shared = Set.of("severity", "title", "cwe", "wasc");
        CHECK_PARAMS.put("transport", union(shared, Set.of("requireTls")));
        CHECK_PARAMS.put("regexFrame", union(shared, Set.of("pattern", "direction")));
        CHECK_PARAMS.put("echoSecret", union(shared, Set.of("pattern")));
        CHECK_PARAMS.put("largeFrame", union(shared, Set.of("maxLength")));
        CHECK_PARAMS.put("jsonUniquePerChannel", union(shared, Set.of("where", "paths")));
        CHECK_PARAMS.put(
                "jsonReplyMismatch",
                union(shared, Set.of("requestWhere", "replyWhere", "fields", "caseSensitive")));
        CHECK_PARAMS.put(
                "jsonReplyReuse",
                union(
                        shared,
                        Set.of(
                                "requestWhere",
                                "replyWhere",
                                "requestPaths",
                                "replyPaths",
                                "caseSensitive")));
        CHECK_PARAMS.put(
                "jsonShapeAccepted",
                union(
                        shared,
                        Set.of(
                                "requestWhere",
                                "path",
                                "pattern",
                                "refuseWhere",
                                "acceptWhere")));
    }

    private static Set<String> union(Set<String> first, Set<String> second) {
        Set<String> out = new LinkedHashSet<>(first);
        out.addAll(second);
        return Set.copyOf(out);
    }

    private ProfileLoader() {}

    /**
     * Loads a profile from a JSON string.
     *
     * @param json the profile JSON
     * @return the profile
     * @throws IllegalArgumentException when the JSON is not a valid profile
     */
    public static Profile fromJson(String json) {
        return parse(json, null, new LinkedHashSet<>());
    }

    /**
     * Loads a profile from a file path.
     *
     * @param path the file path
     * @return the profile
     * @throws IOException when the file cannot be read
     * @throws IllegalArgumentException when the file is not a valid profile
     */
    public static Profile fromFile(Path path) throws IOException {
        return loadFile(path, new LinkedHashSet<>());
    }

    private static Profile loadFile(Path path, Set<String> visiting) throws IOException {
        Path absolute = path.toAbsolutePath().normalize();
        String key = "file:" + absolute;
        if (!visiting.add(key)) {
            throw new IllegalArgumentException("profile include cycle at " + absolute);
        }
        try {
            String json = Files.readString(absolute, StandardCharsets.UTF_8);
            return parse(json, absolute.getParent(), visiting);
        } finally {
            visiting.remove(key);
        }
    }

    /**
     * Loads a bundled profile by name.
     *
     * @param resourceName the profile name without the .json suffix
     * @return the profile
     * @throws IOException when the resource is missing or cannot be read
     * @throws IllegalArgumentException when the resource is not a valid profile
     */
    public static Profile fromResource(String resourceName) throws IOException {
        return loadResource(resourceName, new LinkedHashSet<>());
    }

    private static Profile loadResource(String resourceName, Set<String> visiting)
            throws IOException {
        String clean = resourceName;
        if (clean != null && clean.endsWith(".json")) {
            clean = clean.substring(0, clean.length() - 5);
        }
        if (clean == null
                || clean.isBlank()
                || !RESOURCE_NAME.matcher(clean).matches()
                || clean.contains("..")) {
            throw new IllegalArgumentException("bad bundled profile name: " + resourceName);
        }
        String key = "resource:" + clean;
        if (!visiting.add(key)) {
            throw new IllegalArgumentException("profile include cycle at " + clean);
        }
        try {
            String path = RESOURCE_DIR + clean + ".json";
            try (InputStream in = ProfileLoader.class.getResourceAsStream(path)) {
                if (in == null) {
                    throw new IOException("no bundled profile at " + path);
                }
                String json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                return parse(json, null, visiting);
            }
        } finally {
            visiting.remove(key);
        }
    }

    private static Profile parse(String json, Path baseDir, Set<String> visiting) {
        JsonText.Node root;
        try {
            root = JsonText.parse(json);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("profile must be a JSON object", e);
        }
        if (!root.isObject()) {
            throw new IllegalArgumentException("profile must be a JSON object");
        }
        List<String> errors = new ArrayList<>();
        for (JsonText.Entry entry : root.getEntries()) {
            if (!TOP_LEVEL_FIELDS.contains(entry.getKey())) {
                errors.add("unknown top-level field: " + entry.getKey());
            }
        }
        JsonText.Node versionNode = root.get("schemaVersion");
        if (versionNode != null && !versionNode.isNull()) {
            Integer version = JsonText.integer(versionNode);
            if (version == null) {
                errors.add("schemaVersion must be an integer");
            } else if (version != SCHEMA_VERSION) {
                errors.add(
                        "unsupported schemaVersion "
                                + version
                                + " (supported: "
                                + SCHEMA_VERSION
                                + ")");
            }
        }
        JsonText.Node nameNode = root.get("name");
        if (nameNode == null || !nameNode.isString()) {
            errors.add("profile needs a name");
        }
        String name = nameNode == null ? "" : JsonText.string(nameNode);
        if (name == null || name.isBlank()) {
            if (!errors.contains("profile needs a name")) {
                errors.add("profile needs a name");
            }
        }
        List<String> includes = readIncludes(root);
        List<Profile> includedProfiles = new ArrayList<>();
        for (String include : includes) {
            try {
                Profile loaded = resolveInclude(include, baseDir, visiting);
                includedProfiles.add(loaded);
            } catch (IOException e) {
                errors.add("cannot read included profile " + include + ": " + e.getMessage());
            } catch (IllegalArgumentException e) {
                errors.add("include " + include + ": " + e.getMessage());
            }
        }
        Map<String, List<String>> payloadSets = new LinkedHashMap<>();
        Map<String, Profile.CheckDef> checkMap = new LinkedHashMap<>();
        Profile.OracleSettings oracle = null;
        for (Profile included : includedProfiles) {
            payloadSets.putAll(included.getPayloadSets());
            for (Profile.CheckDef check : included.getChecks()) {
                checkMap.put(check.getId(), check);
            }
        }
        try {
            payloadSets.putAll(readPayloadSets(root));
        } catch (IllegalArgumentException e) {
            errors.add(e.getMessage());
        }
        try {
            for (Profile.CheckDef check : readChecks(root, errors)) {
                checkMap.put(check.getId(), check);
            }
        } catch (IllegalArgumentException e) {
            errors.add(e.getMessage());
        }
        List<Profile.CheckDef> checks = new ArrayList<>(checkMap.values());
        try {
            if (root.get("oracle") != null && !root.get("oracle").isNull()) {
                oracle = readOracle(root);
            }
        } catch (IllegalArgumentException e) {
            errors.add(e.getMessage());
        }
        if (!errors.isEmpty()) {
            throw new IllegalArgumentException(String.join("; ", errors));
        }
        return new Profile(name, payloadSets, checks, oracle);
    }

    private static List<String> readIncludes(JsonText.Node root) {
        List<String> out = new ArrayList<>();
        JsonText.Node include = root.get("include");
        JsonText.Node includes = root.get("includes");
        addIncludeNode(include, out);
        addIncludeNode(includes, out);
        return out;
    }

    private static void addIncludeNode(JsonText.Node node, List<String> out) {
        if (node == null || node.isNull()) {
            return;
        }
        if (node.isString()) {
            String value = JsonText.string(node);
            if (value != null && !value.isBlank()) {
                out.add(value.trim());
            }
            return;
        }
        if (node.isArray()) {
            for (JsonText.Node item : node.getElements()) {
                if (item.isString()) {
                    String value = JsonText.string(item);
                    if (value != null && !value.isBlank()) {
                        out.add(value.trim());
                    }
                }
            }
            return;
        }
        throw new IllegalArgumentException("include must be a string or array of strings");
    }

    private static Profile resolveInclude(String include, Path baseDir, Set<String> visiting)
            throws IOException {
        if (include == null || include.isBlank()) {
            throw new IllegalArgumentException("empty include");
        }
        if (baseDir != null) {
            Path candidate = Path.of(include);
            if (candidate.isAbsolute() || include.contains("..")) {
                throw new IllegalArgumentException("include path must stay beside the profile");
            }
            Path resolved = baseDir.resolve(candidate).normalize();
            if (!resolved.startsWith(baseDir.toAbsolutePath().normalize())) {
                throw new IllegalArgumentException("include path must stay beside the profile");
            }
            if (Files.isRegularFile(resolved)) {
                return loadFile(resolved, visiting);
            }
        }
        return loadResource(include, visiting);
    }

    private static Map<String, List<String>> readPayloadSets(JsonText.Node root) {
        Map<String, List<String>> sets = new LinkedHashMap<>();
        JsonText.Node objectNode = root.get("payloadSets");
        if (objectNode == null || objectNode.isNull()) {
            return sets;
        }
        if (!objectNode.isObject()) {
            throw new IllegalArgumentException("payloadSets must be an object");
        }
        for (JsonText.Entry entry : objectNode.getEntries()) {
            String key = entry.getKey();
            JsonText.Node arrayNode = entry.getValue();
            if (!arrayNode.isArray()) {
                throw new IllegalArgumentException("payload set " + key + " must be an array");
            }
            List<String> values = new ArrayList<>();
            for (JsonText.Node item : arrayNode.getElements()) {
                if (item.isString()) {
                    String value = JsonText.string(item);
                    if (value != null && value.startsWith("@zap-fuzzer:")) {
                        values.addAll(loadZapFuzzerFile(value.substring("@zap-fuzzer:".length())));
                    } else if (value != null) {
                        values.add(value);
                    }
                } else {
                    throw new IllegalArgumentException(
                            "payload set " + key + " must hold strings");
                }
            }
            sets.put(key, values);
        }
        return sets;
    }

    /** Loads a line-based payload file from the ZAP fuzzer directory. */
    private static List<String> loadZapFuzzerFile(String name) {
        String clean = name == null ? "" : name.trim();
        if (clean.isEmpty()
                || clean.contains("..")
                || clean.startsWith("/")
                || clean.startsWith("\\")) {
            throw new IllegalArgumentException("bad fuzzer payload file name: " + name);
        }
        String home = org.parosproxy.paros.Constant.getZapHome();
        Path root =
                Path.of(home == null ? System.getProperty("user.home") : home);
        List<Path> candidates =
                List.of(
                        root.resolve("fuzzers").resolve(clean),
                        root.resolve("fuzzer").resolve(clean),
                        root.resolve("fuzz").resolve(clean));
        for (Path candidate : candidates) {
            if (Files.isRegularFile(candidate)) {
                try {
                    List<String> out = new ArrayList<>();
                    for (String line : Files.readAllLines(candidate, StandardCharsets.UTF_8)) {
                        if (!line.isBlank()) {
                            out.add(line);
                        }
                    }
                    return out;
                } catch (IOException e) {
                    throw new IllegalArgumentException(
                            "cannot read fuzzer payload file " + clean + ": " + e.getMessage(), e);
                }
            }
        }
        throw new IllegalArgumentException("fuzzer payload file is not in ZAP home: " + clean);
    }

    private static List<Profile.CheckDef> readChecks(JsonText.Node root, List<String> errors) {
        List<Profile.CheckDef> checks = new ArrayList<>();
        JsonText.Node arrayNode = root.get("checks");
        if (arrayNode == null || arrayNode.isNull()) {
            return checks;
        }
        if (!arrayNode.isArray()) {
            throw new IllegalArgumentException("checks must be an array");
        }
        Set<String> ids = new LinkedHashSet<>();
        int i = 0;
        for (JsonText.Node item : arrayNode.getElements()) {
            if (!item.isObject()) {
                throw new IllegalArgumentException("check " + i + " must be an object");
            }
            String id = JsonText.string(item.get("id"));
            if (id == null || id.isBlank()) {
                throw new IllegalArgumentException("check " + i + " needs an id");
            }
            if (!ids.add(id)) {
                errors.add("duplicate check id: " + id);
            }
            String kind = JsonText.string(item.get("kind"));
            if (kind == null || kind.isBlank()) {
                throw new IllegalArgumentException("check " + id + " needs a kind");
            }
            Map<String, String> params = new LinkedHashMap<>();
            JsonText.Node paramsNode = item.get("params");
            if (paramsNode != null && !paramsNode.isNull()) {
                if (!paramsNode.isObject()) {
                    throw new IllegalArgumentException(
                            "check " + id + " params must be an object");
                }
                Set<String> allowed = CHECK_PARAMS.get(kind);
                for (JsonText.Entry param : paramsNode.getEntries()) {
                    if (allowed != null && !allowed.contains(param.getKey())) {
                        errors.add(
                                "check "
                                        + id
                                        + " has unknown parameter "
                                        + param.getKey()
                                        + " for kind "
                                        + kind);
                    }
                    String value = JsonText.string(param.getValue());
                    if (value == null) {
                        throw new IllegalArgumentException(
                                "check " + id + " parameter " + param.getKey()
                                        + " must be a string");
                    }
                    params.put(param.getKey(), value);
                }
            }
            checks.add(new Profile.CheckDef(id, kind, params));
            i++;
        }
        return checks;
    }

    private static Profile.OracleSettings readOracle(JsonText.Node root) {
        List<String> errorStrings = new ArrayList<>();
        long timingThresholdMs = 0;
        JsonText.Node oracle = root.get("oracle");
        if (oracle != null && !oracle.isNull()) {
            if (!oracle.isObject()) {
                throw new IllegalArgumentException("oracle must be an object");
            }
            JsonText.Node errors = oracle.get("errorStrings");
            if (errors != null && !errors.isNull()) {
                if (!errors.isArray()) {
                    throw new IllegalArgumentException("oracle errorStrings must be an array");
                }
                for (JsonText.Node item : errors.getElements()) {
                    if (!item.isString()) {
                        throw new IllegalArgumentException(
                                "oracle errorStrings must hold strings");
                    }
                    errorStrings.add(JsonText.string(item));
                }
            }
            JsonText.Node threshold = oracle.get("timingThresholdMs");
            if (threshold != null && !threshold.isNull()) {
                try {
                    timingThresholdMs = Long.parseLong(threshold.getRaw().trim());
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException(
                            "oracle timingThresholdMs must be a number", e);
                }
            }
        }
        return new Profile.OracleSettings(errorStrings, timingThresholdMs);
    }

    /** Returns the allowed parameter names for a check kind, or null for an unknown kind. */
    public static Set<String> allowedParams(String kind) {
        return CHECK_PARAMS.get(kind == null ? "" : kind.toLowerCase(Locale.ROOT));
    }

    /** Returns the profile names available as bundled resources and in the user directory. */
    public static List<String> listAvailable() {
        Set<String> names = new LinkedHashSet<>();
        names.add("owasp-default");
        try {
            Path dir = com.crimsonwall.crimsonwebsocket.analyze.ProfilePaths.defaultRoot();
            if (Files.isDirectory(dir)) {
                try (java.util.stream.Stream<Path> stream = Files.list(dir)) {
                    stream.filter(Files::isRegularFile)
                            .map(p -> p.getFileName().toString())
                            .filter(name -> name.endsWith(".json"))
                            .map(name -> name.substring(0, name.length() - 5))
                            .sorted()
                            .forEach(names::add);
                }
            }
        } catch (RuntimeException | IOException ignored) {
            // Only bundled names are listed when the directory cannot be read.
        }
        return List.copyOf(names);
    }
}
