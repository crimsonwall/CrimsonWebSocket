# Crimson WebSocket

A ZAP add-on for **protocol-agnostic WebSocket testing**. It captures every frame in both
directions, applies data-driven mutation rules, and injects or replays frames into a live
channel. It is the capture and mutation layer; the target profile and scenario driver live beside
it and are not tied to any one service.

The add-on does not assume JSON, a particular frame type, an identifier name or an
authentication scheme. Match rules use direction, opcode, channel, regular expression or a
JSON field; actions use a JSON path or a regular expression replacement.

## Features

- **Capture** every `WebSocketSenderListener` frame with channel, direction, opcode, timestamp,
  length, payload and a mutation flag. Binary frames keep their raw bytes. A bounded in-memory
  ring keeps the most recent frames, and the session database keeps a bounded history.
- **Mutate** frames in flight with rules:
  - `setJson`: set a JSON field by dot path or array index. Set `rawJson: true` for a typed
    value.
  - `removeJson`: remove a JSON field by path.
  - `regexReplace`: replace text with a regular expression.
  - `prefix` / `append`: add text around the payload.
  - `count` limits the number of frames the rule changes.
- **Inject** a text or binary frame into a channel in either direction. The API takes text or
  base64 bytes.
- **Replay** a captured text or binary frame, in its original direction or the opposite
  direction.
- **Inspect** channels, frames, the current rules and capture state through the ZAP API.
- **Clear** frames or rules between scenarios.

## Analysis and active testing

- **Passive scan**: the payload checks of the loaded profile run on each new frame. When the
  WebSocket add-on exposes its passive scanner manager, a native `WebSocketPassiveScanner` is
  registered and enabled so checks appear in ZAP's WebSocket passive scan settings and raise
  native WebSocket alerts through `WebSocketScanHelper`. If native registration is unavailable
  the built-in worker thread remains as fallback. A box on the Checks tab still toggles scanning.
- **Findings**: the Findings tab lists passive, active, fuzz and check findings with a count,
  severity and a link to the frame. Findings equal on issue, channel and evidence raise one
  alert and keep a count.
- **Export**: the Checks and Findings tabs write findings as CSV, JSON, SARIF 2.1.0 or JUnit
  XML and ask before replacing a file. The API action `exportFindings` returns the same formats
  as text for CI pipelines.
- **Active tests**: select a captured channel in the CW Active Tests tab. The add-on builds the
  baseline handshake (Origin, Cookie, token headers) from the captured upgrade request. Closed
  channels keep their handshake; a `channelId` without a handshake is refused. If the target
  host, port or scheme changes, captured credentials and Origin are dropped. The API actions
  `activeTest`, `fuzz`, `runScenario` and `destructiveTest` do the same when given `channelId`.
  Active tests accept `insecureTls=true` for lab targets with self-signed certificates.
- **Transport**: inside ZAP, active connections use ZAP's native WebSocket client stack
  (`HandshakeConfig` + `ServerConnectionEstablisher` + `WebSocketProxy.sendAndNotify`), so ZAP
  proxy, TLS/PKI, mode, scope and history settings apply. The logout HTTP request also uses
  ZAP's `HttpSender` in that mode. The built-in raw client remains for unit tests, deliberate
  wire-level tests and explicit `insecureTls=true` lab targets.
- **Role matrix**: in addition to the single `foreignCredentialValue`, a test can pass
  `roleCredentials` as a JSON array of `{name, header, value}` objects. Each role gets its own
  replay, per-frame authorization rows, role-specific findings and masked credential evidence.
  The Active Tests tab has a role JSON field, and the automation job accepts `roleCredentials`.
- **Safety**: Safe mode refuses active tests and fuzzing. Protected mode refuses targets outside
  the ZAP session scope.
- **Correlated replies**: active tests and fuzzing match replies to the request by protocol
  correlation id (JSON-RPC, GraphQL-WS, SignalR, Socket.IO, STOMP and common JSON id fields).
  Notifications and replies for other ids are set aside; plain replies without an id still
  work. Messages that did not match are available as unsolicited events.
- **Fuzz**: interesting oracle verdicts become findings and alerts. Each payload set opens a
  fresh session. The oracle compares reflection against the baseline, uses a median of three
  baseline samples, and stops when the server closes the connection.
- **Mutation fuzzing**: optional structural mutations apply type confusion, field removal, null
  replacement, unknown-field insertion or duplicate-key insertion to JSON and protocol-framed
  messages. Enable `mutationFuzzing=true` on scenario/fuzz API calls or the Fuzzer tab checkbox;
  the automation job also accepts `mutationFuzzing`.
- **ZAP WebSocket Fuzzer processor**: when the Fuzzer add-on is installed, a separate extension
  registers a "Crimson WebSocket mutation" processor in ZAP's WebSocket Fuzzer. The processor
  applies the selected structural mutation to the fuzzed message; a JSON field path is optional.
  The built add-on declares a dependency only on that optional extension, so it still loads
  without the Fuzzer add-on.
- **Coverage**: scenario and automatic scan results include a coverage summary with channels,
  frames, checks run, payload sets, targets, sent/interesting/skipped payloads, findings,
  warnings and duration. It is returned in the API, scan status and automation progress.
- **Destructive tests**: frame flood, oversized frame and socket exhaustion are available
  through the `destructiveTest` API action. They need `destructiveConsent=true` and are
  bounded.
- **Popup menu**: right-click a message in the WebSockets tab to send it to the Composer, the
  Fuzzer or the Active Tests tab.
- **Profile files**: the API `loadProfile` and `profilePath` read only from
  `<ZAP home>/crimsonwebsocket/profiles/`.
- **Automatic scan**: the shared toolbar has *Scan channel*. It groups captured client frames
  by shape, finds scalar insertion points, replays the active profile payload sets and runs the
  selected active checks without a template or path. The API action is `scanChannel`.
- **Background scans**: API actions `startScan`, `scanStatus`, `pauseScan`, `resumeScan`,
  `stopScan` and `cancelAllScans` manage long scenario runs by `scanId`. Views `scans` and
  `scanResult` list managed scans and return a completed result. The worker pool and queue are
  bounded, old finished scans are pruned, and session changes cancel running scans.
- **Protocol decoders**: Socket.IO, SignalR, GraphQL-WS, STOMP and JSON-RPC frames are decoded
  for JSON checks and JSON-path fuzzing.
- **Schema inference**: the `schemas` API view infers message shapes, field types, required and
  optional fields and direction counts from captured JSON or protocol-framed frames without
  retaining captured values. Automatic scan groups candidates by protocol and shape and picks
  the richest observed template for each shape.
- **Setup macro, OAST and session tests**: fuzzing accepts ordered `setupFrames` with value
  extraction (`${name}`), `oastCallback` (`${OAST}`), and `logoutTest` checks session life after
  logout. Rules support a `drop` action through a ZAP WebSocket observer and persist in
  `crimsonwebsocket/rules.json`.
- **Automation Framework**: with the `automation` add-on installed, the job type
  `crimsonwebsocket-scenario` runs a scenario. Parameters: `channelId`, `uri`, `origin`,
  `profile`, `urlRegex`, `insecureTls`, `credentialHeader`, `credentialValue`,
  `foreignCredentialValue`, `roleCredentials`, `changeIds`, `allowWriteReplay`, `setupFrames`, `oastCallback`, `mutationFuzzing`,
  `runCswsh`, `runTransport`, `runAuthReplay`, `sensitiveDataExpected`, `destructiveConsent`,
  `exportFile`, `exportFormat`. When `channelId` is absent, `urlRegex` selects every captured
  channel whose URL matches and runs the scenario once per channel. `exportFile` writes the
  combined findings as `csv`, `json`, `sarif` or `junit`; the format is inferred from the file
  extension when `exportFormat` is absent. Default alert tests fail a plan when a known
  Crimson WebSocket alert is present.

## Requirements

- ZAP 2.17.0 or later.
- The WebSockets add-on (version 38 or later).
- The Fuzzer add-on (version 13.17.0 or later) for the optional ZAP WebSocket Fuzzer processor.
- Java 17 for the build.

## Build

The build compiles against the WebSockets add-on jar. By default it uses:

```
~/.ZAP/plugin/websocket-release-38.zap
```

Pass another path if needed:

```
./gradlew build -PwebsocketAddonJar=/path/to/websocket-release-38.zap
```

The packaged add-on is written under `build/zapAddOn/`. Install it in ZAP with:

```
zap.sh -addoninstall /path/to/crimsonwebsocket.zap
```

or copy it into the ZAP `plugin` directory and restart.

The build also compiles against the Automation Framework add-on. By default it uses
`~/.ZAP/plugin/automation-beta-0.62.0.zap`; pass `-PautomationAddonJar=<path>` to use another
file. The built add-on does not need the automation add-on at run time. The Fuzzer processor
extension talks to the Fuzzer add-on through a restricted-classloader adapter, so no Fuzzer
add-on jar is needed at build time; the extension is loaded at run time only when the Fuzzer
add-on is present.

## API

The prefix is `crimsonwebsocket`. All calls are under `/JSON/crimsonwebsocket/`.

### Views

| View | Parameters | Returns |
|---|---|---|
| `channels` | none | Connected channels with id, URL, mode and whether injection is available |
| `frames` | optional `channelId`, `since`, `count` | Captured frames. Without `since`, returns the newest `count` frames. Binary frames include `rawPayloadBase64` |
| `frame` | `id` | One frame, including `rawPayloadBase64` for binary frames |
| `state` | none | Capture state, frame count, rule count, proxy count, profile and passive-scan state |
| `rules` | none | Current rules as JSON |
| `checks` | optional `raise` | Run the profile checks and report results. This view does not raise alerts |
| `findings` | none | Stored findings |
| `schemas` | optional `channelId` | Inferred message schemas with types, required fields and direction counts |
| `scans` | none | Managed background scans with status, findings count and coverage |
| `scanResult` | `scanId` | Full result of a completed background scan |

### Actions

| Action | Parameters | Effect |
|---|---|---|
| `inject` | `channelId`, `direction` (`c2s` or `s2c`), optional `message`, `payloadBase64`, `opcode` | Send a text or binary frame on the channel |
| `replay` | `id`, optional `direction` | Send a captured frame again, text or binary |
| `setRules` | `rules` (JSON array) | Replace the mutation rules |
| `clearRules` | none | Remove all rules |
| `clearFrames` | none | Clear the frame ring and the saved session rows |
| `start` | none | Start capturing |
| `stop` | none | Stop capturing and stop saving or scanning frames |
| `loadProfile` | exactly one of `resource`, `path` | Load a bundled profile or a file in the profile directory |
| `runChecks` | optional `raise` | Run the profile checks. `raise=true` sends findings to alerts |
| `exportFindings` | `format` (`csv`, `json`, `sarif` or `junit`) | Return stored findings in the chosen format |
| `activeTest` | `channelId` or `uri`, plus `origin`, credentials, `roleCredentials`, run flags, `insecureTls`, `replyTimeoutMs` | Run the handshake, transport and authorization matrix |
| `fuzz` | `template`, `targetMode`, `targetExpression`, `payloadSet`, plus target and profile options | Run one payload set against one field |
| `runScenario` | active and fuzz options, optional `mutationFuzzing` | Run active checks, payload fuzzing and optional structural mutation fuzzing |
| `destructiveTest` | `type` (`flood`, `oversized`, `exhaustion`), target options, `destructiveConsent=true`, optional `count`, `sizeBytes` | Run a bounded destructive test with explicit consent |
| `logoutTest` | target options, `logoutUrl`, optional `logoutMethod`, `probeFrame` | Check whether a socket stays active after logout |
| `scanChannel` | target and profile options | Run the automatic scan on a captured channel |
| `startScan`, `scanStatus`, `pauseScan`, `resumeScan`, `stopScan` | scenario options; `scanId` for status/control | Run and manage a background scenario with coverage status |
| `cancelAllScans` | none | Cancel every running background scan |

### Rule format

```json
[
  {
    "id": "replace-object-id",
    "match": {
      "direction": "c2s",
      "opcode": 1,
      "channelId": 21,
      "jsonField": "frame.type",
      "jsonValue": "set",
      "regex": "\"objectId\":\"A1\"",
      "count": 1
    },
    "action": {
      "type": "setJson",
      "path": "objectId",
      "value": "OTHER",
      "rawJson": false
    }
  }
]
```

Match fields are optional. `jsonField` accepts a dotted path. `count` limits how many frames
the rule changes. Action types:

- `setJson` with `path` and `value`. Set `rawJson: true` to write a typed JSON value.
- `removeJson` with `path`.
- `regexReplace` with `pattern` and `replacement`.
- `prefix` with `value`.
- `append` with `value`.

## Limits

- The sender listener can change a payload but cannot drop a frame. A rule that must drop
  traffic needs a proxy that supports it.
- Binary frames are captured and can be replayed and injected as raw bytes. Rules, fuzzing
  and payload checks still work on text payloads only.
- ZAP calls the listener for each fragment. The add-on captures only the last call, which holds
  the full message. Mutation and drop rules skip fragmented messages.
- Stop capture also stops the mutation and drop rules and the passive scan.
- Without `allowWriteReplay`, replay and channel scan send only frames that are clearly reads. A
  frame in doubt is not sent. This includes stored GraphQL queries.
  It also includes SQL text, a `payload.id` without query text, and unread array strings. A read
  can be skipped for this reason. The word check cannot know each verb that changes data.
- `logoutTest` needs a probe that succeeds before logout. It reports nothing when a result text
  changes or the reply after logout is a denial.
- The TLS certificate check uses the ZAP HTTP proxy (basic authentication only). With a SOCKS
  proxy it gives a warning and does not run.
- Injection requires a stored proxy for the channel. Channels opened before the add-on loaded
  may need to be reopened, or the add-on reloaded, before `inject` succeeds.

## Development

```
./gradlew spotlessApply
./gradlew test
./gradlew build
```

The unit tests cover the frame store, the rule engine, capture, profiles, checks, active
clients, protocol correlation, fuzzing, scenario helpers, coverage, report exports, the
database tables and UI helpers. The ZAP hooks are compiled against the WebSockets add-on
classes.

## Licence

Apache License 2.0. See the source headers.
