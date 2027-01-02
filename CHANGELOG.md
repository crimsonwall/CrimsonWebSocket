# Changelog

## [Unreleased]

### Added

- MCP tools for AI clients. They load only when the ZAP MCP add-on is installed. Results are redacted.
- Test results are published on the ZAP event bus, for example for Crimson Assist.

### Fixed

- Frames and findings are saved to the session, also after a new session, "Save as" or a snapshot.
- A saved session with frames or findings opens again and shows them.
- A session change no longer writes warnings about a closed database to the log.
- Safe mode and Protected mode refuse a send on a channel with an unknown URL.
- The Findings tab shows the reason when the ZAP mode or scope refuses a replay.
- No test result is published after the add-on unloads.

## [0.5.3] - 2026-12-31

### Changed

- The add-on display name now reads "Crimson WebSocket" (a space after "Crimson") everywhere it is shown: menus, tabs, dialogs, help and the options title. SARIF and JUnit exports keep the tool name `CrimsonWebSocket`.

### Fixed

- Without `allowWriteReplay`, more unclear frames are skipped. Examples are nested operation
  names, unread array strings, persisted query ids and SQL text.
- Subscribe calls are reads again.
- The logout test does not report a denial after logout, or a probe that fails before logout.
- The TLS check uses the ZAP proxy settings with `insecureTls` on. The logout request that does
  not use the ZAP transport also uses the ZAP HTTP proxy.
- Without `allowWriteReplay`, replay and channel scan send only frames that are clearly reads.
  Operation names, stored GraphQL queries and unclear frames are checked. The scan reports the
  number of frames that it did not use.
- Names such as `getOpenOrders` and `listNewMessages` are reads again.
- The logout test compares value types and status values. It needs a reply before logout.
- The automation job uses captured frames only on the captured endpoint.
- The TLS check connects through the ZAP HTTP proxy. It warns when it cannot run.
- A stopped Fuzzer tab run shows its partial results.

## [0.5.2] - 2026-12-30

### Fixed

- Alerts are raised outside the finding lock. This removes a freeze of the ZAP window.
- Rules and drop rules ignore fragments and fragmented messages. Injected frames do not use up
  drop counts.
- JSON rules, mutation and fuzzing keep GraphQL-WS, SignalR and STOMP frames intact.
- Authorization replay sends the original object ids by default and keeps correlation ids.
  It replays only frames that are known reads unless `allowWriteReplay` is on.
- Automatic scans do not use captured write frames unless `allowWriteReplay` is on.
- The TLS check always uses a strict socket with a host name check.
- A new composer session applies Safe mode and scope. Runs stop on Safe or Protected mode,
  scope change and session change.
- Native passive findings have no frame link. Stop capture also stops the native passive scan.
- Findings reach the sink when found, so a stop does not lose them.
- The logout test checks the logout URL, sends no credentials to another host and compares the
  replies before and after logout.
- Lower false positives for handshake credentials, reflected payloads and cleartext transport.
- Better secret masking. Lower memory use for nested JSON. Alerts name the tested target.
- The Modify action works for the Fuzzer processor. Captured frames stay with their host.

Second review pass fixes and features:

- Add protocol-aware reply correlation in active sessions: JSON-RPC, GraphQL-WS, SignalR,
  Socket.IO and STOMP ids plus common plain JSON id fields. Unsolicited notifications and
  replies for other ids are set aside and exposed as unsolicited events; plain replies without
  an id still work.
- Add scan coverage summaries to scenario results, API responses/scan status and automation
  progress.
- Add SARIF 2.1.0 and JUnit XML finding exports in the UI, API (`exportFindings`) and automation
  job (`exportFile`/`exportFormat`), with secret masking.
- Automation `urlRegex` now scans every matching captured channel. Background scans use a
  bounded worker pool/queue, prune old finished scans and cancel on session changes.
- Add a multi-role authorization matrix (`RoleCredential`, `RoleMatrixChecker`) through
  `roleCredentials` in the API, UI and automation job, with masked role evidence and coverage.
- Add `scans`/`scanResult` API views and `cancelAllScans` action for background scan management.
- Add JSON/protocol schema inference (`JsonSchemaInferrer`, API view `schemas`) without retaining
  captured values; automatic scan now groups by protocol and shape and uses the richest template.
- Add a transport abstraction for active sessions. Inside ZAP, normal active tests use ZAP's
  native WebSocket client stack (`HandshakeConfig`, `ServerConnectionEstablisher`,
  `WebSocketProxy.sendAndNotify`) and logout uses `HttpSender`; raw JDK transport remains for
  tests, wire-level cases and explicit `insecureTls=true` lab targets.
- Register a native ZAP WebSocket passive scanner through a version-gated bridge to the
  WebSocket add-on 38 manager, with native WebSocket alert raising and fallback to the existing
  worker when registration is unavailable.
- Add a ZAP WebSocket Fuzzer processor extension (`CrimsonWebSocket mutation`) with UI panel and
  handler, loaded only when the Fuzzer add-on is present.
- Add structural mutation fuzzing (`MutationEngine`, `MutationFuzzEngine`): type confusion,
  remove field, null value, add unknown field and duplicate key, supported by the API,
  automation job, Fuzzer tab and ZAP WebSocket Fuzzer processor.
- Review fixes: enable the native passive scanner decorator correctly in WebSocket add-on 38
  (whose `setEnable` does not match an external scanner), avoid duplicate native passive
  workers, roll back failed native registration, and adapt the restricted ZAP WebSocket Fuzzer
  package with dynamic proxies so the optional fuzzer extension loads cleanly.
- Review fixes: mask URI credentials in findings, mask logout-test API evidence, preserve
  finding URI/attack/solution/reference/origin/request headers in the session DB, use ZAP
  native transport for TLS checks when available, support protocol-framed JSON in rule
  matching/actions, override duplicate included check ids, fix mutation array-element insertion
  and reconnect handling, improve schema optional-field counts, and read the Fuzzer mutation
  checkbox on the EDT.

- Fix cross-channel frame replay into manual targets and restrict two-user replay to the selected channel.
- Add two-user write consent, id-only mutation, generic-ack handling, per-frame authorization rows in API/UI and credential masking everywhere (findings, alerts, exports, database, API).
- Stop credential stripping from changing endpoint paths; only strip query/matrix credentials.
- Apply `insecureTls` and ZAP upstream proxy settings to the transport/active clients.
- Replace passive regex timeout threads with deadline-checked regex guards; expose timeout/drop counters in API state; stream session frame restore within byte limits; guard session writes by generation.
- Make rule errors observable, persist rules, add drop rules through a ZAP WebSocket observer, and bound rule output.
- Add automatic channel scan, setup macro with extracted variables, protocol decoders, OAST placeholder support, logout session-life test, background scans with pause/stop, richer profile schema/includes/validation, generator payloads and ZAP fuzzer file loading.
- Alert events now keep finding storage in sync when ZAP alerts are removed; finding repeat counts persist in the database.
- UI: shared channel/profile/scan/safety toolbar, non-destructive Findings refresh/filter/export/clear, faster Frames refresh with type/time/preview/pause/follow, read-only Checks with progress guard, improved Fuzzer target picker/setup/signals, Active Tests logout and destructive panels, Composer reply/new-session/channel list/pretty/async send, Rules status/hits, and updated help/docs.

Fix the critical, high-impact and lower-impact review findings from 29 December 2026.

- Alerts now carry the captured handshake as their HTTP message and history reference; manual
  findings build an HTTP message from the test handshake and use the HTTP URI for the site tree.
  Alerts include a solution, references, CWE, OWASP/WSTG tags and a fixed plugin id per check.
- Add `toWsUri`/`toHttpUri` helpers and use them for captured channel URLs, the transport check,
  the popup and the channel lists. Raw path and query encoding is preserved.
- Add a public `newJob()` override and `urlRegex`/`insecureTls` parameters to the automation job.
  The job uses the active profile when no profile file is given.
- Send `Sec-WebSocket-Protocol` as subprotocols in the active client.
- Return accepted/refused/error outcomes from the active client. Stop the handshake matrix when
  the baseline fails and report Vulnerable, Not vulnerable or Inconclusive rows.
- Fix the two-user replay: compare replies to user A's captured frames and mask credentials.
- Lower forged-origin severity without credentials, lower missing-origin severity, remove URL
  credentials from the no-credential variant and keep the subprotocol.
- Use an `X509ExtendedTrustManager` for insecure TLS. Verify the host name and add connect and
  read timeouts to the transport check; report only certificate errors.
- Test downgrade on the original port and port 80. Keep closed channels for handshake lookup.
- Fix the fuzz oracle: mask changing baseline fields, ignore baseline error strings without
  case, return a signal set, add NO_REPLY, confirm timing and reconnect after a timeout or
  close. Validate the fuzz target before the run.
- Use the forwarded payload in checks, pair JSON replies one-to-one, use a span-based JSON
  editor for rules and fuzz paths, and fix rule load errors, array removal, `items.0` paths,
  atomic rule replacement, control frames and bad replacement groups.
- Add alert deduplication with a count, bounded frame ring and queues, passive regex timeout,
  asynchronous database writes, batched pruning, unload support and fixed plugin ids.
- Read the active profile in the API actions, reject a bad replay direction, keep Checks tab
  results per session, prompt before overwriting exports, guard CSV formula cells, keep JSON
  evidence as strings, make result tables read-only, fix Frames tab pruning and numeric sort,
  add the Findings tab and add Safe/Protected mode safety checks.

## 0.5.1 (2026-12-16)

Fix the popup menu crash that stopped the extension and its UI from loading. Fix the review
findings and add missing safety controls.

- Fix `SendToPopupMenu` construction. The panel now loads in ZAP.
- Drop captured credentials and Origin when an active test changes host, port or scheme.
- Replace headers without regard to case. Remove all captured credentials before a foreign
  credential test. Remove the duplicate missing-credential check.
- Fix the downgrade test to keep the original effective port.
- Fix fuzz oracle reflection with short payloads, use a median of three baseline samples,
  drain stale replies, stop on connection close, open a fresh session per payload set, reject
  unknown payload sets, and validate regex targets at build time.
- Write typed JSON values in fuzz paths. Set `rawJson` for typed rule values. Add `removeJson`.
- Convert interesting fuzz verdicts into findings and alerts. Return run warnings to the API,
  UI and automation job.
- Run passive scan checks on a worker thread. Add a frame filter and reliable clear detection.
- Bound the active listener queue and message buffers. Add `insecureTls` for active tests.
- Report cleartext transport findings even when a test connection fails. Add a TLS certificate
  validation finding.
- Make capture stop skip saving and scanning. Make `clearFrames` delete saved database rows.
  Bound the session tables and load only the newest frames on session change.
- Make `checks` a read-only view and add the `runChecks` action. Return the newest frames from
  `frames` when `since` is absent. Add `payloadBase64` to `inject` and `rawPayloadBase64` to
  frame views.
- Use the active profile in the Fuzzer and Active Tests tabs. Refresh payload sets on profile
  change. Add Origin and insecure TLS controls to Active Tests. Add hex and base64 payload
  modes to the Composer. Run the Checks tab off the event thread.
- Add the `destructiveTest` API action behind explicit consent. Bound destructive test sizes.
  Make the flood test send without waiting for a reply.
- Add fuzz and timeout parameters to the Automation Framework job.
- Remove the dead, target-specific `SelfTest` class from the build. Update the API and profile
  docs.

## 0.5.0 (2026-12-16)

Quick wins and features on top of 0.4.0.

- Add a help page, an add-on icon and `Messages.properties` keys for all panel text.
- Fix the `setJson` rule action for nested paths such as `a.b`.
- Restrict API profile paths to `<ZAP home>/crimsonwebsocket/profiles/`. Reject `..` and
  absolute paths outside it. The bundled `resource` parameter is unchanged.
- Add an Export button on the Checks tab. It writes the findings as CSV or JSON.
- Build the active test baseline from the captured handshake of a channel. The API actions
  take an optional `channelId`, and `uri` is now optional.
- Scan new frames passively with the payload checks. A box on the Checks tab turns it off.
- Add the popup items "Send to CW Composer", "Send to CW Fuzzer" and "Send to CW Active
  Tests" on the WebSockets tab.
- Show a diff of the baseline reply and the payload reply for a selected Fuzzer result.
- Add a real Automation Framework job, `crimsonwebsocket-scenario`. A separate extension
  registers it, and ZAP loads that extension only when the automation add-on is present.
- Fix `TESTS.md`, which still described the removed `selftest` action.

## 0.4.0 (2026-12-16)

Active testing and fuzzing (Workstream B).

- Add `ActiveWsClient`. It opens its own WebSocket connection, so it can test the handshake.
- Add the CSWSH matrix: forged Origin, no Origin, no credentials and a downgraded scheme.
- Add an authorization replay check with a foreign credential.
- Add a transport check on a fresh connection.
- Add `FuzzEngine` with a response oracle: reflection, error string, close, timing and
  differential signals.
- Add a consent gate. Destructive tests (flood, oversized frame, socket exhaustion) run only
  with explicit consent. The gate is closed by default.
- Add `ScenarioRunner` to sequence a run.
- Add the Composer, Fuzzer and Active Tests panels.
- Add the active API module: `activeTest`, `fuzz` and `runScenario`.
- Scaffold an Automation Framework job. The real job waits for the `automation` add-on on the
  build classpath.

## 0.3.0 (2026-12-16)

Shared foundation and analysis (Workstreams S and A).

- Add the finding model, the finding sink, the API module registry and the tab host.
- Add profiles. A profile carries payload sets, checks and oracle settings. Ship the
  `owasp-default` profile. See `docs/profile-schema.md`.
- Capture binary and unreadable frames with their raw bytes.
- Persist frames and findings in ZAP database tables. Reload them on session change.
- Add the generic check engine: `transport`, `regexFrame`, `echoSecret` and `largeFrame`.
- Raise a ZAP alert for each finding, in plugin id range 60200-60299.
- Add the Frames, Checks and Rules panels.
- Add the analysis API endpoints: `checks`, `findings` and `loadProfile`.
- Remove the target-specific `SelfTest` and its `selftest` action. The ERP checks now live in
  a loadable profile under `src/test/resources`, not in the shipped add-on.

## 0.2.1 (2026-12-15)

- Add the `queue-supplied` check. It fails when an `opened` frame uses a queue name
  that the client sent in an `open` frame.
- Add unit tests for the reused and replaced cases.

## 0.2.0 (2026-12-15)

- Add the `selftest` action. It runs five generic checks over the frame store:
  `writer-token-exposed`, `queue-shared`, `view-model-shared`, `open-binding` and
  `program-shape`.
- The `programPattern` parameter sets the program code rule. The default is
  `^[A-Za-z0-9]{6}$` after whitespace trim.
- Add unit tests for each check.

## 0.1.0 (2026-12-15)

- Initial add-on.
- Frame capture through a WebSocket sender listener.
- Data-driven rules: `setJson`, `regexReplace`, `prefix`, `append`.
- API views: `channels`, `frames`, `frame`, `state`, `rules`.
- API actions: `inject`, `replay`, `setRules`, `clearRules`, `clearFrames`, `start`, `stop`.
- Unit tests for the frame store and the rule engine.
