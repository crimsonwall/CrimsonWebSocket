# Profile schema

A profile is a JSON object. It carries the test data. The core code stays generic. A profile
holds payload sets, check definitions and oracle settings.

Load a profile from a file or from a bundled resource. `ProfileLoader` validates the shape.

The shipped default is `owasp-default`. Keep target-specific values in a separate profile,
not in the plugin. Use the `CW-` prefix for test values and the `crimson-` prefix for names.

## Top-level fields

| Field | Type | Required | Meaning |
|---|---|---|---|
| `name` | string | yes | Profile name. Must not be blank. |
| `schemaVersion` | number | no | Profile schema version; currently `1`. |
| `include` / `includes` | string or array | no | Profiles to merge before this profile (bundled names or files beside this file). |
| `payloadSets` | object | no | Payload sets by name. Each value is a string array. Items starting with `@zap-fuzzer:` load a line-based file from the ZAP fuzzer directory. |
| `checks` | array | no | Check definitions. Unknown fields and unknown check parameters are rejected with all faults reported together. |
| `oracle` | object | no | Response oracle settings. |

## payloadSets

A map from set name to a list of payload strings. Example set names: `sqli`, `xss`,
`command`, `path`, `oversized`, `typeConfusion`. The fuzz engine reads a set by name.

```json
"payloadSets": {
  "sqli": ["' OR '1'='1", "'--"]
}
```

## checks

Each check is an object.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | Unique check id. |
| `kind` | string | yes | Selects the check code. |
| `params` | object | no | String keys and string values for the check. |

```json
"checks": [
  { "id": "cleartext-transport", "kind": "transport", "params": { "requireTls": "true" } }
]
```

## Check parameters

Shared parameters:

- `severity` sets INFO, LOW, MEDIUM or HIGH.
- `title` replaces the default finding title.
- `cwe` and `wasc` set the identifiers for JSON checks.

`jsonReplyMismatch` accepts `caseSensitive=true` to compare reply fields with exact case. The
default is a case-insensitive compare. Paths such as `items[0].id` support array indexes.
`jsonShapeAccepted` skips a request when no matching reply frame exists.

## Oracle

| Field | Type | Required | Meaning |
|---|---|---|---|
| `errorStrings` | array | no | Strings that mark a server error in a reply. |
| `timingThresholdMs` | number | no | Delay in milliseconds that marks a timing signal. |

```json
"oracle": {
  "errorStrings": ["SQLException", "syntax error"],
  "timingThresholdMs": 1000
}
```
