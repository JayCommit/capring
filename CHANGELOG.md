# Changelog

All notable changes to CapRing are documented in this file.

## [0.0.3] - 2026-12-11

### Security & Hardening
- **Quarantined extraction (`quarantine.rs`, `quarantine_exec.rs`):**
  - Hardened `check_no_secret_or_handle` to block smuggled vaulted secrets (Base64, Base64URL, Hex, reversed, URL-encoded, whitespace/zero-width obfuscated), unvaulted high-confidence secret patterns (`AKIA...`, `ghp_...`, `sk-...`, DB URIs, PEM keys), and case/whitespace-obfuscated `<<CAP:` handle markers.
  - Bounded schema-supplied regex compilation (`512` byte pattern cap, `64 KiB` NFA/DFA size limits) to prevent regex memory DoS.
  - Hardened `ExtractionSchema::from_json` to reject invalid bound types, undeclared `required` fields, contradictory `type` + `enum` combinations, and control/bidi characters.
  - Fixed a UTF-8 char-boundary panic and `_` word-boundary false positive in `contains_word_ci`.
  - Wrapped BYOK LLM API keys in `Zeroizing`, bounded HTTP response bodies to 1 MiB, added connect timeouts, and scrubbed API keys, handles, and secrets from all quarantine error strings.
- **MCP surface & pin re-verification (`policy.rs`, `engine.rs`, `downstream.rs`, `http_client.rs`, `router.rs`):**
  - Fixed URI percent-encoding, double-encoding, Windows backslash (`%5c`), NUL-byte (`%00`), and case-insensitive scheme (`FILE://`, `CAPRING://`) bypasses in `extract_uri_path` and `resolve_resource_route`.
  - Added capability-handle validation to `evaluate_resource_read` and scrubbed secrets from resource URIs before recording `ingested_sources` so secrets cannot leak into `AuditLedger`, `/api/state`, or `/api/report`.
  - Fixed `notifications/tools/list_changed` handling over Streamable HTTP/SSE (`HttpDownstreamClient`), immediate stdio flag recording on error paths, multi-tool rug-pull `live_schemas` recording, and fail-closed handling of transport errors during pin reconciliation.
  - Hardened base64 resource and prompt blob inspection to handle whitespace-wrapped/unpadded/URL-safe base64 and vault sensitive or secret-bearing non-UTF-8 binary blobs.
- **Snapshot, UI & CLI hardening (`store.rs`, `capring-ui`, `replay.rs`, `init.rs`, `doctor.rs`):**
  - Locked `preview_rewind_diff` under `io_lock` and added intermediate symlink/file-collision guards during `rewind()`.
  - Enforced localhost `Origin` checks on `/api/state`, added defense-in-depth UI secret scrubbing, and fixed WebSocket reconnect timer deduplication and step-up button double-submit in `index.html`.
  - Switched `capring replay` to single-pass `AuditLedger::load_verified`, fixed `replay` not to claim handle dereference on blocked calls, used lossless `OsString` `.bak` paths in `capring init`, and added Windows/macOS Claude Desktop config discovery in `capring doctor`.

### Performance & Refactoring
- Sharded `GlobMatcher` cache by `(literal_separator, case_insensitive)` (`4 × 512` bounded shards) for zero-allocation cache hits and collision safety by construction, reducing `PolicyEvaluator::evaluate` latency to `9.18 µs – 101.07 µs`.
- Avoided cloning `ToolSchema` fields in `compute_tool_pin` while preserving byte-for-byte BLAKE3 hash parity (verified by `proptest`).
- Extracted `crates/capring-mux/src/quarantine_exec.rs` from `router.rs`.
- Expanded suite to 121 workspace tests (52 multi-process red-team E2E tests, 6 `proptest` proofs).

## [0.0.2] - 2026-12-10

- Full MCP `2024-11-05` through `2026-07-28` surface mediation: `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, `prompts/get`, `roots/list`, `server/discover`, and mid-session `notifications/tools/list_changed` pin re-verification.
- Built-in `capring__quarantined_extract` meta-tool with `$0` offline deterministic extraction and optional BYOK tool-less LLM sub-calls.
- Added `capring doctor` CLI diagnostics, `capring-ui` pre-rewind diff preview (`/api/snapshots/{id}/diff`), clickable causal edge inspection, and redacted incident report export (`/api/report`).
- Added compiled `GlobMatcher` caching and streaming canonical JSON hashing (`3.5×–23.1×` faster kernel evaluation).
- Expanded to 111 workspace tests (49 multi-process red-team E2E tests, 5 `proptest` proofs).

## [0.0.1] - 2026-12-09

- Initial CapRing unified MCP capability kernel across `capring-core`, `capring-mux`, `capring-snapshot`, `capring-ui`, `capring-mock-mcp`, and `capring-cli`.
- Dual-layer taint lattice (`Confidentiality × Integrity`), zeroized `CapVault` with sink-bound `<<CAP:v1:...>>` handles, `W^X` privilege drop, pre-taint `TaskLease`, BLAKE3 canonical tool-schema pins, content-addressed workspace snapshots/rollback, tamper-evident BLAKE3 audit ledger, and localhost Axum/WebSocket causal taint graph UI.
- 95 workspace tests (40 multi-process red-team E2E tests, 4 `proptest` proofs).
