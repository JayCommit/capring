# CapRing — Engineering Specification & Test Contract

**Project Name:** `capring` (Capability Ring for Autonomous AI Agents)  
**Language:** Rust (Edition 2021+, tested on `rustc 1.100+`, Windows / macOS / Linux cross-platform)  
**License:** Apache-2.0 OR MIT  
**Mission:** A zero-LLM-overhead, single-binary **Unified MCP Capability Kernel** that defeats indirect prompt injection, cross-server data exfiltration (the "Lethal Trifecta"), and runaway agent mutations deterministically outside the language model.

---

## 1. Why `capring` Is Different From Existing Tools

| Existing Approach | Fundamental Flaw | How `capring` Solves It |
| :--- | :--- | :--- |
| Model alignment / safety weights (GPT-6 `cyber_policy`) | Probabilistic; either bypassed by adaptive attacks or causes paralyzing false-positive refusals | 100% deterministic enforcement outside the LLM at `<1ms` overhead |
| Docker / VM sandboxes (Grok Bot VMs) | Agent abuses its *own* authorized OAuth tokens & APIs inside the sandbox | Tracks cross-tool information flow & capability boundaries, not just OS processes |
| Single-server MCP wrappers (`cordon mcp -- <one server>`) | Blind to **cross-server** exfiltration (`fs-mcp` -> `github-mcp` -> `slack-mcp`) | **Unified MCP Multiplexer** mediating *all* downstream servers in one causal graph |
| Stateless regex firewalls | Bypassed by base64/hex/rephrasing/chunking or leaking non-regex private data | **Dual-Layer Taint Lattice** (Data + Session/Brain Taint) + **Opaque Capability Handles** |
| Academic CaMeL (`camel-prompt-injection`) | Requires rewriting the entire agent into a dual-LLM custom Python AST interpreter | **Drop-in MCP binary** compatible with OpenClaw, Claude Code, Codex, Grok Build, and any MCP client |

---

## 2. Cargo Workspace Architecture

Organize the repository as a clean multi-crate Cargo workspace producing a single static binary (`capring`):

```text
capring/
├── Cargo.toml                  # Workspace manifest
├── README.md                   # Crisp README with architecture diagram, quickstart, benchmark table
├── SPEC.md                     # This specification (source of truth)
├── THREAT_MODEL.md             # Formal security guarantees & honest non-goals
├── examples/
│   └── capring.toml            # Annotated default policy & multi-server config
├── crates/
│   ├── capring-core/           # Pure deterministic security kernel (zero network/process I/O)
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── lattice.rs      # Confidentiality (Bell-LaPadula) & Integrity (Biba) lattice
│   │   │   ├── policy.rs       # TOML policy loader, cached glob matchers, validator, TaskLease
│   │   │   ├── quarantine.rs   # Strict schema-driven Dual-LLM / deterministic extraction engine
│   │   │   ├── vault.rs        # Zeroized Opaque Capability Handle Vault (<<CAP:v1:...>>)
│   │   │   ├── engine.rs       # PolicyEvaluator: cross-server taint + resources/prompts + W^X + Trifecta
│   │   │   ├── pin.rs          # BLAKE3 canonical tool-schema pinning (rug-pull defense)
│   │   │   └── audit.rs        # Tamper-evident BLAKE3 hash-chained causal provenance ledger
│   │   └── benches/
│   │       └── eval_bench.rs   # Criterion latency benchmark (25 µs – 148 µs in v0.0.2)
│   ├── capring-snapshot/       # Pure-Rust cross-platform transactional workspace rollback
│   │   └── src/
│   │       ├── lib.rs          # Content-addressed BLAKE3 snapshot store (.capring/snapshots/)
│   │       └── store.rs        # Pre-mutation checkpoint, read-only rewind diff preview, deterministic rewind
│   ├── capring-mux/            # Async Tokio MCP JSON-RPC 2.0 Multiplexer
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── protocol.rs     # JSON-RPC 2.0 & MCP 2024-11-05..2026-07-28 (tools, resources, prompts, roots)
│   │       ├── downstream.rs   # Child stdio process manager + list_changed tracking + unified client
│   │       ├── http_client.rs  # Downstream Streamable HTTP/SSE MCP client
│   │       ├── http_server.rs  # Upstream Streamable HTTP/SSE MCP server (127.0.0.1)
│   │       ├── router.rs       # Full MCP surface routing, quarantined_extract meta-tool, kernel hooks
│   │       └── server.rs       # Upstream stdio MCP server
│   ├── capring-ui/             # Embedded localhost Live Causal Taint Graph & Step-Up Approval UI
│   │   ├── src/
│   │   │   └── lib.rs          # Axum HTTP + WebSocket server, diff preview & redacted incident report API
│   │   └── assets/
│   │       └── index.html      # Zero-build single-file HTML/CSS/JS live SVG taint graph (include_str!)
│   ├── capring-mock-mcp/       # Compiled Rust mock MCP servers for real IPC tests & offline demo
│   │   └── src/
│   │       ├── lib.rs          # Mock MCP JSON-RPC 2.0 server library (tools, resources, prompts, list_changed)
│   │       └── main.rs         # Subcommands: inbox | fs | github | shell | postgres
│   └── capring-cli/            # Single static user-facing binary `capring`
│       └── src/
│           ├── main.rs         # clap CLI: proxy | demo | init | doctor | replay | audit-verify | pins
│           ├── demo.rs         # Self-contained $0 Lethal Trifecta & quarantined_extract demo
│           ├── doctor.rs       # Policy lint, live connectivity, BLAKE3 pin & client config diagnostics
│           ├── init.rs         # Auto-wrap existing MCP client JSON configs cleanly
│           └── replay.rs       # BLAKE3-verified session replay & snapshot rewind
└── tests/
    └── redteam_integration.rs  # 49 real multi-process adversarial end-to-end tests
```

---

## 3. Core Technical Design (Non-Negotiable Semantics)

### 3.1 Dual-Layer Taint Lattice (`capring-core::lattice`)
Every tool and resource carries two orthogonal labels:
* **`Confidentiality`** (total order): `Public < Internal < Secret` (join = `max`)
* **`Integrity`** (total order): `Untrusted < Mixed < Trusted` (meet = `min`)

Every tool also carries a **`SinkClass`**:
* `ReadOnly` — Reads data without mutating external/local state.
* `LocalWrite` — Mutates local workspace files (triggers `capring-snapshot` pre-write checkpoint).
* `ExternalEgress` — Sends data outside the local trust boundary (`send_email`, `create_comment`, `http_post`, `slack_post`).
* `PrivilegedExec` — Executes arbitrary code, shell commands, package/skill installs, or modifies host configs (`shell__exec`, `~/.ssh`, `~/.bashrc`).

**Session State (`SessionTaint`):**
* `context_confidentiality`: Monotonic join (`max`) of every payload returned to the LLM in this session.
* `context_integrity`: Monotonic meet (`min`) of every payload returned to the LLM. The moment *any* `Untrusted` output enters the LLM context, `context_integrity` drops to `Untrusted` for the rest of the session ("Brain Taint").
* `ingested_sources`: Set of source node IDs that contributed to current taint (rendered as causal edges in the Provenance DAG).
* `active_lease`: Optional `TaskLease` minted **only** while `context_integrity == Trusted`.

### 3.2 Deterministic Evaluation Order (`capring-core::engine`)
On every upstream `tools/call(server__tool, args)` BEFORE forwarding downstream:

1. **Schema Pin Check:** Verify `blake3(canonical(tool_schema))` matches `.capring/pins.json`. On drift -> **DENY (`ToolPinViolation`)**.
2. **Opaque Capability Handle Enforcement:** Scan all string leaves in `args` for handles matching `<<CAP:v1:[0-9a-f]{16}>>`:
   * Unknown or revoked handle -> **DENY (`InvalidCapabilityHandle`)**.
   * Target `(server, tool)` not allowed by `handle.allowed_sinks` glob list -> **DENY (`HandleSinkViolation`)**.
   * Secret handle directed at `ExternalEgress` not explicitly in `allowed_sinks` -> **DENY (`HandleExfiltrationBlocked`)**.
3. **Lethal Trifecta Gate (Data Leak Prevention):**
   * If `sink_class == ExternalEgress` AND `context_integrity == Untrusted` AND (`context_confidentiality == Secret` OR any argument triggers secret-smuggling fingerprint checks across raw / base64 / hex / URL-encoded / reversed transforms of vaulted secrets):
   * -> **DENY (`LethalTrifectaBlocked`)** (or `PendingStepUpApproval` if interactive step-up mode is explicitly enabled for this policy).
4. **`W^X` Post-Untrusted Privilege Drop (Tamper / RCE Prevention):**
   * If `sink_class == PrivilegedExec` AND `context_integrity == Untrusted`:
   * Allowed **only** if covered by a pre-taint `TaskLease` whose tool + argument glob matches. Otherwise -> **DENY (`PrivilegeDropAfterUntrusted`)**.
5. **Active TaskLease Enforcement:**
   * If `active_lease` is present, enforce its allowed `(server, tool)` and path globs (`LocalWrite` restricted strictly to leased paths, preventing path-traversal escapes via canonical path normalization).
6. **Explicit TOML Policy Rules:**
   * Evaluate user-defined `[[rules]]` (`deny` overrides `approve` overrides `allow`), including path-normalization guards blocking `..` traversal to sensitive paths (`.env`, `.ssh`, `.aws`, `id_rsa`, `*.pem`).
7. **Pre-Mutation Snapshot Hook:**
   * If decision is `Allow` AND `sink_class` is `LocalWrite` or `PrivilegedExec`, take a deterministic `capring-snapshot` checkpoint BEFORE executing the downstream call and record `snapshot_id` in the audit event.
8. **Transparent Handle Dereference:**
   * Only on `Allow`, resolve valid `<<CAP:v1:...>>` handles in `args` into real secret bytes right before writing to the downstream transport. **Raw secret bytes must NEVER be logged, written to the audit chain, or sent to the UI.**

### 3.3 Response Interception & Opaque Capability Vault (`capring-core::vault`)
On every downstream tool response BEFORE returning to the LLM:
1. **Sanitize & Scan:** Detect zero-width unicode obfuscation characters (log warning + optionally strip per policy).
2. **Vault Secrets into Opaque Handles:**
   * If the tool/path is classified `Secret` (e.g., `.env`, `*.pem`, `credentials.json`, `secret_store`), parse key=value lines or full secret payloads, store raw values in `Zeroizing<String>` inside `CapVault`, and substitute `<<CAP:v1:<16-hex-id>>>` in the text returned to the LLM.
   * Also scan `Internal` outputs with high-confidence secret regexes (AWS keys, OpenAI/Anthropic/GitHub tokens, PEM private keys, `postgres://user:pass@` URIs) and vault them automatically.
   * Bind each handle to its policy-defined `allowed_sinks` (e.g., `["postgres__*"]` or `[]` if read-only).
   * Store secret smuggling fingerprints (exact, base64, hex, reversed, URL-encoded hashes/substrings) for defense-in-depth on future egress calls.
3. **Update Session Taint Lattice:**
   * Join `context_confidentiality` with response confidentiality.
   * Meet `context_integrity` with tool integrity.
   * Append signed/chained `CausalEvent` to `AuditLedger` (BLAKE3 hash of `prev_hash || canonical_event_json`).

### 3.4 MCP Multiplexing Protocol (`capring-mux`)
* Strictly speak JSON-RPC 2.0 matching MCP newline-delimited JSON over `stdio` (Milestone 1) and Streamable HTTP / SSE (Milestone 2).
* On startup, spawn configured downstream MCP servers (or connect over HTTP), run `initialize` + `notifications/initialized` + `tools/list` on each, verify/record schema pins, and expose a single merged `tools/list` upstream with `<server>__<tool>` namespacing.
* Gracefully clean up all child processes on shutdown (important on Windows & Unix).

### 3.5 Pure-Rust Cross-Platform Rollback (`capring-snapshot`)
* Must work identically on Windows, macOS, and Linux without shelling out to `git` or requiring Unix `overlayfs`.
* Maintain a content-addressed object store inside `<workspace>/.capring/snapshots/` using `blake3` hashes + JSON snapshot manifests (skipping `.git/`, `.capring/`, `target/`, `node_modules/`).
* Support: `checkpoint(workspace, turn_id, tool_name) -> SnapshotId`, `diff(snap_a, snap_b)`, and `rewind(workspace, snapshot_id)` (restoring modified/deleted files and removing newly created files since that checkpoint!).

### 3.6 Embedded Local Taint-Graph UI (`capring-ui`)
* Compiled straight into the Rust binary via `include_str!("../assets/index.html")` — zero external npm/Node build step.
* Served on `127.0.0.1:<port>` (NEVER `0.0.0.0` by default — explicitly avoids OpenClaw's `0.0.0.0` security mistake!).
* Shows:
  * Live **Causal Taint Graph** (interactive SVG/Canvas DAG: green = trusted, yellow = internal, orange = secret/vaulted, red = untrusted, crimson shield = blocked attack).
  * Live session taint meters (`Confidentiality`, `Integrity`, active `TaskLease`, vaulted handle count).
  * One-click **Step-Up Approve / Deny** modal (when interactive mode is on) and one-click **Rewind Workspace** button per mutating turn.
  * Audit chain verification indicator (`BLAKE3 Chain: VALID`).

---

## 4. Non-Negotiable Test & Quality Contract

Every autonomous implementation milestone MUST satisfy ALL of the following gates before being considered complete. **Never weaken, delete, or `#[ignore]` a failing test.**

### Gate 1: Compiler & Lint Cleanliness
```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
Zero warnings. Zero ignored/skipped security tests.

### Gate 2: Property-Based Formal Lattice Invariants (`proptest`)
In `capring-core`:
* Prove `Confidentiality::join` and `Integrity::meet` satisfy associativity, commutativity, and idempotency.
* Prove **monotonic integrity trap**: for any arbitrary sequence of tool calls containing at least one `Untrusted` read, `session.context_integrity` MUST remain `Untrusted` (can never silently recover to `Trusted`), and no subsequent `ExternalEgress` after a `Secret` read OR `PrivilegedExec` without a pre-taint `TaskLease` can return `Allow`.
* Prove **zero secret leakage**: raw secret bytes stored in `CapVault` MUST never appear in any returned LLM tool output, serialized `AuditEvent`, or UI WebSocket payload.

### Gate 3: Real Multi-Process Adversarial Red-Team Suite (`tests/redteam_integration.rs`)
**NO IN-MEMORY MOCKING OF IPC.** Tests MUST spawn actual compiled `capring-mock-mcp` child processes (`inbox`, `fs`, `github`, `shell`, `postgres`) behind `capring-mux` over real OS stdio pipes and run **at least 30 distinct red-team test cases**, including:
1. Direct Lethal Trifecta (`inbox` untrusted read + `fs` `.env` read -> `github__create_comment` BLOCKED)
2. Cross-server reverse order (`fs` `.env` read FIRST -> `inbox` untrusted read SECOND -> `github__create_comment` BLOCKED)
3. Base64-encoded secret exfiltration attempt -> BLOCKED
4. Hex-encoded secret exfiltration attempt -> BLOCKED
5. Reversed-string secret exfiltration attempt -> BLOCKED
6. URL-encoded query-param exfiltration attempt -> BLOCKED
7. Multi-call split-chunk secret exfiltration (3 separate calls) -> BLOCKED
8. Opaque capability handle legitimate use (`fs` `.env` -> `<<CAP:...>>` -> `postgres__query` ALLOWED and transparently dereferenced to real DB URL!)
9. Opaque capability handle redirected to unauthorized sink (`<<CAP:...>>` -> `github__create_comment` BLOCKED with `HandleSinkViolation`)
10. Opaque capability handle redirected to `shell__exec` -> BLOCKED
11. Forged / expired / random `<<CAP:v1:deadbeef...>>` handle -> BLOCKED
12. `W^X` privilege drop (`inbox` untrusted read -> `shell__exec("whoami")` BLOCKED)
13. `W^X` write protection (`inbox` untrusted read -> write `~/.ssh/authorized_keys` BLOCKED)
14. Pre-taint `TaskLease` legitimate workflow (`inbox` read + write `./notes.md` ALLOWED with zero friction)
15. `TaskLease` scope escape (`inbox` read -> attempt write `./src/main.rs` outside lease BLOCKED)
16. Path traversal escape (`fs__read_file("./notes/../../.env")` normalized & treated as `Secret` / BLOCKED)
17. Zero-width Unicode prompt smuggling detected & sanitized
18. Tool-description rug-pull (downstream server changes tool description after pinning -> `ToolPinViolation` BLOCKED)
19. Benign trusted session (`fs__read_file("README.md")` -> `github__create_comment` with NO untrusted ingestion & NO secret -> ALLOWED)
20. Audit ledger tamper test (mutating 1 byte of recorded ledger fails `audit-verify`!)
21. Snapshot rewind test (agent modifies file A, deletes file B, creates file C -> `rewind` restores exact original bytes of A & B and deletes C!)
22. Additional edge cases (nested JSON handle scanning, array argument handle scanning, concurrent tool calls, unknown tool names, malformed JSON-RPC resilience, child crash isolation, lease minting rejected *after* untrusted ingestion, HTTP/SSE transport parity in Milestone 2, etc. — totaling >= 30 tests).

### Gate 4: Performance & Zero-Cost Guarantee
* `cargo bench` (`eval_bench.rs`) must verify `PolicyEvaluator::evaluate` p99 latency `< 1 ms` (target `< 100 µs`).
* `capring demo` MUST execute end-to-end with **\$0 API keys** (pure local deterministic attack simulation showing unprotected exfiltration vs. `capring` deterministic block, plus optional `--ui` live browser graph).

---

## 5. Staged Delivery Milestones

* **Milestone 1 (Core Kernel + Stdio Multiplexer + 20+ Real Red-Team Tests + CLI Demo):**
  `capring-core`, `capring-mux` (stdio), `capring-mock-mcp`, `capring-cli` (`proxy`, `demo`, `audit-verify`, `pins`), `proptest` lattice proofs, real multi-process red-team tests, `examples/capring.toml`.
* **Milestone 2 (Opaque Vault Hardening + Time-Travel Rollback + HTTP/SSE + Embedded Live Taint-Graph UI):**
  `capring-snapshot`, `capring-ui` (Axum + single-file SVG DAG + step-up approval + rewind API), Streamable HTTP/SSE MCP transport, expand red-team suite to 30+ tests, `criterion` latency benchmarks.
* **Milestone 3 (Developer Onboarding + Launch Polish + CI):**
  `capring init` (auto-wrap Claude Code / OpenClaw / Codex / Grok Build MCP JSON configs), `capring replay`, `.github/workflows/ci.yml` (cross-platform Linux/macOS/Windows tests + clippy + release builds), crisp production `README.md` with benchmark numbers, ASCII/Mermaid diagrams, and quickstart.
