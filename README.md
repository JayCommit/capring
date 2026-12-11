# CapRing

**A zero-LLM-overhead, single-binary Unified MCP Capability Kernel in Rust.**

Prompt injection cannot be solved reliably inside transformer weights because untrusted data and executable instructions share the same token stream. Once an agent reads a poisoned email, GitHub issue, or web page, the language model becomes a compromised insider wielding every authorized tool and OAuth token in your workspace.

**CapRing** (`capring`) solves this deterministically **outside the language model**. Dropped in front of your MCP servers via a single static binary over `stdio` or Streamable HTTP/SSE, CapRing enforces cross-server information-flow control, virtualizes secrets into sink-bound opaque capability handles, drops execution privileges after untrusted ingestion (`W^X`), pins tool schemas with BLAKE3 against rug-pulls, checkpoints workspace state before every mutation, and records a tamper-evident BLAKE3 provenance ledger—all at sub-millisecond latency with zero extra LLM calls.

---

## What's New in v0.0.2

- **Full 2026 MCP Surface Mediation (`2024-11-05` – `2026-07-28`):** Mediates `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, `prompts/get`, `roots/list`, and `server/discover` through `PolicyEvaluator` + `CapVault`, and enforces mandatory BLAKE3 pin re-verification on mid-session `notifications/tools/list_changed` to block live rug-pulls.
- **Dual-LLM / Quarantined Extraction (`capring__quarantined_extract`):** Built-in meta-tool extracting strictly schema-validated typed fields (`enum`, `integer`, `number`, `boolean`, bounded `string`) from untrusted `ReadOnly` tools or resources while preserving `Integrity::Trusted` control flow (supports `$0`/offline deterministic mode and optional BYOK Ollama / OpenAI-compatible tool-less sub-calls).
- **Operational DX & Live UI Upgrades:** New `capring doctor` CLI (`capring.toml` lint, live downstream MCP handshakes, BLAKE3 pin drift checks, local client config audit), plus `capring-ui` pre-rewind workspace diff preview (`/api/snapshots/{id}/diff`), clickable causal edge inspection, and redacted incident report export (`/api/report`).
- **3.5×–23.1× Faster Kernel & Expanded Red-Team Suite:** Compiled `GlobMatcher` caching and zero-clone canonical JSON hashing drop `PolicyEvaluator::evaluate` latency to `25.18 µs – 147.74 µs`, backed by **111 workspace tests** (up from 95) and **49 multi-process red-team E2E tests** (up from 40).

---

## What CapRing Stops

- **Indirect Prompt Injection & Cross-Server Exfiltration ("Lethal Trifecta"):** When a session combines `Secret` data, `Untrusted` external input (in *either* order, across *different* MCP servers—via `tools/call`, `resources/read`, or `prompts/get`), and an `ExternalEgress` sink (`github__create_comment`, outbound email, HTTP POST), CapRing blocks egress deterministically.
- **Full MCP Surface Coverage (MCP `2024-11-05` through `2026-07-28`):** Mediates `tools/*`, `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, `prompts/get`, `roots/list`, and `server/discover`. Untrusted or secret resources (`inbox://latest`, `file://.env`, UTF-8 base64 blobs) and server prompts flow through the exact same `PolicyEvaluator` + `CapVault` kernel.
- **Dual-LLM / Quarantined Extraction (`capring__quarantined_extract`):** Built-in meta-tool that reads untrusted `ReadOnly` tools or resources inside a quarantine sandbox and returns *only* strictly schema-validated typed fields (`enum`, `integer`, `number`, `boolean`, bounded `string`)—preserving `Integrity::Trusted` control flow without tainting the main session. Supports `$0`/offline deterministic extraction AND optional BYOK local Ollama / OpenAI-compatible tool-less sub-calls.
- **Secret Smuggling & Re-encoding:** Secrets from `.env`, private keys, credentials, and high-confidence secret patterns are zeroized into an in-memory vault and replaced with sink-bound `<<CAP:v1:...>>` handles before entering the LLM context. Raw secret bytes never enter the prompt, audit log, error messages, incident reports, or UI, and attempts to smuggle secrets via Base64/Base64URL, mixed-case Hex, single/double URL-encoding, whitespace/zero-width insertion, string reversal, JSON object keys, or multi-call chunking are blocked.
- **Post-Taint Remote Code Execution (`W^X` Privilege Drop):** Once any `Untrusted` payload enters the session, `PrivilegedExec` tools (`shell__exec`, host config writes, `~/.ssh`) are deterministically denied unless covered by an immutable `TaskLease` minted *prior* to untrusted ingestion.
- **Startup & Mid-Session MCP Supply-Chain Rug-Pulls:** Downstream tool descriptions and JSON schemas are pinned via canonical BLAKE3 hashes; silent startup mutations *and* mid-session `notifications/tools/list_changed` mutations trigger immediate re-verification and fail closed (`ToolPinViolation`).
- **Runaway Workspace Mutations:** Every `LocalWrite` and `PrivilegedExec` triggers a pure-Rust content-addressed BLAKE3 snapshot (`.capring/snapshots/`) with read-only diff preview and one-click deterministic rollback across Windows, macOS, and Linux.

---

## Why Model Alignment, Docker, and Single-Server Proxies Fail

| Existing Approach | Fundamental Flaw | How CapRing Solves It |
| :--- | :--- | :--- |
| **Model Alignment / Safety Weights** | Probabilistic; either bypassed by adaptive attacks or causes paralyzing false-positive refusals | 100% deterministic enforcement outside the LLM at microsecond latency (`25 µs – 148 µs`) |
| **Docker / VM Sandboxes** | Agent abuses its *own* authorized OAuth tokens, credentials, and MCP APIs inside the container | Tracks cross-tool information flow and capability boundaries, not just OS process isolation |
| **Single-Server MCP Wrappers** | Blind to **cross-server** exfiltration (`fs` -> LLM context -> `github` / `slack` / `inbox`) | **Unified MCP Multiplexer** mediating *all* downstream servers (tools, resources, prompts) in one causal taint graph |
| **Stateless Regex Firewalls** | Bypassed by Base64/Hex/rephrasing/chunking or leaking non-regex private data | **Dual-Layer Taint Lattice** (Confidentiality × Integrity) + **Sink-Bound Opaque Handles** (`<<CAP:v1:...>>`) |
| **Academic CaMeL** | Requires rewriting the entire agent into a dual-LLM custom Python AST interpreter | **Drop-in single Rust binary** with built-in `capring__quarantined_extract` compatible with Claude Code, Claude Desktop, Cursor, OpenClaw, Grok Build, Codex, and any MCP client |

---

## Architecture

CapRing mediates the full MCP session as a unified multiplexer (`capring-mux`) backed by a pure-Rust security kernel (`capring-core`), cross-platform snapshot engine (`capring-snapshot`), tamper-evident BLAKE3 ledger (`AuditLedger`), and embedded localhost graph UI (`capring-ui`).

```mermaid
flowchart LR
    client["LLM Client (Claude Code / Cursor / Codex / OpenClaw)"]
    mux["capring-mux (Unified MCP Multiplexer: Tools, Resources, Prompts, Roots, Quarantined Extract)"]
    eval["PolicyEvaluator (Taint Lattice + <<CAP:v1:...>> Vault + BLAKE3 Pins + TaskLease + Quarantine)"]
    snap["capring-snapshot (.capring/snapshots/)"]
    ledger["AuditLedger (BLAKE3 Hash Chain)"]
    ui["capring-ui (127.0.0.1 Live Causal Taint Graph, Diff Preview, Report Export)"]

    subgraph servers["Downstream MCP Servers"]
        inbox["inbox (Public / Untrusted)"]
        fs["fs (Internal or Secret / Trusted)"]
        github["github (ExternalEgress)"]
        shell["shell (PrivilegedExec)"]
        postgres["postgres (Sink-Bound Read/Query)"]
    end

    client <-->|"JSON-RPC 2.0"| mux
    mux <-->|"Evaluate & Dereference"| eval
    eval -->|"Pre-Mutation Checkpoint"| snap
    eval -->|"Append CausalEvent"| ledger
    eval -->|"Live DAG & Step-Up"| ui
    mux <-->|"Namespaced MCP Surface"| servers
```

---

## 60-Second Quickstart

### 1. Run the `$0` Interactive Lethal Trifecta & Quarantined Extraction Demo

Watch an unprotected agent exfiltrate `.env` credentials via a poisoned inbox message, side-by-side against CapRing's quarantined extraction and deterministic block—no API keys or network access required:

```bash
cargo run -p capring-cli -- demo
```

Launch with the embedded localhost **Live Causal Taint Graph** UI (`127.0.0.1`):

```bash
cargo run -p capring-cli -- demo --ui
```

### 2. Wrap Your Existing MCP Client Config & Run Diagnostics

Automatically wrap MCP server entries in Claude Code, Claude Desktop, Cursor, OpenClaw, Grok Build, or Codex configs (creating an automatic `.bak` backup before writing):

```bash
# Preview the wrapped MCP configuration without modifying disk
capring init --config ~/.claude.json --dry-run

# Apply the wrapper and save ~/.claude.json.bak
capring init --config ~/.claude.json

# Validate capring.toml, test live downstream connectivity, verify BLAKE3 pins, and check client configs
capring doctor --config capring.toml --pins .capring/pins.json
```

### 3. Run the Unified Proxy with Rollback & Live UI

```bash
capring proxy --config capring.toml --workspace . --ui-port 8787
```

*(See [examples/capring.toml](examples/capring.toml) for a ready-to-use default policy including `[quarantine]` settings.)*

- Upstream MCP clients connect over `stdio` by default (or add `--http-port 8080` for Streamable HTTP/SSE).
- `capring-ui` binds strictly to `127.0.0.1:8787` (never `0.0.0.0`), enforces loopback `Origin` checks and CSP headers, renders the live SVG DAG using DOM/textContent APIs only, and includes interactive causal edge inspection, pre-rewind diff preview (`/api/snapshots/{id}/diff`), and redacted incident report export (`/api/report`).
- Mutating calls (`LocalWrite` / `PrivilegedExec`) automatically checkpoint `.capring/snapshots/`.

### 4. Replay Sessions, Verify Audit Logs, and Check Schema Pins

```bash
# Replay a recorded session from its tamper-evident audit ledger
capring replay audit.jsonl

# Rewind workspace files deterministically to snapshot/turn 1
capring replay audit.jsonl --rewind 1

# Verify the BLAKE3 hash chain of an audit ledger (fails on any 1-byte tamper)
capring audit-verify audit.jsonl

# Verify live downstream tool schemas against pinned BLAKE3 hashes
capring pins verify
```

---

## Measured Verification & Benchmarks (v0.0.2)

All numbers below come directly from running the v0.0.2 workspace test suite and `criterion` benchmarks (`cargo bench --no-fail-fast`).

### Kernel Latency (`PolicyEvaluator::evaluate`)

Measured with `criterion` on `PolicyEvaluator::evaluate` (`crates/capring-core/benches/eval_bench.rs`) after v0.0.2 compiled `GlobMatcher` caching and zero-clone canonical JSON hashing:

| Benchmark | `v0.0.1` -> `v0.0.2` | 95% Confidence Interval (`v0.0.2`) | Speedup |
| :--- | :--- | :--- | :--- |
| `eval_benign_trusted_read` | `186.7 µs` -> **25.18 µs** | `[25.02 µs, 25.36 µs]` | **7.4× faster** |
| `eval_opaque_handle_deref` | `670.7 µs` -> **29.05 µs** | `[28.35 µs, 29.58 µs]` | **23.1× faster** |
| `eval_base64_smuggling_block` | `421.3 µs` -> **38.76 µs** | `[37.61 µs, 39.65 µs]` | **10.9× faster** |
| `eval_lethal_trifecta_block` | `517.2 µs` -> **147.74 µs** | `[145.18 µs, 150.67 µs]` | **3.5× faster** |

### Adversarial Red-Team Suite & Property Proofs

- **111 workspace tests passing (up from 95 in v0.0.1; 0 failed, 0 ignored)**, including **49 real multi-process adversarial red-team E2E tests** (up from 40 in v0.0.1, `tests/redteam_integration.rs`) spawning compiled MCP child processes (`capring-mock-mcp`) and the `capring` CLI over real OS stdio pipes and Streamable HTTP/SSE:
  - Direct & reverse-order Lethal Trifecta containment (`inbox` + `fs` -> `github`) across `tools/call`, `resources/read`, and `prompts/get`
  - Full MCP surface security: `resources/read` untrusted tainting, `.env` resource vaulting, URI path-traversal blocking, `prompts/get` untrusted tainting & `W^X` drop, `roots/list`, and MCP `2026-07-28` `server/discover` & protocol negotiation
  - Built-in `capring__quarantined_extract` isolation (deterministic `$0` offline mode + tool-less BYOK OpenAI-compatible/Ollama LLM mode), preserving `Integrity::Trusted`, blocking non-`ReadOnly` sources, rejecting undeclared extra fields, and blocking raw secret / handle leakage
  - Startup & mid-session `notifications/tools/list_changed` BLAKE3 canonical tool-schema rug-pull detection (`ToolPinViolation`, TOFU & strict `enforce` mode)
  - Obfuscated secret smuggling blocks across Base64, Base64URL (padded & no-pad), mixed-case Hex, reversed strings, single & double URL-encoding, whitespace/zero-width insertion, nested JSON object keys, and multi-call split chunks
  - Sink-bound `<<CAP:v1:...>>` opaque handle dereferencing (`fs` -> `postgres__query` allowed), unauthorized sink redirection blocks (`github__create_comment`, `shell__exec`, forged handles), and downstream error/echo secret scrubbing
  - `W^X` post-untrusted privilege drop (`shell__exec` and case-insensitive `~/.ssh` / `.ENV` writes blocked) and pre-taint `TaskLease` scoping
  - Operational DX & UI verification: `capring doctor` live connectivity + pin-drift detection, pre-rewind workspace diff preview (`/api/snapshots/{id}/diff`), redacted incident report export (`/api/report`) with zero raw secrets and Origin enforcement, and BLAKE3 audit chain tamper detection
- **5 property-based lattice & quarantine proofs** (`proptest` in `crates/capring-core`):
  - Associativity, commutativity, and idempotency of `Confidentiality::join` and `Integrity::meet`
  - Monotonic untrusted integrity trap (once `Untrusted` enters context, integrity never recovers to `Trusted`, and unleased `PrivilegedExec` or post-secret `ExternalEgress` never returns `Allow`)
  - Zero raw-secret leakage across LLM responses, serialized `AuditEvent` records, and UI payloads
  - Quarantined extraction integrity preservation and zero secret leakage across arbitrary untrusted inputs

---

## Further Reading & License

- **Threat Model & Non-Goals:** [THREAT_MODEL.md](THREAT_MODEL.md)
- **Engineering Specification:** [SPEC.md](SPEC.md)
- **Default Policy & Multi-Server Config:** [examples/capring.toml](examples/capring.toml)
- **Dual-Licensed** under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
