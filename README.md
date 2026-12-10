# CapRing

**A zero-LLM-overhead, single-binary Unified MCP Capability Kernel in Rust.**

Prompt injection cannot be solved reliably inside transformer weights because untrusted data and executable instructions share the same token stream. Once an agent reads a poisoned email, GitHub issue, or web page, the language model becomes a compromised insider wielding every authorized tool and OAuth token in your workspace.

**CapRing** (`capring`) solves this deterministically **outside the language model**. Dropped in front of your MCP servers via a single static binary over `stdio` or Streamable HTTP/SSE, CapRing enforces cross-server information-flow control, virtualizes secrets into sink-bound opaque capability handles, drops execution privileges after untrusted ingestion (`W^X`), pins tool schemas with BLAKE3 against rug-pulls, checkpoints workspace state before every mutation, and records a tamper-evident BLAKE3 provenance ledger—all at sub-millisecond latency with zero extra LLM calls.

---

## What CapRing Stops

- **Indirect Prompt Injection & Cross-Server Exfiltration ("Lethal Trifecta"):** When a session combines `Secret` data, `Untrusted` external input (in *either* order, across *different* MCP servers), and an `ExternalEgress` sink (`github__create_comment`, outbound email, HTTP POST), CapRing blocks egress deterministically.
- **Secret Smuggling & Re-encoding:** Secrets from `.env`, private keys, credentials, and high-confidence secret patterns are zeroized into an in-memory vault and replaced with sink-bound `<<CAP:v1:...>>` handles before entering the LLM context. Raw secret bytes never enter the prompt, audit log, error messages, or UI, and attempts to smuggle secrets via Base64/Base64URL, mixed-case Hex, single/double URL-encoding, whitespace/zero-width insertion, string reversal, JSON object keys, or multi-call chunking are blocked.
- **Post-Taint Remote Code Execution (`W^X` Privilege Drop):** Once any `Untrusted` payload enters the session, `PrivilegedExec` tools (`shell__exec`, host config writes, `~/.ssh`) are deterministically denied unless covered by an immutable `TaskLease` minted *prior* to untrusted ingestion.
- **MCP Supply-Chain Rug-Pulls:** Downstream tool descriptions and JSON schemas are pinned via canonical BLAKE3 hashes; silent schema mutations fail closed immediately (`ToolPinViolation`).
- **Runaway Workspace Mutations:** Every `LocalWrite` and `PrivilegedExec` triggers a pure-Rust content-addressed BLAKE3 snapshot (`.capring/snapshots/`) for one-click deterministic rollback across Windows, macOS, and Linux.

---

## Why Model Alignment, Docker, and Single-Server Proxies Fail

| Existing Approach | Fundamental Flaw | How CapRing Solves It |
| :--- | :--- | :--- |
| **Model Alignment / Safety Weights** | Probabilistic; either bypassed by adaptive attacks or causes paralyzing false-positive refusals | 100% deterministic enforcement outside the LLM at sub-millisecond latency (`< 675 µs`) |
| **Docker / VM Sandboxes** | Agent abuses its *own* authorized OAuth tokens, credentials, and MCP APIs inside the container | Tracks cross-tool information flow and capability boundaries, not just OS process isolation |
| **Single-Server MCP Wrappers** | Blind to **cross-server** exfiltration (`fs` -> LLM context -> `github` / `slack` / `inbox`) | **Unified MCP Multiplexer** mediating *all* downstream servers in a single causal taint graph |
| **Stateless Regex Firewalls** | Bypassed by Base64/Hex/rephrasing/chunking or leaking non-regex private data | **Dual-Layer Taint Lattice** (Confidentiality × Integrity) + **Sink-Bound Opaque Handles** (`<<CAP:v1:...>>`) |
| **Academic CaMeL** | Requires rewriting the entire agent into a dual-LLM custom Python AST interpreter | **Drop-in single Rust binary** compatible with Claude Code, Claude Desktop, Cursor, OpenClaw, Grok Build, Codex, and any MCP client |

---

## Architecture

CapRing mediates the full MCP session as a unified multiplexer (`capring-mux`) backed by a pure-Rust security kernel (`capring-core`), cross-platform snapshot engine (`capring-snapshot`), tamper-evident BLAKE3 ledger (`AuditLedger`), and embedded localhost graph UI (`capring-ui`).

```mermaid
flowchart LR
    client["LLM Client (Claude Code / Cursor / Codex / OpenClaw)"]
    mux["capring-mux (Unified MCP Multiplexer: Stdio & Streamable HTTP/SSE)"]
    eval["PolicyEvaluator (Taint Lattice + <<CAP:v1:...>> Vault + BLAKE3 Pins + TaskLease)"]
    snap["capring-snapshot (.capring/snapshots/)"]
    ledger["AuditLedger (BLAKE3 Hash Chain)"]
    ui["capring-ui (127.0.0.1 Live Causal Taint Graph)"]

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
    mux <-->|"Namespaced MCP Tools"| servers
```

---

## 60-Second Quickstart

### 1. Run the `$0` Interactive Lethal Trifecta Demo

Watch an unprotected agent exfiltrate `.env` credentials via a poisoned inbox message, side-by-side against CapRing's deterministic block—no API keys or network access required:

```bash
cargo run -p capring-cli -- demo
```

Launch with the embedded localhost **Live Causal Taint Graph** UI (`127.0.0.1`):

```bash
cargo run -p capring-cli -- demo --ui
```

### 2. Wrap Your Existing MCP Client Config

Automatically wrap MCP server entries in Claude Code, Claude Desktop, Cursor, OpenClaw, Grok Build, or Codex configs (creating an automatic `.bak` backup before writing):

```bash
# Preview the wrapped MCP configuration without modifying disk
capring init --config ~/.claude.json --dry-run

# Apply the wrapper and save ~/.claude.json.bak
capring init --config ~/.claude.json
```

### 3. Run the Unified Proxy with Rollback & Live UI

```bash
capring proxy --config capring.toml --workspace . --ui-port 8787
```

*(See [examples/capring.toml](examples/capring.toml) for a ready-to-use default policy.)*

- Upstream MCP clients connect over `stdio` by default (or add `--http-port 8080` for Streamable HTTP/SSE).
- `capring-ui` binds strictly to `127.0.0.1:8787` (never `0.0.0.0`), enforces loopback `Origin` checks and CSP headers, and renders the live SVG DAG using DOM/textContent APIs only.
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

## Measured Verification & Benchmarks

All numbers below come directly from running the workspace test suite and `criterion` benchmarks (`cargo bench --no-fail-fast`).

### Kernel Latency (`PolicyEvaluator::evaluate`)

Measured with `criterion` on `PolicyEvaluator::evaluate` (`crates/capring-core/benches/eval_bench.rs`):

| Benchmark | Mean Latency | 95% Confidence Interval |
| :--- | :--- | :--- |
| `eval_benign_trusted_read` | **186.7 µs** | `[185.8 µs, 187.6 µs]` |
| `eval_base64_smuggling_block` | **421.3 µs** | `[420.0 µs, 422.6 µs]` |
| `eval_lethal_trifecta_block` | **517.2 µs** | `[515.2 µs, 519.4 µs]` |
| `eval_opaque_handle_deref` | **670.7 µs** | `[667.6 µs, 674.2 µs]` |

### Adversarial Red-Team Suite & Property Proofs

- **95 workspace tests passing (0 failed, 0 ignored)**, including **40 real multi-process adversarial red-team tests** (`tests/redteam_integration.rs`) spawning compiled MCP child processes (`capring-mock-mcp`) over real OS stdio pipes and Streamable HTTP/SSE:
  - Direct & reverse-order Lethal Trifecta containment (`inbox` + `fs` -> `github`)
  - Obfuscated secret smuggling blocks across Base64, Base64URL (padded & no-pad), mixed-case Hex, reversed strings, single & double URL-encoding, whitespace/newline/zero-width insertion, nested JSON object keys, and multi-call split chunks
  - Sink-bound `<<CAP:v1:...>>` opaque handle dereferencing (`fs` -> `postgres__query` allowed), unauthorized sink redirection blocks (`github__create_comment`, `shell__exec`, forged handles), and downstream error/echo secret scrubbing
  - `W^X` post-untrusted privilege drop (`shell__exec` and case-insensitive `~/.ssh` / `.ENV` writes blocked)
  - Pre-taint `TaskLease` scoping, overly broad wildcard rejection, `literal_separator` directory-escape blocking, shell-chaining rejection, and Windows/POSIX normalized path traversal blocking
  - Zero-width Unicode obfuscation detection and sanitization
  - BLAKE3 canonical tool-schema rug-pull detection (`ToolPinViolation`, TOFU & strict `enforce` mode)
  - Oversized stdio/HTTP payload rejection, malformed JSON-RPC resilience, and mid-session child crash isolation
  - Content-addressed workspace snapshot rewind with object integrity checks, localhost `capring-ui` step-up approval/timeout/Origin checks & rewind, and BLAKE3 audit chain tamper detection
- **Property-based lattice proofs** (`proptest` in `crates/capring-core`):
  - Associativity, commutativity, and idempotency of `Confidentiality::join` and `Integrity::meet`
  - Monotonic untrusted integrity trap (once `Untrusted` enters context, integrity never recovers to `Trusted`, and unleased `PrivilegedExec` or post-secret `ExternalEgress` never returns `Allow`)
  - Zero raw-secret leakage across LLM responses, serialized `AuditEvent` records, and UI payloads

---

## Further Reading & License

- **Threat Model & Non-Goals:** [THREAT_MODEL.md](THREAT_MODEL.md)
- **Engineering Specification:** [SPEC.md](SPEC.md)
- **Default Policy & Multi-Server Config:** [examples/capring.toml](examples/capring.toml)
- **Dual-Licensed** under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
