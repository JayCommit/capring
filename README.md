# CapRing

Deterministic capability proxy and secret vault for MCP tool servers, written in Rust.

[![CI](https://github.com/JayCommit/capring/actions/workflows/ci.yml/badge.svg)](https://github.com/JayCommit/capring/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

![CapRing demo](assets/demo.gif)

## Why

Once an AI agent reads a poisoned email, issue, or web page, untrusted text shares the same context as your instructions and the model can abuse any MCP tool it has access to. CapRing sits outside the model as a single-binary MCP proxy over stdio or Streamable HTTP/SSE. It tracks data flow across every connected server and enforces capability rules deterministically, with zero extra LLM calls.

## Quickstart

Run the offline demo (no API keys or network required) with the local taint-graph UI on `127.0.0.1:8787`:

```bash
cargo run -p capring-cli -- demo --ui
```

You will see an unprotected agent read a poisoned email, read `.env`, and leak those secrets to a mock GitHub issue. Then the same scenario runs through CapRing: `.env` values are replaced with opaque `<<CAP:v1:...>>` handles, the GitHub exfiltration and `shell__exec` calls are blocked, a legitimate `postgres__query` call still works by dereferencing the handle at the boundary, and the BLAKE3 audit log verifies cleanly. (Drop `--ui` for terminal-only output.)

To wrap an existing MCP client config (Claude Code, Claude Desktop, Cursor, OpenClaw, Grok Build, or Codex) with an automatic `.bak` backup:

```bash
cargo build --release -p capring-cli

# Preview the generated capring.toml and wrapped client JSON
./target/release/capring init --config ~/.claude.json --dry-run

# Apply the wrapper (creates ~/.claude.json.bak)
./target/release/capring init --config ~/.claude.json

# Lint policy, test downstream servers, and verify BLAKE3 tool pins
./target/release/capring doctor --config capring.toml --pins .capring/pins.json
```

## What it blocks

- Cross-server secret exfiltration when untrusted data and secrets meet in one session (`LethalTrifectaBlocked`).
- Secret leakage and re-encoding via Base64, Hex, URL-encoding, reversal, or split chunks (`CapVault`, `<<CAP:v1:...>>`).
- Shell execution and sensitive host writes after reading untrusted content (`PrivilegeDropAfterUntrusted`, `TaskLease`).
- Silent tool-schema changes at startup or mid-session via `notifications/tools/list_changed` (`ToolPinViolation`, BLAKE3 pins).
- Unintended local file edits, using pre-mutation snapshots with diff preview and rollback (`capring-snapshot`, `capring replay --rewind`).

## How it works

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

Your MCP client connects to `capring-mux` instead of talking to downstream servers directly. `PolicyEvaluator` tracks session confidentiality and integrity monotonically across `tools/*`, `resources/*`, and `prompts/*`, replacing secrets with sink-bound handles before they reach the model context. When you need structured fields from untrusted read-only sources without tainting the session, `capring__quarantined_extract` returns only schema-validated typed values. Every decision is chained into a BLAKE3 audit log and streamed to the optional localhost UI.

## Performance

Measured on `PolicyEvaluator::evaluate` via `cargo bench --no-fail-fast` ([eval_bench.rs](crates/capring-core/benches/eval_bench.rs)) and verified by 121 workspace tests, including 52 multi-process red-team E2E tests ([redteam_integration.rs](tests/redteam_integration.rs)) and 6 `proptest` proofs:

| Benchmark | Median Latency | 95% CI |
| :--- | :--- | :--- |
| `eval_benign_trusted_read` | 9.18 µs | `[8.48 µs, 10.12 µs]` |
| `eval_opaque_handle_deref` | 11.06 µs | `[10.95 µs, 11.17 µs]` |
| `eval_base64_smuggling_block` | 13.01 µs | `[12.79 µs, 13.32 µs]` |
| `eval_lethal_trifecta_block` | 101.07 µs | `[100.38 µs, 101.84 µs]` |

## Limits / Non-goals

CapRing enforces deterministic capability boundaries at the MCP layer; it does not eliminate every class of prompt injection or host risk. See [THREAT_MODEL.md](THREAT_MODEL.md) for the full boundary analysis.

- Covert low-bandwidth side channels (such as encoding bits into request timing or valid enum values from `capring__quarantined_extract`).
- Misconfigured policies that explicitly allow untrusted sinks or human step-up approvals granted to malicious calls.
- Compromise outside MCP (a malicious downstream server binary accessing the filesystem directly); pair CapRing with OS containers or microVMs for untrusted server binaries.

## Links, Contributing & License

- [SPEC.md](SPEC.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [examples/capring.toml](examples/capring.toml) · [CHANGELOG.md](CHANGELOG.md)
- Contributions are welcome via pull request. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` before submitting.
- Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
