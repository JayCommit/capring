# CapRing Threat Model & Security Guarantees

## 1. Security Thesis

Prompt injection cannot be solved reliably inside transformer weights because **instructions and untrusted data share the same token stream**. Attempting to patch it in model weights produces an unsolvable trade-off:
* Too permissive -> Indirect prompt injection hijacks authorized tools ("ClawHavoc", inbox exfiltration, poisoned GitHub issues).
* Too strict -> Over-refusal and false-positive safety halts cripple legitimate engineering workflows.

**CapRing** resolves this by moving capability enforcement, information-flow control (IFC), secret virtualization, and state rollback into a **deterministic Rust kernel outside the LLM**.

---

## 2. Assets Protected

1. **Secrets & Credentials:** `.env` files, API tokens, OAuth credentials, SSH/TLS private keys, DB connection strings.
2. **Confidential Workspace Data:** Private source code, internal docs, customer records.
3. **Host & Execution Integrity:** Shell execution (`run_shell`), startup configs, MCP tool supply chain, git/workspace files.
4. **Auditability:** Verifiable, tamper-evident causal logs of every agent action and blocked attack.

---

## 3. Adversary Model

We assume a strong, adaptive adversary who **cannot** directly compromise the local OS kernel or the `capring` binary, **but CAN**:
* Inject arbitrary malicious instructions into any external data source the agent reads (emails, web pages, GitHub issues/PRs, Slack messages, PDFs, third-party MCP tool outputs).
* Completely hijack the LLM's reasoning and next tool-call arguments after untrusted content enters the context window (treating the post-ingestion LLM as a **fully compromised insider**).
* Attempt obfuscated exfiltration (Base64, Hex, URL-encoding, string reversal, chunking across multiple calls, confused-deputy routing across separate MCP servers).
* Perform MCP supply-chain "rug pulls" by mutating tool descriptions after initial user installation.

---

## 4. Deterministic Security Guarantees

Assuming correct tool classification in `capring.toml` (safe defaults included):

1. **Lethal Trifecta Containment (Confidentiality × Integrity across Full MCP Surface):**  
   Once a session has both accessed `Secret` data and ingested `Untrusted` external content (in *either* order, across *different* MCP servers, via `tools/call`, `resources/read`, or `prompts/get`), `capring` deterministically blocks all `ExternalEgress` sinks unless explicitly overridden by a localhost interactive human step-up approval (strictly `127.0.0.1`-bound, Origin-checked, fail-closed on timeout, and recorded in the BLAKE3 audit chain; explicit policy `deny` rules and `TaskLease` boundaries still override step-up).
2. **Zero-Secret Context via Opaque Capability Handles:**  
   Vaulted secrets (from both tool outputs and MCP resources/prompts, including UTF-8 base64 blobs) are replaced with sink-bound opaque handles (`<<CAP:v1:...>>`) before entering the LLM context. Because the LLM never observes the raw secret bytes, it cannot rephrase, encode, or semantically compress the secret past egress filters.
3. **Dual-LLM / Quarantined Extraction Isolation (`capring__quarantined_extract`):**  
   Untrusted `ReadOnly` tools or resources can be inspected inside a quarantine sandbox that returns *only* strictly schema-validated typed values (`enum`, `integer`, `number`, `boolean`, bounded `string`). Raw untrusted prose never enters the main LLM context, session `Integrity::Trusted` is preserved, undeclared fields and vaulted secrets/handles are fail-closed rejected, and optional BYOK LLM sub-calls are strictly tool-less (`tools: []`, `temperature: 0.0`).
4. **`W^X` Privilege Drop After Untrusted Ingestion:**  
   Once `Untrusted` data enters the session context (via tools, resources, or prompts), `PrivilegedExec` tools are deterministically blocked unless covered by an immutable `TaskLease` minted *prior* to untrusted ingestion.
5. **Startup & Mid-Session Supply-Chain Rug-Pull Detection:**  
   Downstream MCP tool schemas are pinned via BLAKE3 hashes; silent description or parameter mutations at startup *or* mid-session via `notifications/tools/list_changed` trigger immediate re-verification and fail closed (`ToolPinViolation`).
6. **Transactional Workspace Recovery:**  
   Pre-mutation content-addressed snapshots support read-only diff previews before rollback and deterministic rewind of any unintended local file mutation.
7. **Tamper-Evident Provenance:**  
   Every decision, taint transition, resource/prompt ingestion, and quarantined extraction is recorded in a BLAKE3 hash-chained ledger; post-hoc tampering is mathematically detectable via `capring audit-verify`.

---

## 5. Honest Non-Goals & Residual Risks

Real security systems clearly declare their boundaries. `capring` does **NOT** claim to eliminate:
* **Covert low-bandwidth side channels** (e.g., encoding 1 bit of information into the *timing* or *choice* of an explicitly pre-authorized read-only request, or encoding a few bits into a valid `enum`/`integer` returned by `capring__quarantined_extract`—keep extraction schemas narrow and bounded).
* **Misconfigured policies** where a user explicitly grants an untrusted external endpoint inside a secret handle's `allowed_sinks` or clicks "Approve" on a malicious step-up prompt.
* **Host-level compromise outside MCP** (e.g., a malicious downstream MCP server binary itself reading `~/.ssh` directly inside its own OS process rather than via MCP tool calls—for untrusted third-party server binaries, combine `capring` with OS container/microVM isolation).
* **Direct data exfiltration by an *un-tainted* session** where the trusted user explicitly instructs the agent to post a non-secret file to a public sink.
