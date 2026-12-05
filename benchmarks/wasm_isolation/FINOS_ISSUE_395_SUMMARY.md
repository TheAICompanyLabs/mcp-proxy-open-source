# Draft Technical Comment — FINOS AI Governance Framework Issue #395

**Target:** `finos/ai-governance-framework` Issue `#395` (*Criteria for AI sandbox to ensure full control and risk mitigation*)
**Tone:** Neutral, reproducible, evidence-backed engineering contribution (non-promotional).

---

Sharing a concrete set of verifiable sandbox criteria and reproducible Go/Wasm measurements that may help anchor the control checklist in #395, particularly in light of recent in-process Python guardrail sandbox escapes (e.g., CVE-2026-40217):

## Proposed Minimum Verifiable Criteria for Guardrail / Policy Sandboxes

1. **Zero-Capability Default Instantiation:** Guest evaluation modules must fail to instantiate if they import host filesystem, environment-variable, or socket syscalls. Where WASI is explicitly enabled, preopened directories and inherited host environment variables must default to empty (0 mounted paths, 0 inherited secrets such as `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`).
2. **Bounded Linear Memory:** Enforce an explicit hard memory ceiling (e.g., 4 Wasm pages / 256 KiB) and verify that guest `memory.grow` attempts past the ceiling return `-1` rather than triggering host OOM.
3. **Deterministic Execution Timeout (Fail-Closed):** Bind guest execution to a hard cancellation context (`WithCloseOnContextDone(true)` or equivalent fuel metering) so infinite loops terminate fail-closed within a bounded window (e.g., 15–25ms) rather than stalling the proxy or failing open.
4. **Zero-Egress Local Execution:** Separate deterministic pre-execution enforcement from remote HTTPS guardrail calls (which introduce 50–500ms+ RTT and multi-second timeout windows) so regulated workloads can run air-gapped.

## Reference Measurements (`CGO_ENABLED=0` Pure-Go `wazero` v1.12.0, Apple M3)

- **Isolation tests (5/5 passing):** Host FS read rejected / `EBADF (8)`, host env-var exfil returns `count=0, bufSize=0`, outbound socket import rejected / `errno=8`, `memory.grow(10)` returns `-1` under 256 KiB cap, and infinite-loop guest terminated fail-closed in `15.37ms`.
- **Latency (10,000 sequential evaluations, 50% benign / 50% traversal):** `P50 = 3.21µs`, `P95 = 5.13µs`, `P99 = 6.63µs` (`245,261 evals/sec`, `592 B/op`, `10 allocs/op`).
- **Boundary note:** Wasm linear-memory sandboxing isolates policy/guardrail evaluation from host secrets; untrusted downstream tool binaries still require OS-level containment (namespaces, seccomp, read-only rootfs).

Happy to contribute a minimal, vendor-neutral test-criteria table to the #395 checklist if helpful.
