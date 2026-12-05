# Wasm Sandbox Isolation & Latency Benchmark (`wazero` vs. In-Process Python & External HTTPS Guardrails)

**Environment:** Apple M3 (`darwin/arm64`), Go `1.27.0`, `CGO_ENABLED=0`, `github.com/tetratelabs/wazero v1.12.0`, 0B network egress.
**Date Verified:** December 5, 2026 (`v1.2-dev`).

## 1. Reproduce Locally

```bash
CGO_ENABLED=0 go test -v -count=1 ./internal/sandbox/...
CGO_ENABLED=0 go test -run=^$ -bench=. -benchmem ./internal/sandbox/...
```

## 2. Adversarial Isolation Verification (5 / 5 Passed)

| Isolation Control | Adversarial Guest Probe | Default Zero-Capability Sandbox | Hardened WASI Fallback | Result |
| :--- | :--- | :--- | :--- | :---: |
| **Host Filesystem** | `wasi_snapshot_preview1.fd_prestat_get(fd=3)` | Instantiation rejected (no WASI imports) | Returns `EBADF (errno=8)` (0 preopened dirs) | **PASS** |
| **Host Env Vars** | `wasi_snapshot_preview1.environ_sizes_get` with `OPENAI_API_KEY` & `ANTHROPIC_API_KEY` set on host | Instantiation rejected | Guest observes `count=0, bufSize=0` | **PASS** |
| **Outbound Network** | `wasi_snapshot_preview1.sock_accept` & custom `env.tcp_connect` | Instantiation rejected | Returns `errno=8` (zero sockets) | **PASS** |
| **Memory Exhaustion** | `memory.grow(10)` past 4-page (256 KiB) cap | `memory.grow` denied (`-1`) | `memory.grow` denied (`-1`) | **PASS** |
| **CPU / Infinite Loop** | Unbounded Wasm loop `(loop (br 0))` | Terminated fail-closed in `15.37ms` (`context deadline exceeded`) | Terminated fail-closed via `WithCloseOnContextDone(true)` | **PASS** |

## 3. Measured Latency & Allocation Overhead (Apple M3, 10,000 Evaluations)

| Metric | Measured Value (`internal/sandbox`) |
| :--- | :--- |
| **Total Evaluations** | 10,000 (5,000 Allowed / 5,000 Blocked) |
| **P50 Latency** | `3.208µs` (`0.0032 ms`) |
| **P95 Latency** | `5.125µs` (`0.0051 ms`) |
| **P99 Latency** | `6.625µs` (`0.0066 ms`) |
| **Max Latency** | `136.166µs` (`0.1362 ms`) |
| **Throughput** | `245,261 evals/sec` (wall `40.77ms`) |
| **`BenchmarkWazeroEvalBenign-8`** | `2,610 ns/op`, `592 B/op`, `10 allocs/op` |
| **`BenchmarkWazeroEvalTraversal-8`** | `2,300 ns/op`, `592 B/op`, `10 allocs/op` |

## 4. Architectural Comparison (Measured vs. Documented Failure Classes)

| Guardrail Architecture | Isolation Boundary | Host Secret / Env Exposure | Typical Evaluation Latency | Failure Mode |
| :--- | :--- | :--- | :--- | :--- |
| **RCF `wazero` Wasm (`CGO_ENABLED=0`)** | Capability-less Wasm linear memory (256 KiB cap, context-deadline kill) | **None** (0 host env vars, 0 host FS, 0 sockets) | **`3.21µs` P50 / `6.63µs` P99** (local, 0B egress) | **Fail-closed** |
| **In-Process Python Custom Guardrails** (e.g., LiteLLM `CVE-2026-40217` class) | Shared CPython interpreter process (bytecode/AST restriction) | **High** if escaped (gateway process holds upstream LLM API keys & host FS) | Sub-ms to ms (in-process) | Escape yields host/gateway compromise |
| **External HTTPS Guardrail Services** (e.g., `conduct-litellm-guard` 8s default timeout) | Separate network service | Requires outbound payload egress & API credentials | 50ms–500ms+ network RTT (up to `8,000ms` timeout window) | Timeout / egress dependency |

## 5. Scope & Honest Limitations

- This benchmark measures Wasm linear-memory containment and deterministic byte-pattern evaluation inside `wazero` (`internal/sandbox`).
- It does **not** replace OS-level container isolation (`seccomp`, read-only rootfs, network namespaces) for untrusted downstream MCP server binaries themselves.
- Semantic prompt-injection classification remains out of scope for deterministic byte-level Wasm rules (see `LIMITATIONS.md`).
