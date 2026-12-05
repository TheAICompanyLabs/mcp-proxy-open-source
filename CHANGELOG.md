# Changelog

All notable changes to `TheAICompanyLabs/mcp-proxy-open-source` are documented here.

## [v1.2.1] — 2026-12-05 (Hotfix)
- **Headless Stdio EOF Shutdown (`proxy.go`, `proxy_eof_test.go`):** Closed downstream `serverStdin` on host EOF and waited for outbound drain in `WaitProxyPipeline`, preventing headless stdio pipelines from hanging on exit (`5295270`).
- **CLI Version Flag (`main.go`):** Added `--version` printing version, Go runtime/platform, and the explicit NIST FIPS 204 / non-FIPS-140-3 compliance notice.
- **Installer Integrity (`scripts/install.sh`, `scripts/install.ps1`):** Enforced fail-closed `SHA256SUMS.txt` verification before extraction and added optional `RCF_VERSION` and `RCF_INSTALL_DIR` environment overrides.

## [v1.2.0] — 2026-12-05
- **Canonical FINOS MI-24 (`A-DoA v1.2.0`, `ST-01..ST-05`) Export (`internal/mi24`, `61a1ad2`):** Added RFC 8785 JCS canonicalization, embedded A-DoA v1.2.0 schema (`sha256: 5713e4286dc8b99d49c012db28c6534853a43d16c33bdf08521050a2f0e3821e`), SHA-256 `previousReceiptHash` chaining, and `--export-mi24` / `mi24_export` wiring passing **81/81** ScopeBlind verifier vectors (`31/31` v1.1.0 + `50/50` v1.2.0).
- **Crypto-Agile Envelopes & Go 1.27 `ML-DSA-87` (`internal/pqc`, `cbom.json`, `e62a28d`):** Added NIST FIPS 204 standard-compliant `ML-DSA-87` and hybrid `ed25519+ml-dsa-87` signing (crypto-agile for CNSA 2.0 / EO 14412 readiness; no FIPS 140-3 certification claimed), domain-separation contexts, startup-cached policy verification (`0.53ns` hot-path), and CycloneDX 1.6 `cbom.json`.
- **Pure-Go `wazero` Wasm Sandbox Isolation (`internal/sandbox`, `benchmarks/wasm_isolation/RESULTS.md`, `28a20e9`):** Proved **5/5** adversarial escape probes blocked at `P50 = 3.21µs` / `P99 = 6.63µs` (`245,261 evals/sec`) on Apple M3 (`CGO_ENABLED=0`).
- **Turnkey Shadow-Mode YAML Starter Packs (`cookbook/harnesses/`, `57e7721`):** Added verified profiles for AWS `Strands Harness`, self-hosted `Amazon Ergo`, and local coding assistants (`Claude Code`, `Codex`, `Cursor`, `Cline`).
- **SOC 2 TQA 9561 Offline Evidence Bundle (`internal/bundle`, `bundle_cmd.go`, `f6e3bfb`):** Added `audit bundle --out evidence.zip` packaging WORM logs, MI-24 JSONL decisions, signed policy manifests, `cbom.json`, SHA-256 `manifest.json`, and zero-dependency `verify_bundle.py`.

## [v1.1.1] — 2026-11-19
- Baseline verifiable release with Layer 1 & 2 deterministic JSON-RPC interception, WORM audit logging, reproducible local benchmark cockpit (`make bench`), and GitHub SLSA provenance.
