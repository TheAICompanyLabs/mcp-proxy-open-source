# Security Policy & Cryptographic Posture

## Reporting a Vulnerability
- Please report security vulnerabilities privately via GitHub Security Advisories on `TheAICompanyLabs/mcp-proxy-open-source` or by emailing `security@getrcf.dev`.
- Include reproduction steps, target OS/architecture, and the output of `rcf-proxy --version`.

## Supported Releases
| Version | Supported | Notes |
| :--- | :---: | :--- |
| `v1.2.1` | Yes | Current verifiable release (SHA-256, Cosign, SLSA, SPDX SBOM, CycloneDX `cbom.json`) |
| `v1.1.1` | Security fixes only | Legacy baseline |

## Honest Cryptographic & Compliance Posture
- **Post-Quantum Signing:** `internal/pqc` implements **NIST FIPS 204 (`ML-DSA-87`) standard-compliant post-quantum signing (crypto-agile for CNSA 2.0 / EO 14412 readiness)** using Go 1.27's standard-library `crypto/mldsa` alongside `Ed25519` (RFC 8032) and hybrid `ed25519+ml-dsa-87` envelopes.
- **Non-FIPS-140-3 Disclaimer:** Go 1.27's `crypto/mldsa` package is explicitly not part of Go's FIPS 140-3 Module v1.0.0. Neither this repository nor its release binaries claim FIPS 140-3 certification or NIST validation.
- **Cryptographic Bill of Materials:** Full primitive inventory (`SHA-256`, `Ed25519`, `ML-DSA-87`, TLS 1.3 `X25519MLKEM768`) is published in [`cbom.json`](./cbom.json).

## Explicit Threat-Model Boundaries
- RCF is a deterministic Layer-7 JSON-RPC execution boundary and capability-less Wasm policy evaluator (`internal/sandbox`).
- It does **not** mitigate host OS/kernel compromise, direct out-of-band OS/network calls bypassing MCP, pre-invocation installer malware, or semantic prompt-injection drift inside policy-allowed arguments. Pair with OS/container isolation (`seccomp`, read-only rootfs, network namespaces) and see [`LIMITATIONS.md`](./LIMITATIONS.md).
