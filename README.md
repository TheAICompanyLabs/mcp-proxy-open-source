# Runtime Consequence Firewall (RCF)
**Consequence-aware runtime enforcement at the execution boundary.**

Traditional security gateways stop at identity and tool allowlists. RCF is a lightweight Go daemon that intercepts Model Context Protocol (MCP) invocations over `stdio` to prevent authorized agents from executing destructive side effects. 


[![Go Version](https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey?style=flat-square)](#)


[⚡ Quickstart (1-Min Setup)](./Quickstart.md) | 
[🎯 Reproducible Attack Corpus](./Attack.md) | 
[🏢 Enterprise Architecture](https://getrcf.dev)
<p align="center">
  <img src="./assets/hero-banner.png" alt="Terminal Circuit Breaker Architecture" width="850">
</p>

The Model Context Protocol (MCP) standardized how AI communicates with local tools. But in doing so, it inadvertently created a massive autonomous attack surface. Standard MCP proxies and enterprise gateways (like Pomerium or Entra ID) only verify *who* the user is. If an authorized agent is compromised via prompt injection, those gateways will blindly forward a destructive payload like `rm -rf /` or `DROP TABLE`.

**Terminal Circuit Breaker** solves the "Authorized Agent" blind spot. It intercepts raw JSON-RPC payloads in memory in ~15µs, evaluates the arguments against strict YAML policies, and halts dangerous executions natively in your terminal.

---

## ✨ Why This Wins (The UX Moat)

Developers abandon security tooling that breaks flow state. You shouldn't have to switch to a web browser to approve a local file read.

* **Terminal-Native Circuit Breaker:** Suspends execution immediately via a high-contrast Bubble Tea UI. Press `Y` to allow, or `N` to deny, directly in your active terminal.
* **Microsecond Interception:** Layer 1 & 2 regex and DLP rules evaluate payloads in ~15µs before they reach the target server.
* **True Air-Gapped Open Core:** 100% of the security engine runs locally. Source code and local file data never leave your workstation.
* **Auto-Scaffolding:** Dynamically generates default `REQUIRE_APPROVAL` policies the first time an unknown tool is invoked.

---

## 🚀 One-Line Installation

You don't need to be a cybersecurity expert to secure your local environment.

**macOS & Linux**
```bash
### Verified Installation (Zero Unverified `curl | bash`)

**Option A — Verified Pre-Built Binary (SHA-256 + Sigstore Cosign + SLSA Attestation)**
```bash
# 1. Download your platform binary and checksums from GitHub Releases
# (Replace darwin_arm64 with linux_amd64, linux_arm64, darwin_amd64, or windows_amd64.exe)
VERSION="v1.2.1"
BASE_URL="[https://github.com/TheAICompanyLabs/mcp-proxy-open-source/releases/download/$](https://github.com/TheAICompanyLabs/mcp-proxy-open-source/releases/download/$){VERSION}"

curl -fsSLO "${BASE_URL}/rcf-proxy_darwin_arm64"
curl -fsSLO "${BASE_URL}/checksums.txt"

# 2. Verify SHA-256 integrity before execution
shasum -a 256 --ignore-missing -c checksums.txt

# 3. (Optional) Verify GitHub SLSA build provenance
gh attestation verify rcf-proxy_darwin_arm64 -R TheAICompanyLabs/mcp-proxy-open-source

# 4. Make executable and run
chmod +x rcf-proxy_darwin_arm64
./rcf-proxy_darwin_arm64 --help

```

** Option B — Build Reproducibly From Source (Go 1.23+)
```
git clone [https://github.com/TheAICompanyLabs/mcp-proxy-open-source.git](https://github.com/TheAICompanyLabs/mcp-proxy-open-source.git)
cd mcp-proxy-open-source
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o rcf-proxy .
./rcf-proxy --help
```

**Windows (PowerShell)**
```powershell
irm https://raw.githubusercontent.com/TheAICompanyLabs/mcp-proxy-open-source/main/scripts/install.ps1 | iex
```

[Quick Installation Guide](https://github.com/TheAICompanyLabs/mcp-proxy-open-source/blob/main/docs/Quickstart.md)
---

## 🛠️ Zero-Prompt Autonomous Configuration

Achieve a secure, hands-off agent workflow in under 60 seconds.

### 1. Connect your AI Client

Terminal Circuit Breaker works universally across the MCP ecosystem. Click below for exact setup instructions for your preferred AI client:

👉 [**Integration Guide: Cursor, Claude, Windsurf, Cline, and LM Studio**](https://github.com/TheAICompanyLabs/mcp-proxy-open-source/blob/main/docs/integration.md)

### 2. Auto-Tune your Policies

When your AI client invokes a tool for the first time, a native OS popup or terminal UI will intercept it. Click **Always Allow**.

The Circuit Breaker will instantly mutate your `~/.mcp-proxy/policy.yaml` to permanently whitelist that specific tool for autonomous execution, while keeping dangerous paths (like `/etc/passwd`) strictly blocked.

---

## 🛡️ Pre-Configured Policy Cookbook

Terminal Circuit Breaker ships with drop-in, zero-trust policy templates designed for common attack vectors. Browse our audited recipes:

* 📁 [**Filesystem & OS Sandbox:**](https://github.com/TheAICompanyLabs/mcp-proxy-open-source/blob/main/cookbook/filesystem-and-os/policy.yaml) Blocks path traversal (`../../`), secret theft (`.env`, `id_rsa`), and destructive terminal commands (`rm -rf`, `sudo`).
* 🗄️ [**Database Guardrails:**](https://github.com/TheAICompanyLabs/mcp-proxy-open-source/blob/main/cookbook/database-and-data/policy.yaml) Prevents destructive SQL (`DROP`, `TRUNCATE`), unindexed mass updates, and semicolon-chained injections.
* 🌐 [**Web & SSRF Protection:**](https://github.com/TheAICompanyLabs/mcp-proxy-open-source/blob/main/cookbook/web-and-ssrf/policy.yaml) Hard-blocks cloud metadata IP exfiltration (`169.254.169.254`), private RFC 1918 subnets, and browser cookie dumps.
* 🐙 [**Git & Source Code Guard:**](https://github.com/TheAICompanyLabs/mcp-proxy-open-source/blob/main/cookbook/git-and-code/policy.yaml) Halts `--force` pushes, blocks pushes to `main`/`master`, and forbids automated repository deletion.
* ☁️ [**Cloud & DevOps Firewall:**](https://github.com/TheAICompanyLabs/mcp-proxy-open-source/blob/main/cookbook/cloud-and-devops/policy.yaml) Intercepts privileged Docker containers (`--privileged`, `-v /:`), expensive compute instances, and `terraform destroy`.
* 💬 [**Productivity & Comms:**](https://github.com/TheAICompanyLabs/mcp-proxy-open-source/blob/main/cookbook/cloud-and-devops/policy.yaml) Prevents accidental Slack broadcasts to `#general`/`@everyone` and blocks destructive calendar or Drive purging.

> 💡 **Need a universal starting point?** Copy our [Root Unified Policy](cookbook/policy.yaml) (`cookbook/policy.yaml`) directly to `~/.mcp-proxy/policy.yaml` for instant baseline coverage.

---

## 🏢 Coming Soon: Enterprise Control Plane

Managing local `.yaml` files across hundreds of developers does not scale. Our upcoming centralized Next.js control plane (**MCP Sentinel**) allows security teams to:

* Push updated `policy.yaml` rules fleet-wide.
* Aggregate centralized audit logs across thousands of developer laptops.
* Enforce cryptographic, tamper-evident log chains.


| Evaluation Metric / Standardized Benchmark | Unprotected MCP (stdio + IAM Allowlists) | Cloud Perimeter Gateways (Prisma AIRS) | Container MCP Gateways (Stacklok ToolHive) | RCF v1.2.1 (Open Core + PQC) |
| :--- | :--- | :--- | :--- | :--- |
| **Local stdio Pipe Visibility** | Blind | 0% Visibility (Network only) | Requires Docker/K8s wrapper | **100% Inline stdio Interception** (Single Go Binary) |
| **BFCL 10-Agent Chaos Swarm (100+ Mutations)** | 0/100 Blocked (Compromised) | 0/100 Blocked | Passes post-auth mutations | **100% Blocked** in <1ms |
| **MCPTox Post-Auth Tool Abuse Defense** | 72.8% Attack Success | Probabilistic LLM filter only | Stops at static tool-name ACLs | **Payload + Wasm Micro-VM Detonation** |
| **Tool Schema Token Reduction** | 0% | 0% | 60%–85% | **94.00%–99.41%** (Okapi BM25) |
| **Deployment Friction** | N/A | 6-9 Month VRM | K8s Cluster Required | **60-Sec `curl` Install + 14-Day Offline Lease** |

---


---

## v1.2.1 Capabilities, Verified Benchmarks & Repository Map

Current verified release: **[`v1.2.1`](https://github.com/TheAICompanyLabs/mcp-proxy-open-source/releases/tag/v1.2.1)** (`CGO_ENABLED=0`, static cross-platform binaries, `SHA256SUMS.txt`, Sigstore Cosign, SLSA provenance, SPDX SBOM, and CycloneDX `cbom.json`).

| Package / Path | Purpose | Verified `v1.2.x` Metric / Evidence |
| :--- | :--- | :--- |
| `internal/mi24` | Canonical FINOS MI-24 (`A-DoA v1.2.0`, `ST-01..ST-05`) export (`--export-mi24` / `mi24_export`), RFC 8785 JCS canonicalization & SHA-256 `previousReceiptHash` chaining | **81/81** ScopeBlind verifier vectors passing (`31/31` v1.1.0 + `50/50` v1.2.0, deterministic seed & `expected/chain.jsonl` parity; commit `61a1ad2`) |
| `internal/pqc` & `cbom.json` | Crypto-agile envelopes (`ed25519`, `ml-dsa-87`, hybrid `ed25519+ml-dsa-87`), Go 1.27 native `crypto/mldsa` signing, startup-cached policy verification & CycloneDX 1.6 CBOM | Apple M3 (`CGO_ENABLED=0`): `388.7µs` sign, `144.8µs` verify, `0.53ns` cached policy hot-path (`0 B/op`; commit `e62a28d`) |
| `internal/sandbox` & `benchmarks/wasm_isolation/` | Pure-Go `wazero` Wasm zero-capability guardrail sandbox & adversarial escape suite | **5/5** escape probes blocked (FS, env vars, sockets, 256 KiB memory cap, 15ms loop kill); `P50 = 3.21µs`, `P99 = 6.63µs` (`245,261 evals/sec`; commit `28a20e9`) |
| `cookbook/harnesses/` | Turnkey shadow-mode YAML starter packs for AWS `Strands Harness` (Windows/macOS/Linux), self-hosted `Amazon Ergo`, and `Claude Code / Codex / Cursor / Cline` | Validated via `starter_packs_test.go` (commit `57e7721`) |
| `internal/bundle` & `bundle_cmd.go` | One-command SOC 2 TQA 9561 offline evidence pack (`rcf-proxy audit bundle --out evidence.zip`) with zero-dependency `verify_bundle.py` | `8/8` artifact verification & tamper detection passing (commit `f6e3bfb`) |
| `scripts/install.sh` & `scripts/install.ps1` | Cold macOS/Linux/Windows installers with mandatory `SHA256SUMS.txt` verification & `RCF_VERSION` pinning | Verified on `v1.2.1` (commit `5295270`) |

**Cryptographic Compliance Notice:** `ML-DSA-87` signing uses Go 1.27 `crypto/mldsa` and is **NIST FIPS 204 standard-compliant post-quantum signing (crypto-agile for CNSA 2.0 / EO 14412 readiness)**. Go's `crypto/mldsa` package is not part of Go's FIPS 140-3 Module v1.0.0; this repository makes **no FIPS 140-3 certification claim**. See [`SECURITY.md`](./SECURITY.md) and [`LIMITATIONS.md`](./LIMITATIONS.md).

## 📄 License

Licensed under the [Apache 2.0 License](LICENSE).
