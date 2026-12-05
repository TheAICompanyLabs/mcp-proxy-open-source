# Turnkey Shadow-Mode YAML Starter Packs (v1.2.0)

Drop-in YAML profiles for evaluating RCF in **shadow mode (`--audit-only`)** with canonical **FINOS MI-24 (`A-DoA v1.2.0`)** signed decision-record export (`--export-mi24` / `mi24_export`), then switching to **fail-closed enforcement** by removing `--audit-only`.

| Starter Pack | Target Harness / Runtime | Cross-Platform Support |
| :--- | :--- | :--- |
| [`aws-strands-harness.yaml`](./aws-strands-harness.yaml) | **AWS Strands Harness** (Rust / Python agents) | **Windows / macOS / Linux** (`CGO_ENABLED=0` static binary; runs on Windows and x86_64/arm64 hosts where Apple Silicon-only/Linux-only `strands-agents/box` is unavailable) |
| [`amazon-ergo-selfhosted.yaml`](./amazon-ergo-selfhosted.yaml) | **Self-Hosted Amazon Ergo (1.1T)** air-gapped local/VPC inference | **Windows / macOS / Linux** (0B cloud egress, local YAML + Wasm) |
| [`local-coding-agents.yaml`](./local-coding-agents.yaml) | **Claude Code, OpenAI Codex, Cursor, Cline** | **Windows / macOS / Linux** (stdio MCP wrapper, terminal or native OS approval) |

## 5-Minute Shadow-Mode Quickstart

1. Copy your chosen starter pack to `~/.mcp-proxy/policy.yaml`:

```bash
mkdir -p ~/.mcp-proxy
cp cookbook/harnesses/local-coding-agents.yaml ~/.mcp-proxy/policy.yaml
```

2. Run RCF in **shadow mode** (`--audit-only`) while emitting signed FINOS MI-24 JSONL decision records:

```bash
./rcf-proxy --headless --audit-only --export-mi24 ~/.mcp-proxy/mi24_decisions.jsonl <your-mcp-server-cmd>
```

3. Inspect `~/.mcp-proxy/mi24_decisions.jsonl` and `~/.mcp-proxy/mcp_audit.log` to tune allowlists, then remove `--audit-only` to enforce fail-closed blocking.

4. *(Optional)* Verify a signed policy manifest at startup using `Ed25519`, `ML-DSA-87` (NIST FIPS 204), or hybrid `ed25519+ml-dsa-87`:

```bash
./rcf-proxy --headless --policy-pubkey ~/.mcp-proxy/policy.pub.json --export-mi24 ~/.mcp-proxy/mi24_decisions.jsonl <your-mcp-server-cmd>
```
