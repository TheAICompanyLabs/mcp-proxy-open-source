package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mcp-proxy/internal/mi24"
)

func TestMI24HookEmitsValidChainedDecisions(t *testing.T) {
	tmp := t.TempDir()
	outPath := filepath.Join(tmp, "decisions.jsonl")

	seed := make([]byte, ed25519.SeedSize)
	seed[31] = 0x22
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	rec, err := mi24.NewRecorder(outPath, "test:rcf-hook:ed25519", priv)
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	setMI24RecorderForTest(rec)
	defer setMI24RecorderForTest(nil)

	logger := log.New(io.Discard, "", 0)

	args1 := map[string]any{"path": "README.md"}
	emitMI24Decision("read_file", args1, "ALLOW", "Allowed", false, false, false, logger)

	args2 := map[string]any{"cmd": "rm -rf /tmp/x"}
	emitMI24Decision("run_shell", args2, "DENY", "Layer 2 Execution Guardrail: Shell command chaining", true, false, false, logger)

	args3 := map[string]any{"query": "SELECT 1"}
	emitMI24Decision("sql_exec", args3, "REQUIRE_APPROVAL", "Human review approved", false, false, true, logger)

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read jsonl: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSONL records, got %d", len(lines))
	}

	parsedSchema, err := mi24.ParseSchema(mi24.EmbeddedSchemaV120Bytes)
	if err != nil {
		t.Fatalf("ParseSchema: %v", err)
	}
	report, err := mi24.VerifyReceipts(
		[][]byte{[]byte(lines[0]), []byte(lines[1]), []byte(lines[2])},
		true,
		mi24.VerifyOptions{
			JWKS: mi24.JWKS{
				Keys: []mi24.JWK{{
					Kty:        "OKP",
					Crv:        "Ed25519",
					Kid:        "test:rcf-hook:ed25519",
					X:          base64.RawURLEncoding.EncodeToString(pub),
					Use:        "sig",
					ValidFrom:  "2026-01-01T00:00:00Z",
					ValidUntil: "2028-01-01T00:00:00Z",
				}},
			},
			PinnedKeyID: "test:rcf-hook:ed25519",
			Schema: mi24.PinnedSchema{
				Version:      mi24.SchemaVersionV120,
				Bytes:        mi24.EmbeddedSchemaV120Bytes,
				Parsed:       parsedSchema,
				AssertFormat: true,
			},
			Grants:           map[string]bool{"grant:rcf-local-policy": true},
			CheckReleaseTrip: true,
			Actions: []any{
				map[string]any{"tool": "read_file", "arguments": args1},
				map[string]any{"tool": "run_shell", "arguments": args2},
				map[string]any{"tool": "sql_exec", "arguments": args3},
			},
		},
	)
	if err != nil {
		t.Fatalf("VerifyReceipts: %v", err)
	}
	if report.Verdict != "ACCEPT" || report.Outcome != "valid" {
		t.Fatalf("expected ACCEPT/valid, got %s/%s checks=%v details=%v", report.Verdict, report.Outcome, report.Checks, report.Details)
	}
}

func TestPolicyYAMLMI24ExportField(t *testing.T) {
	tmp := t.TempDir()
	polPath := filepath.Join(tmp, "policy.yaml")
	yamlBody := "version: \"1.2\"\nmi24_export: \"" + filepath.Join(tmp, "out.jsonl") + "\"\npolicies:\n  - tool: \"*\"\n    action: \"ALLOW\"\n    message: \"ok\"\n"
	if err := os.WriteFile(polPath, []byte(yamlBody), 0644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	loadPolicy(polPath, log.New(io.Discard, "", 0))
	got := getPolicyMI24ExportPath()
	want := filepath.Join(tmp, "out.jsonl")
	if got != want {
		t.Fatalf("getPolicyMI24ExportPath() = %q, want %q", got, want)
	}
}
