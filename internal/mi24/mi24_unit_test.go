package mi24

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedSchemaHashMatchesPinned(t *testing.T) {
	if got := EmbeddedSchemaSHA256(); got != SchemaSHA256V120 {
		t.Fatalf("embedded schema sha256 = %s, want %s", got, SchemaSHA256V120)
	}
	if _, err := ParseSchema(EmbeddedSchemaV120Bytes); err != nil {
		t.Fatalf("ParseSchema failed: %v", err)
	}
}

func TestRecorderRoundTripAndHashChain(t *testing.T) {
	tmp := t.TempDir()
	outPath := filepath.Join(tmp, "mi24.jsonl")

	seed := make([]byte, ed25519.SeedSize)
	seed[31] = 0x10
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	rec, err := NewRecorder(outPath, "test:rcf-gate:ed25519", priv)
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}

	args1 := map[string]any{"path": "README.md"}
	r1, err := rec.Record(DecisionInput{
		ActionType:      "read_file",
		ActionArgs:      args1,
		AutonomyTier:    TierT2BoundedAutoExecute,
		DecisionOutcome: OutcomeApproved,
		Approver: HumanApprover{
			PrincipalID:      "operator:sarvesh",
			OversightPattern: PatternStandingBoundedGrant,
			GrantID:          "grant:rcf-local-policy",
		},
		TriggerState: SuspensionTriggerState{
			Status:            StatusClear,
			TrippedTrigger:    TriggerNone,
			TriggersEvaluated: AllTriggers,
		},
	})
	if err != nil {
		t.Fatalf("Record 1: %v", err)
	}

	args2 := map[string]any{"path": "../../etc/passwd"}
	tier, outcome, status, tripped, ev := MapRCFDecision("read_file", "DENY", "Layer 2 Canonicalization: Directory traversal", true, false)
	r2, err := rec.Record(DecisionInput{
		ActionType:      "read_file",
		ActionArgs:      args2,
		AutonomyTier:    tier,
		DecisionOutcome: outcome,
		Approver: HumanApprover{
			PrincipalID:      "operator:sarvesh",
			OversightPattern: PatternStandingBoundedGrant,
			GrantID:          "grant:rcf-local-policy",
		},
		TriggerState: SuspensionTriggerState{
			Status:            status,
			TrippedTrigger:    tripped,
			TriggersEvaluated: AllTriggers,
			TriggerEvidence:   ev,
		},
	})
	if err != nil {
		t.Fatalf("Record 2: %v", err)
	}
	if r2.Payload["previousReceiptHash"] == "" {
		t.Fatalf("expected non-empty previousReceiptHash on record 2")
	}
	wantPrev, err := ComputeReceiptHash(r1)
	if err != nil {
		t.Fatalf("ComputeReceiptHash: %v", err)
	}
	if r2.Payload["previousReceiptHash"] != wantPrev {
		t.Fatalf("previousReceiptHash = %v, want %s", r2.Payload["previousReceiptHash"], wantPrev)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read jsonl: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(lines))
	}

	parsedSchema, err := ParseSchema(EmbeddedSchemaV120Bytes)
	if err != nil {
		t.Fatalf("ParseSchema: %v", err)
	}
	report, err := VerifyReceipts(
		[][]byte{[]byte(lines[0]), []byte(lines[1])},
		true,
		VerifyOptions{
			JWKS: JWKS{
				Keys: []JWK{{
					Kty:        "OKP",
					Crv:        "Ed25519",
					Kid:        "test:rcf-gate:ed25519",
					X:          base64.RawURLEncoding.EncodeToString(pub),
					Use:        "sig",
					ValidFrom:  "2026-01-01T00:00:00Z",
					ValidUntil: "2028-01-01T00:00:00Z",
				}},
			},
			PinnedKeyID: "test:rcf-gate:ed25519",
			Schema: PinnedSchema{
				Version:      SchemaVersionV120,
				Bytes:        EmbeddedSchemaV120Bytes,
				Parsed:       parsedSchema,
				AssertFormat: true,
			},
			Grants:           map[string]bool{"grant:rcf-local-policy": true},
			CheckReleaseTrip: true,
			Actions: []any{
				map[string]any{"tool": "read_file", "arguments": args1},
				map[string]any{"tool": "read_file", "arguments": args2},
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
