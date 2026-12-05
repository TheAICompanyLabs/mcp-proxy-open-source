package mi24

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type vectorReading struct {
	Verdict string `json:"verdict"`
	Outcome string `json:"outcome"`
}

type vectorExpected struct {
	Verdict string            `json:"verdict"`
	Outcome string            `json:"outcome"`
	Checks  map[string]string `json:"checks"`
	Format  string            `json:"format"`
}

type vectorCase struct {
	ID       string          `json:"id"`
	Kind     string          `json:"kind"`
	Check    string          `json:"check"`
	File     string          `json:"file"`
	Actions  []string        `json:"actions"`
	Expected vectorExpected  `json:"expected"`
	Readings []vectorReading `json:"readings"`
}

type vectorIndex struct {
	Suite        string `json:"suite"`
	SchemaFormat string `json:"schema_format"`
	Schema       struct {
		File    string `json:"file"`
		Version string `json:"version"`
		SHA256  string `json:"sha256"`
	} `json:"schema"`
	Issuer struct {
		Kid          string `json:"kid"`
		PublicKeyHex string `json:"public_key_hex"`
		JWKS         string `json:"jwks"`
	} `json:"issuer"`
	Grants string       `json:"grants"`
	Checks map[string]any `json:"checks"`
	Cases  []vectorCase `json:"cases"`
}

type grantsFile struct {
	Recorded []struct {
		GrantID string `json:"grant_id"`
	} `json:"recorded_standing_approvals"`
}

func locateScopeBlindVectors(t *testing.T) string {
	t.Helper()
	candidates := []string{
		os.Getenv("SCOPEBLIND_VECTORS_DIR"),
		"/Users/avi/rcf-benchmarks/finos_vectors/agent-governance-testvectors",
		"/tmp/scopeblind-vectors",
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		mi24Idx := filepath.Join(c, "verifier-vectors", "finos-mi24-decision-record", "index.json")
		if _, err := os.Stat(mi24Idx); err == nil {
			return c
		}
	}
	t.Skip("ScopeBlind agent-governance-testvectors not found locally; set SCOPEBLIND_VECTORS_DIR to run external conformance vectors")
	return ""
}

func readJSONAny(path string) (any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func runMI24Suite(t *testing.T, suiteDir string, wantCaseCount int) {
	t.Helper()

	idxRaw, err := os.ReadFile(filepath.Join(suiteDir, "index.json"))
	if err != nil {
		t.Fatalf("read index.json: %v", err)
	}
	var idx vectorIndex
	if err := json.Unmarshal(idxRaw, &idx); err != nil {
		t.Fatalf("unmarshal index.json: %v", err)
	}
	if len(idx.Cases) != wantCaseCount {
		t.Fatalf("%s: expected %d cases, got %d", idx.Suite, wantCaseCount, len(idx.Cases))
	}

	schemaBytes, err := os.ReadFile(filepath.Join(suiteDir, idx.Schema.File))
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	parsedSchema, err := ParseSchema(schemaBytes)
	if err != nil {
		t.Fatalf("ParseSchema: %v", err)
	}

	jwksRaw, err := os.ReadFile(filepath.Join(suiteDir, idx.Issuer.JWKS))
	if err != nil {
		t.Fatalf("read jwks: %v", err)
	}
	var jwks JWKS
	if err := json.Unmarshal(jwksRaw, &jwks); err != nil {
		t.Fatalf("unmarshal jwks: %v", err)
	}

	grantsRaw, err := os.ReadFile(filepath.Join(suiteDir, idx.Grants))
	if err != nil {
		t.Fatalf("read grants: %v", err)
	}
	var gf grantsFile
	if err := json.Unmarshal(grantsRaw, &gf); err != nil {
		t.Fatalf("unmarshal grants: %v", err)
	}
	grantsMap := make(map[string]bool, len(gf.Recorded))
	for _, g := range gf.Recorded {
		grantsMap[g.GrantID] = true
	}

	_, checkReleaseTrip := idx.Checks["release_not_tripped"]
	assertFormat := idx.SchemaFormat == "assert"

	passed := 0
	for _, c := range idx.Cases {
		c := c
		t.Run(c.ID, func(t *testing.T) {
			recPath := filepath.Join(suiteDir, c.File)
			rawBytes, err := os.ReadFile(recPath)
			if err != nil {
				t.Fatalf("read %s: %v", c.File, err)
			}

			var rawReceipts [][]byte
			isSeq := c.Check == "sequence"
			if isSeq {
				for _, line := range strings.Split(string(rawBytes), "\n") {
					trimmed := strings.TrimSpace(line)
					if trimmed != "" {
						rawReceipts = append(rawReceipts, []byte(trimmed))
					}
				}
			} else {
				rawReceipts = [][]byte{rawBytes}
			}

			actions := make([]any, len(c.Actions))
			for i, aRel := range c.Actions {
				if aRel == "" {
					continue
				}
				aVal, err := readJSONAny(filepath.Join(suiteDir, aRel))
				if err != nil {
					t.Fatalf("read action %s: %v", aRel, err)
				}
				actions[i] = aVal
			}

			report, err := VerifyReceipts(rawReceipts, isSeq, VerifyOptions{
				JWKS:        jwks,
				PinnedKeyID: idx.Issuer.Kid,
				Schema: PinnedSchema{
					Version:      idx.Schema.Version,
					Bytes:        schemaBytes,
					Parsed:       parsedSchema,
					AssertFormat: assertFormat,
				},
				Grants:           grantsMap,
				CheckReleaseTrip: checkReleaseTrip,
				Actions:          actions,
			})
			if err != nil {
				t.Fatalf("VerifyReceipts(%s): %v", c.ID, err)
			}

			for name, wantCheck := range c.Expected.Checks {
				if gotCheck := report.Checks[name]; gotCheck != wantCheck {
					t.Errorf("check %q = %q, want %q (details=%v)", name, gotCheck, wantCheck, report.Details)
				}
			}
			if report.Format != c.Expected.Format {
				t.Errorf("format = %q, want %q", report.Format, c.Expected.Format)
			}

			if c.Kind == "unsettled" {
				matchedReading := false
				for _, r := range c.Readings {
					if r.Verdict == report.Verdict && r.Outcome == report.Outcome {
						matchedReading = true
						break
					}
				}
				if !matchedReading {
					t.Errorf("unsettled verdict %s (%s) not in allowed readings %+v", report.Verdict, report.Outcome, c.Readings)
				}
			} else {
				if report.Verdict != c.Expected.Verdict || report.Outcome != c.Expected.Outcome {
					t.Errorf("verdict=%s (%s), want %s (%s) checks=%v details=%v",
						report.Verdict, report.Outcome, c.Expected.Verdict, c.Expected.Outcome, report.Checks, report.Details)
				}
			}
		})
		passed++
	}
	t.Logf("%s: evaluated %d/%d cases", idx.Suite, passed, wantCaseCount)
}

func TestScopeBlindMI24V110Conformance_31Cases(t *testing.T) {
	vecRoot := locateScopeBlindVectors(t)
	suiteDir := filepath.Join(vecRoot, "verifier-vectors", "finos-mi24-decision-record")
	runMI24Suite(t, suiteDir, 31)
}

func TestScopeBlindMI24V120Conformance_50Cases(t *testing.T) {
	vecRoot := locateScopeBlindVectors(t)
	suiteDir := filepath.Join(vecRoot, "verifier-vectors", "finos-mi24-decision-record", "v1.2.0")
	runMI24Suite(t, suiteDir, 50)
}

func TestScopeBlindDeterministicSeedSignatureParity(t *testing.T) {
	vecRoot := locateScopeBlindVectors(t)
	suiteDir := filepath.Join(vecRoot, "verifier-vectors", "finos-mi24-decision-record", "v1.2.0")

	seed := make([]byte, ed25519.SeedSize)
	seed[31] = 0x10
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	wantPubHex := "b92aaa7c8db21139aa7d7ec0daa8d7e62519d6ee46a4534e07644c683a008391"
	if gotPubHex := hex.EncodeToString(pub); gotPubHex != wantPubHex {
		t.Fatalf("derived pubkey hex = %s, want %s", gotPubHex, wantPubHex)
	}

	for _, rel := range []string{
		"records/gated-approval.json",
		"records/standing-approval.json",
		"records/trip-record.json",
		"records/denied.json",
	} {
		raw, err := os.ReadFile(filepath.Join(suiteDir, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		m, err := decodeReceiptMap(raw)
		if err != nil {
			t.Fatalf("decode %s: %v", rel, err)
		}
		payload := m["payload"].(map[string]any)
		sigObj := m["signature"].(map[string]any)
		wantSig := sigObj["sig"].(string)
		kid := sigObj["kid"].(string)

		reSigned, err := SignActaReceiptEd25519(payload, kid, priv)
		if err != nil {
			t.Fatalf("re-sign %s: %v", rel, err)
		}
		if reSigned.Signature.Sig != wantSig {
			t.Fatalf("%s: re-signed Ed25519 sig mismatch:\n got: %s\nwant: %s", rel, reSigned.Signature.Sig, wantSig)
		}
	}
}

func TestScopeBlindExpectedChainParity(t *testing.T) {
	vecRoot := locateScopeBlindVectors(t)
	chainPath := filepath.Join(vecRoot, "expected", "chain.jsonl")

	f, err := os.Open(chainPath)
	if err != nil {
		t.Fatalf("open expected/chain.jsonl: %v", err)
	}
	defer f.Close()

	type expectedEntry struct {
		Sequence     int    `json:"sequence"`
		ToolName     string `json:"tool_name"`
		Decision     string `json:"decision"`
		PolicyID     string `json:"policy_id"`
		PolicyDigest string `json:"policy_digest"`
	}

	var entries []expectedEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e expectedEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("parse chain.jsonl line: %v", err)
		}
		entries = append(entries, e)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan chain.jsonl: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("expected 4 entries in expected/chain.jsonl, got %d", len(entries))
	}

	seed := make([]byte, ed25519.SeedSize)
	seed[31] = 0x10
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	outPath := filepath.Join(t.TempDir(), "rcf-expected-chain.jsonl")
	rec, err := NewRecorder(outPath, "test:mi24-gate:ed25519", priv)
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}

	var actions []any
	var emitted []*ActaReceipt
	for _, e := range entries {
		blocked := e.Decision == "deny"
		outcome := OutcomeApproved
		tier := TierT2BoundedAutoExecute
		status := StatusClear
		tripped := TriggerNone
		if blocked {
			outcome = OutcomeDenied
			tier = TierT3Prohibited
			status = StatusTripped
			tripped = TriggerST05
		}
		args := map[string]any{
			"sequence":      e.Sequence,
			"policy_id":     e.PolicyID,
			"policy_digest": e.PolicyDigest,
		}
		actions = append(actions, map[string]any{"tool": e.ToolName, "arguments": args})
		r, err := rec.Record(DecisionInput{
			PolicyVersion:   e.PolicyID + "@" + e.PolicyDigest,
			ActionType:      e.ToolName,
			ActionArgs:      args,
			AutonomyTier:    tier,
			DecisionOutcome: outcome,
			EvidenceRefs:    []string{e.PolicyDigest},
			Approver: HumanApprover{
				PrincipalID:      "operator:rcf-conformance",
				OversightPattern: PatternStandingBoundedGrant,
				GrantID:          "grant:autoresearch-safe",
			},
			TriggerState: SuspensionTriggerState{
				Status:            status,
				TrippedTrigger:    tripped,
				TriggersEvaluated: AllTriggers,
			},
		})
		if err != nil {
			t.Fatalf("Record seq %d: %v", e.Sequence, err)
		}
		emitted = append(emitted, r)
	}

	rawOut, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read emitted jsonl: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawOut)), "\n")
	if len(lines) != len(entries) {
		t.Fatalf("emitted %d lines, want %d", len(lines), len(entries))
	}

	rawReceipts := make([][]byte, len(lines))
	for i, l := range lines {
		rawReceipts[i] = []byte(l)
		if i > 0 {
			wantPrev, err := ComputeReceiptHash(emitted[i-1])
			if err != nil {
				t.Fatalf("ComputeReceiptHash(%d): %v", i-1, err)
			}
			if gotPrev := emitted[i].Payload["previousReceiptHash"]; gotPrev != wantPrev {
				t.Fatalf("line %d previousReceiptHash = %v, want %s", i+1, gotPrev, wantPrev)
			}
		}
	}

	parsedSchema, err := ParseSchema(EmbeddedSchemaV120Bytes)
	if err != nil {
		t.Fatalf("ParseSchema: %v", err)
	}
	report, err := VerifyReceipts(rawReceipts, true, VerifyOptions{
		JWKS: JWKS{
			Keys: []JWK{{
				Kty:        "OKP",
				Crv:        "Ed25519",
				Kid:        "test:mi24-gate:ed25519",
				X:          base64.RawURLEncoding.EncodeToString(pub),
				Use:        "sig",
				ValidFrom:  "2026-01-01T00:00:00Z",
				ValidUntil: "2028-01-01T00:00:00Z",
			}},
		},
		PinnedKeyID: "test:mi24-gate:ed25519",
		Schema: PinnedSchema{
			Version:      SchemaVersionV120,
			Bytes:        EmbeddedSchemaV120Bytes,
			Parsed:       parsedSchema,
			AssertFormat: true,
		},
		Grants:           map[string]bool{"grant:autoresearch-safe": true},
		CheckReleaseTrip: true,
		Actions:          actions,
	})
	if err != nil {
		t.Fatalf("VerifyReceipts: %v", err)
	}
	if report.Verdict != "ACCEPT" || report.Outcome != "valid" {
		t.Fatalf("expected ACCEPT/valid for emitted chain, got %s/%s checks=%v details=%v",
			report.Verdict, report.Outcome, report.Checks, report.Details)
	}
}
