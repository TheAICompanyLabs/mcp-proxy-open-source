package bundle

import (
	"archive/zip"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"mcp-proxy/internal/mi24"
	"mcp-proxy/internal/pqc"
)

func TestCreateBundleAndOfflineVerifier(t *testing.T) {
	tmp := t.TempDir()

	wormPath := filepath.Join(tmp, "mcp_audit.log")
	if err := os.WriteFile(wormPath, []byte("[MCP-PROXY] 2026/12/05 PROXY_BLOCKED: traversal\n"), 0600); err != nil {
		t.Fatalf("write worm log: %v", err)
	}

	policyPath := filepath.Join(tmp, "policy.yaml")
	policyBytes := []byte("version: \"1.2\"\npolicies:\n  - tool: \"*\"\n    action: \"REQUIRE_APPROVAL\"\n")
	if err := os.WriteFile(policyPath, policyBytes, 0600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	kb, err := pqc.GenerateKeyBundle(pqc.AlgHybridEd25519MLDSA87, "rcf:bundle-test:hybrid")
	if err != nil {
		t.Fatalf("GenerateKeyBundle: %v", err)
	}
	env, err := pqc.SignEnvelope(policyBytes, kb, pqc.ContextPolicy)
	if err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	sigPath := filepath.Join(tmp, "policy.yaml.sig.json")
	pubPath := filepath.Join(tmp, "policy.pub.json")
	sigJSON, _ := json.MarshalIndent(env, "", "  ")
	pubJSON, _ := kb.PublicBundle().MarshalPublicJSON()
	if err := os.WriteFile(sigPath, sigJSON, 0600); err != nil {
		t.Fatalf("write sig: %v", err)
	}
	if err := os.WriteFile(pubPath, pubJSON, 0600); err != nil {
		t.Fatalf("write pub: %v", err)
	}

	mi24Path := filepath.Join(tmp, "decisions.jsonl")
	seed := make([]byte, ed25519.SeedSize)
	seed[31] = 0x33
	rec, err := mi24.NewRecorder(mi24Path, "rcf:bundle-test:ed25519", ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	for i := 0; i < 2; i++ {
		if _, err := rec.Record(mi24.DecisionInput{
			ActionType:      "read_file",
			ActionArgs:      map[string]any{"path": "README.md", "seq": i + 1},
			AutonomyTier:    mi24.TierT2BoundedAutoExecute,
			DecisionOutcome: mi24.OutcomeApproved,
			TriggerState: mi24.SuspensionTriggerState{
				Status:            mi24.StatusClear,
				TrippedTrigger:    mi24.TriggerNone,
				TriggersEvaluated: mi24.AllTriggers,
			},
		}); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	cbomPath := filepath.Join("..", "..", "cbom.json")
	outZip := filepath.Join(tmp, "evidence.zip")

	res, err := CreateBundle(Options{
		OutPath:       outZip,
		Version:       "v1.2.0",
		WORMLogPath:   wormPath,
		MI24Path:      mi24Path,
		PolicyPath:    policyPath,
		PolicySigPath: sigPath,
		PolicyPubPath: pubPath,
		CBOMPath:      cbomPath,
	})
	if err != nil {
		t.Fatalf("CreateBundle: %v", err)
	}
	if len(res.Manifest.Artifacts) != 8 {
		t.Fatalf("expected 8 artifacts in manifest, got %d: %+v", len(res.Manifest.Artifacts), res.Manifest.Artifacts)
	}

	zr, err := zip.OpenReader(outZip)
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	defer zr.Close()

	extractDir := filepath.Join(tmp, "extracted")
	entries := make(map[string]bool)
	for _, f := range zr.File {
		entries[f.Name] = true
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open zip entry %s: %v", f.Name, err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read zip entry %s: %v", f.Name, err)
		}
		if strings.Contains(strings.ToLower(string(data)), "fips 140-3 certified") {
			t.Fatalf("archive entry %s contains prohibited FIPS 140-3 certified claim", f.Name)
		}
		dst := filepath.Join(extractDir, f.Name)
		if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
			t.Fatalf("mkdir %s: %v", dst, err)
		}
		if err := os.WriteFile(dst, data, 0600); err != nil {
			t.Fatalf("extract %s: %v", dst, err)
		}
	}

	for _, want := range []string{
		"manifest.json",
		"cbom.json",
		"logs/mcp_audit.log",
		"mi24/decisions.jsonl",
		"policy/policy.yaml",
		"policy/policy.yaml.sig.json",
		"policy/policy.pub.json",
		"verify_bundle.py",
		"README_AUDITOR.txt",
	} {
		if !entries[want] {
			t.Errorf("missing expected zip entry %q", want)
		}
	}

	if py, err := exec.LookPath("python3"); err == nil {
		cmd := exec.Command(py, filepath.Join(extractDir, "verify_bundle.py"))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("verify_bundle.py failed on valid bundle: %v\n%s", err, string(out))
		}
		t.Logf("Offline verifier output: %s", strings.TrimSpace(string(out)))

		tamperPath := filepath.Join(extractDir, "policy", "policy.yaml")
		if err := os.WriteFile(tamperPath, []byte("tampered: true\n"), 0600); err != nil {
			t.Fatalf("tamper write: %v", err)
		}
		cmdBad := exec.Command(py, filepath.Join(extractDir, "verify_bundle.py"))
		if badOut, badErr := cmdBad.CombinedOutput(); badErr == nil {
			t.Fatalf("verify_bundle.py MUST fail on tampered artifact, but exited 0:\n%s", string(badOut))
		}
	}
}
