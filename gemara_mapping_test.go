package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFinosGemaraLayer2Mapping(t *testing.T) {
	rawBytes, err := os.ReadFile(filepath.Join("docs", "compliance", "finos_gemara_layer2_mapping.yaml"))
	if err != nil {
		t.Fatalf("read gemara mapping: %v", err)
	}
	raw := string(rawBytes)
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "fips 140-3 certified") || strings.Contains(lower, "nist certified") {
		t.Fatalf("prohibited FIPS 140-3 / NIST certified claim detected in gemara mapping")
	}

	for _, req := range []string{
		`aigf_mitigation: "mi-18"`,
		`aigf_mitigation: "mi-21"`,
		`aigf_mitigation: "mi-24"`,
		`id: "AIC-CN-18"`,
		`id: "AIC-CN-21"`,
		`id: "AIC-CN-24"`,
	} {
		if !strings.Contains(raw, req) {
			t.Fatalf("missing required entry %s in finos_gemara_layer2_mapping.yaml", req)
		}
	}

	lines := strings.Split(raw, "\n")
	inEvidence := false
	evidenceChecked := 0
	passConditions := 0

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "evidence:" {
			inEvidence = true
			continue
		}
		if strings.HasPrefix(trimmed, "pass_condition:") {
			inEvidence = false
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "pass_condition:"))
			if len(strings.Trim(val, `"`)) == 0 {
				t.Fatalf("empty pass_condition found")
			}
			passConditions++
			continue
		}
		if inEvidence {
			if strings.HasPrefix(trimmed, "- ") {
				evPath := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")), `"`)
				if _, err := os.Stat(evPath); err != nil {
					t.Fatalf("evidence path %q does not exist on disk: %v", evPath, err)
				}
				evidenceChecked++
			} else if trimmed != "" {
				inEvidence = false
			}
		}
	}

	if evidenceChecked < 10 {
		t.Fatalf("expected at least 10 verified evidence paths, got %d", evidenceChecked)
	}
	if passConditions < 5 {
		t.Fatalf("expected at least 5 pass_condition entries, got %d", passConditions)
	}
}
