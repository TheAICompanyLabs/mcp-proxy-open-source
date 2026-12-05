package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestCBOMStructureAndHonestComplianceClaims(t *testing.T) {
	raw, err := os.ReadFile("cbom.json")
	if err != nil {
		t.Fatalf("read cbom.json: %v", err)
	}
	lower := strings.ToLower(string(raw))
	if strings.Contains(lower, "fips 140-3 certified") {
		t.Fatalf("cbom.json must never claim FIPS 140-3 certification")
	}

	var doc struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Name string `json:"name"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse cbom.json: %v", err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion == "" {
		t.Fatalf("unexpected CBOM header: format=%q spec=%q", doc.BOMFormat, doc.SpecVersion)
	}

	found := make(map[string]bool)
	for _, c := range doc.Components {
		found[c.Name] = true
	}
	for _, req := range []string{"SHA-256", "Ed25519", "ML-DSA-87", "X25519MLKEM768"} {
		if !found[req] {
			t.Errorf("cbom.json missing required cryptographic asset %q", req)
		}
	}
}
