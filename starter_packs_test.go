package main

import (
	"io"
	"log"
	"path/filepath"
	"testing"
)

func TestStarterPackYAMLProfilesLoadAndCompile(t *testing.T) {
	packs := []string{
		"aws-strands-harness.yaml",
		"amazon-ergo-selfhosted.yaml",
		"local-coding-agents.yaml",
	}
	logger := log.New(io.Discard, "", 0)

	for _, name := range packs {
		name := name
		t.Run(name, func(t *testing.T) {
			p := filepath.Join("cookbook", "harnesses", name)
			loadPolicy(p, logger)

			if gotExport := getPolicyMI24ExportPath(); gotExport == "" {
				t.Errorf("%s: expected non-empty mi24_export path", name)
			}

			policyMu.RLock()
			defer policyMu.RUnlock()
			if len(activePolicies) == 0 {
				t.Fatalf("%s: loaded 0 policies", name)
			}
			wildcard, ok := activePolicies["*"]
			if !ok || wildcard.Action != "REQUIRE_APPROVAL" {
				t.Errorf("%s: expected fail-closed wildcard '*' REQUIRE_APPROVAL rule, got %+v", name, wildcard)
			}
			for tool, pol := range activePolicies {
				for _, c := range pol.Conditions {
					if c.Operator == "regex" && c.Compiled == nil {
						t.Errorf("%s: tool %q regex %q failed to compile", name, tool, c.Value)
					}
				}
			}
		})
	}
}
