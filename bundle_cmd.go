package main

import (
	_ "embed"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"mcp-proxy/internal/bundle"
)

//go:embed cbom.json
var embeddedCBOMBytes []byte

func handleAuditCommand(args []string) {
	if len(args) == 0 || args[0] != "bundle" {
		fmt.Println("Usage: rcf-proxy audit bundle --out <evidence.zip> [options]")
		os.Exit(1)
	}

	homeDir, _ := os.UserHomeDir()
	defaultDir := filepath.Join(homeDir, ".mcp-proxy")

	fs := flag.NewFlagSet("audit bundle", flag.ExitOnError)
	outPath := fs.String("out", "evidence.zip", "Destination path for SOC 2 TQA 9561 evidence zip archive")
	wormLog := fs.String("worm-log", filepath.Join(defaultDir, "mcp_audit.log"), "Path to local WORM audit log")
	mi24Log := fs.String("mi24", filepath.Join(defaultDir, "mi24_decisions.jsonl"), "Path to FINOS MI-24 JSONL decision records")
	policyPath := fs.String("policy", filepath.Join(defaultDir, "policy.yaml"), "Path to active policy.yaml")
	policySig := fs.String("policy-sig", "", "Path to policy signature envelope (defaults to <policy>.sig.json)")
	policyPub := fs.String("policy-pubkey", filepath.Join(defaultDir, "policy.pub.json"), "Path to policy signing public key JSON")
	cbomPath := fs.String("cbom", "cbom.json", "Path to cbom.json (falls back to embedded cbom.json)")

	if err := fs.Parse(args[1:]); err != nil {
		log.Fatalf("Failed to parse audit bundle flags: %v", err)
	}

	sigPath := strings.TrimSpace(*policySig)
	if sigPath == "" && strings.TrimSpace(*policyPath) != "" {
		sigPath = strings.TrimSpace(*policyPath) + ".sig.json"
	}

	res, err := bundle.CreateBundle(bundle.Options{
		OutPath:       strings.TrimSpace(*outPath),
		Version:       currentVersion,
		WORMLogPath:   strings.TrimSpace(*wormLog),
		MI24Path:      strings.TrimSpace(*mi24Log),
		PolicyPath:    strings.TrimSpace(*policyPath),
		PolicySigPath: sigPath,
		PolicyPubPath: strings.TrimSpace(*policyPub),
		CBOMPath:      strings.TrimSpace(*cbomPath),
		FallbackCBOM:  embeddedCBOMBytes,
	})
	if err != nil {
		log.Fatalf("Failed to create SOC 2 TQA 9561 evidence bundle: %v", err)
	}

	fmt.Printf("Created SOC 2 TQA 9561 evidence bundle: %s\n", res.OutPath)
	fmt.Printf("Artifacts packaged: %d (cbom.json + offline verify_bundle.py included)\n", len(res.Manifest.Artifacts))
	for _, a := range res.Manifest.Artifacts {
		fmt.Printf("  - %-28s %8d bytes  sha256:%s\n", a.ArchivePath, a.Bytes, a.SHA256[:16]+"...")
	}
	if len(res.Manifest.MissingOptional) > 0 {
		fmt.Printf("Optional artifacts not present on disk: %d\n", len(res.Manifest.MissingOptional))
	}
}
