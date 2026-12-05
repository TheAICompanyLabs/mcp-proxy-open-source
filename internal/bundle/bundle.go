package bundle

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const (
	BundleSchemaVersion = "rcf-soc2-tqa9561-bundle/v1.2.0"
	ComplianceNote      = "NIST FIPS 204 (ML-DSA-87) standard-compliant post-quantum signing, crypto-agile for CNSA 2.0 / EO 14412 readiness. No FIPS 140-3 certification is claimed."
)

type Options struct {
	OutPath         string
	Version         string
	WORMLogPath     string
	MI24Path        string
	PolicyPath      string
	PolicySigPath   string
	PolicyPubPath   string
	CBOMPath        string
	FallbackCBOM    []byte
	GeneratedAtUTC  time.Time
}

type ArtifactEntry struct {
	ArchivePath string `json:"archive_path"`
	Category    string `json:"category"`
	Bytes       int64  `json:"bytes"`
	SHA256      string `json:"sha256"`
}

type Manifest struct {
	BundleSchema   string          `json:"bundle_schema"`
	Product        string          `json:"product"`
	Version        string          `json:"version"`
	Framework      string          `json:"framework"`
	GeneratedAtUTC string          `json:"generated_at_utc"`
	ComplianceNote string          `json:"compliance_note"`
	Artifacts      []ArtifactEntry `json:"artifacts"`
	MissingOptional []string       `json:"missing_optional,omitempty"`
}

type Result struct {
	OutPath  string
	Manifest Manifest
}

const offlineVerifierPy = `import hashlib
import json
import os
import sys

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    manifest_path = os.path.join(base_dir, "manifest.json")
    if not os.path.isfile(manifest_path):
        print("FAIL: manifest.json missing")
        sys.exit(1)

    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    artifacts = manifest.get("artifacts", [])
    if not artifacts:
        print("FAIL: manifest.json lists 0 artifacts")
        sys.exit(1)

    checked = 0
    for art in artifacts:
        rel = art["archive_path"]
        want = art["sha256"]
        want_size = art["bytes"]
        full = os.path.join(base_dir, rel)
        if not os.path.isfile(full):
            print(f"FAIL: missing artifact {rel}")
            sys.exit(1)
        got_size = os.path.getsize(full)
        got_hash = sha256_file(full)
        if got_size != want_size or got_hash != want:
            print(f"FAIL: tamper detected in {rel} (size {got_size}/{want_size}, sha256 {got_hash}/{want})")
            sys.exit(1)
        checked += 1

    cbom_path = os.path.join(base_dir, "cbom.json")
    if os.path.isfile(cbom_path):
        with open(cbom_path, "r", encoding="utf-8") as f:
            cbom = json.load(f)
        names = {c.get("name") for c in cbom.get("components", [])}
        for req in ("SHA-256", "Ed25519", "ML-DSA-87", "X25519MLKEM768"):
            if req not in names:
                print(f"FAIL: cbom.json missing primitive {req}")
                sys.exit(1)

    mi24_path = os.path.join(base_dir, "mi24", "decisions.jsonl")
    mi24_count = 0
    if os.path.isfile(mi24_path):
        with open(mi24_path, "r", encoding="utf-8") as f:
            for idx, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                payload = rec.get("payload", {})
                sig = rec.get("signature", {})
                if not payload.get("decision_id") or not payload.get("schema_version") or not sig.get("sig"):
                    print(f"FAIL: mi24 line {idx} missing required envelope fields")
                    sys.exit(1)
                if idx > 1 and not payload.get("previousReceiptHash", "").startswith("sha256:"):
                    print(f"FAIL: mi24 line {idx} missing previousReceiptHash chain link")
                    sys.exit(1)
                mi24_count += 1

    print(f"PASS: Verified {checked}/{len(artifacts)} SOC 2 TQA 9561 bundle artifacts (mi24_records={mi24_count})")

if __name__ == "__main__":
    main()
`

const auditorReadmeTxt = `RCF SOC 2 TQA 9561 Offline Evidence Bundle
==========================================

Contents:
- manifest.json             : SHA-256 inventory of all included evidence artifacts.
- cbom.json                 : CycloneDX 1.6 Cryptographic Bill of Materials (SHA-256, Ed25519, ML-DSA-87, X25519MLKEM768).
- logs/mcp_audit.log        : Local append-only WORM proxy audit log (when present).
- mi24/decisions.jsonl      : Signed FINOS MI-24 (A-DoA v1.2.0) hash-chained decision records (when present).
- policy/policy.yaml        : Active declarative YAML policy manifest (when present).
- policy/policy.yaml.sig.json & policy/policy.pub.json : Crypto-agile policy signature & public key (when present).
- verify_bundle.py          : Zero-dependency Python 3 offline integrity verifier.

Offline Verification (Air-Gapped, Zero Egress):
1. Unzip this archive into an empty directory.
2. Run: python3 verify_bundle.py
3. Confirm output prints PASS with matching artifact counts.

Cryptographic Notice:
NIST FIPS 204 (ML-DSA-87) standard-compliant post-quantum signing, crypto-agile for CNSA 2.0 / EO 14412 readiness.
No FIPS 140-3 certification is claimed.
`

type stagedFile struct {
	archivePath string
	category    string
	data        []byte
}

func CreateBundle(opts Options) (*Result, error) {
	if opts.OutPath == "" {
		return nil, errors.New("output zip path (--out) is required")
	}
	version := opts.Version
	if version == "" {
		version = "v1.2.0"
	}
	ts := opts.GeneratedAtUTC.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	var staged []stagedFile
	var missing []string

	addOptionalFile := func(srcPath, archivePath, category string) error {
		if srcPath == "" {
			return nil
		}
		data, err := os.ReadFile(srcPath)
		if err != nil {
			if os.IsNotExist(err) {
				missing = append(missing, fmt.Sprintf("%s (%s)", category, srcPath))
				return nil
			}
			return fmt.Errorf("read %s (%s): %w", category, srcPath, err)
		}
		staged = append(staged, stagedFile{
			archivePath: archivePath,
			category:    category,
			data:        data,
		})
		return nil
	}

	if err := addOptionalFile(opts.WORMLogPath, "logs/mcp_audit.log", "worm_audit_log"); err != nil {
		return nil, err
	}
	if err := addOptionalFile(opts.MI24Path, "mi24/decisions.jsonl", "finos_mi24_decisions"); err != nil {
		return nil, err
	}
	if err := addOptionalFile(opts.PolicyPath, "policy/policy.yaml", "policy_manifest"); err != nil {
		return nil, err
	}
	if err := addOptionalFile(opts.PolicySigPath, "policy/policy.yaml.sig.json", "policy_signature"); err != nil {
		return nil, err
	}
	if err := addOptionalFile(opts.PolicyPubPath, "policy/policy.pub.json", "policy_public_key"); err != nil {
		return nil, err
	}

	var cbomBytes []byte
	if opts.CBOMPath != "" {
		b, err := os.ReadFile(opts.CBOMPath)
		if err == nil {
			cbomBytes = b
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read cbom %s: %w", opts.CBOMPath, err)
		}
	}
	if len(cbomBytes) == 0 && len(opts.FallbackCBOM) > 0 {
		cbomBytes = opts.FallbackCBOM
	}
	if len(cbomBytes) == 0 {
		return nil, errors.New("cbom.json not found and no embedded fallback provided")
	}
	staged = append(staged, stagedFile{
		archivePath: "cbom.json",
		category:    "cryptographic_bom",
		data:        cbomBytes,
	})

	staged = append(staged, stagedFile{
		archivePath: "verify_bundle.py",
		category:    "offline_verifier",
		data:        []byte(offlineVerifierPy),
	})
	staged = append(staged, stagedFile{
		archivePath: "README_AUDITOR.txt",
		category:    "auditor_guide",
		data:        []byte(auditorReadmeTxt),
	})

	sort.Slice(staged, func(i, j int) bool {
		return staged[i].archivePath < staged[j].archivePath
	})

	manifest := Manifest{
		BundleSchema:    BundleSchemaVersion,
		Product:         "RCF (TheAICompanyLabs/mcp-proxy-open-source)",
		Version:         version,
		Framework:       "AICPA SOC 2 TQA 9561 / FINOS MI-24 (A-DoA v1.2.0)",
		GeneratedAtUTC:  ts.Format("2006-01-02T15:04:05Z"),
		ComplianceNote:  ComplianceNote,
		Artifacts:       make([]ArtifactEntry, 0, len(staged)),
		MissingOptional: missing,
	}

	for _, sf := range staged {
		sum := sha256.Sum256(sf.data)
		manifest.Artifacts = append(manifest.Artifacts, ArtifactEntry{
			ArchivePath: sf.archivePath,
			Category:    sf.category,
			Bytes:       int64(len(sf.data)),
			SHA256:      hex.EncodeToString(sum[:]),
		})
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal manifest: %w", err)
	}
	manifestBytes = append(manifestBytes, '\n')

	if err := os.MkdirAll(filepath.Dir(opts.OutPath), 0755); err != nil {
		return nil, fmt.Errorf("mkdir output dir: %w", err)
	}
	outFile, err := os.OpenFile(opts.OutPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return nil, fmt.Errorf("create zip %s: %w", opts.OutPath, err)
	}
	zw := zip.NewWriter(outFile)

	writeEntry := func(name string, data []byte, execMode bool) error {
		hdr := &zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: ts,
		}
		if execMode {
			hdr.SetMode(0755)
		} else {
			hdr.SetMode(0644)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}

	if err := writeEntry("manifest.json", manifestBytes, false); err != nil {
		_ = zw.Close()
		_ = outFile.Close()
		return nil, err
	}
	for _, sf := range staged {
		if err := writeEntry(sf.archivePath, sf.data, sf.archivePath == "verify_bundle.py"); err != nil {
			_ = zw.Close()
			_ = outFile.Close()
			return nil, err
		}
	}

	if err := zw.Close(); err != nil {
		_ = outFile.Close()
		return nil, fmt.Errorf("close zip writer: %w", err)
	}
	if err := outFile.Close(); err != nil {
		return nil, fmt.Errorf("close output file: %w", err)
	}

	return &Result{
		OutPath:  opts.OutPath,
		Manifest: manifest,
	}, nil
}
