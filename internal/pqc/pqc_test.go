package pqc

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestKeySerializationRequiresExplicitParameterSet(t *testing.T) {
	kb, err := GenerateKeyBundle(AlgMLDSA87, "rcf:test:mldsa87")
	if err != nil {
		t.Fatalf("GenerateKeyBundle: %v", err)
	}
	if len(kb.MLDSAPriv.Bytes()) != mldsa.PrivateKeySize {
		t.Fatalf("seed length = %d, want %d", len(kb.MLDSAPriv.Bytes()), mldsa.PrivateKeySize)
	}
	if len(kb.MLDSAPub.Bytes()) != mldsa.MLDSA87PublicKeySize {
		t.Fatalf("pub length = %d, want %d", len(kb.MLDSAPub.Bytes()), mldsa.MLDSA87PublicKeySize)
	}

	raw, err := kb.MarshalPrivateJSON()
	if err != nil {
		t.Fatalf("MarshalPrivateJSON: %v", err)
	}
	reloaded, err := UnmarshalPrivateJSON(raw)
	if err != nil {
		t.Fatalf("UnmarshalPrivateJSON: %v", err)
	}
	if !reloaded.MLDSAPriv.Equal(kb.MLDSAPriv) {
		t.Fatalf("reloaded ML-DSA-87 private key mismatch")
	}

	var tampered SerializedPrivateKey
	if err := json.Unmarshal(raw, &tampered); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	tampered.ParameterSet = ""
	badRaw, _ := json.Marshal(tampered)
	if _, err := UnmarshalPrivateJSON(badRaw); err == nil {
		t.Fatalf("expected error when parameter_set is omitted for ML-DSA seed")
	}
}

func TestCryptoAgileEnvelopesAndDomainSeparation(t *testing.T) {
	payload := []byte("version: \"1.2\"\npolicies:\n  - tool: \"*\"\n    action: \"DENY\"\n")

	for _, alg := range []string{AlgEd25519, AlgMLDSA87, AlgHybridEd25519MLDSA87} {
		alg := alg
		t.Run(alg, func(t *testing.T) {
			kb, err := GenerateKeyBundle(alg, "rcf:test:"+alg)
			if err != nil {
				t.Fatalf("GenerateKeyBundle: %v", err)
			}
			env, err := SignEnvelope(payload, kb, ContextPolicy)
			if err != nil {
				t.Fatalf("SignEnvelope: %v", err)
			}

			if alg == AlgMLDSA87 || alg == AlgHybridEd25519MLDSA87 {
				if len(env.SignatureMLDSA87) != mldsa.MLDSA87SignatureSize*2 {
					t.Fatalf("signature_mldsa87 hex len = %d, want %d (4627 bytes)", len(env.SignatureMLDSA87), mldsa.MLDSA87SignatureSize*2)
				}
			}

			if err := VerifyEnvelope(payload, env, kb.PublicBundle(), ContextPolicy); err != nil {
				t.Fatalf("VerifyEnvelope valid failed: %v", err)
			}

			if err := VerifyEnvelope(payload, env, kb.PublicBundle(), ContextMI24); err == nil {
				t.Fatalf("expected domain-separation failure when verifying policy sig under mi24 context")
			}

			if err := VerifyEnvelope(payload, env, kb.PublicBundle(), ContextLicense); err == nil {
				t.Fatalf("expected domain-separation failure when verifying policy sig under license context")
			}

			tampered := append([]byte(nil), payload...)
			tampered[0] ^= 0xff
			if err := VerifyEnvelope(tampered, env, kb.PublicBundle(), ContextPolicy); err == nil {
				t.Fatalf("expected failure on tampered payload")
			}
		})
	}
}

func TestLegacyV111Ed25519EnvelopeBackwardCompatibility(t *testing.T) {
	kb, err := GenerateKeyBundle(AlgEd25519, "legacy-v111")
	if err != nil {
		t.Fatalf("GenerateKeyBundle: %v", err)
	}
	payload := []byte(`{"merkle_root":"abc123","version":"1.1.1"}`)
	legacySig := ed25519.Sign(kb.Ed25519Priv, payload)

	legacyEnv := &SignedEnvelope{
		LegacySigBase64: base64.StdEncoding.EncodeToString(legacySig),
	}
	if err := VerifyEnvelope(payload, legacyEnv, kb.PublicBundle(), ContextPolicy); err != nil {
		t.Fatalf("legacy v1.1.1 Ed25519 envelope failed verification: %v", err)
	}
}

func TestPolicyVerifierCacheStartupLoadAndHotPathRead(t *testing.T) {
	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "policy.yaml")
	sigPath := filepath.Join(tmp, "policy.yaml.sig.json")
	pubPath := filepath.Join(tmp, "policy.pub.json")

	policyBytes := []byte("version: \"1.2\"\npolicies:\n  - tool: \"read_file\"\n    action: \"ALLOW\"\n")
	if err := os.WriteFile(policyPath, policyBytes, 0600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	kb, err := GenerateKeyBundle(AlgHybridEd25519MLDSA87, "rcf:policy-signer:hybrid")
	if err != nil {
		t.Fatalf("GenerateKeyBundle: %v", err)
	}
	env, err := SignEnvelope(policyBytes, kb, ContextPolicy)
	if err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	sigJSON, _ := json.MarshalIndent(env, "", "  ")
	pubJSON, _ := kb.PublicBundle().MarshalPublicJSON()
	if err := os.WriteFile(sigPath, sigJSON, 0600); err != nil {
		t.Fatalf("write sig: %v", err)
	}
	if err := os.WriteFile(pubPath, pubJSON, 0600); err != nil {
		t.Fatalf("write pub: %v", err)
	}

	cache := NewPolicyVerifierCache()
	st, err := cache.VerifyFilesAndCache(policyPath, sigPath, pubPath)
	if err != nil {
		t.Fatalf("VerifyFilesAndCache: %v", err)
	}
	if st.Alg != AlgHybridEd25519MLDSA87 {
		t.Fatalf("cached alg = %q, want %q", st.Alg, AlgHybridEd25519MLDSA87)
	}
	cur, err := cache.Current()
	if err != nil || cur.PolicySHA256 != st.PolicySHA256 {
		t.Fatalf("Current() mismatch: %v, %v", cur, err)
	}
}

func BenchmarkMLDSA87Sign(b *testing.B) {
	kb, err := GenerateKeyBundle(AlgMLDSA87, "bench:mldsa87")
	if err != nil {
		b.Fatal(err)
	}
	payload := []byte(`{"tool":"read_file","arguments":{"path":"README.md"}}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := SignEnvelope(payload, kb, ContextMI24); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLDSA87Verify(b *testing.B) {
	kb, err := GenerateKeyBundle(AlgMLDSA87, "bench:mldsa87")
	if err != nil {
		b.Fatal(err)
	}
	payload := []byte(`{"tool":"read_file","arguments":{"path":"README.md"}}`)
	env, err := SignEnvelope(payload, kb, ContextMI24)
	if err != nil {
		b.Fatal(err)
	}
	pb := kb.PublicBundle()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := VerifyEnvelope(payload, env, pb, ContextMI24); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHybridEd25519MLDSA87Sign(b *testing.B) {
	kb, err := GenerateKeyBundle(AlgHybridEd25519MLDSA87, "bench:hybrid")
	if err != nil {
		b.Fatal(err)
	}
	payload := []byte(`{"tool":"read_file","arguments":{"path":"README.md"}}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := SignEnvelope(payload, kb, ContextMI24); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCachedPolicyHotPathCheck(b *testing.B) {
	kb, err := GenerateKeyBundle(AlgHybridEd25519MLDSA87, "bench:policy")
	if err != nil {
		b.Fatal(err)
	}
	policyBytes := []byte("version: \"1.2\"\npolicies:\n  - tool: \"*\"\n    action: \"DENY\"\n")
	env, err := SignEnvelope(policyBytes, kb, ContextPolicy)
	if err != nil {
		b.Fatal(err)
	}
	cache := NewPolicyVerifierCache()
	if _, err := cache.VerifyAndCache(policyBytes, env, kb.PublicBundle()); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cache.Current(); err != nil {
			b.Fatal(err)
		}
	}
}
