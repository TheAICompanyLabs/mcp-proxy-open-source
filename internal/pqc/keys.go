package pqc

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

const (
	AlgEd25519              = "ed25519"
	AlgMLDSA87              = "ml-dsa-87"
	AlgHybridEd25519MLDSA87 = "ed25519+ml-dsa-87"

	ParamSetMLDSA87 = "ML-DSA-87"

	ContextPolicy  = "rcf-policy-v1.2"
	ContextMI24    = "rcf-mi24-v1.2"
	ContextLicense = "rcf-license-v1.2"

	ComplianceLabel = "NIST FIPS 204 (ML-DSA-87) standard-compliant post-quantum signing, crypto-agile for CNSA 2.0 / EO 14412 readiness"
)

type KeyBundle struct {
	KeyID        string
	Algorithm    string
	ParameterSet string
	Ed25519Priv  ed25519.PrivateKey
	Ed25519Pub   ed25519.PublicKey
	MLDSAPriv    *mldsa.PrivateKey
	MLDSAPub     *mldsa.PublicKey
}

type PublicKeyBundle struct {
	KeyID        string
	Algorithm    string
	ParameterSet string
	Ed25519Pub   ed25519.PublicKey
	MLDSAPub     *mldsa.PublicKey
}

type SerializedPrivateKey struct {
	KeyID          string `json:"key_id"`
	Algorithm      string `json:"alg"`
	ParameterSet   string `json:"parameter_set,omitempty"`
	Ed25519SeedHex string `json:"ed25519_seed_hex,omitempty"`
	MLDSASeedHex   string `json:"mldsa_seed_hex,omitempty"`
	ComplianceNote string `json:"compliance_note,omitempty"`
}

type SerializedPublicKey struct {
	KeyID          string `json:"key_id"`
	Algorithm      string `json:"alg"`
	ParameterSet   string `json:"parameter_set,omitempty"`
	Ed25519PubHex  string `json:"ed25519_pub_hex,omitempty"`
	MLDSAPubHex    string `json:"mldsa_pub_hex,omitempty"`
	ComplianceNote string `json:"compliance_note,omitempty"`
}

func GenerateKeyBundle(alg, keyID string) (*KeyBundle, error) {
	kb := &KeyBundle{
		KeyID:     keyID,
		Algorithm: alg,
	}

	switch alg {
	case AlgEd25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ed25519: %w", err)
		}
		kb.Ed25519Priv = priv
		kb.Ed25519Pub = pub
	case AlgMLDSA87:
		sk, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			return nil, fmt.Errorf("generate ml-dsa-87: %w", err)
		}
		kb.ParameterSet = ParamSetMLDSA87
		kb.MLDSAPriv = sk
		kb.MLDSAPub = sk.PublicKey()
	case AlgHybridEd25519MLDSA87:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ed25519: %w", err)
		}
		sk, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			return nil, fmt.Errorf("generate ml-dsa-87: %w", err)
		}
		kb.ParameterSet = ParamSetMLDSA87
		kb.Ed25519Priv = priv
		kb.Ed25519Pub = pub
		kb.MLDSAPriv = sk
		kb.MLDSAPub = sk.PublicKey()
	default:
		return nil, fmt.Errorf("unsupported algorithm %q", alg)
	}

	if kb.KeyID == "" {
		kb.KeyID = deriveKeyID(kb.Algorithm, kb.Ed25519Pub, kb.MLDSAPub)
	}
	return kb, nil
}

func deriveKeyID(alg string, edPub ed25519.PublicKey, pqPub *mldsa.PublicKey) string {
	h := sha256.New()
	h.Write([]byte(alg))
	if len(edPub) > 0 {
		h.Write(edPub)
	}
	if pqPub != nil {
		h.Write(pqPub.Bytes())
	}
	return "rcf:" + alg + ":" + hex.EncodeToString(h.Sum(nil)[:8])
}

func (kb *KeyBundle) PublicBundle() *PublicKeyBundle {
	return &PublicKeyBundle{
		KeyID:        kb.KeyID,
		Algorithm:    kb.Algorithm,
		ParameterSet: kb.ParameterSet,
		Ed25519Pub:   kb.Ed25519Pub,
		MLDSAPub:     kb.MLDSAPub,
	}
}

func (kb *KeyBundle) MarshalPrivateJSON() ([]byte, error) {
	out := SerializedPrivateKey{
		KeyID:          kb.KeyID,
		Algorithm:      kb.Algorithm,
		ParameterSet:   kb.ParameterSet,
		ComplianceNote: ComplianceLabel,
	}
	if len(kb.Ed25519Priv) == ed25519.PrivateKeySize {
		out.Ed25519SeedHex = hex.EncodeToString(kb.Ed25519Priv.Seed())
	}
	if kb.MLDSAPriv != nil {
		if kb.ParameterSet != ParamSetMLDSA87 {
			return nil, errors.New("ml-dsa private key requires explicit parameter_set ML-DSA-87")
		}
		seed := kb.MLDSAPriv.Bytes()
		if len(seed) != mldsa.PrivateKeySize {
			return nil, fmt.Errorf("unexpected ml-dsa seed length %d", len(seed))
		}
		out.MLDSASeedHex = hex.EncodeToString(seed)
	}
	return json.MarshalIndent(out, "", "  ")
}

func UnmarshalPrivateJSON(raw []byte) (*KeyBundle, error) {
	var in SerializedPrivateKey
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("decode private key JSON: %w", err)
	}
	kb := &KeyBundle{
		KeyID:        in.KeyID,
		Algorithm:    in.Algorithm,
		ParameterSet: in.ParameterSet,
	}
	if in.Algorithm == "" {
		return nil, errors.New("missing alg in private key")
	}

	needsEd := in.Algorithm == AlgEd25519 || in.Algorithm == AlgHybridEd25519MLDSA87
	needsPQ := in.Algorithm == AlgMLDSA87 || in.Algorithm == AlgHybridEd25519MLDSA87
	if !needsEd && !needsPQ {
		return nil, fmt.Errorf("unsupported alg %q", in.Algorithm)
	}

	if needsEd {
		seed, err := hex.DecodeString(in.Ed25519SeedHex)
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, errors.New("invalid ed25519_seed_hex")
		}
		priv := ed25519.NewKeyFromSeed(seed)
		kb.Ed25519Priv = priv
		kb.Ed25519Pub = priv.Public().(ed25519.PublicKey)
	}

	if needsPQ {
		if in.ParameterSet != ParamSetMLDSA87 {
			return nil, fmt.Errorf("ml-dsa seed requires explicit parameter_set %q, got %q", ParamSetMLDSA87, in.ParameterSet)
		}
		seed, err := hex.DecodeString(in.MLDSASeedHex)
		if err != nil || len(seed) != mldsa.PrivateKeySize {
			return nil, fmt.Errorf("invalid mldsa_seed_hex: expected %d bytes", mldsa.PrivateKeySize)
		}
		sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
		if err != nil {
			return nil, fmt.Errorf("reconstruct ML-DSA-87 private key: %w", err)
		}
		kb.MLDSAPriv = sk
		kb.MLDSAPub = sk.PublicKey()
	}

	return kb, nil
}

func (pb *PublicKeyBundle) MarshalPublicJSON() ([]byte, error) {
	out := SerializedPublicKey{
		KeyID:          pb.KeyID,
		Algorithm:      pb.Algorithm,
		ParameterSet:   pb.ParameterSet,
		ComplianceNote: ComplianceLabel,
	}
	if len(pb.Ed25519Pub) == ed25519.PublicKeySize {
		out.Ed25519PubHex = hex.EncodeToString(pb.Ed25519Pub)
	}
	if pb.MLDSAPub != nil {
		out.MLDSAPubHex = hex.EncodeToString(pb.MLDSAPub.Bytes())
	}
	return json.MarshalIndent(out, "", "  ")
}

func UnmarshalPublicJSON(raw []byte) (*PublicKeyBundle, error) {
	var in SerializedPublicKey
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("decode public key JSON: %w", err)
	}
	if in.Algorithm == "" {
		in.Algorithm = AlgEd25519
	}
	pb := &PublicKeyBundle{
		KeyID:        in.KeyID,
		Algorithm:    in.Algorithm,
		ParameterSet: in.ParameterSet,
	}

	needsEd := in.Algorithm == AlgEd25519 || in.Algorithm == AlgHybridEd25519MLDSA87
	needsPQ := in.Algorithm == AlgMLDSA87 || in.Algorithm == AlgHybridEd25519MLDSA87
	if !needsEd && !needsPQ {
		return nil, fmt.Errorf("unsupported alg %q", in.Algorithm)
	}

	if needsEd {
		pubBytes, err := hex.DecodeString(in.Ed25519PubHex)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			return nil, errors.New("invalid ed25519_pub_hex")
		}
		pb.Ed25519Pub = ed25519.PublicKey(pubBytes)
	}

	if needsPQ {
		if in.ParameterSet != ParamSetMLDSA87 {
			return nil, fmt.Errorf("ml-dsa public key requires explicit parameter_set %q, got %q", ParamSetMLDSA87, in.ParameterSet)
		}
		pubBytes, err := hex.DecodeString(in.MLDSAPubHex)
		if err != nil || len(pubBytes) != mldsa.MLDSA87PublicKeySize {
			return nil, fmt.Errorf("invalid mldsa_pub_hex: expected %d bytes", mldsa.MLDSA87PublicKeySize)
		}
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pubBytes)
		if err != nil {
			return nil, fmt.Errorf("reconstruct ML-DSA-87 public key: %w", err)
		}
		pb.MLDSAPub = pk
	}

	return pb, nil
}

func LoadPublicKeyFile(path string) (*PublicKeyBundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return UnmarshalPublicJSON(raw)
}
