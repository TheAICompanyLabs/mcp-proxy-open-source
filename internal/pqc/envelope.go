package pqc

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

type SignedEnvelope struct {
	EnvelopeVersion  string `json:"envelope_version,omitempty"`
	Alg              string `json:"alg,omitempty"`
	KeyID            string `json:"key_id,omitempty"`
	Context          string `json:"context,omitempty"`
	ParameterSet     string `json:"parameter_set,omitempty"`
	PayloadSHA256    string `json:"payload_sha256,omitempty"`
	SignedAtUTC      string `json:"signed_at_utc,omitempty"`
	SignatureEd25519 string `json:"signature_ed25519,omitempty"`
	SignatureMLDSA87 string `json:"signature_mldsa87,omitempty"`
	LegacySigBase64  string `json:"signature_base64,omitempty"`
}

func ValidateContext(ctx string) error {
	if ctx == "" {
		return errors.New("domain-separation context must not be empty")
	}
	if len(ctx) > 255 {
		return fmt.Errorf("domain-separation context length %d exceeds 255 bytes", len(ctx))
	}
	return nil
}

func domainPrefixedEd25519Input(ctx string, payload []byte) []byte {
	out := make([]byte, 0, len(ctx)+1+len(payload))
	out = append(out, []byte(ctx)...)
	out = append(out, 0x00)
	out = append(out, payload...)
	return out
}

func SignEnvelope(payload []byte, kb *KeyBundle, ctx string) (*SignedEnvelope, error) {
	if kb == nil {
		return nil, errors.New("nil key bundle")
	}
	if err := ValidateContext(ctx); err != nil {
		return nil, err
	}

	sum := sha256.Sum256(payload)
	env := &SignedEnvelope{
		EnvelopeVersion: "1.2",
		Alg:             kb.Algorithm,
		KeyID:           kb.KeyID,
		Context:         ctx,
		ParameterSet:    kb.ParameterSet,
		PayloadSHA256:   hex.EncodeToString(sum[:]),
		SignedAtUTC:     time.Now().UTC().Format("2006-01-02T15:04:05Z"),
	}

	switch kb.Algorithm {
	case AlgEd25519:
		if len(kb.Ed25519Priv) != ed25519.PrivateKeySize {
			return nil, errors.New("missing ed25519 private key")
		}
		sig := ed25519.Sign(kb.Ed25519Priv, domainPrefixedEd25519Input(ctx, payload))
		env.SignatureEd25519 = hex.EncodeToString(sig)

	case AlgMLDSA87:
		if kb.MLDSAPriv == nil {
			return nil, errors.New("missing ML-DSA-87 private key")
		}
		sig, err := kb.MLDSAPriv.Sign(rand.Reader, payload, &mldsa.Options{Context: ctx})
		if err != nil {
			return nil, fmt.Errorf("ml-dsa-87 sign: %w", err)
		}
		env.ParameterSet = ParamSetMLDSA87
		env.SignatureMLDSA87 = hex.EncodeToString(sig)

	case AlgHybridEd25519MLDSA87:
		if len(kb.Ed25519Priv) != ed25519.PrivateKeySize || kb.MLDSAPriv == nil {
			return nil, errors.New("hybrid signing requires both Ed25519 and ML-DSA-87 private keys")
		}
		edSig := ed25519.Sign(kb.Ed25519Priv, domainPrefixedEd25519Input(ctx, payload))
		pqSig, err := kb.MLDSAPriv.Sign(rand.Reader, payload, &mldsa.Options{Context: ctx})
		if err != nil {
			return nil, fmt.Errorf("hybrid ml-dsa-87 sign: %w", err)
		}
		env.ParameterSet = ParamSetMLDSA87
		env.SignatureEd25519 = hex.EncodeToString(edSig)
		env.SignatureMLDSA87 = hex.EncodeToString(pqSig)

	default:
		return nil, fmt.Errorf("unsupported signing algorithm %q", kb.Algorithm)
	}

	return env, nil
}

func VerifyEnvelope(payload []byte, env *SignedEnvelope, pb *PublicKeyBundle, expectedContext string) error {
	if env == nil || pb == nil {
		return errors.New("nil envelope or public key bundle")
	}

	if env.Alg == "" && env.LegacySigBase64 != "" {
		if len(pb.Ed25519Pub) != ed25519.PublicKeySize {
			return errors.New("legacy v1.1.1 envelope requires Ed25519 public key")
		}
		sigBytes, err := base64.StdEncoding.DecodeString(env.LegacySigBase64)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			return errors.New("invalid legacy signature_base64")
		}
		if !ed25519.Verify(pb.Ed25519Pub, payload, sigBytes) {
			return errors.New("legacy v1.1.1 Ed25519 signature verification failed")
		}
		return nil
	}

	if err := ValidateContext(expectedContext); err != nil {
		return err
	}
	if env.Context != expectedContext {
		return fmt.Errorf("domain-separation context mismatch: envelope has %q, expected %q", env.Context, expectedContext)
	}
	if pb.KeyID != "" && env.KeyID != "" && env.KeyID != pb.KeyID {
		return fmt.Errorf("key_id mismatch: envelope %q != public key %q", env.KeyID, pb.KeyID)
	}

	if env.PayloadSHA256 != "" {
		sum := sha256.Sum256(payload)
		gotHex := hex.EncodeToString(sum[:])
		if gotHex != env.PayloadSHA256 {
			return fmt.Errorf("payload_sha256 mismatch: got %s, envelope declares %s", gotHex, env.PayloadSHA256)
		}
	}

	switch env.Alg {
	case AlgEd25519:
		return verifyEd25519Part(payload, env.SignatureEd25519, pb.Ed25519Pub, expectedContext)

	case AlgMLDSA87:
		if env.ParameterSet != "" && env.ParameterSet != ParamSetMLDSA87 {
			return fmt.Errorf("unexpected parameter_set %q", env.ParameterSet)
		}
		return verifyMLDSA87Part(payload, env.SignatureMLDSA87, pb.MLDSAPub, expectedContext)

	case AlgHybridEd25519MLDSA87:
		if env.ParameterSet != "" && env.ParameterSet != ParamSetMLDSA87 {
			return fmt.Errorf("unexpected parameter_set %q", env.ParameterSet)
		}
		if err := verifyEd25519Part(payload, env.SignatureEd25519, pb.Ed25519Pub, expectedContext); err != nil {
			return fmt.Errorf("hybrid ed25519 check failed: %w", err)
		}
		if err := verifyMLDSA87Part(payload, env.SignatureMLDSA87, pb.MLDSAPub, expectedContext); err != nil {
			return fmt.Errorf("hybrid ml-dsa-87 check failed: %w", err)
		}
		return nil

	default:
		return fmt.Errorf("unsupported envelope alg %q", env.Alg)
	}
}

func verifyEd25519Part(payload []byte, sigHex string, pub ed25519.PublicKey, ctx string) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("missing Ed25519 public key")
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return errors.New("invalid signature_ed25519 encoding or length")
	}
	if !ed25519.Verify(pub, domainPrefixedEd25519Input(ctx, payload), sigBytes) {
		return errors.New("Ed25519 signature verification failed")
	}
	return nil
}

func verifyMLDSA87Part(payload []byte, sigHex string, pub *mldsa.PublicKey, ctx string) error {
	if pub == nil {
		return errors.New("missing ML-DSA-87 public key")
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) != mldsa.MLDSA87SignatureSize {
		return fmt.Errorf("invalid signature_mldsa87 length: expected %d bytes", mldsa.MLDSA87SignatureSize)
	}
	if err := mldsa.Verify(pub, payload, sigBytes, &mldsa.Options{Context: ctx}); err != nil {
		return fmt.Errorf("ML-DSA-87 verification failed: %w", err)
	}
	return nil
}
