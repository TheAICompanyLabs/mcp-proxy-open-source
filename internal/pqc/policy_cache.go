package pqc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"time"
)

type CachedPolicyState struct {
	PolicySHA256 string
	Alg          string
	KeyID        string
	VerifiedAt   time.Time
}

type PolicyVerifierCache struct {
	state atomic.Pointer[CachedPolicyState]
}

func NewPolicyVerifierCache() *PolicyVerifierCache {
	return &PolicyVerifierCache{}
}

func (c *PolicyVerifierCache) VerifyAndCache(policyBytes []byte, env *SignedEnvelope, pb *PublicKeyBundle) (*CachedPolicyState, error) {
	if err := VerifyEnvelope(policyBytes, env, pb, ContextPolicy); err != nil {
		c.state.Store(nil)
		return nil, err
	}
	sum := sha256.Sum256(policyBytes)
	alg := env.Alg
	if alg == "" && env.LegacySigBase64 != "" {
		alg = "ed25519-legacy-v1.1.1"
	}
	st := &CachedPolicyState{
		PolicySHA256: hex.EncodeToString(sum[:]),
		Alg:          alg,
		KeyID:        env.KeyID,
		VerifiedAt:   time.Now().UTC(),
	}
	c.state.Store(st)
	return st, nil
}

func (c *PolicyVerifierCache) VerifyFilesAndCache(policyPath, sigPath, pubKeyPath string) (*CachedPolicyState, error) {
	policyBytes, err := os.ReadFile(policyPath)
	if err != nil {
		return nil, fmt.Errorf("read policy %s: %w", policyPath, err)
	}
	sigBytes, err := os.ReadFile(sigPath)
	if err != nil {
		return nil, fmt.Errorf("read policy signature %s: %w", sigPath, err)
	}
	var env SignedEnvelope
	if err := json.Unmarshal(sigBytes, &env); err != nil {
		return nil, fmt.Errorf("parse policy signature %s: %w", sigPath, err)
	}
	pb, err := LoadPublicKeyFile(pubKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load policy public key %s: %w", pubKeyPath, err)
	}
	return c.VerifyAndCache(policyBytes, &env, pb)
}

func (c *PolicyVerifierCache) Current() (*CachedPolicyState, error) {
	st := c.state.Load()
	if st == nil {
		return nil, errors.New("policy manifest has not been cryptographically verified")
	}
	return st, nil
}
