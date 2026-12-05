package main

import (
	"log"

	"mcp-proxy/internal/pqc"
)

var policySigCache = pqc.NewPolicyVerifierCache()

func verifySignedPolicyAtStartup(policyPath, sigPath, pubKeyPath string, logger *log.Logger) {
	if pubKeyPath == "" {
		return
	}
	if sigPath == "" {
		sigPath = policyPath + ".sig.json"
	}
	st, err := policySigCache.VerifyFilesAndCache(policyPath, sigPath, pubKeyPath)
	if err != nil {
		log.Fatalf("Fatal: Policy signature verification failed (%s): %v. Enforcing fail-closed lock.", policyPath, err)
	}
	if logger != nil {
		logger.Printf("[PQC] Verified signed policy manifest (alg=%s, kid=%s, sha256=%s) cached in memory at startup.\n", st.Alg, st.KeyID, st.PolicySHA256)
	}
}
