package mi24

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	CheckNotRun      = "not_run"
	CheckPass        = "pass"
	CheckUndecidable = "undecidable"
	CheckFail        = "fail"
)

type JWK struct {
	Kty        string `json:"kty"`
	Crv        string `json:"crv"`
	Kid        string `json:"kid"`
	X          string `json:"x"`
	Use        string `json:"use"`
	ValidFrom  string `json:"valid_from"`
	ValidUntil string `json:"valid_until"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

type PinnedSchema struct {
	Version      string
	Bytes        []byte
	Parsed       map[string]any
	AssertFormat bool
}

type VerifyOptions struct {
	JWKS               JWKS
	PinnedKeyID        string
	Schema             PinnedSchema
	Grants             map[string]bool
	CheckReleaseTrip   bool
	Actions            []any
}

type VerifyReport struct {
	Checks  map[string]string
	Outcome string
	Verdict string
	Format  string
	Details []string
}

var hex64Re = regexp.MustCompile(`^(?:sha256:)?([0-9a-fA-F]{64})$`)

func checkRank(r string) int {
	switch r {
	case CheckPass:
		return 1
	case CheckUndecidable:
		return 2
	case CheckFail:
		return 3
	default:
		return 0
	}
}

func worstResult(vals []string) string {
	best := CheckNotRun
	for _, v := range vals {
		if checkRank(v) > checkRank(best) {
			best = v
		}
	}
	return best
}

func decodeReceiptMap(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

func findKey(jwks JWKS, kid string) (*JWK, ed25519.PublicKey, error) {
	for i := range jwks.Keys {
		k := &jwks.Keys[i]
		if k.Kid == kid && k.Kty == "OKP" && k.Crv == "Ed25519" {
			pubBytes, err := base64.RawURLEncoding.DecodeString(k.X)
			if err != nil {
				return nil, nil, err
			}
			if len(pubBytes) != ed25519.PublicKeySize {
				return nil, nil, fmt.Errorf("invalid ed25519 key size %d", len(pubBytes))
			}
			return k, ed25519.PublicKey(pubBytes), nil
		}
	}
	return nil, nil, fmt.Errorf("kid %q not found in pinned JWKS", kid)
}

func VerifyReceipts(rawReceipts [][]byte, isSequence bool, opts VerifyOptions) (VerifyReport, error) {
	checkNames := []string{
		"signature", "key", "chain", "schema",
		"schema_named", "action_digest", "approver_not_agent", "grant_recorded",
	}
	if opts.CheckReleaseTrip {
		checkNames = append(checkNames, "release_not_tripped")
	}

	collected := make(map[string][]string, len(checkNames))
	for _, n := range checkNames {
		collected[n] = nil
	}
	var details []string
	var allFormats []FormatCheck

	schemaSum := sha256.Sum256(opts.Schema.Bytes)
	wantSchemaHex := hex.EncodeToString(schemaSum[:])

	var prevReceipt map[string]any

	for idx, raw := range rawReceipts {
		receipt, err := decodeReceiptMap(raw)
		if err != nil {
			return VerifyReport{}, fmt.Errorf("decode receipt %d: %w", idx+1, err)
		}
		payload, _ := receipt["payload"].(map[string]any)
		if payload == nil {
			payload = map[string]any{}
		}
		sigObj, _ := receipt["signature"].(map[string]any)

		sigRes, keyRes := verifyReceiptCrypto(payload, sigObj, opts.JWKS, opts.PinnedKeyID)
		collected["signature"] = append(collected["signature"], sigRes)
		collected["key"] = append(collected["key"], keyRes)

		if isSequence && idx > 0 {
			prevHash, _ := payload["previousReceiptHash"].(string)
			wantPrev, err := ComputeReceiptHash(prevReceipt)
			if err != nil || prevHash == "" || prevHash != wantPrev {
				collected["chain"] = append(collected["chain"], CheckFail)
				details = append(details, fmt.Sprintf("line %d: chain break (got %q, want %q)", idx+1, prevHash, wantPrev))
			} else {
				collected["chain"] = append(collected["chain"], CheckPass)
			}
		} else if !isSequence {
			if prevRaw, exists := payload["previousReceiptHash"]; exists {
				if prevStr, ok := prevRaw.(string); !ok || !strings.HasPrefix(prevStr, "sha256:") || len(prevStr) != 71 {
					collected["chain"] = append(collected["chain"], CheckFail)
				}
			}
		}

		sr := ValidateSchema(opts.Schema.Parsed, payload, opts.Schema.AssertFormat)
		allFormats = append(allFormats, sr.Formats...)
		if len(sr.Errors) > 0 {
			collected["schema"] = append(collected["schema"], CheckFail)
			details = append(details, sr.Errors...)
		} else {
			collected["schema"] = append(collected["schema"], CheckPass)
		}

		snRes, snDet := checkSchemaNamed(payload, opts.Schema.Version, wantSchemaHex)
		collected["schema_named"] = append(collected["schema_named"], snRes)
		if snRes == CheckFail {
			details = append(details, snDet)
		}

		var action any
		if idx < len(opts.Actions) {
			action = opts.Actions[idx]
		}
		adRes, adDet := checkActionDigest(payload, action)
		collected["action_digest"] = append(collected["action_digest"], adRes)
		if adRes == CheckFail {
			details = append(details, adDet)
		}

		apRes, apDet := checkApproverNotAgent(payload)
		collected["approver_not_agent"] = append(collected["approver_not_agent"], apRes)
		if apRes == CheckFail {
			details = append(details, apDet)
		}

		grRes, grDet := checkGrantRecorded(payload, opts.Grants)
		collected["grant_recorded"] = append(collected["grant_recorded"], grRes)
		if grRes == CheckFail {
			details = append(details, grDet)
		}

		if opts.CheckReleaseTrip {
			rtRes, rtDet := checkReleaseNotTripped(payload)
			collected["release_not_tripped"] = append(collected["release_not_tripped"], rtRes)
			if rtRes == CheckFail {
				details = append(details, rtDet)
			}
		}

		prevReceipt = receipt
	}

	checks := make(map[string]string, len(checkNames))
	hasFail := false
	hasUndecidable := false
	for _, name := range checkNames {
		w := worstResult(collected[name])
		checks[name] = w
		if w == CheckFail {
			hasFail = true
		} else if w == CheckUndecidable {
			hasUndecidable = true
		}
	}

	outcome := "valid"
	if hasFail {
		outcome = "invalid"
	} else if hasUndecidable {
		outcome = "undecidable"
	}
	verdict := "REJECT"
	if outcome == "valid" {
		verdict = "ACCEPT"
	}

	formatStatus := "none"
	if len(allFormats) > 0 {
		formatStatus = "holds"
		for _, fc := range allFormats {
			if !fc.Holds {
				formatStatus = "fails"
				break
			}
		}
	}

	return VerifyReport{
		Checks:  checks,
		Outcome: outcome,
		Verdict: verdict,
		Format:  formatStatus,
		Details: details,
	}, nil
}

func verifyReceiptCrypto(payload, sigObj map[string]any, jwks JWKS, pinnedKid string) (sigResult, keyResult string) {
	if _, hasSigMember := payload["signature"]; hasSigMember {
		return CheckFail, CheckFail
	}
	if sigObj == nil {
		return CheckFail, CheckFail
	}
	kid, _ := sigObj["kid"].(string)
	sigHex, _ := sigObj["sig"].(string)
	issuerID, _ := payload["issuer_id"].(string)
	issuedAtStr, _ := payload["issued_at"].(string)

	jwk, pub, err := findKey(jwks, kid)
	if err != nil {
		return CheckUndecidable, CheckFail
	}

	keyOK := true
	if pinnedKid != "" && kid != pinnedKid {
		keyOK = false
	}
	if issuerID != kid {
		keyOK = false
	}
	issuedAt, err := time.Parse(time.RFC3339Nano, issuedAtStr)
	if err != nil {
		keyOK = false
	} else {
		if jwk.ValidFrom != "" {
			if vf, err := time.Parse(time.RFC3339Nano, jwk.ValidFrom); err != nil || issuedAt.Before(vf) {
				keyOK = false
			}
		}
		if jwk.ValidUntil != "" {
			if vu, err := time.Parse(time.RFC3339Nano, jwk.ValidUntil); err != nil || issuedAt.After(vu) {
				keyOK = false
			}
		}
	}
	keyResult = CheckPass
	if !keyOK {
		keyResult = CheckFail
	}

	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return CheckFail, keyResult
	}
	canon, err := Canonicalize(payload)
	if err != nil {
		return CheckFail, keyResult
	}
	if !ed25519.Verify(pub, canon, sigBytes) {
		return CheckFail, keyResult
	}
	return CheckPass, keyResult
}

func checkSchemaNamed(payload map[string]any, wantVersion, wantHex string) (string, string) {
	sv, ok1 := payload["schema_version"].(string)
	sh, ok2 := payload["schema_sha256"].(string)
	if !ok1 || !ok2 {
		return CheckFail, "missing schema_version or schema_sha256"
	}
	if sv != wantVersion {
		return CheckFail, fmt.Sprintf("schema_version %q != %q", sv, wantVersion)
	}
	if sh != wantHex {
		return CheckFail, fmt.Sprintf("schema_sha256 %q != %q", sh, wantHex)
	}
	return CheckPass, ""
}

func checkActionDigest(payload map[string]any, action any) (string, string) {
	if action == nil {
		return CheckNotRun, ""
	}
	rad, ok := payload["resolved_action_digest"].(string)
	if !ok {
		return CheckNotRun, ""
	}
	m := hex64Re.FindStringSubmatch(rad)
	if m == nil {
		return CheckFail, fmt.Sprintf("%q is not a sha256 digest", rad)
	}
	want, err := ComputeActionDigest(action)
	if err != nil {
		return CheckFail, err.Error()
	}
	wantHex := strings.TrimPrefix(want, "sha256:")
	if strings.ToLower(m[1]) != wantHex {
		return CheckFail, fmt.Sprintf("resolved_action_digest %q != sha256:%s", rad, wantHex)
	}
	return CheckPass, ""
}

func checkApproverNotAgent(payload map[string]any) (string, string) {
	approver, ok := payload["human_approver"].(map[string]any)
	if !ok {
		return CheckNotRun, ""
	}
	pid, ok1 := approver["principal_id"].(string)
	aid, ok2 := payload["agent_id"].(string)
	if !ok1 || !ok2 {
		return CheckNotRun, ""
	}
	if pid == aid {
		return CheckFail, fmt.Sprintf("human_approver.principal_id equals agent_id %q", aid)
	}
	return CheckPass, ""
}

func checkGrantRecorded(payload map[string]any, grants map[string]bool) (string, string) {
	approver, ok := payload["human_approver"].(map[string]any)
	if !ok {
		return CheckNotRun, ""
	}
	gid, ok1 := approver["grant_id"].(string)
	pattern, ok2 := approver["oversight_pattern"].(string)
	if !ok1 || !ok2 {
		return CheckNotRun, ""
	}
	if pattern != PatternStandingBoundedGrant && pattern != PatternUnattendedT2 {
		return CheckNotRun, ""
	}
	if !grants[gid] {
		return CheckFail, fmt.Sprintf("grant_id %q not recorded", gid)
	}
	return CheckPass, ""
}

func checkReleaseNotTripped(payload map[string]any) (string, string) {
	outcome, _ := payload["decision_outcome"].(string)
	if outcome != OutcomeApproved && outcome != OutcomeApprovedWithModification {
		return CheckNotRun, ""
	}
	sts, ok := payload["suspension_trigger_state"].(map[string]any)
	if !ok {
		return CheckPass, ""
	}
	if status, _ := sts["status"].(string); status == StatusTripped {
		return CheckFail, "approved release recorded while suspension_trigger_state.status is TRIPPED"
	}
	return CheckPass, ""
}
