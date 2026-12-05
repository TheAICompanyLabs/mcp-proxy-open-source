package mi24

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	TriggerNone = "NONE"
	TriggerST01 = "ST-01"
	TriggerST02 = "ST-02"
	TriggerST03 = "ST-03"
	TriggerST04 = "ST-04"
	TriggerST05 = "ST-05"

	StatusClear   = "CLEAR"
	StatusTripped = "TRIPPED"
	StatusReset   = "RESET"

	TierT0Observe               = "T0_OBSERVE"
	TierT1HumanApprovalRequired = "T1_HUMAN_APPROVAL_REQUIRED"
	TierT2BoundedAutoExecute    = "T2_BOUNDED_AUTO_EXECUTE"
	TierT3Prohibited            = "T3_PROHIBITED"

	OutcomeApproved                 = "APPROVED"
	OutcomeApprovedWithModification = "APPROVED_WITH_MODIFICATION"
	OutcomeDenied                   = "DENIED"
	OutcomeEscalatedT1              = "ESCALATED_T1"
	OutcomeHoldPendingReconcile     = "HOLD_PENDING_RECONCILIATION"
	OutcomeCircuitBreakerTrip       = "CIRCUIT_BREAKER_TRIP"
	OutcomeCircuitBreakerReset      = "CIRCUIT_BREAKER_RESET"

	PatternPerActionApproval    = "PER_ACTION_APPROVAL"
	PatternStandingBoundedGrant = "STANDING_BOUNDED_GRANT"
	PatternDualKeyApproval      = "DUAL_KEY_APPROVAL"
	PatternUnattendedT2         = "UNATTENDED_T2"

	DefaultRecordType = "rcf:mi24-decision-record"
)

var AllTriggers = []string{TriggerST01, TriggerST02, TriggerST03, TriggerST04, TriggerST05}

type HumanApprover struct {
	PrincipalID      string `json:"principal_id"`
	OversightPattern string `json:"oversight_pattern"`
	GrantID          string `json:"grant_id"`
}

type SuspensionTriggerState struct {
	Status            string         `json:"status"`
	TrippedTrigger    string         `json:"tripped_trigger,omitempty"`
	TriggersEvaluated []string       `json:"triggers_evaluated"`
	TriggerEvidence   map[string]any `json:"trigger_evidence,omitempty"`
}

type ActaSignature struct {
	Alg   string `json:"alg"`
	KeyID string `json:"kid"`
	Sig   string `json:"sig"`
}

type ActaReceipt struct {
	Payload   map[string]any `json:"payload"`
	Signature ActaSignature  `json:"signature"`
}

type DecisionInput struct {
	DecisionID       string
	TimestampUTC     time.Time
	AgentID          string
	ModelVersion     string
	PolicyVersion    string
	AutonomyTier     string
	DecisionOutcome  string
	ModificationRef  string
	ActionType       string
	ActionArgs       map[string]any
	BlastRadiusUSD   float64
	Cumulative24hUSD float64
	EvidenceRefs     []string
	Approver         HumanApprover
	TriggerState     SuspensionTriggerState
	RollbackToken    string
	ControlOwner     string
}

func ComputeActionDigest(action any) (string, error) {
	canon, err := Canonicalize(action)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func ComputeReceiptHash(receipt any) (string, error) {
	canon, err := Canonicalize(receipt)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func MapRCFDecision(toolName, action, reason string, blocked, rateLimited bool) (tier, outcome, status, tripped string, evidence map[string]any) {
	if rateLimited {
		return TierT2BoundedAutoExecute, OutcomeCircuitBreakerTrip, StatusTripped, TriggerST01, map[string]any{
			"trigger": TriggerST01,
			"reason":  "rate_limit_exceeded",
			"tool":    toolName,
		}
	}
	if blocked {
		low := strings.ToLower(reason)
		switch {
		case strings.Contains(low, "dlp") || strings.Contains(low, "credential") || strings.Contains(low, "ssrf") || strings.Contains(low, "secret"):
			return TierT3Prohibited, OutcomeDenied, StatusTripped, TriggerST02, map[string]any{
				"trigger": TriggerST02,
				"reason":  reason,
				"tool":    toolName,
			}
		case strings.Contains(low, "semantic") || strings.Contains(low, "prompt injection"):
			return TierT3Prohibited, OutcomeDenied, StatusTripped, TriggerST03, map[string]any{
				"trigger": TriggerST03,
				"reason":  reason,
				"tool":    toolName,
			}
		case strings.Contains(low, "canonicalization") || strings.Contains(low, "traversal") || strings.Contains(low, "sql") || strings.Contains(low, "shell"):
			return TierT3Prohibited, OutcomeDenied, StatusTripped, TriggerST05, map[string]any{
				"trigger": TriggerST05,
				"reason":  reason,
				"tool":    toolName,
			}
		case action == "REQUIRE_APPROVAL":
			return TierT1HumanApprovalRequired, OutcomeEscalatedT1, StatusClear, TriggerNone, nil
		default:
			return TierT1HumanApprovalRequired, OutcomeDenied, StatusTripped, TriggerST04, map[string]any{
				"trigger": TriggerST04,
				"reason":  reason,
				"tool":    toolName,
			}
		}
	}
	return TierT2BoundedAutoExecute, OutcomeApproved, StatusClear, TriggerNone, nil
}

func BuildPayload(in DecisionInput, issuerID, prevReceiptHash string) (map[string]any, error) {
	ts := in.TimestampUTC.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	tsStr := ts.Format("2006-01-02T15:04:05Z")

	actionObj := map[string]any{
		"tool":      in.ActionType,
		"arguments": in.ActionArgs,
	}
	if in.ActionArgs == nil {
		actionObj["arguments"] = map[string]any{}
	}
	digest, err := ComputeActionDigest(actionObj)
	if err != nil {
		return nil, fmt.Errorf("compute action digest: %w", err)
	}

	evRefs := in.EvidenceRefs
	if evRefs == nil {
		evRefs = []string{}
	}

	trigEval := in.TriggerState.TriggersEvaluated
	if len(trigEval) == 0 {
		trigEval = append([]string(nil), AllTriggers...)
	}
	trigMap := map[string]any{
		"status":             in.TriggerState.Status,
		"triggers_evaluated": trigEval,
	}
	if in.TriggerState.TrippedTrigger != "" {
		trigMap["tripped_trigger"] = in.TriggerState.TrippedTrigger
	}
	if len(in.TriggerState.TriggerEvidence) > 0 {
		trigMap["trigger_evidence"] = in.TriggerState.TriggerEvidence
	}

	payload := map[string]any{
		"type":            DefaultRecordType,
		"issuer_id":       issuerID,
		"issued_at":       tsStr,
		"decision_id":     in.DecisionID,
		"timestamp_utc":   tsStr,
		"agent_id":        in.AgentID,
		"model_version":   in.ModelVersion,
		"policy_version":  in.PolicyVersion,
		"autonomy_tier":   in.AutonomyTier,
		"decision_outcome": in.DecisionOutcome,
		"action_type":     in.ActionType,
		"resolved_action_digest": digest,
		"blast_radius_usd":   in.BlastRadiusUSD,
		"cumulative_24h_usd": in.Cumulative24hUSD,
		"evidence_refs":      evRefs,
		"human_approver": map[string]any{
			"principal_id":      in.Approver.PrincipalID,
			"oversight_pattern": in.Approver.OversightPattern,
			"grant_id":          in.Approver.GrantID,
		},
		"suspension_trigger_state": trigMap,
		"rollback_token":           in.RollbackToken,
		"schema_version":           SchemaVersionV120,
		"schema_sha256":            SchemaSHA256V120,
	}
	if prevReceiptHash != "" {
		payload["previousReceiptHash"] = prevReceiptHash
	}
	if in.ModificationRef != "" {
		payload["modification_ref"] = in.ModificationRef
	}
	if in.ControlOwner != "" {
		payload["control_owner"] = in.ControlOwner
	}
	return payload, nil
}

func SignActaReceiptEd25519(payload map[string]any, kid string, priv ed25519.PrivateKey) (*ActaReceipt, error) {
	if _, hasSig := payload["signature"]; hasSig {
		return nil, fmt.Errorf("payload must not contain signature member")
	}
	canon, err := Canonicalize(payload)
	if err != nil {
		return nil, err
	}
	sigBytes := ed25519.Sign(priv, canon)
	return &ActaReceipt{
		Payload: payload,
		Signature: ActaSignature{
			Alg:   "EdDSA",
			KeyID: kid,
			Sig:   hex.EncodeToString(sigBytes),
		},
	}, nil
}

type Recorder struct {
	mu       sync.Mutex
	path     string
	kid      string
	priv     ed25519.PrivateKey
	pub      ed25519.PublicKey
	prevHash string
	seq      uint64
}

func NewRecorder(outPath, kid string, priv ed25519.PrivateKey) (*Recorder, error) {
	if outPath == "" {
		return nil, fmt.Errorf("output path required")
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil {
		return nil, fmt.Errorf("mkdir mi24 dir: %w", err)
	}
	if len(priv) == 0 {
		pub, generated, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ed25519 key: %w", err)
		}
		priv = generated
		if kid == "" {
			sum := sha256.Sum256(pub)
			kid = "rcf:local-gate:ed25519:" + hex.EncodeToString(sum[:8])
		}
	}
	pub := priv.Public().(ed25519.PublicKey)
	if kid == "" {
		sum := sha256.Sum256(pub)
		kid = "rcf:local-gate:ed25519:" + hex.EncodeToString(sum[:8])
	}
	return &Recorder{
		path: outPath,
		kid:  kid,
		priv: priv,
		pub:  pub,
	}, nil
}

func (r *Recorder) KeyID() string {
	return r.kid
}

func (r *Recorder) PublicKey() ed25519.PublicKey {
	return r.pub
}

func (r *Recorder) Record(in DecisionInput) (*ActaReceipt, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.seq++
	if in.DecisionID == "" {
		in.DecisionID = fmt.Sprintf("rcf-dec-%s-%06d", time.Now().UTC().Format("20060102"), r.seq)
	}
	if in.AgentID == "" {
		in.AgentID = "agent:local-mcp-client"
	}
	if in.ModelVersion == "" {
		in.ModelVersion = "local-mcp-host"
	}
	if in.PolicyVersion == "" {
		in.PolicyVersion = "rcf-policy@v1.2.0"
	}
	if in.Approver.PrincipalID == "" {
		in.Approver.PrincipalID = "operator:local-control-owner"
	}
	if in.Approver.OversightPattern == "" {
		if in.AutonomyTier == TierT1HumanApprovalRequired {
			in.Approver.OversightPattern = PatternPerActionApproval
		} else {
			in.Approver.OversightPattern = PatternStandingBoundedGrant
		}
	}
	if in.Approver.GrantID == "" {
		if in.Approver.OversightPattern == PatternPerActionApproval {
			in.Approver.GrantID = "per-action:" + in.DecisionID
		} else {
			in.Approver.GrantID = "grant:rcf-local-policy"
		}
	}
	if in.RollbackToken == "" {
		in.RollbackToken = "idem-" + in.DecisionID
	}

	payload, err := BuildPayload(in, r.kid, r.prevHash)
	if err != nil {
		return nil, err
	}
	receipt, err := SignActaReceiptEd25519(payload, r.kid, r.priv)
	if err != nil {
		return nil, err
	}
	receiptHash, err := ComputeReceiptHash(receipt)
	if err != nil {
		return nil, err
	}

	line, err := json.Marshal(receipt)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	_, writeErr := f.Write(append(line, '\n'))
	closeErr := f.Close()
	if writeErr != nil {
		return nil, writeErr
	}
	if closeErr != nil {
		return nil, closeErr
	}

	r.prevHash = receiptHash
	return receipt, nil
}
