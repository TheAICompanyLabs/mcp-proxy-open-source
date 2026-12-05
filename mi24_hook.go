package main

import (
	"log"
	"sync"

	"mcp-proxy/internal/mi24"
)

var (
	mi24Mu       sync.RWMutex
	mi24Recorder *mi24.Recorder
)

func initMI24Recorder(exportPath string, logger *log.Logger) {
	if exportPath == "" {
		return
	}
	rec, err := mi24.NewRecorder(exportPath, "", nil)
	if err != nil {
		if logger != nil {
			logger.Printf("[MI-24] Failed to initialize recorder at %s: %v\n", exportPath, err)
		}
		return
	}
	mi24Mu.Lock()
	mi24Recorder = rec
	mi24Mu.Unlock()
	if logger != nil {
		logger.Printf("[MI-24] Exporting canonical A-DoA v1.2.0 decision records to %s (kid=%s)\n", exportPath, rec.KeyID())
	}
}

func setMI24RecorderForTest(rec *mi24.Recorder) {
	mi24Mu.Lock()
	mi24Recorder = rec
	mi24Mu.Unlock()
}

func emitMI24Decision(toolName string, args map[string]any, action, reason string, blocked, rateLimited, humanApproved bool, logger *log.Logger) {
	mi24Mu.RLock()
	rec := mi24Recorder
	mi24Mu.RUnlock()
	if rec == nil {
		return
	}

	var (
		tier    string
		outcome string
		status  string
		tripped string
		ev      map[string]any
		pattern string
	)

	if humanApproved {
		tier = mi24.TierT1HumanApprovalRequired
		outcome = mi24.OutcomeApproved
		status = mi24.StatusClear
		tripped = mi24.TriggerNone
		pattern = mi24.PatternPerActionApproval
	} else {
		tier, outcome, status, tripped, ev = mi24.MapRCFDecision(toolName, action, reason, blocked, rateLimited)
		if tier == mi24.TierT1HumanApprovalRequired {
			pattern = mi24.PatternPerActionApproval
		} else {
			pattern = mi24.PatternStandingBoundedGrant
		}
	}

	in := mi24.DecisionInput{
		ActionType:      toolName,
		ActionArgs:      args,
		AutonomyTier:    tier,
		DecisionOutcome: outcome,
		Approver: mi24.HumanApprover{
			OversightPattern: pattern,
		},
		TriggerState: mi24.SuspensionTriggerState{
			Status:            status,
			TrippedTrigger:    tripped,
			TriggersEvaluated: mi24.AllTriggers,
			TriggerEvidence:   ev,
		},
	}

	if _, err := rec.Record(in); err != nil && logger != nil {
		logger.Printf("[MI-24] Failed to write decision record for %s: %v\n", toolName, err)
	}
}
