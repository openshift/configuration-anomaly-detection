package testutil

import (
	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	"github.com/openshift/configuration-anomaly-detection/pkg/types"
)

func HasActionType(actions []types.Action, actionType string) bool {
	for _, action := range actions {
		if action.Type() == actionType {
			return true
		}
	}
	return false
}

// EscalationReasons returns the reasons of all escalate-incident actions in
// actions, so tests can tell apart escalations that share an action type.
func EscalationReasons(actions []types.Action) []string {
	var reasons []string
	for _, action := range actions {
		if esc, ok := action.(*executor.EscalateIncidentAction); ok {
			reasons = append(reasons, esc.Reason)
		}
	}
	return reasons
}
