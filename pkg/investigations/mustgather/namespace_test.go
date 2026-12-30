package mustgather

import (
	"errors"
	"testing"

	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	"github.com/openshift/configuration-anomaly-detection/pkg/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNamespaceCheckResult(t *testing.T) {
	t.Run("in-progress timeout is a skip with no escalation", func(t *testing.T) {
		status, reason, actions := namespaceCheckResult(errMustGatherInProgress)
		assert.Equal(t, metrics.MustGatherStatusSkipped, status)
		assert.Equal(t, outcomeReasonMustGatherInProgress, reason)
		require.Len(t, actions, 1)
		assert.Equal(t, string(executor.ActionTypePagerDutyNote), actions[0].Type())
	})

	t.Run("other namespace errors fail and escalate", func(t *testing.T) {
		status, reason, actions := namespaceCheckResult(errors.New("list namespaces failed"))
		assert.Equal(t, metrics.MustGatherStatusFailed, status)
		assert.Equal(t, outcomeReasonNamespaceCheck, reason)
		require.Len(t, actions, 2)
		assert.Equal(t, string(executor.ActionTypePagerDutyNote), actions[0].Type())
		assert.Equal(t, string(executor.ActionTypeEscalateIncident), actions[1].Type())
	})
}
