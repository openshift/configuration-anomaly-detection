package mustgather

import (
	"context"
	"errors"
	"strings"

	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	"github.com/openshift/configuration-anomaly-detection/pkg/investigations/investigation"
	"github.com/openshift/configuration-anomaly-detection/pkg/types"
)

// Page reasons used by the dedicated collector when deciding how to report a
// failed must-gather. They are intentionally separate from the outcome metric
// reasons, which describe the collection phase itself.
const (
	PageReasonGatherFailed    = "gather_failed"
	PageReasonGatherTimeout   = "gather_timeout"
	PageReasonRBACDenied      = "rbac_denied"
	PageReasonGatherPodOOM    = "gather_pod_oom"
	PageReasonTempDir         = "temp_dir"
	PageReasonTarball         = "tarball"
	PageReasonNamespaceCheck  = "namespace_check"
	PageReasonSftpCredentials = "sftp_credentials"
	PageReasonSftpUpload      = "sftp_upload"
	PageReasonUnknown         = "unknown"
)

// FailureReason classifies a failed must-gather attempt for paging and metrics.
// It deliberately uses the action reasons and the infrastructure error context
// already emitted by Run rather than re-parsing raw command output.
func FailureReason(err error, actions []types.Action) string {
	for _, action := range actions {
		escalate, ok := action.(*executor.EscalateIncidentAction)
		if !ok {
			continue
		}
		switch {
		case strings.Contains(escalate.Reason, "temporary directory"):
			return PageReasonTempDir
		case strings.Contains(escalate.Reason, "tarball"):
			return PageReasonTarball
		case strings.Contains(escalate.Reason, "must-gather namespace"):
			return PageReasonNamespaceCheck
		}
	}

	if err == nil {
		return PageReasonUnknown
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return PageReasonGatherTimeout
	}

	var infra investigation.InfrastructureError
	if errors.As(err, &infra) {
		switch infra.Context {
		case "failure retrieving sftp credentials":
			return PageReasonSftpCredentials
		case "sftp upload failed":
			return PageReasonSftpUpload
		}
	}

	// The K8s collection context wraps the real oc/backplane error, so inspect
	// the full message for the actionable classes before falling back.
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "timeout"), strings.Contains(message, "deadline exceeded"):
		return PageReasonGatherTimeout
	case strings.Contains(message, "forbidden"), strings.Contains(message, "unauthorized"):
		return PageReasonRBACDenied
	case strings.Contains(message, "oomkilled"), strings.Contains(message, "evicted"), strings.Contains(message, "exit code: 137"):
		return PageReasonGatherPodOOM
	case strings.Contains(message, "sftp"):
		return PageReasonSftpUpload
	default:
		return PageReasonGatherFailed
	}
}
