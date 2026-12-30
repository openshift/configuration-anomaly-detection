package mustgather

import (
	"context"
	"errors"
	"testing"

	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	"github.com/openshift/configuration-anomaly-detection/pkg/investigations/investigation"
	"github.com/openshift/configuration-anomaly-detection/pkg/types"
	"github.com/stretchr/testify/assert"
)

func TestFailureReason(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		actions []types.Action
		want    string
	}{
		{
			name:    "temporary directory action",
			actions: []types.Action{executor.Escalate("Failed to create temporary directory")},
			want:    PageReasonTempDir,
		},
		{
			name:    "tarball action",
			actions: []types.Action{executor.Escalate("Failed to create tarball")},
			want:    PageReasonTarball,
		},
		{
			name:    "namespace action",
			actions: []types.Action{executor.Escalate("Failed to access must-gather namespace on management cluster")},
			want:    PageReasonNamespaceCheck,
		},
		{
			name: "must-gather collection error",
			err:  investigation.WrapInfrastructure(errors.New("boom"), "K8s must-gather execution failed"),
			want: PageReasonGatherFailed,
		},
		{
			name: "wrapped forbidden collection error",
			err:  investigation.WrapInfrastructure(errors.New("forbidden"), "K8s must-gather execution failed"),
			want: PageReasonRBACDenied,
		},
		{
			name: "wrapped OOM collection error",
			err:  investigation.WrapInfrastructure(errors.New("reason: OOMKilled"), "K8s must-gather execution failed"),
			want: PageReasonGatherPodOOM,
		},
		{
			name: "wrapped timeout collection error",
			err:  investigation.WrapInfrastructure(context.DeadlineExceeded, "K8s must-gather execution failed"),
			want: PageReasonGatherTimeout,
		},
		{
			name: "sftp credentials error",
			err:  investigation.WrapInfrastructure(errors.New("boom"), "failure retrieving sftp credentials"),
			want: PageReasonSftpCredentials,
		},
		{
			name: "sftp upload error",
			err:  investigation.WrapInfrastructure(errors.New("boom"), "sftp upload failed"),
			want: PageReasonSftpUpload,
		},
		{
			name: "deadline exceeded",
			err:  context.DeadlineExceeded,
			want: PageReasonGatherTimeout,
		},
		{
			name: "rbac denied",
			err:  errors.New("forbidden"),
			want: PageReasonRBACDenied,
		},
		{
			name: "gather pod oom",
			err:  errors.New("container terminated: reason: OOMKilled"),
			want: PageReasonGatherPodOOM,
		},
		{
			name: "unknown",
			want: PageReasonUnknown,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, FailureReason(tt.err, tt.actions))
		})
	}
}
