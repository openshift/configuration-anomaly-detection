package controller

import (
	"context"
	"errors"
	"strings"
	"testing"

	cmv1 "github.com/openshift-online/ocm-sdk-go/clustersmgmt/v1"
	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	"github.com/openshift/configuration-anomaly-detection/pkg/investigations/investigation"
	"github.com/openshift/configuration-anomaly-detection/pkg/ocm"
	ocmmock "github.com/openshift/configuration-anomaly-detection/pkg/ocm/mock"
	"github.com/openshift/configuration-anomaly-detection/pkg/pagerduty"
	pdmock "github.com/openshift/configuration-anomaly-detection/pkg/pagerduty/mock"
	"github.com/openshift/configuration-anomaly-detection/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"go.uber.org/zap"
)

func readyCluster(t *testing.T, withAWS bool) *cmv1.Cluster {
	t.Helper()
	builder := cmv1.NewCluster().ID("cluster-1").State(cmv1.ClusterStateReady)
	if withAWS {
		builder = builder.AWS(cmv1.NewAWS())
	}
	cluster, err := builder.Build()
	require.NoError(t, err)
	return cluster
}

func TestMustGatherSkipReason(t *testing.T) {
	ready := readyCluster(t, true)
	uninstallingBuilder := cmv1.NewCluster().ID("cluster-1").State(cmv1.ClusterStateUninstalling).AWS(cmv1.NewAWS())
	uninstalling, err := uninstallingBuilder.Build()
	require.NoError(t, err)

	tests := []struct {
		name       string
		resources  func(*ocmmock.MockClient) *investigation.Resources
		enableHCP  bool
		expectOCM  func(*ocmmock.MockClient)
		wantReason string
	}{
		{
			name: "HCP disabled",
			resources: func(client *ocmmock.MockClient) *investigation.Resources {
				return &investigation.Resources{Cluster: ready, IsHCP: true, OcmClient: client}
			},
			wantReason: "hcp_disabled",
		},
		{
			name: "infrastructure cluster",
			resources: func(client *ocmmock.MockClient) *investigation.Resources {
				return &investigation.Resources{Cluster: ready, IsInfrastructureCluster: true, OcmClient: client}
			},
			wantReason: "infrastructure_cluster",
		},
		{
			name: "cluster not ready",
			resources: func(client *ocmmock.MockClient) *investigation.Resources {
				return &investigation.Resources{Cluster: uninstalling, OcmClient: client}
			},
			wantReason: "cluster_state_unsupported",
		},
		{
			name: "non-AWS cluster",
			resources: func(client *ocmmock.MockClient) *investigation.Resources {
				return &investigation.Resources{Cluster: readyCluster(t, false), OcmClient: client}
			},
			wantReason: "unsupported_cloud_provider",
		},
		{
			name: "access protected",
			resources: func(client *ocmmock.MockClient) *investigation.Resources {
				return &investigation.Resources{Cluster: ready, OcmClient: client}
			},
			expectOCM: func(client *ocmmock.MockClient) {
				client.EXPECT().IsAccessProtected(ready).Return(true, nil)
			},
			wantReason: "access_protected",
		},
		{
			name: "access protection unknown",
			resources: func(client *ocmmock.MockClient) *investigation.Resources {
				return &investigation.Resources{Cluster: ready, OcmClient: client}
			},
			expectOCM: func(client *ocmmock.MockClient) {
				client.EXPECT().IsAccessProtected(ready).Return(false, errors.New("ocm unavailable"))
			},
			wantReason: "access_protection_unknown",
		},
		{
			name: "eligible",
			resources: func(client *ocmmock.MockClient) *investigation.Resources {
				return &investigation.Resources{Cluster: ready, OcmClient: client}
			},
			expectOCM: func(client *ocmmock.MockClient) {
				client.EXPECT().IsAccessProtected(ready).Return(false, nil)
			},
			wantReason: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			client := ocmmock.NewMockClient(ctrl)
			if tt.expectOCM != nil {
				tt.expectOCM(client)
			}
			assert.Equal(t, tt.wantReason, mustGatherSkipReason(tt.resources(client), tt.enableHCP))
		})
	}
}

func TestStripEscalationActions(t *testing.T) {
	actions := []types.Action{
		executor.Note("note"),
		executor.Escalate("reason"),
	}
	filtered, escalated := stripEscalationActions(actions)
	assert.True(t, escalated)
	require.Len(t, filtered, 1)
	assert.Equal(t, string(executor.ActionTypePagerDutyNote), filtered[0].Type())
}

func TestMustGatherControllerNoClusterIDSkips(t *testing.T) {
	ctrl := gomock.NewController(t)
	pdClient := pdmock.NewMockClient(ctrl)
	pdClient.EXPECT().RetrieveClusterID().Return("", pagerduty.ErrClusterIDNotFound)

	var reason string
	controller := &MustGatherController{
		mustGatherConfig: MustGatherCollectorConfig{Source: "sampled", AlertType: "chgm"},
		pdClient:         pdClient,
		investigationRunner: investigationRunner{
			logger:   zap.NewNop().Sugar(),
			notifier: &fakeNotifier{},
		},
		skipRecorder: func(gotReason, _, _, _ string) { reason = gotReason },
	}

	require.NoError(t, controller.Investigate(context.Background()))
	assert.Equal(t, "no_cluster_id", reason)
}

func TestMustGatherControllerClusterIDLookupFailureSkips(t *testing.T) {
	ctrl := gomock.NewController(t)
	pdClient := pdmock.NewMockClient(ctrl)
	pdClient.EXPECT().RetrieveClusterID().Return("", errors.New("pagerduty unavailable"))

	var reason string
	controller := &MustGatherController{
		mustGatherConfig: MustGatherCollectorConfig{Source: "sampled", AlertType: "chgm"},
		pdClient:         pdClient,
		investigationRunner: investigationRunner{
			logger:   zap.NewNop().Sugar(),
			notifier: &fakeNotifier{},
		},
		skipRecorder: func(gotReason, _, _, _ string) { reason = gotReason },
	}

	require.NoError(t, controller.Investigate(context.Background()))
	assert.Equal(t, "cluster_id_lookup_failed", reason)
}

func TestMustGatherControllerClusterLookupFailureSkips(t *testing.T) {
	tests := []struct {
		name       string
		buildErr   error
		wantReason string
	}{
		{
			name:       "transient OCM failure",
			buildErr:   investigation.ClusterNotFoundError{ClusterID: "cluster-1", Err: errors.New("ocm 500")},
			wantReason: "cluster_lookup_failed",
		},
		{
			name:       "cluster genuinely not found",
			buildErr:   investigation.ClusterNotFoundError{ClusterID: "cluster-1", Err: ocm.ErrClusterNotFound},
			wantReason: "cluster_not_found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			pdClient := pdmock.NewMockClient(ctrl)
			pdClient.EXPECT().RetrieveClusterID().Return("cluster-1", nil)

			var reason string
			controller := &MustGatherController{
				mustGatherConfig: MustGatherCollectorConfig{Source: "sampled", AlertType: "chgm"},
				pdClient:         pdClient,
				investigationRunner: investigationRunner{
					logger:   zap.NewNop().Sugar(),
					notifier: &fakeNotifier{},
				},
				newBuilder: func(_, _ string, _ map[string]string) (investigation.ResourceBuilder, error) {
					return &investigation.ResourceBuilderMock{BuildError: tt.buildErr}, nil
				},
				skipRecorder: func(gotReason, _, _, _ string) { reason = gotReason },
			}

			require.NoError(t, controller.Investigate(context.Background()))
			assert.Equal(t, tt.wantReason, reason)
		})
	}
}

func TestMustGatherControllerSkipsBeforeElevation(t *testing.T) {
	ctrl := gomock.NewController(t)
	pdClient := pdmock.NewMockClient(ctrl)
	pdClient.EXPECT().RetrieveClusterID().Return("cluster-1", nil)

	resources := &investigation.Resources{
		Cluster:   readyCluster(t, true),
		IsHCP:     true,
		OcmClient: ocmmock.NewMockClient(ctrl),
	}
	builder := &spyBuilder{resources: resources}
	notifier := &fakeNotifier{}

	controller := &MustGatherController{
		mustGatherConfig: MustGatherCollectorConfig{Source: "sampled", AlertType: "chgm"},
		pdClient:         pdClient,
		investigationRunner: investigationRunner{
			logger:   zap.NewNop().Sugar(),
			notifier: notifier,
		},
		newBuilder: func(_, _ string, _ map[string]string) (investigation.ResourceBuilder, error) {
			return builder, nil
		},
	}

	require.NoError(t, controller.Investigate(context.Background()))
	assert.False(t, notifier.escalated)
	assert.Empty(t, notifier.note)
	assert.False(t, builder.withOC)
	assert.False(t, builder.withRestConfig)
	assert.False(t, builder.withManagementOC)
	assert.False(t, builder.withManagementK8s)
}

// spyBuilder records whether the collector reached the elevation methods after
// the gate. The gate-order security property needs a real method spy, not the
// no-op ResourceBuilderMock.
type spyBuilder struct {
	resources         *investigation.Resources
	withOC            bool
	withRestConfig    bool
	withManagementOC  bool
	withManagementK8s bool
}

func (b *spyBuilder) WithCluster() investigation.ResourceBuilder           { return b }
func (b *spyBuilder) WithClusterDeployment() investigation.ResourceBuilder { return b }
func (b *spyBuilder) WithAwsClient() investigation.ResourceBuilder         { return b }
func (b *spyBuilder) WithRestConfig() investigation.ResourceBuilder {
	b.withRestConfig = true
	return b
}
func (b *spyBuilder) WithK8sClient() investigation.ResourceBuilder                { return b }
func (b *spyBuilder) WithPdClient(pagerduty.Client) investigation.ResourceBuilder { return b }
func (b *spyBuilder) WithOC() investigation.ResourceBuilder {
	b.withOC = true
	return b
}
func (b *spyBuilder) WithNotes() investigation.ResourceBuilder                { return b }
func (b *spyBuilder) WithManagementRestConfig() investigation.ResourceBuilder { return b }
func (b *spyBuilder) WithManagementK8sClient() investigation.ResourceBuilder {
	b.withManagementK8s = true
	return b
}

func (b *spyBuilder) WithManagementOCClient() investigation.ResourceBuilder {
	b.withManagementOC = true
	return b
}
func (b *spyBuilder) Build() (*investigation.Resources, error) { return b.resources, nil }
func (b *spyBuilder) BuildWithContext(context.Context) (*investigation.Resources, error) {
	return b.resources, nil
}

func TestMustGatherControllerDryRunSkipsCollection(t *testing.T) {
	ctrl := gomock.NewController(t)
	pdClient := pdmock.NewMockClient(ctrl)
	pdClient.EXPECT().RetrieveClusterID().Return("cluster-1", nil)

	cluster := readyCluster(t, true)
	ocmClient := ocmmock.NewMockClient(ctrl)
	ocmClient.EXPECT().IsAccessProtected(cluster).Return(false, nil)
	resources := &investigation.Resources{Cluster: cluster, OcmClient: ocmClient}
	builder := &spyBuilder{resources: resources}
	notifier := &fakeNotifier{}

	controller := &MustGatherController{
		mustGatherConfig: MustGatherCollectorConfig{Source: "sampled", AlertType: "chgm", DryRun: true},
		pdClient:         pdClient,
		investigationRunner: investigationRunner{
			logger:   zap.NewNop().Sugar(),
			notifier: notifier,
		},
		newBuilder: func(_, _ string, _ map[string]string) (investigation.ResourceBuilder, error) {
			return builder, nil
		},
	}

	require.NoError(t, controller.Investigate(context.Background()))
	assert.False(t, builder.withOC)
	assert.False(t, notifier.escalated)
}

func TestMustGatherControllerPagesFailure(t *testing.T) {
	notifier := &fakeNotifier{escalateOnWithNote: true}
	var pages, failed int
	controller := &MustGatherController{
		mustGatherConfig: MustGatherCollectorConfig{Source: "sampled", AlertType: "chgm"},
		investigationRunner: investigationRunner{
			logger:   zap.NewNop().Sugar(),
			notifier: notifier,
		},
		pageRecorder: func(_, _, _, _ string) { pages++ },
		pageFailedRecorder: func(_, _, _, _, _ string) {
			failed++
		},
	}

	controller.pageFailure("sampled", "chgm", "ROSA classic", "gather_failed", errors.New("boom"))
	assert.True(t, notifier.escalated)
	assert.Contains(t, notifier.note, "sampled must-gather failed")
	assert.Contains(t, notifier.note, "gather_failed")
	assert.Equal(t, 1, pages)
	assert.Equal(t, 0, failed)
}

func TestMustGatherControllerFailureNoteByDefault(t *testing.T) {
	notifier := &fakeNotifier{}
	var status string
	controller := &MustGatherController{
		mustGatherConfig: MustGatherCollectorConfig{Source: "sampled", AlertType: "chgm"},
		investigationRunner: investigationRunner{
			logger:   zap.NewNop().Sugar(),
			notifier: notifier,
		},
		notificationRecorder: func(gotStatus, _, _, _, _ string) { status = gotStatus },
	}

	controller.notifyFailure("sampled", "chgm", "ROSA classic", "gather_failed", errors.New("boom"))
	assert.False(t, notifier.escalated)
	assert.Contains(t, notifier.note, "must-gather failed")
	assert.Equal(t, "noted", status)
}

func TestMustGatherControllerFailureNoteErrorStatus(t *testing.T) {
	notifier := &fakeNotifier{addNoteErr: errors.New("pagerduty unavailable")}
	var status string
	controller := &MustGatherController{
		mustGatherConfig: MustGatherCollectorConfig{Source: "sampled", AlertType: "chgm"},
		investigationRunner: investigationRunner{
			logger:   zap.NewNop().Sugar(),
			notifier: notifier,
		},
		notificationRecorder: func(gotStatus, _, _, _, _ string) { status = gotStatus },
	}

	controller.notifyFailure("sampled", "chgm", "ROSA classic", "gather_failed", errors.New("boom"))
	assert.Equal(t, "error", status)
}

func TestMustGatherControllerPageOnFailureOptIn(t *testing.T) {
	notifier := &fakeNotifier{escalateOnWithNote: true}
	var pages int
	controller := &MustGatherController{
		mustGatherConfig: MustGatherCollectorConfig{Source: "sampled", AlertType: "chgm", PageOnFailure: true},
		investigationRunner: investigationRunner{
			logger:   zap.NewNop().Sugar(),
			notifier: notifier,
		},
		pageRecorder: func(_, _, _, _ string) { pages++ },
	}

	controller.notifyFailure("sampled", "chgm", "ROSA classic", "gather_failed", errors.New("boom"))
	assert.True(t, notifier.escalated)
	assert.Equal(t, 1, pages)
}

func TestMustGatherControllerPageGuardSkipIsNotAPage(t *testing.T) {
	notifier := &fakeNotifier{skipReason: "prior responder handling"}
	var pages, failed int
	var failedStatus string
	controller := &MustGatherController{
		mustGatherConfig: MustGatherCollectorConfig{Source: "sampled", AlertType: "chgm"},
		investigationRunner: investigationRunner{
			logger:   zap.NewNop().Sugar(),
			notifier: notifier,
		},
		pageRecorder: func(_, _, _, _ string) { pages++ },
		pageFailedRecorder: func(status, _, _, _, _ string) {
			failed++
			failedStatus = status
		},
	}

	controller.pageFailure("sampled", "chgm", "ROSA classic", "gather_failed", errors.New("boom"))
	assert.Equal(t, 0, pages)
	assert.Equal(t, 1, failed)
	assert.Equal(t, "skipped", failedStatus)
}

func TestMustGatherControllerPageNoteFailureFallsBack(t *testing.T) {
	notifier := &fakeNotifier{withNoteErr: errors.New("note too long")}
	var pages, failed int
	controller := &MustGatherController{
		mustGatherConfig: MustGatherCollectorConfig{Source: "sampled", AlertType: "chgm"},
		investigationRunner: investigationRunner{
			logger:   zap.NewNop().Sugar(),
			notifier: notifier,
		},
		pageRecorder:       func(_, _, _, _ string) { pages++ },
		pageFailedRecorder: func(_, _, _, _, _ string) { failed++ },
	}

	controller.pageFailure("sampled", "chgm", "ROSA classic", "gather_failed", errors.New("boom"))
	assert.True(t, notifier.escalated)
	assert.Equal(t, 1, pages)
	assert.Equal(t, 0, failed)
}

func TestTruncatePageError(t *testing.T) {
	message := strings.Repeat("a", maxPageErrorBytes+100)
	got := truncatePageError(message)
	assert.LessOrEqual(t, len(got), maxPageErrorBytes+len("... (truncated)"))
	assert.True(t, strings.HasSuffix(got, "... (truncated)"))
}

func TestMustGatherControllerPageAlreadyEscalatedIsNotCounted(t *testing.T) {
	notifier := &fakeNotifier{escalated: true}
	var pages, failed int
	controller := &MustGatherController{
		mustGatherConfig: MustGatherCollectorConfig{Source: "sampled", AlertType: "chgm"},
		investigationRunner: investigationRunner{
			logger:   zap.NewNop().Sugar(),
			notifier: notifier,
		},
		pageRecorder:       func(_, _, _, _ string) { pages++ },
		pageFailedRecorder: func(_, _, _, _, _ string) { failed++ },
	}

	controller.pageFailure("sampled", "chgm", "ROSA classic", "gather_failed", errors.New("boom"))
	assert.Equal(t, 0, pages)
	assert.Equal(t, 0, failed)
}

type fakeNotifier struct {
	note               string
	escalated          bool
	skipReason         string
	escalateOnWithNote bool
	withNoteErr        error
	addNoteErr         error
}

func (f *fakeNotifier) AddNote(note string) error {
	f.note = note
	return f.addNoteErr
}

func (f *fakeNotifier) Escalate() error {
	f.escalated = true
	return nil
}

func (f *fakeNotifier) EscalateWithNote(note string) error {
	f.note = note
	if f.withNoteErr != nil {
		return f.withNoteErr
	}
	if f.escalateOnWithNote {
		f.escalated = true
	}
	return nil
}

func (f *fakeNotifier) AttachToBuilder(investigation.ResourceBuilder) {}

func (f *fakeNotifier) HasPagerDuty() bool { return true }

func (f *fakeNotifier) HasEscalated() bool { return f.escalated }

func (f *fakeNotifier) LastEscalationSkipReason() string { return f.skipReason }
