package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	cmv1 "github.com/openshift-online/ocm-sdk-go/clustersmgmt/v1"
	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	"github.com/openshift/configuration-anomaly-detection/pkg/investigations/investigation"
	"github.com/openshift/configuration-anomaly-detection/pkg/investigations/mustgather"
	"github.com/openshift/configuration-anomaly-detection/pkg/logging"
	"github.com/openshift/configuration-anomaly-detection/pkg/metrics"
	"github.com/openshift/configuration-anomaly-detection/pkg/ocm"
	"github.com/openshift/configuration-anomaly-detection/pkg/pagerduty"
	"github.com/openshift/configuration-anomaly-detection/pkg/types"
)

// MustGatherCollectorConfig configures the dedicated sampled must-gather collector.
type MustGatherCollectorConfig struct {
	PayloadPath   string
	Source        string
	AlertType     string
	EnableHCP     bool
	DryRun        bool
	PageOnFailure bool
}

func (c *MustGatherCollectorConfig) Validate() error {
	if c.PayloadPath == "" {
		return fmt.Errorf("payload path can not be empty")
	}
	return nil
}

// MustGatherController runs exactly one must-gather attempt outside the alert
// investigation chain. It intentionally does not use runChain or
// handleCADFailure: a failed diagnostic collection must not change the primary
// investigation's PipelineRun, actions, or title. Failures add a
// must-gather-specific note by default; paging is opt-in and shares the primary
// incident, so it is subject to the caveat in pkg/controller/README.md.
type MustGatherController struct {
	config           CommonConfig
	mustGatherConfig MustGatherCollectorConfig
	pdClient         pagerduty.Client
	investigationRunner
	newBuilder           func(clusterID, name string, params map[string]string) (investigation.ResourceBuilder, error)
	skipRecorder         func(reason, source, alertType, product string)
	pageRecorder         func(reason, source, alertType, product string)
	pageFailedRecorder   func(status, reason, source, alertType, product string)
	notificationRecorder func(status, reason, source, alertType, product string)
}

const maxPageErrorBytes = 4096

func (c *MustGatherController) Investigate(ctx context.Context) error {
	source := c.mustGatherConfig.Source
	if source == "" {
		source = metrics.MustGatherSourceSampled
	}
	alertType := c.mustGatherConfig.AlertType
	if alertType == "" {
		alertType = metrics.MustGatherSourceUnknown
	}
	c.logger = logging.InitLogger(c.config.LogLevel, c.config.Identifier, "")

	clusterID, err := c.pdClient.RetrieveClusterID()
	if err != nil {
		reason := "cluster_id_lookup_failed"
		if errors.Is(err, pagerduty.ErrClusterIDNotFound) {
			reason = "no_cluster_id"
		}
		return c.recordSkip(source, alertType, "unknown", reason)
	}
	c.logger = logging.InitLogger(c.config.LogLevel, c.config.Identifier, clusterID)

	builder, err := c.newBuilder(clusterID, "mustgather", map[string]string{
		"source":       source,
		"origin_alert": alertType,
	})
	if err != nil {
		return fmt.Errorf("could not create must-gather builder: %w", err)
	}

	resources, err := builder.WithCluster().Build()
	if err != nil {
		// ResourceBuilder wraps every GetClusterInfo failure in
		// ClusterNotFoundError. Distinguish an empty OCM result from a
		// transient OCM/API failure instead of treating both as unreachable.
		reason := "cluster_lookup_failed"
		if errors.Is(err, ocm.ErrClusterNotFound) {
			reason = "cluster_not_found"
		}
		return c.recordSkip(source, alertType, "unknown", reason)
	}

	product := mustGatherProduct(resources)
	if reason := mustGatherSkipReason(resources, c.mustGatherConfig.EnableHCP); reason != "" {
		return c.recordSkip(source, alertType, product, reason)
	}
	if c.mustGatherConfig.DryRun {
		metrics.RecordMustGatherSkip(source, alertType, product, "dry_run")
		c.logger.Infof("Dry run: validated the must-gather gate; skipping collection and external actions")
		return nil
	}

	attempt := metrics.StartMustGatherAttempt(source, alertType, product)
	builder = builder.WithNotes().WithOC().WithK8sClient().WithRestConfig().
		WithManagementOCClient().WithManagementK8sClient()
	c.notifier.AttachToBuilder(builder)
	defer cleanupBuilder(builder)

	inv := &mustgather.Investigation{
		Source:            source,
		AlertType:         alertType,
		CollectionTimeout: 2 * time.Hour,
		Attempt:           attempt,
	}
	result, runErr := inv.Run(builder)

	execResources, buildErr := builder.Build()
	if buildErr != nil && execResources == nil {
		c.logger.Warnf("Could not build resources for must-gather actions: %v", buildErr)
	}
	actions, escalated := stripEscalationActions(result.Actions)
	if len(actions) > 0 && execResources != nil {
		input := &executor.ExecutorInput{
			InvestigationName: "mustgather",
			Actions:           actions,
			Cluster:           execResources.Cluster,
			Notes:             execResources.Notes,
			Options: executor.ExecutionOptions{
				StopOnError:       false,
				MaxRetries:        3,
				ConcurrentActions: true,
			},
		}
		if execErr := c.executor.Execute(ctx, input); execErr != nil {
			c.logger.Errorf("Failed to execute must-gather actions: %v", execErr)
		}
	}

	if runErr != nil || escalated {
		reason := mustgather.FailureReason(runErr, result.Actions)
		c.notifyFailure(source, alertType, product, reason, runErr)
	}
	return nil
}

func mustGatherProduct(resources *investigation.Resources) string {
	if resources != nil && resources.IsHCP {
		return "ROSA HCP"
	}
	return "ROSA classic"
}

// mustGatherSkipReason returns a non-empty reason when the collector must not
// elevate into the cluster. It is deliberately evaluated before WithOC /
// WithRestConfig so access-protected or unsupported clusters never receive
// cluster-admin credentials.
func mustGatherSkipReason(resources *investigation.Resources, enableHCP bool) string {
	if resources == nil || resources.Cluster == nil {
		return "cluster_unreachable"
	}
	if resources.IsHCP && !enableHCP {
		return "hcp_disabled"
	}
	if resources.IsInfrastructureCluster {
		return "infrastructure_cluster"
	}
	if resources.Cluster.State() != cmv1.ClusterStateReady {
		return "cluster_state_unsupported"
	}
	if resources.Cluster.AWS() == nil {
		return "unsupported_cloud_provider"
	}
	if resources.OcmClient == nil {
		return "ocm_unavailable"
	}
	protected, err := resources.OcmClient.IsAccessProtected(resources.Cluster)
	if err != nil {
		return "access_protection_unknown"
	}
	if protected {
		return "access_protected"
	}
	return ""
}

func (c *MustGatherController) recordSkip(source, alertType, product, reason string) error {
	if product == "" {
		product = "unknown"
	}
	if c.skipRecorder == nil {
		metrics.RecordMustGatherSkip(source, alertType, product, reason)
	} else {
		c.skipRecorder(reason, source, alertType, product)
	}
	c.logger.Infof("Skipping sampled must-gather: %s", reason)
	return nil
}

// notifyFailure is the collector failure policy entry point. The default is a
// must-gather-specific PD note only: escalating the shared incident can suppress
// the primary investigation's own escalation and can override a silence.
func (c *MustGatherController) notifyFailure(source, alertType, product, reason string, runErr error) {
	if c.mustGatherConfig.PageOnFailure {
		c.pageFailure(source, alertType, product, reason, runErr)
		return
	}
	c.notifyFailureNote(source, alertType, product, reason, runErr)
}

func (c *MustGatherController) notifyFailureNote(source, alertType, product, reason string, runErr error) {
	if !c.notifier.HasPagerDuty() {
		c.logger.Infof("Skipping must-gather failure note in non-PagerDuty mode (%s)", reason)
		return
	}

	status := metrics.MustGatherNotifyStatusNoted
	if err := c.notifier.AddNote(mustGatherFailureMessage(source, reason, runErr)); err != nil {
		status = metrics.MustGatherNotifyStatusError
		c.logger.Errorf("Failed to add must-gather failure note: %v", err)
	}
	c.recordFailureNotified(status, reason, source, alertType, product)
}

func mustGatherFailureMessage(source, reason string, runErr error) string {
	message := fmt.Sprintf(
		"🚨 CAD's %s must-gather failed (%s). The primary investigation result is reported separately. Please investigate manually. 🚨",
		source,
		reason,
	)
	if runErr != nil {
		message += "\n" + truncatePageError(runErr.Error())
	}
	return message
}

// pageFailure is opt-in (PageOnFailure). It escalates the shared incident and
// is therefore subject to the primary investigation's escalation guard; see
// pkg/controller/README.md for the ordering caveat.
func (c *MustGatherController) pageFailure(source, alertType, product, reason string, runErr error) {
	if !c.notifier.HasPagerDuty() {
		c.logger.Infof("Skipping must-gather failure page in non-PagerDuty mode (%s)", reason)
		return
	}

	message := mustGatherFailureMessage(source, reason, runErr)
	before := c.notifier.HasEscalated()
	if err := c.notifier.EscalateWithNote(message); err != nil {
		c.logger.Errorf("Failed to page must-gather failure: %v", err)
		// A rejected note must not suppress the page entirely.
		if fallbackErr := c.notifier.Escalate(); fallbackErr != nil {
			c.logger.Errorf("Failed to escalate must-gather failure without note: %v", fallbackErr)
		}
	}

	if before {
		c.logger.Infof("Must-gather failure page not emitted because this process already escalated the incident: %s", reason)
		return
	}
	if c.notifier.HasEscalated() {
		c.recordPageMetric(reason, source, alertType, product)
		return
	}

	status := metrics.MustGatherPageStatusError
	if c.notifier.LastEscalationSkipReason() != "" {
		status = metrics.MustGatherPageStatusSkipped
	}
	c.recordPageFailedMetric(status, reason, source, alertType, product)
	c.logger.Warnf("Must-gather failure page was not emitted (status=%s): %s", status, reason)
}

func truncatePageError(message string) string {
	if len(message) <= maxPageErrorBytes {
		return message
	}
	return strings.ToValidUTF8(message[:maxPageErrorBytes], "") + "... (truncated)"
}

func (c *MustGatherController) recordPageMetric(reason, source, alertType, product string) {
	if c.pageRecorder == nil {
		metrics.Inc(metrics.MustGatherPage, reason, source, alertType, product)
		return
	}
	c.pageRecorder(reason, source, alertType, product)
}

func (c *MustGatherController) recordPageFailedMetric(status, reason, source, alertType, product string) {
	if c.pageFailedRecorder == nil {
		metrics.Inc(metrics.MustGatherPageFailed, status, reason, source, alertType, product)
		return
	}
	c.pageFailedRecorder(status, reason, source, alertType, product)
}

func (c *MustGatherController) recordFailureNotified(status, reason, source, alertType, product string) {
	if c.notificationRecorder == nil {
		metrics.Inc(metrics.MustGatherFailureNotified, status, reason, source, alertType, product)
		return
	}
	c.notificationRecorder(status, reason, source, alertType, product)
}

func stripEscalationActions(actions []types.Action) ([]types.Action, bool) {
	filtered := make([]types.Action, 0, len(actions))
	escalated := false
	for _, action := range actions {
		if _, ok := action.(*executor.EscalateIncidentAction); ok {
			escalated = true
			continue
		}
		filtered = append(filtered, action)
	}
	return filtered, escalated
}
