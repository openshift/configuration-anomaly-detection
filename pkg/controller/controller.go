package controller

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/openshift/configuration-anomaly-detection/pkg/backplane"
	"github.com/openshift/configuration-anomaly-detection/pkg/config"
	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	"github.com/openshift/configuration-anomaly-detection/pkg/investigations"
	"github.com/openshift/configuration-anomaly-detection/pkg/investigations/aiassisted"
	"github.com/openshift/configuration-anomaly-detection/pkg/investigations/investigation"
	"github.com/openshift/configuration-anomaly-detection/pkg/investigations/mustgather"
	"github.com/openshift/configuration-anomaly-detection/pkg/logging"
	"github.com/openshift/configuration-anomaly-detection/pkg/managedcloud"
	"github.com/openshift/configuration-anomaly-detection/pkg/metrics"
	"github.com/openshift/configuration-anomaly-detection/pkg/ocm"
	"github.com/openshift/configuration-anomaly-detection/pkg/pagerduty"
	"github.com/openshift/configuration-anomaly-detection/pkg/types"
	"go.uber.org/zap"
)

const pagerdutyTitlePrefix = "[CAD Investigated]"

// errAlertFiltered is returned by runChain when the alert-level When filter
// rejects the alert. The caller uses this to fall through to AI/escalation
// instead of treating it as a hard failure.
var errAlertFiltered = errors.New("alert filtered by when clause")

type PagerDutyConfig struct {
	PayloadPath string
}

func (p *PagerDutyConfig) Validate() error {
	if p.PayloadPath == "" {
		return fmt.Errorf("PayloadPath can not be empty")
	}
	return nil
}

type ManualConfig struct {
	ClusterId         string
	InvestigationName string
	DryRun            bool
	WithFiltering     bool // When true, evaluate investigation filters during manual runs
	Params            map[string]string
}

func (p *ManualConfig) Validate() error {
	if p.ClusterId == "" || p.InvestigationName == "" {
		return fmt.Errorf("ClusterId and InvestigationName can not be empty")
	}
	return nil
}

type CommonConfig struct {
	LogLevel   string
	Identifier string
	ConfigPath string // Path to investigation config file; falls back to CAD_INVESTIGATION_CONFIG_PATH env var
}

type Controller interface {
	Investigate(ctx context.Context) error
}

type investigationRunner struct {
	ocmClient    *ocm.SdkClient
	bpClient     backplane.Client
	executor     executor.Executor
	logger       *zap.SugaredLogger
	dependencies *Dependencies
	dryRun       bool
	notifier     incidentNotifier
}

type ControllerOptions struct {
	Common              CommonConfig
	Pd                  *PagerDutyConfig           // nil if not via PD
	Manual              *ManualConfig              // nil if not manual
	MustGatherCollector *MustGatherCollectorConfig // nil if not the dedicated must-gather collector
}

type Dependencies struct {
	OCMClient           *ocm.SdkClient
	BackplaneClient     backplane.Client
	BackplaneURL        string
	BackplaneProxy      string
	AWSProxy            string
	ExperimentalEnabled bool
	Cfg                 *config.Config
}

// Retry configuration for transient infrastructure errors
const (
	maxInvestigationRetries = 3
	initialRetryBackoff     = 1 * time.Second
	maxRetryBackoff         = 10 * time.Second
)

func (d *Dependencies) Cleanup() {
	// Currently no cleanup needed at dependency level
	// Individual investigations handle their own cleanup (RestConfig, OCClient)
	// But this provides a hook for future needs
}

// initializeDependencies loads environment variables and creates shared clients.
// configPath is the path to the investigation config file;
// if empty, the CAD_INVESTIGATION_CONFIG_PATH env var is used as a fallback.
func initializeDependencies(configPath string) (*Dependencies, error) {
	if configPath == "" {
		configPath = os.Getenv("CAD_INVESTIGATION_CONFIG_PATH")
	}
	// Load k8s environment variables
	backplaneURL := os.Getenv("BACKPLANE_URL")
	if backplaneURL == "" {
		return nil, fmt.Errorf("missing required environment variable BACKPLANE_URL")
	}

	// Load managedcloud environment variables
	backplaneInitialARN := os.Getenv("BACKPLANE_INITIAL_ARN")
	if backplaneInitialARN == "" {
		return nil, fmt.Errorf("missing required environment variable BACKPLANE_INITIAL_ARN")
	}

	backplaneProxy := os.Getenv("BACKPLANE_PROXY")
	awsProxy := os.Getenv("AWS_PROXY")

	// Set managedcloud environment configuration for this session
	managedcloud.SetBackplaneURL(backplaneURL)
	managedcloud.SetBackplaneInitialARN(backplaneInitialARN)
	managedcloud.SetBackplaneProxy(backplaneProxy)
	managedcloud.SetAWSProxy(awsProxy)

	// Load OCM environment variables
	ocmClientID := os.Getenv("CAD_OCM_CLIENT_ID")
	if ocmClientID == "" {
		return nil, fmt.Errorf("missing required environment variable CAD_OCM_CLIENT_ID")
	}

	ocmClientSecret := os.Getenv("CAD_OCM_CLIENT_SECRET")
	if ocmClientSecret == "" {
		return nil, fmt.Errorf("missing required environment variable CAD_OCM_CLIENT_SECRET")
	}

	ocmURL := os.Getenv("CAD_OCM_URL")
	if ocmURL == "" {
		return nil, fmt.Errorf("missing required environment variable CAD_OCM_URL")
	}

	experimentalEnabledVar := os.Getenv("CAD_EXPERIMENTAL_ENABLED")
	experimentalEnabled, _ := strconv.ParseBool(experimentalEnabledVar)

	// Load investigation config (optional for manual runs)
	var cfg *config.Config
	var err error
	if configPath != "" {
		cfg, err = config.LoadConfig(configPath, investigations.GetAvailableInvestigationsNames())
		if err != nil {
			return nil, fmt.Errorf("failed to load investigation config: %w", err)
		}
	}

	// Create OCM client
	ocmClient, err := ocm.New(ocmClientID, ocmClientSecret, ocmURL)
	if err != nil {
		return nil, fmt.Errorf("could not initialize ocm client: %w", err)
	}

	// Create backplane client
	config := backplane.Config{
		OcmClient: ocmClient,
		BaseURL:   backplaneURL,
		ProxyURL:  backplaneProxy,
	}
	bpClient, err := backplane.NewClient(config)
	if err != nil {
		return nil, fmt.Errorf("could not construct backplane-client")
	}

	return &Dependencies{
		OCMClient:           ocmClient,
		BackplaneClient:     bpClient,
		BackplaneURL:        backplaneURL,
		BackplaneProxy:      backplaneProxy,
		AWSProxy:            awsProxy,
		ExperimentalEnabled: experimentalEnabled,
		Cfg:                 cfg,
	}, nil
}

// This is the main function to interact with the controller.
// It will determine which type of controller to build based on the passed options and run the required investigation.
func Run(opts ControllerOptions) error {
	deps, err := initializeDependencies(opts.Common.ConfigPath)
	if err != nil {
		return err
	}
	defer deps.Cleanup()

	if opts.Pd != nil && deps.Cfg == nil {
		return fmt.Errorf("investigation config is required for PagerDuty mode; set --config or CAD_INVESTIGATION_CONFIG_PATH")
	}

	ctrl, err := NewController(opts, deps)
	if err != nil {
		return err
	}

	return ctrl.Investigate(context.Background())
}

// Factory function - determines which controller to create based on options
func NewController(opts ControllerOptions, deps *Dependencies) (Controller, error) {
	// Validate that exactly one controller type is specified
	controllerTypes := 0
	if opts.Pd != nil {
		controllerTypes++
	}
	if opts.Manual != nil {
		controllerTypes++
	}
	if opts.MustGatherCollector != nil {
		controllerTypes++
	}
	if controllerTypes != 1 {
		return nil, fmt.Errorf("must specify exactly one controller type")
	}

	if opts.Pd != nil {
		if err := opts.Pd.Validate(); err != nil {
			return nil, fmt.Errorf("invalid webhook config: %w", err)
		}

		// Shared across the executor, the notifier, and every investigation's
		// Resources.PdClient, so an escalation issued through any of those
		// paths de-duplicates against the others.
		trackedPDClient, err := loadPayloadPDClient(opts.Pd.PayloadPath)
		if err != nil {
			return nil, err
		}

		// Initialize logger early (we'll update with cluster ID later)
		logger := logging.InitLogger(opts.Common.LogLevel, opts.Common.Identifier, "")

		return &PagerDutyController{
			config:   opts.Common,
			pd:       *opts.Pd,
			pdClient: trackedPDClient,
			investigationRunner: investigationRunner{
				ocmClient:    deps.OCMClient,
				bpClient:     deps.BackplaneClient,
				executor:     executor.NewWebhookExecutor(deps.OCMClient, trackedPDClient, deps.BackplaneClient, logger),
				logger:       logger,
				dependencies: deps,
				notifier:     newPDIncidentNotifier(trackedPDClient),
			},
		}, nil
	}

	if opts.MustGatherCollector != nil {
		if err := opts.MustGatherCollector.Validate(); err != nil {
			return nil, fmt.Errorf("invalid must-gather collector config: %w", err)
		}

		trackedPDClient, err := loadPayloadPDClient(opts.MustGatherCollector.PayloadPath)
		if err != nil {
			return nil, err
		}

		logger := logging.InitLogger(opts.Common.LogLevel, opts.Common.Identifier, "")
		mustGatherConfig := *opts.MustGatherCollector
		if mustGatherConfig.Source == "" {
			mustGatherConfig.Source = metrics.MustGatherSourceSampled
		}
		if mustGatherConfig.AlertType == "" {
			mustGatherConfig.AlertType = metrics.MustGatherSourceUnknown
		}

		var exec executor.Executor
		var notifier incidentNotifier
		if mustGatherConfig.DryRun {
			exec = executor.NewManualExecutor(deps.OCMClient, deps.BackplaneClient, logger)
			notifier = newNoopIncidentNotifier()
		} else {
			exec = executor.NewWebhookExecutor(deps.OCMClient, trackedPDClient, deps.BackplaneClient, logger)
			notifier = newPDIncidentNotifier(trackedPDClient)
		}

		return &MustGatherController{
			config:           opts.Common,
			mustGatherConfig: mustGatherConfig,
			pdClient:         trackedPDClient,
			investigationRunner: investigationRunner{
				ocmClient:    deps.OCMClient,
				bpClient:     deps.BackplaneClient,
				executor:     exec,
				logger:       logger,
				dependencies: deps,
				notifier:     notifier,
			},
			newBuilder: func(clusterID, name string, params map[string]string) (investigation.ResourceBuilder, error) {
				return investigation.NewResourceBuilder(
					deps.OCMClient, deps.BackplaneClient, clusterID, name,
					deps.BackplaneURL, params,
				)
			},
		}, nil
	}

	if opts.Manual != nil {
		if err := opts.Manual.Validate(); err != nil {
			return nil, fmt.Errorf("invalid manual config: %w", err)
		}

		// Initialize logger for manual runs
		logger := logging.InitLogger(opts.Common.LogLevel, opts.Common.Identifier, opts.Manual.ClusterId)

		return &ManualController{
			config: opts.Common,
			manual: *opts.Manual,
			investigationRunner: investigationRunner{
				ocmClient:    deps.OCMClient,
				bpClient:     deps.BackplaneClient,
				executor:     executor.NewManualExecutor(deps.OCMClient, deps.BackplaneClient, logger),
				logger:       logger,
				dependencies: deps,
				dryRun:       opts.Manual.DryRun,
				notifier:     newNoopIncidentNotifier(),
			},
		}, nil
	}

	return nil, fmt.Errorf("no valid controller configuration provided")
}

// loadPayloadPDClient loads the base64-encoded PagerDuty webhook payload and
// returns a tracking client shared by the notifier, executor, and builders.
func loadPayloadPDClient(payloadPath string) (*trackingPDClient, error) {
	raw, err := os.ReadFile(payloadPath) // #nosec G304 -- payloadPath is the operator-supplied --payload-path flag
	if err != nil {
		return nil, fmt.Errorf("failed to read webhook payload: %w", err)
	}

	payload, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(raw)))
	if err != nil {
		return nil, fmt.Errorf("failed to base64-decode webhook payload: %w", err)
	}

	pdClient, err := pagerduty.GetPDClient(payload)
	if err != nil {
		return nil, fmt.Errorf("could not initialize pagerduty client: %w", err)
	}
	return newTrackingPDClient(pdClient), nil
}

// runChain executes a config-defined list of investigations for an alert.
// Each investigation gets its own ResourceBuilder so the backplane remediation
// name matches the investigation's metadata.yaml RBAC definition.
func (c *investigationRunner) runChain(
	ctx context.Context,
	clusterId string,
	alertConfig *config.AlertConfig,
	filterCtx *types.FilterContext,
	params map[string]string,
) (err error) {
	if len(alertConfig.Investigations) > 0 {
		metrics.Inc(metrics.Alerts, alertConfig.GetName())
		// Push early so the alert count is recorded even if the pod is OOM-killed
		// before the investigation completes. A successful Push resets the pushed
		// counters, so the final push at exit does not send this alert again.
		metrics.Push()
	}

	var latestBuilder investigation.ResourceBuilder
	defer func() {
		if err != nil && !errors.Is(err, errAlertFiltered) {
			c.recordManualCompletion(alertConfig.AlertTitle, "error")
			if latestBuilder != nil {
				handleCADFailure(err, latestBuilder, c.notifier)
			}
		}
	}()

	// Alert-level filter: evaluated once before running any investigation.
	if filterCtx != nil && alertConfig.When != nil {
		filterBuilder, fErr := investigation.NewResourceBuilder(
			c.ocmClient, c.bpClient, clusterId, alertConfig.GetName(),
			c.dependencies.BackplaneURL, params)
		if fErr != nil {
			return fmt.Errorf("failed to create filter builder: %w", fErr)
		}
		var requiredKeys []string
		alertConfig.When.Keys(&requiredKeys)
		if populateErr := c.populateFilterContextFromOCM(filterCtx, filterBuilder, clusterId, requiredKeys); populateErr != nil {
			return fmt.Errorf("could not populate filter context for alert %q: %w", alertConfig.AlertTitle, populateErr)
		}
		pass, reason, filterErr := alertConfig.ShouldRun(filterCtx)
		if filterErr != nil {
			return fmt.Errorf("alert-level filter error for %q: %w", alertConfig.AlertTitle, filterErr)
		}
		if !pass {
			logging.Infof("Alert %q filtered out: %s", alertConfig.AlertTitle, reason)
			metrics.Inc(metrics.AlertsFiltered, alertConfig.GetName())
			c.recordManualCompletion(alertConfig.AlertTitle, "filtered")
			return fmt.Errorf("%w: %s", errAlertFiltered, reason)
		}
	}

	hasFindings := false
	for _, entry := range alertConfig.Investigations {
		inv := investigations.GetInvestigationByName(entry.Name)
		if inv == nil {
			return fmt.Errorf("unknown investigation %q for alert %q", entry.Name, alertConfig.AlertTitle)
		}

		// Create a fresh aiassisted instance with the runtime config to avoid mutating the registry singleton.
		if _, ok := inv.(*aiassisted.Investigation); ok && c.dependencies.Cfg != nil {
			inv = &aiassisted.Investigation{AIConfig: c.dependencies.Cfg.GetAIAgentConfig()}
		}
		// Same as above. Must-gather labels its attempt metrics with the originating alert.
		if _, ok := inv.(*mustgather.Investigation); ok {
			inv = &mustgather.Investigation{
				Source:    c.mustGatherSource(alertConfig),
				AlertType: alertConfig.GetName(),
			}
		}

		builder, bErr := investigation.NewResourceBuilder(
			c.ocmClient, c.bpClient, clusterId, inv.Name(),
			c.dependencies.BackplaneURL, params)
		if bErr != nil {
			return fmt.Errorf("failed to create builder for %q: %w", inv.Name(), bErr)
		}
		c.notifier.AttachToBuilder(builder)
		latestBuilder = builder

		// Per-entry filter evaluation
		if entry.When != nil && filterCtx != nil {
			requiredKeys := entry.Keys()
			if populateErr := c.populateFilterContextFromOCM(filterCtx, builder, clusterId, requiredKeys); populateErr != nil {
				cleanupBuilder(builder)
				return fmt.Errorf("could not populate filter context for %q: %w", entry.Name, populateErr)
			}
			pass, reason, filterErr := entry.ShouldRun(filterCtx)
			if filterErr != nil {
				cleanupBuilder(builder)
				return fmt.Errorf("entry-level filter error for %q: %w", entry.Name, filterErr)
			}
			if !pass {
				logging.Infof("Entry %q filtered out: %s", entry.Name, reason)
				metrics.Inc(metrics.AlertsFiltered, entry.Name)
				if err := c.notifier.AddNote(fmt.Sprintf("🤖 Investigation %q was filtered out by configuration: %s 🤖", entry.Name, reason)); err != nil {
					logging.Errorf("Failed to add PD note for filtered entry %q: %v", entry.Name, err)
				}
				cleanupBuilder(builder)
				continue
			}
		}

		logging.Infof("Running investigation %q", inv.Name())
		invStart := time.Now()
		result, attempts, runErr := runInvestigationWithRetry(inv, builder)
		metrics.InvestigationDuration.WithLabelValues(inv.Name()).Observe(time.Since(invStart).Seconds())
		if runErr != nil {
			cleanupBuilder(builder)
			return fmt.Errorf("investigation %q failed after %d attempt(s): %w", inv.Name(), attempts, runErr)
		}

		if len(result.Actions) > 0 {
			hasFindings = true
			if execErr := c.executeActions(builder, &result, inv.Name()); execErr != nil {
				cleanupBuilder(builder)
				return fmt.Errorf("failed to execute %s actions: %w", inv.Name(), execErr)
			}
		}

		cleanupBuilder(builder)

		if result.StopInvestigations != nil {
			logging.Infof("Stopping investigations due to %q: %v", inv.Name(), result.StopInvestigations)
			c.recordManualCompletion(alertConfig.AlertTitle, "stopped")
			return nil
		}
	}

	if hasFindings {
		c.recordManualCompletion(alertConfig.AlertTitle, "success")
	} else {
		c.recordManualCompletion(alertConfig.AlertTitle, "no_findings")
	}

	// Post-chain: title update (PD mode only)
	if c.notifier.HasPagerDuty() && latestBuilder != nil {
		a := executor.PagerDutyTitleUpdate{Prefix: pagerdutyTitlePrefix}
		titleResult := investigation.InvestigationResult{
			Actions: []types.Action{&a},
		}
		return c.executeActions(latestBuilder, &titleResult, alertConfig.AlertTitle)
	}
	return nil
}

// cleanupBuilder cleans up all resources on the builder that have Clean() methods.
func cleanupBuilder(builder investigation.ResourceBuilder) {
	resources, _ := builder.Build()
	if resources == nil {
		return
	}
	if resources.RestConfig != nil {
		logging.Info("Cleaning cluster api access")
		if err := resources.RestConfig.Clean(); err != nil {
			logging.Error(err)
		}
	}
	if resources.OCClient != nil {
		logging.Info("Cleaning oc kubeconfig file access")
		if err := resources.OCClient.Clean(); err != nil {
			logging.Error(err)
		}
	}
	if resources.ManagementRestConfig != nil {
		logging.Info("Cleaning management cluster api access")
		if err := resources.ManagementRestConfig.Clean(); err != nil {
			logging.Error(err)
		}
	}
	if resources.ManagementOCClient != nil {
		logging.Info("Cleaning management oc kubeconfig file access")
		if err := resources.ManagementOCClient.Clean(); err != nil {
			logging.Error(err)
		}
	}
}

// runInvestigationWithRetry executes an investigation with retry logic for transient errors.
// It retries up to maxInvestigationRetries times with exponential backoff for InfrastructureErrors.
// Returns the result, the number of attempts made, and the final error.
func runInvestigationWithRetry(
	inv investigation.Investigation,
	builder investigation.ResourceBuilder,
) (investigation.InvestigationResult, int, error) {
	var result investigation.InvestigationResult
	var err error

	maxAttempts := maxInvestigationRetries + 1

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		result, err = inv.Run(builder)

		if err == nil { // Success
			if attempt > 1 {
				logging.Infof("Investigation succeeded on attempt %d", attempt)
			}
			return result, attempt, nil
		}

		if !investigation.IsInfrastructureError(err) {
			logging.Debugf("Non-retriable error encountered: %v", err)
			return result, attempt, err
		}

		// Infra error; retry if any attempts left
		if attempt < maxAttempts {
			backoff := calculateBackoff(attempt)
			logging.Warnf("Infrastructure error on attempt %d/%d, retrying in %v: %v",
				attempt, maxAttempts, backoff, err)
			time.Sleep(backoff)
		} else {
			logging.Errorf("Infrastructure error on final attempt %d/%d: %v",
				attempt, maxAttempts, err)
		}
	}

	return result, maxAttempts, err
}

// calculateBackoff returns an exponential backoff duration for the given attempt.
// Backoff doubles each attempt (1s, 2s, 4s, ...) up to maxRetryBackoff.
func calculateBackoff(attempt int) time.Duration {
	backoff := initialRetryBackoff << (attempt - 1) // 1s, 2s, 4s, ...
	if backoff > maxRetryBackoff {
		backoff = maxRetryBackoff
	}
	return backoff
}

// mustGatherSource returns the source label for a must-gather run within the given alert chain.
// legacy denotes triggers via the CreateMustGather alert, which we plan on phasing out.
// The alert is matched by name or, since name is optional, by title (e.g. "MustGather", "CreateMustGather").
func (c *investigationRunner) mustGatherSource(alertConfig *config.AlertConfig) string {
	mustGatherName := (&mustgather.Investigation{}).Name()
	switch {
	case !c.notifier.HasPagerDuty():
		return metrics.MustGatherSourceManual
	case alertConfig.Name == mustGatherName,
		strings.Contains(strings.ToLower(alertConfig.AlertTitle), mustGatherName):
		return metrics.MustGatherSourceLegacy
	default:
		return metrics.MustGatherSourceSampled
	}
}

// recordManualCompletion records manual investigation completion metric.
// Only tracks if this is a manual investigation (notifier is inactive).
func (c *investigationRunner) recordManualCompletion(invName string, status string) {
	if !c.notifier.HasPagerDuty() {
		dryRun := strconv.FormatBool(c.dryRun)
		metrics.Inc(metrics.ManualInvestigationCompleted, invName, status, dryRun)
	}
}

func handleCADFailure(err error, rb investigation.ResourceBuilder, notifier incidentNotifier) {
	logging.Errorf("CAD investigation failed: %v", err)
	resources, buildErr := rb.Build()
	if buildErr != nil {
		logging.Errorf("resource builder failed with error: %v", buildErr)
	}

	var docErr *ocm.DocumentationMismatchError
	if errors.As(err, &docErr) {
		escalateDocumentationMismatch(docErr, resources, notifier)
		return
	}

	var notes string
	if resources != nil && resources.Notes != nil {
		resources.Notes.AppendWarning("🚨 CAD investigation failed, CAD team has been notified. Please investigate manually. 🚨")
		notes = resources.Notes.String()
	} else {
		notes = "🚨 CAD investigation failed prior to resource initialization, CAD team has been notified. Please investigate manually. 🚨"
	}

	// If this incident was already escalated, trackingPDClient degrades this
	// to a plain note instead of a real second escalation.
	if escErr := notifier.EscalateWithNote(notes); escErr != nil {
		logging.Errorf("Failed to escalate notes to PagerDuty: %v", escErr)
	} else {
		logging.Info("CAD failure & incident notes added to PagerDuty")
	}
}

// executeActions executes actions from an investigation result using the controller's executor
func (c *investigationRunner) executeActions(
	builder investigation.ResourceBuilder,
	result *investigation.InvestigationResult,
	investigationName string,
) error {
	// If no actions, return early
	if len(result.Actions) == 0 {
		logging.Debug("No actions to execute")
		return nil
	}

	// Build resources to get cluster, notes, and infra cluster status.
	resources, err := builder.Build()
	if err != nil && resources.Cluster == nil {
		return fmt.Errorf("failed to build resources for action execution: %w", err)
	}

	exec := c.executor
	if resources.IsInfrastructureCluster {
		logging.Infof("Infrastructure cluster detected for %s: wrapping executor to intercept LS/Silence/ServiceLog actions", investigationName)
		exec = executor.NewInfraClusterExecutor(exec, c.logger, resources.IsInfrastructureClusterUncertain)
	}

	// Execute actions with default options using controller's executor
	input := &executor.ExecutorInput{
		InvestigationName: investigationName,
		Actions:           result.Actions,
		Cluster:           resources.Cluster,
		Notes:             resources.Notes,
		Options: executor.ExecutionOptions{
			DryRun:            c.dryRun,
			StopOnError:       false, // Continue executing actions even if one fails
			MaxRetries:        3,
			ConcurrentActions: true, // Use concurrent execution for better performance
		},
	}

	logging.Infof("Executing %d actions for %s", len(result.Actions), investigationName)
	if err := exec.Execute(context.Background(), input); err != nil {
		// Log the error but don't fail the investigation
		// This matches the current behavior where we log failures but continue
		logging.Errorf("Action execution failed for %s: %v", investigationName, err)
		return err
	}

	logging.Infof("Successfully executed all actions for %s", investigationName)
	return nil
}

// populateFilterContextFromOCM enriches the filter context with OCM cluster fields.
// This is called before filter evaluation so the cluster object is available from the builder cache.
// Failures to populate individual fields are logged as warnings but do not fail the investigation.
func (c *investigationRunner) populateFilterContextFromOCM(filterCtx *types.FilterContext, builder investigation.ResourceBuilder, clusterID string, requiredKeys []string) error {
	resources, err := builder.WithCluster().Build()
	if err != nil {
		logging.Warnf("Could not populate filter context: builder error: %v", err)
		return err
	}
	if resources.Cluster == nil {
		return fmt.Errorf("could not populate filter context: cluster not available from builder")
	}

	cluster := resources.Cluster

	filterCtx.ClusterID = cluster.ID()
	filterCtx.ClusterName = cluster.Name()
	filterCtx.ClusterState = string(cluster.State())
	filterCtx.HCP = cluster.Hypershift() != nil && cluster.Hypershift().Enabled()

	if cp := cluster.CloudProvider(); cp != nil {
		filterCtx.CloudProvider = cp.ID()
	}

	// Organization ID requires a subscription lookup — only call if a filter needs it.
	if slices.Contains(requiredKeys, config.FieldOrganizationID) {
		orgID, err := c.ocmClient.GetOrganizationID(cluster.ID())
		if err != nil {
			return fmt.Errorf("could not populate filter context organization ID: %w", err)
		}
		filterCtx.OrganizationID = orgID
	}

	// Owner ID and email require subscription + account lookups — only call if a filter needs them.
	if slices.Contains(requiredKeys, config.FieldOwnerID) || slices.Contains(requiredKeys, config.FieldOwnerEmail) {
		creator, err := c.ocmClient.GetCreatorFromCluster(cluster)
		if err != nil {
			return fmt.Errorf("could not populate filter context owner fields: %w", err)
		}
		filterCtx.OwnerID = creator.ID()
		filterCtx.OwnerEmail = creator.Email()
	}

	return nil
}
