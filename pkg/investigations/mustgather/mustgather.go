// Package mustgather implements an investigation that collects must-gather diagnostics
// from ROSA classic clusters and uploads them to the Red Hat SFTP server for analysis.
// The investigation creates a compressed tarball of the must-gather output and uploads
// it using anonymous SFTP credentials, then posts the upload location to PagerDuty.
package mustgather

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	"github.com/openshift/configuration-anomaly-detection/pkg/investigations/investigation"
	amutil "github.com/openshift/configuration-anomaly-detection/pkg/investigations/utils/alertmanager"
	"github.com/openshift/configuration-anomaly-detection/pkg/investigations/utils/tarball"
	k8sclient "github.com/openshift/configuration-anomaly-detection/pkg/k8s"
	"github.com/openshift/configuration-anomaly-detection/pkg/logging"
	"github.com/openshift/configuration-anomaly-detection/pkg/metrics"
	"github.com/openshift/configuration-anomaly-detection/pkg/types"
	"github.com/openshift/configuration-anomaly-detection/pkg/utils"
)

const (
	// constants for must-gather output storage
	mustGatherDirectoryPattern = "must-gather.cad.*"   // the directory name of the local temporary storage used to store the must-gather
	archiveTimestampLayout     = "2006-01-02_15-04-05" // the layout of the timestamp used to create the must-gather archive name to be stored on the SFTP server

	// constants for the HCP must-gather
	defaultAcmHcpMustGatherImage    = "registry.redhat.io/multicluster-engine/must-gather-rhel9:v2.8"
	AcmHcpMustGatherCommandTemplate = "/usr/bin/gather hosted-cluster-namespace=%s hosted-cluster-name=%s"
	mustGatherNamespacePrefix       = "openshift-must-gather-"
	mustGatherOperatorNamespace     = "openshift-must-gather-operator" // permanent namespace to exclude from checks
	mustGatherWaitTimeout           = 30 * time.Minute                 // timeout for waiting for existing must-gather namespace to be deleted
	mustGatherPollInterval          = 60 * time.Second                 // interval for polling namespace existence

	// Classic clusters have no management-cluster namespace wait. Use a
	// coordination.k8s.io Lease in an existing target-cluster namespace. The
	// lease is held only while oc adm must-gather runs and is released before
	// tarball creation/upload; if the holder dies, it expires.
	// The lease is never renewed, so its duration must exceed the longest
	// possible holder lifetime: oc's --timeout does not bound the copy phase,
	// so only the collector PipelineRun timeout (9h) caps it.
	mustGatherLockNamePrefix    = "cad-must-gather-lock-"
	mustGatherLockNamespace     = "default"
	mustGatherLockLeaseDuration = 10 * time.Hour
	// The target rest.Config has no request timeout, so bound acquisition to
	// keep a stalled API connection from hanging the run.
	mustGatherLockAcquireTimeout = 1 * time.Minute

	// SFTP retry configuration; retries transient failures locally to avoid
	// re-running the must-gather collection due to the outer investigation retry
	sftpRetryAttempts            = 3               // total attempts (1 initial + 2 retries)
	sftpRetryInitialBackoff      = 2 * time.Second // exp. backoff
	sftpCredentialAttemptTimeout = 30 * time.Second
	sftpCredentialOverallTimeout = 2 * time.Minute
	sftpUploadOverallTimeout     = time.Hour * 6

	// label for metrics
	productNameClassic = "ROSA classic"
	productNameHCP     = "ROSA HCP"
)

// getAcmHcpMustGatherImage returns the ACM HCP must-gather image to use.
// It can be overridden via the CAD_ACM_HCP_MUST_GATHER_IMAGE environment variable.
func getAcmHcpMustGatherImage() string {
	if image := os.Getenv("CAD_ACM_HCP_MUST_GATHER_IMAGE"); image != "" {
		return image
	}
	return defaultAcmHcpMustGatherImage
}

// errMustGatherInProgress is returned when a previous must-gather on the management
// cluster did not finish within mustGatherWaitTimeout.
var errMustGatherInProgress = errors.New("timeout waiting for must-gather namespace to be deleted")

const (
	outcomeReasonCompleted            = "completed"
	outcomeReasonUnknown              = "unknown"
	outcomeReasonTempDir              = "temp_dir"
	outcomeReasonMustGatherInProgress = "must_gather_in_progress"
	outcomeReasonNamespaceCheck       = "namespace_check"
	outcomeReasonCollection           = "collection"
	outcomeReasonTarball              = "tarball"
	outcomeReasonSftpCredentials      = "sftp_credentials"
	outcomeReasonSftpUpload           = "sftp_upload"
	outcomeReasonLockAcquireFailed    = "lock_acquire_failed"
)

type Investigation struct {
	Source    string
	AlertType string
	// CollectionTimeout is passed to `oc adm must-gather --timeout` when set.
	// Zero leaves oc's default (10m), which is what the legacy in-chain path
	// must keep because its PipelineRun is capped at 30m.
	CollectionTimeout time.Duration
	// Attempt, when set, is a must-gather attempt already started by the caller.
	// This lets the dedicated collector record a skipped attempt or a failure
	// before Run is reachable without double-counting the started metric.
	Attempt *metrics.MustGatherAttempt
}

func (c *Investigation) Run(rb investigation.ResourceBuilder) (investigation.InvestigationResult, error) {
	result := investigation.InvestigationResult{}
	outcomeStatus, outcomeReason := metrics.MustGatherStatusFailed, outcomeReasonUnknown

	attempt := c.Attempt
	if attempt != nil {
		defer func() { attempt.Finish(outcomeStatus, outcomeReason) }()
		// The collector starts the attempt before the gate; deliver the started
		// counter before the possibly long collection phase.
		metrics.Push()
	}

	r, err := rb.WithNotes().WithOC().WithK8sClient().WithRestConfig().WithManagementOCClient().WithManagementK8sClient().Build()
	if err != nil {
		return result, err
	}

	productName := productNameClassic
	if r.IsHCP {
		productName = productNameHCP
	}

	if attempt == nil {
		attempt = metrics.StartMustGatherAttempt(c.Source, c.AlertType, productName)
		defer func() { attempt.Finish(outcomeStatus, outcomeReason) }()
		// The controller's early push in runChain happens before this point, so push
		// again to deliver the started counter before collection to record it even if
		// the must-gather collection doesn't succeed.
		metrics.Push()
	}

	mustGatherResultDir, err := os.MkdirTemp("", mustGatherDirectoryPattern)
	if err != nil {
		outcomeReason = outcomeReasonTempDir
		result.Actions = []types.Action{
			executor.Note(fmt.Sprintf("CAD was unable to create a temporary directory for the must-gather results. Error: %v", err)),
			executor.Escalate("Failed to create temporary directory"),
		}
		return result, nil
	}
	defer func() {
		err := os.RemoveAll(mustGatherResultDir)
		if err != nil {
			logging.Errorf("Error cleaning up temporary directory for must gather results: %v", err)
		}
	}()

	var releaseLock func()
	defer func() {
		if releaseLock != nil {
			releaseLock()
		}
	}()

	if !r.IsHCP {
		lockCtx, lockCancel := context.WithTimeout(context.Background(), mustGatherLockAcquireTimeout)
		release, inProgress, lockErr := acquireClassicMustGatherLock(lockCtx, r.K8sClient, r.Cluster.ID())
		lockCancel()
		switch {
		case lockErr != nil:
			// Do not collect without the concurrency guard. This is a skip,
			// not a failure: add an explanatory note but never escalate.
			// Classify the reason so a persistent RBAC problem is visible in
			// must_gather_lock_failed_total and can alert the CAD team.
			source := c.Source
			if source == "" {
				source = metrics.MustGatherSourceUnknown
			}
			alertType := c.AlertType
			if alertType == "" {
				alertType = metrics.MustGatherSourceUnknown
			}
			logging.Warnf("Skipping must-gather for cluster %s: could not acquire concurrency lock: %v", r.Cluster.ID(), lockErr)
			metrics.Inc(metrics.MustGatherLockFailed, lockFailureReason(lockErr), source, alertType, productName)
			outcomeStatus, outcomeReason, result.Actions = lockAcquireFailureResult(r.Cluster.ID(), lockErr)
			return result, nil
		case inProgress:
			outcomeStatus, outcomeReason = metrics.MustGatherStatusSkipped, outcomeReasonMustGatherInProgress
			result.Actions = []types.Action{
				executor.Note(fmt.Sprintf("CAD skipped the must-gather for cluster %s: another must-gather is already running.", r.Cluster.ID())),
			}
			return result, nil
		default:
			releaseLock = release
		}
	}

	mustGatherCommandFlags := buildMustGatherCommandFlags(mustGatherResultDir, c.CollectionTimeout)

	if r.IsHCP {
		err = waitForMustGatherNamespaceDeletion(context.Background(), r.ManagementK8sClient, mustGatherWaitTimeout, mustGatherPollInterval)
		if err != nil {
			logging.Errorf("CAD was unable to proceed with must-gather. Error: %v", err)
			outcomeStatus, outcomeReason, result.Actions = namespaceCheckResult(err)
			return result, nil
		}

		mustGatherCommandFlags = append(mustGatherCommandFlags,
			fmt.Sprintf("--image=%s", getAcmHcpMustGatherImage()),
			fmt.Sprintf(AcmHcpMustGatherCommandTemplate, r.HCPNamespace, r.Cluster.Name()),
		)
		err = r.ManagementOCClient.CreateMustGather(mustGatherCommandFlags)
	} else {
		err = r.OCClient.CreateMustGather(mustGatherCommandFlags)
	}
	// The lock protects the cluster-side gather, not the tarball/upload. Release
	// it as soon as oc adm must-gather returns, including on failure.
	if releaseLock != nil {
		releaseLock()
		releaseLock = nil
	}
	if err != nil {
		outcomeReason = outcomeReasonCollection
		return result, investigation.WrapInfrastructure(
			fmt.Errorf("failed to create must-gather: %w", err),
			"K8s must-gather execution failed")
	}

	mustGatherTarballName := fmt.Sprintf("%s-must-gather-%s.tar.gz", time.Now().UTC().Format(archiveTimestampLayout), r.Cluster.ID())
	tarballPath := filepath.Join(os.TempDir(), mustGatherTarballName)
	tarfile, err := os.Create(tarballPath) // #nosec G304 -- tarballPath is constructed from temp dir and timestamp/cluster ID
	if err != nil {
		outcomeReason = outcomeReasonTarball
		result.Actions = []types.Action{
			executor.Note(fmt.Sprintf("CAD was unable to create a temporary file for the must gather results tar file: %v", err)),
			executor.Escalate("Failed to create tarball file"),
		}
		return result, nil
	}

	defer func() {
		err := os.Remove(tarfile.Name())
		if err != nil {
			logging.Errorf("Error cleaning up temporary file for must gather results: %v", err)
		}
	}()

	err = tarball.CreateTarball(mustGatherResultDir, tarfile)
	if err != nil {
		outcomeReason = outcomeReasonTarball
		result.Actions = []types.Action{
			executor.Note(fmt.Sprintf("CAD was unable to create a tar file for the must gather results: %v", err)),
			executor.Escalate("Failed to create tarball"),
		}
		return result, nil
	}

	err = tarfile.Close()
	if err != nil {
		logging.Warnf("CAD was unable to close the must-gather tar file descriptor: %v\n Attempting to proceed anyway...", err)
	}

	// Get SFTP credentials with retry logic to avoid re-running the must-gather
	// on transient failures.
	var username, token string
	credCtx, credCancel := context.WithTimeout(context.Background(), sftpCredentialOverallTimeout)
	defer credCancel()
	err = utils.WithRetriesContext(credCtx, sftpRetryAttempts, sftpRetryInitialBackoff, func() error {
		attemptCtx, attemptCancel := context.WithTimeout(credCtx, sftpCredentialAttemptTimeout)
		defer attemptCancel()
		var credErr error
		username, token, credErr = getAnonymousSftpCredentials(attemptCtx, http.DefaultClient)
		return credErr
	})
	if err != nil {
		outcomeReason = outcomeReasonSftpCredentials
		return result, investigation.WrapInfrastructure(
			fmt.Errorf("CAD was unable to get the Red Hat sftp server credentials: %w", err),
			"failure retrieving sftp credentials")
	}

	logging.Infof("anonymous SFTP username: %s", username)

	// Upload with extended timeout - during testing, uploading to the SFTP server was very slow at 10 MB/min
	// retry logic shares the overall timeout (6 hours), as to avoid multiple such long timeouts
	// FIXME: As in improvement, CAD could use its own service account to upload to the SFTP server.
	uploadCtx, uploadCancel := context.WithTimeout(context.Background(), sftpUploadOverallTimeout)
	defer uploadCancel()
	err = utils.WithRetriesContext(uploadCtx, sftpRetryAttempts, sftpRetryInitialBackoff, func() error {
		return sftpUpload(uploadCtx, tarfile.Name(), username, token)
	})
	if err != nil {
		outcomeReason = outcomeReasonSftpUpload
		return result, investigation.WrapInfrastructure(
			fmt.Errorf("CAD was unable to upload to the Red Hat sftp server: %w", err),
			"sftp upload failed")
	}

	r.Notes.AppendAutomation("CAD collected a must-gather and uploaded it to the Red Hat SFTP server under /anonymous/users/%s/%s", username, path.Base(tarfile.Name()))
	metrics.Inc(metrics.MustGatherPerformed, c.Name(), productName)
	outcomeStatus, outcomeReason = metrics.MustGatherStatusSuccess, outcomeReasonCompleted

	appendFiringAlerts(r)

	result.Actions = executor.NoteAndReportFrom(r.Notes, r.Cluster.ID(), c.Name())
	return result, nil
}

func (c *Investigation) Name() string {
	return "mustgather"
}

const (
	severityCritical = "critical"
	severityError    = "error"
	severityWarning  = "warning"
	severityInfo     = "info"
	severityNone     = "none"
	severityAlert    = "alert"
)

// appendFiringAlerts queries the cluster's Alertmanager for currently firing
// alerts and appends them to the PD note. Failures are logged but do not block
// the investigation since the must-gather has already been collected and uploaded.
func appendFiringAlerts(r *investigation.Resources) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cfg, err := getRestConfigForAlerts(r)
	if err != nil {
		logging.Warnf("Firing alerts: unable to get REST config - %v", err)
		return
	}

	alerts, err := amutil.FetchFiringAlerts(ctx, r.K8sClient, cfg)
	if err != nil {
		logging.Warnf("Firing alerts: failed to fetch - %v", err)
		return
	}

	relevant := filterRelevantAlerts(alerts)
	if len(relevant) == 0 {
		return
	}

	var summary strings.Builder
	fmt.Fprintf(&summary, "Firing alerts at time of must-gather (%d):\n", len(relevant))

	rendered := make(map[int]bool)
	for _, sev := range []string{severityCritical, severityError, severityWarning} {
		for i, a := range relevant {
			if a.Severity != sev {
				continue
			}
			rendered[i] = true
			writeAlertLine(&summary, a)
		}
	}
	for i, a := range relevant {
		if rendered[i] {
			continue
		}
		writeAlertLine(&summary, a)
	}
	r.Notes.AppendAutomation("%s", summary.String())
}

func writeAlertLine(sb *strings.Builder, a amutil.FiringAlert) {
	fmt.Fprintf(sb, "  [%s] %s", a.Severity, a.Name)
	if a.Summary != "" {
		fmt.Fprintf(sb, " - %s", a.Summary)
	}
	sb.WriteString("\n")
}

func getRestConfigForAlerts(r *investigation.Resources) (*rest.Config, error) {
	if r.RestConfig != nil {
		return &r.RestConfig.Config, nil
	}
	return k8sclient.GetRestConfig(r.K8sClient)
}

// filterRelevantAlerts removes info/none-severity alerts, Watchdog, and the
// CreateMustGather meta-alerts to return only the originating alerts.
func filterRelevantAlerts(alerts []amutil.FiringAlert) []amutil.FiringAlert {
	excluded := map[string]bool{
		"Watchdog":                 true,
		"CreateMustGather":         true,
		"CreateMustGatherCritical": true,
	}
	ignoredSeverities := map[string]bool{
		severityInfo:  true,
		severityNone:  true,
		severityAlert: true,
	}

	filtered := make([]amutil.FiringAlert, 0, len(alerts))
	for _, a := range alerts {
		if excluded[a.Name] || ignoredSeverities[a.Severity] {
			continue
		}
		filtered = append(filtered, a)
	}
	return filtered
}

// acquireClassicMustGatherLock acquires a coordination.k8s.io Lease in an
// existing target-cluster namespace. It prevents several sampled collectors
// from running must-gather against the same classic cluster at once, without
// creating a namespace or colliding with the openshift-must-gather-* prefix
// used by HCP. A lease held by a dead collector expires after
// mustGatherLockLeaseDuration.
func acquireClassicMustGatherLock(ctx context.Context, k8sClient client.Client, clusterID string) (release func(), inProgress bool, err error) {
	if k8sClient == nil {
		return nil, false, errors.New("target cluster client unavailable")
	}
	if clusterID == "" {
		return nil, false, errors.New("cluster ID is empty")
	}

	lockName := mustGatherLockNamePrefix + strings.ToLower(clusterID)
	holder := os.Getenv("PIPELINE_NAME")
	if holder == "" {
		holder = fmt.Sprintf("cad-must-gather-%d", time.Now().UnixNano())
	}
	leaseDuration := int32(mustGatherLockLeaseDuration / time.Second)
	now := metav1.NewMicroTime(time.Now())
	lock := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name:      lockName,
			Namespace: mustGatherLockNamespace,
		},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity:       &holder,
			LeaseDurationSeconds: &leaseDuration,
			AcquireTime:          &now,
			RenewTime:            &now,
		},
	}

	for range 2 {
		err = k8sClient.Create(ctx, lock)
		if err == nil {
			return newLeaseLockRelease(k8sClient, lock), false, nil
		}
		if !apierrors.IsAlreadyExists(err) {
			return nil, false, err
		}

		existing := &coordinationv1.Lease{}
		if getErr := k8sClient.Get(ctx, client.ObjectKey{Name: lockName, Namespace: mustGatherLockNamespace}, existing); getErr != nil {
			if apierrors.IsNotFound(getErr) {
				continue
			}
			return nil, false, getErr
		}
		if !leaseExpired(existing, time.Now()) {
			return nil, true, nil
		}

		// Take over an expired lease with optimistic concurrency.
		now = metav1.NewMicroTime(time.Now())
		existing.Spec.HolderIdentity = &holder
		existing.Spec.LeaseDurationSeconds = &leaseDuration
		existing.Spec.AcquireTime = &now
		existing.Spec.RenewTime = &now
		if updateErr := k8sClient.Update(ctx, existing); updateErr != nil {
			if apierrors.IsConflict(updateErr) {
				return nil, true, nil
			}
			if apierrors.IsNotFound(updateErr) {
				continue
			}
			return nil, false, updateErr
		}
		return newLeaseLockRelease(k8sClient, existing), false, nil
	}
	return nil, true, nil
}

func lockFailureReason(err error) string {
	switch {
	case apierrors.IsForbidden(err):
		return metrics.MustGatherLockReasonForbidden
	case apierrors.IsUnauthorized(err):
		return metrics.MustGatherLockReasonUnauthorized
	case apierrors.IsTimeout(err), apierrors.IsServerTimeout(err), errors.Is(err, context.DeadlineExceeded):
		return metrics.MustGatherLockReasonTimeout
	case apierrors.IsServiceUnavailable(err), apierrors.IsTooManyRequests(err), apierrors.IsInternalError(err):
		return metrics.MustGatherLockReasonUnavailable
	default:
		return metrics.MustGatherLockReasonOther
	}
}

// lockAcquireFailureResult turns a lock-acquisition error into a skipped
// attempt with an explanatory note. It deliberately returns no escalation
// action: a missing concurrency guard must not page or escalate.
func lockAcquireFailureResult(clusterID string, err error) (status, reason string, actions []types.Action) {
	return metrics.MustGatherStatusSkipped, outcomeReasonLockAcquireFailed, []types.Action{
		executor.Note(fmt.Sprintf("CAD skipped the must-gather for cluster %s: could not acquire the concurrency lock: %v", clusterID, err)),
	}
}

func leaseExpired(lease *coordinationv1.Lease, now time.Time) bool {
	if lease.Spec.RenewTime == nil || lease.Spec.LeaseDurationSeconds == nil {
		return true
	}
	expiry := lease.Spec.RenewTime.Add(time.Duration(*lease.Spec.LeaseDurationSeconds) * time.Second)
	return !now.Before(expiry)
}

func newLeaseLockRelease(k8sClient client.Client, lease *coordinationv1.Lease) func() {
	resourceVersion := lease.ResourceVersion
	return func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		deleteOpts := &client.DeleteOptions{}
		if resourceVersion != "" {
			deleteOpts.Preconditions = &metav1.Preconditions{ResourceVersion: &resourceVersion}
		}
		if deleteErr := k8sClient.Delete(cleanupCtx, lease, deleteOpts); deleteErr != nil {
			switch {
			case apierrors.IsNotFound(deleteErr):
				return
			case apierrors.IsConflict(deleteErr):
				logging.Warnf("Must-gather lock %s/%s was taken over; not deleting the new holder's lease", lease.Namespace, lease.Name)
			default:
				logging.Warnf("Failed to release must-gather lock %s/%s: %v", lease.Namespace, lease.Name, deleteErr)
			}
		}
	}
}

func buildMustGatherCommandFlags(destDir string, collectionTimeout time.Duration) []string {
	flags := []string{
		fmt.Sprintf("--dest-dir=%s", destDir),
		"--since=12h",
	}
	if collectionTimeout > 0 {
		flags = append(flags, fmt.Sprintf("--timeout=%s", collectionTimeout))
	}
	return flags
}

// namespaceCheckResult maps a management-cluster namespace wait error to the
// attempt outcome and actions. Only the "another must-gather is running"
// timeout is a skip; any other list/RBAC/network error is a failed collection
// and must be escalated so the collector can page.
func namespaceCheckResult(err error) (status, reason string, actions []types.Action) {
	note := executor.Note(fmt.Sprintf("CAD was unable to proceed with must-gather. Error: %v", err))
	if errors.Is(err, errMustGatherInProgress) {
		return metrics.MustGatherStatusSkipped, outcomeReasonMustGatherInProgress, []types.Action{note}
	}
	return metrics.MustGatherStatusFailed, outcomeReasonNamespaceCheck, []types.Action{
		note,
		executor.Escalate("Failed to access must-gather namespace on management cluster"),
	}
}

// waitForMustGatherNamespaceDeletion waits for any existing openshift-must-gather-* namespace to be deleted
// from the management cluster. This ensures that a previous must-gather job has completed before starting a new one.
// Returns an error if the namespace still exists after the timeout period.
func waitForMustGatherNamespaceDeletion(ctx context.Context, k8sClient client.Client, timeout time.Duration, pollInterval time.Duration) error {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	timeoutCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	for {
		select {
		case <-timeoutCtx.Done():
			return fmt.Errorf("%w after %v", errMustGatherInProgress, timeout)
		case <-ticker.C:
			namespaceList := &corev1.NamespaceList{}
			err := k8sClient.List(ctx, namespaceList, &client.ListOptions{})
			if err != nil {
				return fmt.Errorf("failed to list namespaces on management cluster: %w", err)
			}

			var mustGatherNamespaceFound bool
			var foundNamespaceName string
			for _, ns := range namespaceList.Items {
				// Check if namespace starts with prefix and is not the permanent operator namespace
				if strings.HasPrefix(ns.Name, mustGatherNamespacePrefix) && ns.Name != mustGatherOperatorNamespace {
					mustGatherNamespaceFound = true
					foundNamespaceName = ns.Name
					break
				}
			}

			if !mustGatherNamespaceFound {
				logging.Info("No must-gather namespace found on management cluster, proceeding with must-gather")
				return nil
			}

			logging.Infof("Must-gather namespace %s still exists on management cluster, waiting for deletion...", foundNamespaceName)
		}
	}
}
