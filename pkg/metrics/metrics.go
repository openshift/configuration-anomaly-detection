// Package metrics provides prometheus instrumentation for CAD
package metrics

import (
	"context"
	"os"
	"time"

	"github.com/openshift/configuration-anomaly-detection/pkg/logging"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/push"
	"github.com/prometheus/common/expfmt"
)

const pushTimeout = 10 * time.Second

// pushedCollectors are the counters sent to the pushgateway on every Push.
func pushedCollectors() []*prometheus.CounterVec {
	return []*prometheus.CounterVec{
		ActionTaken,
		Alerts,
		AlertsFiltered,
		LimitedSupportSet,
		ServicelogPrepared,
		ServicelogSent,
		MustGatherPerformed,
		MustGatherStarted,
		MustGatherOutcome,
		MustGatherPage,
		MustGatherPageFailed,
		MustGatherFailureNotified,
		MustGatherLockFailed,
		EtcdDatabaseAnalysis,
		EtcdSnapshotCleanup,
		ManualInvestigationStarted,
		ManualInvestigationCompleted,
	}
}

// Push collects and pushes metrics to the configured pushgateway.
//
// The aggregation gateway sums every pushed sample into its running total, so
// pushing the same in-process counter twice would count it twice. To make
// repeated Push calls safe (e.g. an early push to survive OOM kills followed by
// the final push at process exit), the counters and the investigation-duration
// histogram are reset after each successful push, so every push only carries
// the increments since the previous one.
// On failure the metrics are kept so the next push can deliver them.
func Push() {
	pushgateway := os.Getenv("CAD_PROMETHEUS_PUSHGATEWAY")
	if pushgateway == "" {
		logging.Warn("metrics disabled, set env 'CAD_PROMETHEUS_PUSHGATEWAY' to push metrics")
		return
	}

	collectors := pushedCollectors()
	promPusher := push.New(pushgateway, "cad").Format(expfmt.NewFormat(expfmt.TypeTextPlain))
	for _, c := range collectors {
		promPusher.Collector(c)
	}
	// HistogramVec is not a CounterVec, so it is registered beside pushedCollectors.
	promPusher.Collector(InvestigationDuration)
	ctx, cancel := context.WithTimeout(context.Background(), pushTimeout)
	defer cancel()
	if err := promPusher.AddContext(ctx); err != nil {
		logging.Errorf("failed to push metrics: %w", err)
		return
	}
	for _, c := range collectors {
		c.Reset()
	}
	InvestigationDuration.Reset()
}

// Inc takes a counterVec and a set of label values and increases by one
func Inc(counterVec *prometheus.CounterVec, lsv ...string) {
	metric, err := counterVec.GetMetricWithLabelValues(lsv...)
	if err != nil {
		logging.Error(err)
	}
	metric.Inc()
}

const (
	namespace            = "cad"
	subsystemInvestigate = "investigate"
	alertTypeLabel       = "alert_type"
	lsSummaryLabel       = "ls_summary"
	mustgatherLabel      = "product"
	dryRunLabel          = "dry_run"
	statusLabel          = "status"
	actionTypeLabel      = "action_type"
	reasonLabel          = "reason"
	sourceLabel          = "source"
	phaseLabel           = "phase"
)

// Values for the source label of the must-gather attempt metrics.
const (
	// MustGatherSourceLegacy is a run triggered by the dedicated CreateMustGather alert.
	MustGatherSourceLegacy = "legacy"
	// MustGatherSourceSampled is a run sampled as a side-effect of another alert's chain.
	MustGatherSourceSampled = "sampled"
	// MustGatherSourceManual is a run triggered via `cadctl investigate manual`.
	MustGatherSourceManual = "manual"
	// MustGatherSourceUnknown is used when the caller did not provide a source.
	MustGatherSourceUnknown = "unknown"
)

// Values for the status label of MustGatherOutcome.
const (
	MustGatherStatusSuccess = "success"
	MustGatherStatusFailed  = "failed"
	MustGatherStatusSkipped = "skipped"
)

// Values for the phase label of MustGatherOutcome. Gate skips never enter the
// collection phase and therefore have no matching MustGatherStarted entry.
const (
	MustGatherPhaseStarted = "started"
	MustGatherPhaseGate    = "gate"
)

// Values for the status label of MustGatherPageFailed.
const (
	MustGatherPageStatusSkipped = "skipped"
	MustGatherPageStatusError   = "error"
)

// Values for the status label of MustGatherFailureNotified.
const (
	MustGatherNotifyStatusNoted = "noted"
	MustGatherNotifyStatusError = "error"
)

// Values for the reason label of MustGatherLockFailed.
const (
	MustGatherLockReasonForbidden    = "forbidden"
	MustGatherLockReasonUnauthorized = "unauthorized"
	MustGatherLockReasonTimeout      = "timeout"
	MustGatherLockReasonUnavailable  = "unavailable"
	MustGatherLockReasonOther        = "other"
)

var (
	// Alerts is a metric counting all alerts CAD received
	Alerts = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "alerts_total",
			Help: "counts investigated alerts by alert and event type",
		}, []string{alertTypeLabel})
	// LimitedSupportSet is a counter for limited support reasons set by cad
	LimitedSupportSet = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "limitedsupport_set_total",
			Help: "counts investigations resulting in setting a limited support reason",
		}, []string{alertTypeLabel, lsSummaryLabel})
	// ServicelogPrepared is a counter for investigation ending in a prepared servicelog
	ServicelogPrepared = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "servicelog_prepared_total",
			Help: "counts investigations resulting in a prepared servicelog attached to the incident notes",
		}, []string{alertTypeLabel})
	// ServicelogSent is a counter for investigation ending in a sent servicelog
	ServicelogSent = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "servicelog_sent_total",
			Help: "counts investigations resulting in a sent servicelog",
		}, []string{alertTypeLabel})
	// ActionTaken counts every action executed by an investigation, by action type
	ActionTaken = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "action_taken_total",
			Help: "counts executed actions, labeled by investigation name and action type",
		}, []string{alertTypeLabel, actionTypeLabel})
	AlertsFiltered = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "alerts_filtered_total",
			Help: "counts alerts filtered out by investigation filter configuration",
		}, []string{alertTypeLabel})
	MustGatherPerformed = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "must_gather_performed_total",
			Help: "counts the total number of must-gathers performed",
		}, []string{alertTypeLabel, mustgatherLabel})
	// MustGatherStarted counts must-gather attempts entering the collection phase.
	// Use together with MustGatherOutcome{phase="started"}: started minus those
	// outcomes are attempts that never finished (e.g. OOM-killed or timed out pods).
	MustGatherStarted = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "must_gather_started_total",
			Help: "counts must-gather attempts that entered the collection phase",
		}, []string{sourceLabel, alertTypeLabel, mustgatherLabel})
	// MustGatherOutcome counts the final outcome of must-gather attempts.
	// phase="started" entries have a matching MustGatherStarted entry;
	// phase="gate" entries are pre-collection skips.
	MustGatherOutcome = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "must_gather_outcome_total",
			Help: "counts must-gather attempt outcomes by status, reason, and phase",
		}, []string{statusLabel, reasonLabel, sourceLabel, alertTypeLabel, mustgatherLabel, phaseLabel})
	// MustGatherPage counts must-gather failure pages emitted by the collector.
	MustGatherPage = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "must_gather_page_total",
			Help: "counts must-gather failure pages by reason",
		}, []string{reasonLabel, sourceLabel, alertTypeLabel, mustgatherLabel})
	// MustGatherPageFailed counts must-gather failure pages that could not be
	// emitted because PagerDuty rejected the escalation or the guard skipped it.
	MustGatherPageFailed = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "must_gather_page_failed_total",
			Help: "counts must-gather failure pages that were not emitted",
		}, []string{statusLabel, reasonLabel, sourceLabel, alertTypeLabel, mustgatherLabel})
	// MustGatherFailureNotified counts note-only must-gather failure
	// notifications, the default collector behavior.
	MustGatherFailureNotified = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "must_gather_failure_notified_total",
			Help: "counts must-gather failure notes by delivery status",
		}, []string{statusLabel, reasonLabel, sourceLabel, alertTypeLabel, mustgatherLabel})
	// MustGatherLockFailed counts classic-cluster lock acquisition failures.
	// The reason distinguishes persistent RBAC problems from transient API errors.
	MustGatherLockFailed = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "must_gather_lock_failed_total",
			Help: "counts must-gather lock acquisition failures by reason",
		}, []string{reasonLabel, sourceLabel, alertTypeLabel, mustgatherLabel})
	// EtcdDatabaseAnalysis tracks etcddatabasequotalowspace investigation outcomes
	EtcdDatabaseAnalysis = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "etcd_database_analysis_total",
			Help: "counts etcddatabasequotalowspace investigation outcomes by status and reason",
		}, []string{alertTypeLabel, "status", "reason"})
	// EtcdSnapshotCleanup tracks etcd snapshot cleanup success/failure
	EtcdSnapshotCleanup = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "etcd_snapshot_cleanup_total",
			Help: "counts etcd snapshot cleanup attempts by alert type and status",
		}, []string{alertTypeLabel, "status"})
	// ManualInvestigationStarted tracks when manual investigations are initiated
	ManualInvestigationStarted = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "manual_started_total",
			Help: "counts manually triggered investigations by investigation name and dry-run mode",
		}, []string{alertTypeLabel, dryRunLabel})
	// ManualInvestigationCompleted tracks manual investigation outcomes
	ManualInvestigationCompleted = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name: "manual_completed_total",
			Help: "counts manually triggered investigation completions by name, status, and dry-run mode",
		}, []string{alertTypeLabel, statusLabel, dryRunLabel})
	// InvestigationDuration measures how long each investigation's Run takes, by investigation name
	InvestigationDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: namespace, Subsystem: subsystemInvestigate,
			Name:    "duration_seconds",
			Help:    "duration of each investigation execution in seconds, by investigation name",
			Buckets: []float64{0.5, 1, 2, 5, 10, 20, 30, 60, 120, 300, 600},
		}, []string{alertTypeLabel})
)
