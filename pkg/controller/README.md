# Must-gather collector

`MustGatherController` (`collector.go`) runs one sampled must-gather attempt
outside the alert investigation chain. It is the entry point used by
`cadctl collect-must-gather` and the `cad-mustgather-pipeline` Tekton pipeline.

It deliberately does **not** call `runChain` or `handleCADFailure`:

- the primary investigation's PipelineRun, actions, and title are untouched;
- gate skips (no cluster ID, cluster-ID lookup failure, cluster-not-found,
  transient cluster lookup failure, HCP disabled, infrastructure, non-ready,
  non-AWS, access-protected, access-protection-unknown, OCM-unavailable,
  dry-run) never page;
- a failed attempt records `must_gather_outcome_total{status="failed"}` and a
  must-gather-specific failure notification.

## Failure notification policy

The default is **note-only**:

- `must_gather_failure_notified_total{status="noted|error",reason,source,alert_type,product}`
  records the delivery attempt.
- The note is added to the alert's existing PagerDuty incident.
- No escalation is sent, so the primary investigation's own escalation is not
  suppressed and a deliberate silence is not overridden.

This default exists because the must-gather collector shares the incident with
the primary investigation. If it escalated:

- a fast collector failure could create an `escalate_log_entry`; the primary
  investigation's later escalation would then be skipped as "prior responder
  handling", and only its note would get through;
- if the primary or the interceptor escalated first, the collector's page would
  be downgraded to a note;
- the escalation guard allows assignments made by CAD's own user, so a silenced
  incident can still be escalated unless the silent policy has no level 2.

## Opt-in paging

`--page-on-failure` (env `CAD_MUSTGATHER_PAGE_ON_FAILURE`) enables escalation of
the shared incident. It is intended for experiments or deployments where the
ordering caveat above is acceptable. Metrics:

- `must_gather_page_total` — a page was actually emitted;
- `must_gather_page_failed_total{status="skipped|error"}` — the page was
  guard-skipped or rejected.

The long-term fix for independent paging is a dedicated PagerDuty service or
Events API dedup key for must-gather failures, keyed by cluster/failure
class/time window. That also provides the per-cluster/class/24h dedupe policy.
Until then, the CAD team should alert on:

- `cad_investigate_must_gather_outcome_total{status="failed"}` for collection failures;
- `cad_investigate_must_gather_failure_notified_total{status="error"}` for note delivery failures;
- `cad_investigate_must_gather_lock_failed_total{reason=~"forbidden|unauthorized"}`
  immediately: the namespaced `default` Role is missing or not applied, and
  every classic must-gather will skip;
- `cad_investigate_must_gather_lock_failed_total{reason=~"timeout|unavailable|other"}`
  on a sustained rate: transient API trouble or a connectivity problem causes
  skips; one-off failures are expected to recover on the next alert. The
  `other` bucket includes non-Kubernetes-API errors such as connection refused,
  DNS failures, a down backplane proxy, a missing target-cluster client, or an
  empty cluster ID.

The success-rate panel alone is not a sufficient alert for lock failures: those
runs are recorded as `skipped` and never as `failed`.

## Concurrency and disk

Classic clusters have no HCP-style management namespace wait. The must-gather
implementation acquires a `coordination.k8s.io` Lease named
`cad-must-gather-lock-<cluster-id>` in the target cluster's `default` namespace.
The Lease is created atomically; a second collector sees it and records
`must_gather_in_progress` as a skip. The Lease is deleted as soon as
`oc adm must-gather` returns, before tarball creation and SFTP upload; the
upload does not touch the cluster and does not need the lock.

The Lease is never renewed, so its duration (10h) exceeds the collector
PipelineRun timeout (9h); `oc adm must-gather --timeout` does not bound the copy
phase. If a collector pod is OOM-killed while gathering, the Lease expires
after 10h, and must-gathers for that cluster are skipped until then. The OOM
kill also skips `oc`'s own cleanup, so the temporary `openshift-must-gather-*`
namespace may remain on the customer cluster and must be deleted manually;
deleting it also removes its `cluster-admin` ClusterRoleBinding, which is owned
by the namespace. Keep the Lease duration above the
PipelineRun timeout if either changes. The name
does not share the `openshift-must-gather-` prefix used by the HCP namespace
wait. Release uses a `resourceVersion` precondition, so a collector that lost
the Lease to a later holder cannot delete that holder's lock.

RBAC for the Lease is a namespaced Role for `default` in
`pkg/investigations/mustgather/metadata.yaml`, not a cluster-wide Lease
permission.

If the Lease API is forbidden or unavailable, the run is skipped with
`must_gather_outcome_total{status="skipped",reason="lock_acquire_failed"}` and a
PD note. It does not collect and does not escalate. This is deliberate: without
the concurrency guard we do not want to risk concurrent gathers, and a lock
failure must not create a CAD-failure escalation. This changes the legacy
CreateMustGather behavior, which previously proceeded unlocked.

HCP keeps the existing management-cluster namespace wait.

The collector Task uses a 20Gi `emptyDir` and requests 20Gi of ephemeral
storage, so the scheduler reserves the disk instead of packing several
collectors onto one node and risking `DiskPressure` evictions.
