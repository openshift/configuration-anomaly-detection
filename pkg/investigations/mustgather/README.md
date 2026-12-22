# mustgather Investigation

Automated collection and upload of OpenShift must-gather diagnostics for ROSA clusters.

## Overview

The mustgather investigation automates the process of collecting cluster diagnostics using `oc adm must-gather` and uploading them to the Red Hat SFTP server. This reduces manual SRE effort when diagnosing cluster issues by providing immediate access to comprehensive diagnostic data.

**Trigger**: PagerDuty alert with title "CreateMustGather" (legacy), or the dedicated sampled collector (`cadctl collect-must-gather` / `cad-mustgather-pipeline`)
**Clusters**: ROSA classic and HCP (Hypershift)
**Status**: In production (sampled)

## How It Works

The investigation performs the following steps:

1. **Collect diagnostics** - Executes `oc adm must-gather` via backplane connection to gather cluster diagnostic data
   - For **ROSA classic** clusters: Runs standard `oc adm must-gather` on the cluster
   - For **HCP clusters**: Runs `oc adm must-gather` on the management cluster using the ACM must-gather image (`registry.redhat.io/multicluster-engine/must-gather-rhel9:v2.8`) with hosted cluster namespace and name parameters
2. **Create tarball** - Compresses the must-gather output directory into a `.tar.gz` archive
3. **Fetch SFTP credentials** - Requests temporary anonymous credentials from Red Hat SFTP service
4. **Upload tarball** - Transfers the compressed diagnostics to the Red Hat SFTP server
5. **Post to PagerDuty** - Adds a note to the incident with the SFTP file location

On any failure, the investigation escalates the PagerDuty incident with an error message.

## Architecture

### File Structure

```
pkg/investigations/mustgather/
├── mustgather.go           # Main investigation logic and orchestration
├── sftpUpload.go           # SFTP credential fetching and upload logic
├── sftpUpload_test.go      # Unit tests for HTTP and context-aware IO
├── metadata.yaml           # RBAC permissions for must-gather
├── README.md               # This file
└── testing/
    └── README.md           # Integration testing documentation
```

### Key Components

#### mustgather.go

Main investigation implementation (`Investigation` struct):
- Implements the `investigation.Investigation` interface
- Orchestrates the entire must-gather collection and upload workflow
- Manages temporary directories and cleanup
- Handles context timeouts for different operations


#### sftpUpload.go

SFTP-related functionality:
- `getAnonymousSftpCredentials()` - Fetches temporary anonymous credentials from Red Hat SFTP API
- `sftpUpload()` - Uploads tarball to Red Hat SFTP server with SSH fingerprint validation

**HTTPDoer Interface**: Allows dependency injection for testing HTTP clients

#### utils/tarball

Separate utility package for tarball creation:
- `CreateTarball()` - Creates compressed tar.gz archives from directories
- Handles nested directory structures, permissions, and file metadata
- Located at `pkg/investigations/utils/tarball/`

### RBAC Requirements

The investigation requires an extensive list of RBAC permissions as defined in `metadata.yml`.
CAD will retrieve a REST config from backplane API scoped to the RBAC permissions.
The REST config will be turned into an equivalent kubeconfig file in order to access the cluster API via `oc` as well.

### Context and Timeouts

The investigation uses separate context timeouts for different operations:

| Operation | Timeout | Reason |
|-----------|---------|--------|
| SFTP credential fetch | 30 seconds | Fast HTTP API call |
| SFTP upload | 6 hours | Slow server (~10 MB/min), large files possible |
| Must-gather collection | collector: 2h; legacy: oc default 10m | The collector sets `oc adm must-gather --timeout`; the legacy 30m PipelineRun keeps oc's default so a slow gather fails cleanly instead of being killed by Tekton |

The SFTP upload uses a custom `copyWithContext()` implementation that checks context cancellation between 32KB chunks, allowing graceful termination of long-running uploads.

### Classic cluster concurrency lock

Classic must-gathers are serialized with a `coordination.k8s.io` Lease in the
target cluster's `default` namespace:

```text
cad-must-gather-lock-<cluster-id>
```

The Lease is created atomically before collection and deleted as soon as
`oc adm must-gather` returns, before tarball creation and SFTP upload. A second
must-gather for the same classic cluster skips with `must_gather_in_progress`.

The Lease is never renewed, so its duration (10h) exceeds the collector
PipelineRun timeout (9h): `oc adm must-gather --timeout` does not bound the copy
phase, so a live collector must not lose the Lease mid-gather. If the collector
pod is OOM-killed while gathering, the Lease expires naturally after 10h, and
must-gathers for that cluster are skipped until then. The OOM kill also skips
`oc`'s own cleanup, so the temporary `openshift-must-gather-*` namespace it
created on the customer cluster may remain and must be deleted manually.
Deleting the namespace also removes its `cluster-admin` ClusterRoleBinding,
which is owned by the namespace. The Lease name does not collide with the
`openshift-must-gather-` prefix used by HCP. HCP uses the management-cluster
namespace wait instead.

If the Lease API is forbidden or unavailable, the investigation skips the run
with `status=skipped, reason=lock_acquire_failed` and adds a PD note. It does
not collect and does not escalate. The failure is also counted in
`must_gather_lock_failed_total{reason="forbidden|unauthorized|timeout|unavailable|other"}`,
so a persistent RBAC problem is alertable without paging the customer incident.
Connection errors to the cluster API (connection refused, DNS failure, down
backplane proxy) and the missing-client/empty-cluster-ID cases fall into
`other`; a sustained `other` rate is also alertable.
This is a deliberate change from the legacy CreateMustGather behavior, which
previously proceeded unlocked.

### SFTP Upload Details

**Server**: `sftp.access.redhat.com:22`
**Authentication**: Anonymous credentials (temporary, time-limited)
**Upload Path**: `/anonymous/users/<username>/<tarball-name>`
**Fingerprint Validation**: SHA256:Ij7dPhl1PhiycLC/rFXy1sGO2nSS9ky0PYdYhi+ykpQ

The investigation fetches anonymous credentials from the Red Hat SFTP API (https://access.redhat.com/hydra/rest/v2/sftp/token) which provides:
- Temporary username
- Time-limited access token
- Expiration timestamp

See [Red Hat SFTP documentation](https://access.redhat.com/articles/5594481) for more details.

**Note**: The SFTP upload instructions are publicly documented at https://access.redhat.com/articles/5594481, so documenting them here does not constitute a security risk.

## Output

### Tarball Contents

The must-gather tarball contains:
- `event-filter.html` - Event summary visualization
- `gather-debug.log` - Must-gather operation logs
- `timestamp` - Collection timestamp
- `quay-io-*/` - Cluster diagnostic data

**Typical sizes**:
- Minimum: ~100KB (metadata files always present)
- Typical: 50MB to several GB (depends on cluster size)

**Performance**: A 50MB must-gather on a healthy cluster takes approximately 7 minutes end-to-end, with ~5 minutes spent uploading to the SFTP server (due to the slow ~10 MB/min upload speed). Note that must-gathers can be significantly larger depending on cluster size and activity.

### PagerDuty Note

On success, the investigation adds a note to the incident:

```
CAD collected a must-gather and uploaded it to the Red Hat SFTP server under /anonymous/users/<username>/<tarball-name>
```

SREs can download the file from the SFTP server using either:
1. The temporary anonymous credentials (before expiration)
2. Their Red Hat account credentials

## Configuration

The investigation requires no additional configuration beyond standard CAD environment variables. However, it must be explicitly enabled:

```bash
export CAD_EXPERIMENTAL_ENABLED=true
```

### Retiring the CreateMustGather alert

While both paths are deployed, the sampling interceptor never samples
`CreateMustGather` incidents or alerts whose chain contains `mustgather`, and
the classic Lease / HCP namespace wait serialize the two paths per cluster.

Retire the legacy path in this order:

1. Stop the `CreateMustGather` Prometheus alert and its PagerDuty routing.
2. Only then remove the `CreateMustGather` entry from the investigation config.
   If the alert still reaches CAD without a config entry, the main interceptor
   treats it as unmapped: it is escalated to SRE as "no automation implemented",
   or handed to the AI investigation if `ai_agent` is configured.

The sampled collector skips HCP clusters unless `CAD_MUSTGATHER_ENABLE_HCP` is
`true`, so enable it before retirement to keep HCP coverage.

## Integration Testing

For end-to-end testing instructions, see [testing/README.md](./testing/README.md).

Integration testing requires:
- A real ROSA classic or HCP cluster
- Local backplane API instance
- Access to staging PagerDuty

## Troubleshooting

Common issues and solutions are documented in [testing/README.md](./testing/README.md#troubleshooting).

### Do not install rsync in the CAD container image

`oc adm must-gather` copies results from the must-gather pod to the local filesystem using `oc rsync` internally. When rsync is available on both sides, it uses the rsync protocol; otherwise it falls back to tar streaming.

The rsync strategy builds in-memory file lists and buffers whose size scales with the must-gather output. Large must-gathers (clusters with many rotated logs) can push the CAD pod past its memory limit, causing an OOM kill. An OOM kill prevents completion metrics from being emitted, but the alert metric is pushed early so the dashboard shows a success-rate drop.

The tar fallback streams files sequentially with constant memory overhead regardless of must-gather size. Since must-gather is always a fresh full copy (no pre-existing data to diff against), rsync's delta-transfer advantage does not apply.

## Future Enhancements

Potential improvements when graduating from experimental:
- Configurable upload timeouts
- Parallel uploads for very large files
- Progress reporting during upload
- Automatic retry on transient failures
- Smarter failure handling: Currently, failing must-gathers escalate to primary and post to the channel. Future improvements could track failure metrics, notify the sd-cad channel, and alert only when failures exceed a certain threshold

## Related Documentation

- [Integration Testing Guide](./testing/README.md)
- [Red Hat SFTP Service](https://access.redhat.com/articles/5594481)
- [OpenShift must-gather](https://docs.openshift.com/container-platform/latest/support/gathering-cluster-data.html)
