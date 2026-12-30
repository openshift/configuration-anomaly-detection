# Metrics

This package provides metric instrumentation.

CAD pushes to an aggregation gateway, which sums every pushed sample into its running total. `Push()` therefore resets the pushed counters and the investigation-duration histogram after each successful push, so it can be called multiple times per run (e.g. early, to survive OOM kills, and again at exit) without double-counting.

## Must-gather attempts

- `cad_investigate_must_gather_started_total{source,alert_type,product}` - incremented once per attempt that enters the collection phase, and pushed immediately.
- `cad_investigate_must_gather_outcome_total{status,reason,source,alert_type,product,phase}` - incremented at most once per attempt (or pre-collection skip); `status` is `success`, `failed` or `skipped`, and `phase` is `started` or `gate`. Gate skips (no cluster ID, cluster-ID lookup failure, cluster-not-found, transient cluster lookup failure, access-protected, infrastructure, non-AWS, HCP-disabled, dry-run) use `phase="gate"` and do not increment `started`.
- `cad_investigate_must_gather_failure_notified_total{status,reason,source,alert_type,product}` - the default collector failure behavior: a must-gather-specific PD note. `status` is `noted` or `error`.
- `cad_investigate_must_gather_lock_failed_total{reason,source,alert_type,product}` - classic-cluster lock acquisition failures. `reason` is `forbidden`, `unauthorized`, `timeout`, `unavailable`, or `other`. These runs skip without collecting.
- `cad_investigate_must_gather_page_total{reason,source,alert_type,product}` - incremented only when paging is explicitly enabled (`--page-on-failure`) and a page is actually emitted.
- `cad_investigate_must_gather_page_failed_total{status,reason,source,alert_type,product}` - incremented when an opt-in page was not emitted; `status` is `skipped` for a guard skip or `error` for a PagerDuty failure.

`source` is one of `legacy` (dedicated CreateMustGather alert), `sampled` (the decoupled collector) or `manual`; `alert_type` is the originating alert config name, or `unknown` for unmapped alerts. Attempts that entered collection without a matching started-phase outcome (`started - outcome{phase!="gate"}`; `!=` also matches outcomes recorded before the `phase` label existed) were OOM-killed, timed out, or are still running. Each retry of the investigation after an infrastructure error is a separate attempt.

You can test metrics locally by spawning a aggregation pushgateway container and pushing metrics there.

```bash
# Spawn local gateway
podman run --name cad-pushgw -e PAG_APILISTEN=:9091 -e PAG_LIFECYCLELISTEN=:9092 -p 9091:9091 -p 9092:9092 -d ghcr.io/zapier/prom-aggregation-gateway:v0.7.0
# Verify you can reach the gateway (expect empty answer until you pushed metrics)
curl http://localhost:9091/metrics
# Build the binary with your metics changes. produces ./bin/cadctl
make build-cadctl-release   
# Backplane + OCM + PagerDuty credentials (prompts for a vault OIDC login)
source test/set_stage_env.sh
# Point CAD at the local gateway
export CAD_PROMETHEUS_PUSHGATEWAY="localhost:9091"
# Investigation routing config (maps alert titles -> investigations)
export CAD_INVESTIGATION_CONFIG_PATH="./docs/investigation-config.example.yaml"
# Generate a test incident requires a valid rosa cluster id
./test/generate_incident.sh ClusterOperatorDown <classic-cluster-id>
# Run cad locally 
./bin/cadctl investigate --payload-path payload
# Verify your metrics got pushed and are available on the gateway
curl http://localhost:9091/metrics
```
