# CAD Webview (`/cadview`)

`/cadview` is a read-only browser triage view served by the CAD `interceptor` binary. It renders PagerDuty incidents and CAD investigation notes in a scannable PatternFly-styled layout without modifying clusters, PagerDuty incidents, or CAD's webhook behavior.

## Design Boundaries

- **Opt-in and off by default:** `/cadview` is only registered when `CAD_WEBVIEW_ENABLED=true`. When unset or `false`, `interceptor` behaves identically to before.
- **No changes to existing interfaces or config:** `/`, `/ready`, `/metrics`, `cad-config.yaml`, `cadctl`, `NoteWriter`, and all investigation packages are unchanged.
- **Read-only:** `GET`/`HEAD` only. Opening a page never re-runs a Tekton `PipelineRun`, never mutates a cluster, and never posts to PagerDuty.
- **Self-contained:** Uses Go stdlib (`net/http`, `html/template`, `embed.FS`) with embedded CSS and zero external CDN requests.

## Routes

| Route | Method | Behavior |
|---|---|---|
| `/cadview` | `GET` | Lists recent incidents (or local fixtures) with an Incident ID jump form. |
| `/cadview?id=<id>` | `GET` | Redirects (`302`) to `/cadview/incidents/<id>` after validating `<id>`. |
| `/cadview/incidents/<id>` | `GET` | Renders one incident: status/service/ID header, PagerDuty & optional Grafana links, `osdctl` report copy button, parsed CAD findings (`✅`/`⚠️`/`🤖`), collapsible raw note, and cluster/incident context sidebar. |

Error responses:
- `400 Bad Request` — invalid incident ID (must match `^[A-Za-z0-9_-]{1,64}$`)
- `404 Not Found` — incident ID does not exist
- `405 Method Not Allowed` — non-`GET`/`HEAD` request
- `502 Bad Gateway` — upstream PagerDuty API failure or timeout

## Configuration (Environment Variables)

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `CAD_WEBVIEW_ENABLED` | Yes (to enable) | `false` | Set to `true` to register `/cadview` and `/cadview/incidents/{id}`. |
| `CAD_WEBVIEW_FIXTURES` | No | `""` | Path to a directory of `<id>.json` fixture files. When set, overrides PagerDuty for offline local testing. |
| `CAD_PD_TOKEN` | Yes (live mode) | `""` | Read-only PagerDuty API token (ignored if `CAD_WEBVIEW_FIXTURES` is set). |
| `CAD_PD_EMAIL` | No | `""` | Optional `From` header email for PagerDuty API requests. |
| `CAD_PD_SERVICE_ID` | No | `""` | Optional PagerDuty service ID filter for `/cadview` list (e.g. `P4BLYHK` for `CAD Stage`). |
| `CAD_PD_API_URL` | No | `https://api.pagerduty.com` | Override PagerDuty API base URL (used in tests). |
| `CAD_WEBVIEW_GRAFANA_URL` | No | `""` | Base URL for the **Open Grafana** button. Hidden when unset; appends `?var-cluster_id=<id>` when a cluster ID is found. |

Existing required `interceptor` variables still apply:
- `PD_SIGNATURE` (any non-empty value for local testing, e.g. `local-dev`)
- `CAD_INVESTIGATION_CONFIG_PATH` (e.g. `./docs/investigation-config.example.yaml`)

## Safety & Performance

- **Timeouts & size limits:** PagerDuty fetches use a 5-second per-request timeout (well under the interceptor's 20-second `writeTimeout`) and cap decoded responses at 2 MiB (`io.LimitReader`).
- **Bounded caching:** In-memory TTL cache (1 minute for the incident list, 2 minutes per incident, capped at 500 entries) avoids hammering PagerDuty on browser refreshes or auto-refresh.
- **XSS & Headers:** All dynamic content is auto-escaped by `html/template`; CSS and JS are served from embedded `/cadview/static/*` assets so responses enforce a strict `Content-Security-Policy: default-src 'self'` with no `'unsafe-inline'`.

## Local Testing Guide

**Prerequisites:** Go 1.26+ installed locally. No OCM login, backplane elevation, AWS credentials, or cluster access are required to run `/cadview` locally.

All commands below run from the root of the `configuration-anomaly-detection` repository.

### 1. Run Unit Tests, Build, and Linter

```bash
make test-interceptor
make lint-interceptor
```

Expected: all packages (`interceptor`, `interceptor/pkg/interceptor`, `interceptor/pkg/webview`) pass with `-race`, and `golangci-lint` reports `0 issues`.

### 2. Mode A — Offline Fixture Preview (No Network or Credentials)

```bash
PD_SIGNATURE=local-dev \
CAD_INVESTIGATION_CONFIG_PATH=./docs/investigation-config.example.yaml \
CAD_WEBVIEW_ENABLED=true \
CAD_WEBVIEW_FIXTURES=./interceptor/testdata \
./bin/interceptor
```

Open in your browser:
- Landing page: `http://127.0.0.1:8080/cadview`
- Etcd quota fixture: `http://127.0.0.1:8080/cadview/incidents/FIXTURE-ETCD`
- Control-plane resize fixture: `http://127.0.0.1:8080/cadview/incidents/FIXTURE-RESIZE`
- 404 check: `http://127.0.0.1:8080/cadview/incidents/MISSING`

### 3. Mode B — Live Read-Only PagerDuty Preview (`CAD Stage`)

Keep your PagerDuty token in a local file outside the repo (never print or commit it):

```bash
export PD_SIGNATURE=local-dev
export CAD_INVESTIGATION_CONFIG_PATH=./docs/investigation-config.example.yaml
export CAD_WEBVIEW_ENABLED=true
export CAD_PD_EMAIL=vmedina@redhat.com
export CAD_PD_SERVICE_ID=P4BLYHK
export CAD_PD_TOKEN="$(tr -d '\r\n' < /path/to/pd.txt)"
./bin/interceptor
```

Open in your browser:
- Recent `CAD Stage` incidents: `http://127.0.0.1:8080/cadview`
- Specific incident (e.g. `Q3I6J1GGEZHYS9`): `http://127.0.0.1:8080/cadview/incidents/Q3I6J1GGEZHYS9`

### 4. Quick HTTP Verification Checklist

With the server running on `127.0.0.1:8080`:

```bash
curl -s -o /dev/null -w "index: %{http_code}\n" http://127.0.0.1:8080/cadview
curl -s -o /dev/null -w "jump: %{http_code}\n" "http://127.0.0.1:8080/cadview?id=FIXTURE-ETCD"
curl -s -o /dev/null -w "notfound: %{http_code}\n" http://127.0.0.1:8080/cadview/incidents/MISSING
curl -s -o /dev/null -w "badid: %{http_code}\n" http://127.0.0.1:8080/cadview/incidents/bad%20id
curl -s -o /dev/null -w "post: %{http_code}\n" -X POST http://127.0.0.1:8080/cadview/incidents/FIXTURE-ETCD
curl -s -o /dev/null -w "ready: %{http_code}\n" http://127.0.0.1:8080/ready
```

Expected: `index: 200`, `jump: 302`, `notfound: 404`, `badid: 400`, `post: 405`, `ready: 200`.

To verify disabled-by-default behavior, restart without `CAD_WEBVIEW_ENABLED=true`—`/cadview` will not be registered.

## Future Rollout Notes (Not Included in Phase 1)

- Expose `/cadview` in staging (`cads01ue1`) and production (`cadp01ue1`) via `app-interface` behind an `oauth-proxy` / Red Hat SSO boundary restricted to SREs, keeping `/` (webhook) and `/metrics` internal-only.
- Only after the production Route resolves, optionally append the `/cadview/incidents/<id>` URL to PagerDuty notes in `pkg/notewriter`.
