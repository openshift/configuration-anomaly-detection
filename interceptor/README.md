# CAD Tekton Interceptor

The tekton interceptor is a component plugged between the event listener and the task runs. The interceptor makes sure we don't start a pipeline for every alert we receive. Instead, alerts are filtered based on whether or not they are handled by CAD. Unhandled alerts are directly escalated and no pipeline is started.

## Must-gather sampling mode

The same HTTP service exposes `/sample` for the dedicated must-gather Trigger. It does not create an OCM client, reassign escalation policies, check cluster existence, or escalate. It only parses the PagerDuty payload, computes a deterministic per-incident sample, and returns `Continue: true` with `payload_base64`, `mustgather_sample`, and `mustgather_alert_type` extensions when selected. Unselected or legacy `MustGather`/`CreateMustGather` alerts return `Continue: false`.

Alerts whose configured chain already contains a `mustgather` entry are also skipped, regardless of that entry's filter, so enabling the dedicated collector does not double-collect until the in-chain entry is removed from app-interface.

Configuration is read at process start from `CAD_MUSTGATHER_SAMPLING_ENABLED` (default `false`) and `CAD_MUSTGATHER_SAMPLING_RATE` (default `0.10`). The rate is a fraction in `[0,1]`, not a percentage; any other value (e.g. `10`, `10%`, `nan`) disables sampling and logs an error at startup. Changing the rate requires an interceptor rollout.

## Testing

### E2E

The interceptor has E2E tests starting the HTTP service and checking the HTTP responses. The tests are based on pre-existing PagerDuty alerts.

``` bash

make e2e-interceptor

# To also print the output of the interceptor service:
CAD_E2E_VERBOSE=true make test-interceptor
```

## Development

It is possible to run the interceptor locally in a "minimal" state, where E2E is not used, and only the
crucial-to-run env variables (seen below) are set as placeholders. This is useful for *local* development/debugging.

``` bash
$ make build-interceptor

$ CAD_SILENT_POLICY=test
$ CAD_PD_TOKEN=test
$ PD_SIGNATURE=test

$ ./bin/interceptor
```
