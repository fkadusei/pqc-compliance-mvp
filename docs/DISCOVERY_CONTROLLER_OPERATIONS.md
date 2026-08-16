# Scheduled discovery controller operations

`pqcscan-controller` is the narrow process that asks the control plane to evaluate expected-evidence visibility. It does not scan repositories or networks. It holds no provider credential, policy engine, result-signing key, remediation authority, or PostgreSQL connection.

## Authority

Each controller identity belongs to one organization and has only the `discovery-controller` role. The control plane derives organization and server time from authentication. The controller submits only `{}` to the workload-only reconciliation route. Administrators retain schedule configuration and explicit retirement authority.

For local evaluation, copy `config/controller.example.json`, replace the absolute paths, create a different private random controller token, and add the matching `discovery-controller` credential to the API credential file. Both files must be regular, non-symlink, bounded, and not group/other writable; the token file must be `0600`.

```bash
make build-controller
./bin/pqcscan-controller run --config /absolute/private/path/controller.json
```

The evaluation bearer profile permits plaintext only on an explicitly enabled loopback origin. It is not a production identity profile.

Production uses `config/controller.mtls.example.json`. The client certificate must carry exactly one enrolled URI SAN:

```text
spiffe://pqcscan.example/organizations/example-org/discovery-controllers/discovery-controller-001
```

The mTLS profile requires HTTPS, a pinned server CA/name/SPIFFE identity, TLS 1.3, an exact enrolled SHA-384 certificate fingerprint, client-auth EKU, and no bearer token. Certificate, key, and trust rotation reuse the provider-neutral atomic TLS lifecycle. An approved issuer and non-exportable private-key custody remain deployment responsibilities.

## Runtime behavior

- One reconciliation request runs at a time.
- A transition or `204` no-work response waits the configured poll interval before the next request.
- Closed transport/server failures use capped exponential backoff and jitter; raw errors are not logged.
- Reaching the consecutive-error limit exits so the orchestrator can alert and restart according to policy.
- Shutdown waits for the active request, cancels after the grace period, then fails after a final bounded wait.
- Multiple replicas are safe because the control-plane transaction serializes the asset transition; the controller does not hold a separate durable lease.

## Probes and metrics

The default probe listener is `127.0.0.1:9091`. Non-loopback binding requires explicit acknowledgement and should be protected by the deployment network and authenticated observability boundary.

- `GET|HEAD /livez`: process liveness
- `GET|HEAD /readyz`: supervisor readiness
- `GET|HEAD /metrics`: fixed controller event counters and consecutive-error gauge

Metrics have a closed event label set and contain no organization, asset, owner, repository, provider, token, certificate, path, or raw-error labels. These local probes are not a complete production observability system.

## Failure and qualification boundaries

No due transition is normal and returns `204`. Repeated failure is not evidence that assets are current; stale/missing behavior continues to be determined only by successfully committed server-time evaluations. A controller outage must alert operators and cannot produce GREEN.

Unit/adversarial and cross-platform gates are cloud-free. Production qualification additionally requires approved workload issuance/revocation, multiple-replica HA, rollout/upgrade/recovery, telemetry authentication and alerting, signed immutable packaging, and retained operational evidence.
