# Authenticated gateway and matched web packaging

## Plain-language purpose

PQCScan can now be placed behind an organization's gateway without trusting ordinary browser headers. The gateway proves its identity to PQCScan with a client certificate. PQCScan then verifies that the public user gateway is not the private administration gateway before allowing the request to reach the BFF.

The web container is also built as one unit: the Go BFF and React dashboard must carry the same version. One OCI digest therefore identifies both and lets an organization roll them back together.

## Supported profiles

| Profile | Transport | Browser-facing TLS | PQCScan backend authority | Status |
|---|---|---|---|---|
| Direct TLS | Browser connects to each PQCScan listener | PQCScan | Exact host, TLS and separate listener configuration | Locally qualified with synthetic providers under ADR 0204 |
| Authenticated gateway | Browser connects to customer gateway; gateway connects separately to each PQCScan listener | Customer gateway | TLS 1.3 mutual authentication, exact plane-specific SPIFFE ID and pinned SHA-384 leaf fingerprint | Built and locally exercised under ADR 0205 |

The two profiles do not fall back to each other. The public and private planes require different gateway identities and certificates.

## Gateway requirements

The customer gateway must:

1. terminate the browser-facing HTTPS connection under the organization's policy;
2. remove client-supplied forwarding, authorization and identity headers;
3. open a separate TLS 1.3 mutually authenticated backend connection to the correct PQCScan plane;
4. present the exact approved client certificate for that plane;
5. set exactly one external `X-Forwarded-Host` and `X-Forwarded-Proto: https` value;
6. prevent public routing to the private administration backend; and
7. enforce its own WAF, rate, body and timeout policy without replacing PQCScan authentication or authorization.

PQCScan still decides organization, user, role, operation and audit authority. Network location, client IP, gateway headers and SPIFFE identity do not grant an administrator role.

## Certificate rotation

Each plane accepts one or two sorted certificate fingerprints. Two are intended only for a bounded overlap during rotation. The next certificate must use the same exact plane-specific SPIFFE identity and client-authentication purpose. Public and private fingerprint sets cannot overlap.

Removing the old fingerprint is a deployment configuration change. Production evidence must show old-certificate denial, new-certificate success, no cross-plane access and no direct bypass.

## Matched image

`deploy/web/Dockerfile` produces one minimal non-root image containing:

- `/usr/local/bin/pqcscan-web`;
- `/opt/pqcscan/web` hashed dashboard assets; and
- `/opt/pqcscan/release/matched-web.json` with the backend/frontend version pair.

The build fails if the versions differ. Node.js and npm do not enter the final image. The tag-only release workflow creates Linux AMD64/ARM64 images, SBOM and provenance, then signs the exact OCI digest using GitHub OIDC and Cosign v3. `deploy/release/verify-web-image.sh` verifies the exact repository, workflow, tag, commit, role and matched-bundle claims.

No signed image has been published by this source change. The local image is validation evidence only. The image defaults to `pqcscan-web version` because the production D4C/D4D configuration loader and deployment-specific provider sources remain unqualified; it must not be presented as a ready production service.

## Local developer verification

```sh
make test-web-gateway-runtime
make test-release-policy
make test-deployment-policy
docker build --platform=linux/arm64 -f deploy/web/Dockerfile -t pqcscan-web-d4d:local .
docker run --rm pqcscan-web-d4d:local version
```

Expected local version: `0.100.0`. Inspecting `/opt/pqcscan/release/matched-web.json` should show the same backend and frontend version and `/opt/pqcscan/web/index.html` should exist.

## Production qualification still required

- approved external CA and certificate lifecycle for each gateway plane;
- exact customer gateway configuration and drift detection;
- proof that direct backend access is unreachable;
- provider, Vault and PostgreSQL HA/outage/recovery testing;
- full native-browser, load, upgrade and rollback evidence;
- protected tag release, independent Cosign verification and admission by immutable digest;
- independently approved evidence for each SaaS, dedicated, BYOC, on-premises or air-gapped profile.

Follow [Production Qualification Plan](PRODUCTION_QUALIFICATION_PLAN.md). A local Docker build or successful mTLS test is not production qualification.
