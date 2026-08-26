#!/usr/bin/env bash
set -euo pipefail

for command_name in kubectl jq openssl; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    printf '%s is required\n' "$command_name" >&2
    exit 1
  fi
done

: "${PQC_RELEASE_TEST_NAMESPACE:?set the disposable namespace}"
: "${PQC_RELEASE_TEST_RELEASE:?set the Helm release name}"
: "${PQC_RELEASE_TEST_ORGANIZATION:?set the governed organization}"
: "${PQC_RELEASE_TEST_ISSUER:?set the client issuer}"
: "${PQC_RELEASE_TEST_SERVER_ISSUER:?set the broker server issuer}"
: "${PQC_RELEASE_TEST_DOCKER_CONFIG:?set a private one-host Docker config path}"
: "${PQC_RELEASE_TEST_HELPER:?set the Linux helper executable path}"
: "${PQC_RELEASE_TEST_PROJECTOR:?set the host enrollment projector path}"
: "${PQC_RELEASE_TEST_INITIAL_CRL:?set the initial public CRL path}"
: "${PQC_RELEASE_TEST_ROTATED_CRL:?set the rotated public CRL path}"
: "${PQC_RELEASE_TEST_TEMPORARY:?set the private temporary directory}"
: "${PQC_RELEASE_TEST_HELM:?set the pinned Helm executable path}"

namespace="$PQC_RELEASE_TEST_NAMESPACE"
release="$PQC_RELEASE_TEST_RELEASE"
organization="$PQC_RELEASE_TEST_ORGANIZATION"
issuer="$PQC_RELEASE_TEST_ISSUER"
server_issuer="$PQC_RELEASE_TEST_SERVER_ISSUER"
docker_config="$PQC_RELEASE_TEST_DOCKER_CONFIG"
helper="$PQC_RELEASE_TEST_HELPER"
projector="$PQC_RELEASE_TEST_PROJECTOR"
initial_crl="$PQC_RELEASE_TEST_INITIAL_CRL"
rotated_crl="$PQC_RELEASE_TEST_ROTATED_CRL"
temporary="$PQC_RELEASE_TEST_TEMPORARY/released-worker-pair"
helm_binary="$PQC_RELEASE_TEST_HELM"
holder_image="alpine:3.22@sha256:14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce"
worker_image="ghcr.io/fkadusei/pqcscan-worker@sha256:cf2ae750f496ddfdb7670e88d467844ec9768a3be4871c425f86e59232f40736"
broker_image="ghcr.io/fkadusei/pqcscan-credential-broker@sha256:1b7b4bbaa42b47d8463cb60fc2aa0e07d174db9eda4f1ab07e6d4080eb88da3f"
runtime_class="pqcscan-release-evaluation-runc"
worker_name="${release}-pqcscan-worker"
broker_name="${release}-pqcscan-credential-broker"
role_probe_name="broker-role-confusion-probe"
broker_dns="${broker_name}.${namespace}.svc"
worker_uri="spiffe://pqcscan.example/organizations/${organization}/runners/worker-001"
broker_uri="spiffe://pqcscan.example/organizations/${organization}/credential-brokers/credential-broker-001"
manifest="$temporary/chart.yaml"
worker_patch="$temporary/worker-patch.yaml"
broker_patch="$temporary/broker-patch.yaml"
worker_config="$temporary/worker.json"
broker_config="$temporary/broker.json"
phase="preflight"
declare -a exec_pids=()

progress() { phase="$1"; printf 'Released pair phase: %s\n' "$phase"; }

cleanup_execs() {
  for process_id in "${exec_pids[@]:-}"; do
    kill -TERM "$process_id" >/dev/null 2>&1 || true
    wait "$process_id" >/dev/null 2>&1 || true
  done
}
cleanup() {
  local status=$?
  trap - EXIT
  cleanup_execs
  kubectl -n "$namespace" delete pod "$role_probe_name" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  if [[ -s "$manifest" ]]; then
    kubectl delete -f "$manifest" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  fi
  kubectl delete runtimeclass "$runtime_class" --ignore-not-found >/dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

mkdir -p "$temporary"
chmod 0700 "$temporary"
if [[ ! -x "$helper" || ! -x "$projector" || ! -x "$helm_binary" || ! -s "$initial_crl" || ! -s "$rotated_crl" ]]; then
  printf 'released pair test executables are unavailable\n' >&2
  exit 1
fi
for crl in "$initial_crl" "$rotated_crl"; do
  if rg -n 'PRIVATE KEY' "$crl" >/dev/null || ! openssl crl -in "$crl" -noout >/dev/null 2>&1; then
    printf 'released pair CRL input is not public bounded X.509 CRL material\n' >&2
    exit 1
  fi
done
initial_crl_number="$(openssl crl -in "$initial_crl" -noout -crlnumber | cut -d= -f2)"
rotated_crl_number="$(openssl crl -in "$rotated_crl" -noout -crlnumber | cut -d= -f2)"
if [[ -z "$initial_crl_number" || -z "$rotated_crl_number" || "$initial_crl_number" == "$rotated_crl_number" ]]; then
  printf 'released pair CRL inputs must be distinct generations\n' >&2
  exit 1
fi
if ! jq -e '
  type == "object" and (keys == ["auths"]) and
  (.auths | type == "object") and ((.auths | keys) == ["ghcr.io"]) and
  (.auths["ghcr.io"] | type == "object") and ((.auths["ghcr.io"] | keys) == ["auth"]) and
  (.auths["ghcr.io"].auth | type == "string" and length > 0)
' "$docker_config" >/dev/null; then
  printf 'released pair Docker config must contain one inline ghcr.io auth entry\n' >&2
  exit 1
fi

progress configuration
cat > "$worker_config" <<EOF
{
  "schema_version": "2.0.0",
  "control_plane": {
    "base_url": "http://127.0.0.1:18080",
    "allow_plaintext_loopback": true,
    "authentication": "development_bearer",
    "token_file": "/run/pqcscan-evaluation/control.token",
    "request_timeout_seconds": 3,
    "max_response_bytes": 1048576
  },
  "runner": {
    "id": "worker-001", "mode": "managed", "lease_ttl_seconds": 300,
    "heartbeat_interval_seconds": 60, "poll_interval_milliseconds": 1000,
    "initial_error_backoff_milliseconds": 1000, "maximum_error_backoff_milliseconds": 2000,
    "shutdown_grace_seconds": 10, "shutdown_abort_wait_seconds": 3, "max_consecutive_errors": 100
  },
  "storage": {"workspace_root": "/var/lib/pqcscan/workspaces/private", "outbox_directory": "/var/lib/pqcscan/outbox/private", "outbox_max_entries": 10},
  "resources": {
    "max_job_runtime_seconds": 300, "max_workspace_files": 1000,
    "max_workspace_file_bytes": 1048576, "max_workspace_bytes": 16777216,
    "max_outbox_file_bytes": 2097152, "max_outbox_bytes": 16777216
  },
  "health": {"listen_address": "0.0.0.0:9090", "allow_non_loopback": true},
  "signing": {"adapter": "development_file", "development_key_file": "/run/pqcscan-evaluation/signing.json"},
  "repository_source": {
    "adapter": "github_api", "git_binary": "", "local_repositories": [],
    "github": {
      "api_base_url": "http://127.0.0.1:18082", "api_version": "2026-03-10",
      "allow_plaintext_loopback": true, "request_timeout_seconds": 3,
      "credential_broker": {
        "adapter": "mtls_http_v1", "timeout_seconds": 5,
        "mtls": {
          "base_url": "https://${broker_dns}:8445", "expected_server_spiffe_id": "${broker_uri}",
          "tls": {
            "certificate_file": "/run/pqcscan-private/tls.crt", "private_key_file": "/run/pqcscan-private/tls.key",
            "server_ca_file": "/run/pqcscan-private/ca.crt", "server_name": "${broker_dns}",
            "expected_spiffe_id": "${worker_uri}", "reload_interval_seconds": 1,
            "refresh_before_seconds": 300, "max_staleness_seconds": 30
          }
        }
      },
      "repositories": [{"integration_id": "github-001", "repository_id": "acme/payments", "owner": "acme", "name": "payments"}]
    }
  }
}
EOF
cat > "$broker_config" <<EOF
{
  "schema_version": "5.0.0", "maximum_concurrent_requests": 4,
  "listener": {
    "adapter": "mtls_tcp_v1",
    "mtls": {
      "listen_address": "0.0.0.0:8445", "allow_non_loopback": true,
      "server_tls": {
        "certificate_file": "/run/pqcscan-private/server/tls.crt",
        "private_key_file": "/run/pqcscan-private/server/tls.key",
        "client_ca_file": "/run/pqcscan-private/server/ca.crt",
        "client_crl_file": "/run/pqcscan-public/client-ca.crl.pem",
        "workload_identity_file": "/run/pqcscan-public/workload-identities.json",
        "reload_interval_seconds": 1, "refresh_before_seconds": 300, "max_staleness_seconds": 30
      }
    }
  },
  "control_plane": {
    "base_url": "http://127.0.0.1:18081", "allow_plaintext_loopback": true,
    "authentication": "development_bearer", "token_file": "/run/pqcscan-evaluation/private/control.token",
    "request_timeout_seconds": 3
  },
  "signing": {"adapter": "development_rsa_file", "development_key_file": "/run/pqcscan-evaluation/private/github-app.pem"},
  "github": {
    "api_base_url": "http://127.0.0.1:18082", "api_version": "2026-03-10",
    "allow_plaintext_loopback": true, "request_timeout_seconds": 3, "app_client_id": "123456",
    "repositories": [{"integration_id": "github-001", "repository_id": "acme/payments", "installation_id": 123456, "provider_repository_id": 654321}]
  }
}
EOF
chmod 0600 "$worker_config" "$broker_config"

progress prerequisite-resources
kubectl label namespace "$namespace" \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=latest \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted --overwrite >/dev/null
cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: $runtime_class
handler: runc
EOF
kubectl create secret generic pqcscan-worker-registry --namespace "$namespace" \
  --type=kubernetes.io/dockerconfigjson --from-file=.dockerconfigjson="$docker_config" >/dev/null
kubectl create configmap pqcscan-worker-config --namespace "$namespace" --from-file=worker.json="$worker_config" >/dev/null
kubectl create configmap pqcscan-worker-credential-broker-config --namespace "$namespace" --from-file=credential-broker.json="$broker_config" >/dev/null

"$helm_binary" template "$release" deploy/helm/pqcscan-worker --namespace "$namespace" \
  --set namespace.create=false --set runtimeClassName="$runtime_class" --set storage.className=standard \
  --set identity.mode=certManagerCSI --set identity.certManager.issuerName="$issuer" \
  --set identity.certManager.brokerServerIssuerName="$server_issuer" \
  --set identity.certManager.organizationID="$organization" > "$manifest"
kubectl apply -f "$manifest" >/dev/null

cat > "$worker_patch" <<EOF
spec:
  template:
    spec:
      initContainers:
        - name: evaluation-material-setup
          image: $worker_image
          imagePullPolicy: IfNotPresent
          args: ["init-development", "--token-file", "/run/pqcscan-evaluation/control.token", "--signing-file", "/run/pqcscan-evaluation/signing.json"]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, runAsNonRoot: true, capabilities: {drop: ["ALL"]}}
          resources:
            requests: {cpu: 25m, memory: 32Mi, ephemeral-storage: 8Mi}
            limits: {cpu: 250m, memory: 128Mi, ephemeral-storage: 16Mi}
          volumeMounts: [{name: evaluation-runtime, mountPath: /run/pqcscan-evaluation}]
      containers:
        - name: worker
          volumeMounts: [{name: evaluation-runtime, mountPath: /run/pqcscan-evaluation}]
        - name: runtime-helper
          image: $holder_image
          imagePullPolicy: IfNotPresent
          command: ["/bin/sh", "-c", "mkdir -p /run/pqcscan-evaluation/state && chmod 0700 /run/pqcscan-evaluation/state && sleep 1800"]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, runAsNonRoot: true, capabilities: {drop: ["ALL"]}}
          resources:
            requests: {cpu: 10m, memory: 16Mi, ephemeral-storage: 8Mi}
            limits: {cpu: 100m, memory: 64Mi, ephemeral-storage: 16Mi}
          volumeMounts:
            - {name: helper-work, mountPath: /work}
            - {name: evaluation-runtime, mountPath: /run/pqcscan-evaluation}
            - {name: workload-identity, mountPath: /run/pqcscan-private, readOnly: true}
      volumes:
        - name: helper-work
          emptyDir: {medium: Memory, sizeLimit: 32Mi}
        - name: evaluation-runtime
          emptyDir: {medium: Memory, sizeLimit: 8Mi}
EOF
cat > "$broker_patch" <<EOF
spec:
  strategy:
    type: Recreate
    rollingUpdate: null
  template:
    spec:
      initContainers:
        - name: broker-material-setup
          image: $holder_image
          imagePullPolicy: IfNotPresent
          command: ["/bin/sh", "-c", "mkdir -p /run/pqcscan-evaluation/private /run/pqcscan-evaluation/state && chmod 0700 /run/pqcscan-evaluation/private /run/pqcscan-evaluation/state && while [ ! -f /run/pqcscan-evaluation/private/broker-material.ready ]; do sleep 1; done"]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, runAsNonRoot: true, capabilities: {drop: ["ALL"]}}
          resources:
            requests: {cpu: 10m, memory: 16Mi, ephemeral-storage: 8Mi}
            limits: {cpu: 100m, memory: 64Mi, ephemeral-storage: 16Mi}
          volumeMounts:
            - {name: helper-work, mountPath: /work}
            - {name: evaluation-runtime, mountPath: /run/pqcscan-evaluation}
      containers:
        - name: credential-broker
          volumeMounts: [{name: evaluation-runtime, mountPath: /run/pqcscan-evaluation}]
        - name: runtime-helper
          image: $holder_image
          imagePullPolicy: IfNotPresent
          command: ["sleep", "1800"]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, runAsNonRoot: true, capabilities: {drop: ["ALL"]}}
          resources:
            requests: {cpu: 10m, memory: 16Mi, ephemeral-storage: 8Mi}
            limits: {cpu: 100m, memory: 64Mi, ephemeral-storage: 16Mi}
          volumeMounts:
            - {name: helper-work, mountPath: /work}
            - {name: evaluation-runtime, mountPath: /run/pqcscan-evaluation}
            - {name: client-identity, mountPath: /run/pqcscan-private/client, readOnly: true}
            - {name: server-identity, mountPath: /run/pqcscan-private/server, readOnly: true}
      volumes:
        - name: helper-work
          emptyDir: {medium: Memory, sizeLimit: 32Mi}
        - name: evaluation-runtime
          emptyDir: {medium: Memory, sizeLimit: 8Mi}
EOF
kubectl -n "$namespace" patch deployment "$worker_name" --type=strategic --patch-file "$worker_patch" >/dev/null
kubectl -n "$namespace" patch deployment "$broker_name" --type=strategic --patch-file "$broker_patch" >/dev/null

wait_container_running() {
  local pod="$1" container="$2"
  for _ in {1..120}; do
    if [[ -n "$(kubectl -n "$namespace" get pod "$pod" -o "jsonpath={.status.containerStatuses[?(@.name==\"$container\")].state.running.startedAt}" 2>/dev/null)" ]]; then
      return 0
    fi
    sleep 1
  done
  kubectl -n "$namespace" describe pod "$pod" >&2 || true
  return 1
}

current_worker_pod() {
  kubectl -n "$namespace" get pods -l "app.kubernetes.io/name=pqcscan-worker,app.kubernetes.io/instance=$release" \
    -o json | jq -er '.items | sort_by(.metadata.creationTimestamp) | last | .metadata.name'
}

broker_pods() {
  kubectl -n "$namespace" get pods -l "app.kubernetes.io/name=pqcscan-credential-broker,app.kubernetes.io/instance=$release" \
    -o json | jq -r '.items | sort_by(.metadata.name)[]?.metadata.name'
}

start_worker_helper() {
  local pod="$1"
  local log="$temporary/${pod}-worker-helper.log"
  wait_container_running "$pod" runtime-helper
  kubectl -n "$namespace" cp "$helper" "$pod:/work/released-worker-pair" -c runtime-helper >/dev/null
  kubectl -n "$namespace" exec "$pod" -c runtime-helper -- chmod 0555 /work/released-worker-pair
  kubectl -n "$namespace" exec "$pod" -c runtime-helper -- /work/released-worker-pair serve-worker-control \
    --listen 127.0.0.1:18080 --token-file /run/pqcscan-evaluation/control.token \
    --state-directory /run/pqcscan-evaluation/state >"$log" 2>&1 &
  exec_pids+=("$!")
  for _ in {1..30}; do grep -Fx 'worker_control_denial_ready' "$log" >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}

wait_broker_setup() {
  local pod="$1"
  for _ in {1..120}; do
    if [[ -n "$(kubectl -n "$namespace" get pod "$pod" -o 'jsonpath={.status.initContainerStatuses[?(@.name=="broker-material-setup")].state.running.startedAt}' 2>/dev/null)" ]]; then
      return 0
    fi
    sleep 1
  done
  kubectl -n "$namespace" describe pod "$pod" >&2 || true
  return 1
}

prepare_broker_pod() {
  local pod="$1"
  local log="$temporary/${pod}-broker-helper.log"
  wait_broker_setup "$pod"
  kubectl -n "$namespace" cp "$helper" "$pod:/work/released-worker-pair" -c broker-material-setup >/dev/null
  kubectl -n "$namespace" exec "$pod" -c broker-material-setup -- chmod 0555 /work/released-worker-pair
  setup_output="$(kubectl -n "$namespace" exec "$pod" -c broker-material-setup -- \
    /work/released-worker-pair prepare-broker --directory /run/pqcscan-evaluation/private)"
  [[ "$setup_output" == "broker_evaluation_material_ready" ]]
  wait_container_running "$pod" runtime-helper
  kubectl -n "$namespace" exec "$pod" -c runtime-helper -- /work/released-worker-pair serve-broker-denials \
    --control-listen 127.0.0.1:18081 --provider-listen 127.0.0.1:18082 \
    --token-file /run/pqcscan-evaluation/private/control.token \
    --state-directory /run/pqcscan-evaluation/state >"$log" 2>&1 &
  exec_pids+=("$!")
  for _ in {1..30}; do grep -Fx 'broker_denial_dependencies_ready' "$log" >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}

active_crl="$initial_crl"
current_registry=""

apply_public_trust() {
  [[ -s "$current_registry" && -s "$active_crl" ]]
  kubectl create configmap pqcscan-worker-credential-broker-public-trust --namespace "$namespace" \
    --from-file=workload-identities.json="$current_registry" \
    --from-file=client-ca.crl.pem="$active_crl" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
}

publish_worker_registry() {
  local pod="$1" generation="$2"
  local certificate="$temporary/worker-${generation}.crt"
  local plan="$temporary/worker-${generation}-plan.json"
  local registry="$temporary/worker-${generation}-identities.json"
  local projector_log="$temporary/worker-${generation}-projector.log"
  kubectl -n "$namespace" exec "$pod" -c runtime-helper -- cat /run/pqcscan-private/tls.crt > "$certificate"
  chmod 0600 "$certificate"
  cat > "$plan" <<EOF
{"schema_version":"1.0.0","trust_domain":"pqcscan.example","entries":[{"spiffe_id":"$worker_uri","certificate_files":["$certificate"]}]}
EOF
  chmod 0600 "$plan"
  "$projector" run --plan "$plan" --output "$registry" --interval-seconds 1 > "$projector_log" &
  local projector_pid=$!
  for _ in {1..20}; do [[ -s "$registry" ]] && break; sleep 1; done
  kill -TERM "$projector_pid" >/dev/null 2>&1 || true
  wait "$projector_pid"
  jq -e --arg uri "$worker_uri" '.schema_version == "1.0.0" and .identities == [{"spiffe_id":$uri,"certificate_sha384":.identities[0].certificate_sha384}] and (.identities[0].certificate_sha384 | test("^[0-9a-f]{96}$"))' "$registry" >/dev/null
  current_registry="$registry"
  apply_public_trust
}

publish_crl() {
  active_crl="$1"
  apply_public_trust
  local expected
  expected="$(openssl dgst -sha256 "$active_crl" | awk '{print $2}')"
  for _ in {1..120}; do
    local matched=0 pod observed
    while IFS= read -r pod; do
      [[ -n "$pod" ]] || continue
      observed="$(kubectl -n "$namespace" exec "$pod" -c credential-broker -- sha256sum /run/pqcscan-public/client-ca.crl.pem 2>/dev/null | awk '{print $1}' || true)"
      [[ "$observed" == "$expected" ]] && matched=$((matched + 1))
    done < <(broker_pods)
    [[ "$matched" -eq 2 ]] && return 0
    sleep 1
  done
  return 1
}

probe_from_worker() {
  local pod="$1" request_org="$2" expected_status="$3"
  kubectl -n "$namespace" exec "$pod" -c runtime-helper -- /work/released-worker-pair probe-broker \
    --base-url "https://${broker_dns}:8445" --server-name "$broker_dns" \
    --expected-client-spiffe "$worker_uri" --expected-server-spiffe "$broker_uri" \
    --certificate-file /run/pqcscan-private/tls.crt --private-key-file /run/pqcscan-private/tls.key \
    --ca-file /run/pqcscan-private/ca.crt --organization "$request_org" --runner worker-001 \
    --expected-status "$expected_status"
}

sum_broker_count() {
  local file="$1" total=0 value
  while IFS= read -r pod; do
    [[ -n "$pod" ]] || continue
    value="$(kubectl -n "$namespace" exec "$pod" -c runtime-helper -- cat "/run/pqcscan-evaluation/state/$file" 2>/dev/null || printf '0')"
    [[ "$value" =~ ^[0-9]+$ ]] || value=0
    total=$((total + value))
  done < <(broker_pods)
  printf '%d\n' "$total"
}

progress worker-startup
worker_pod="$(current_worker_pod)"
start_worker_helper "$worker_pod"
kubectl -n "$namespace" rollout status deployment "$worker_name" --timeout=180s >/dev/null
for _ in {1..30}; do
  worker_lease_count="$(kubectl -n "$namespace" exec "$worker_pod" -c runtime-helper -- cat /run/pqcscan-evaluation/state/worker-lease-count 2>/dev/null || printf '0')"
  [[ "$worker_lease_count" =~ ^[1-9][0-9]*$ ]] && break
  sleep 1
done
[[ "$worker_lease_count" =~ ^[1-9][0-9]*$ ]]
publish_worker_registry "$worker_pod" 1

progress broker-startup
initial_broker_pods=()
while IFS= read -r pod; do [[ -n "$pod" ]] && initial_broker_pods+=("$pod"); done < <(broker_pods)
[[ "${#initial_broker_pods[@]}" -eq 2 ]]
for pod in "${initial_broker_pods[@]}"; do prepare_broker_pod "$pod"; done
kubectl -n "$namespace" rollout status deployment "$broker_name" --timeout=180s >/dev/null

progress exact-image-and-mtls
worker_spec_image="$(kubectl -n "$namespace" get pod "$worker_pod" -o jsonpath='{.spec.containers[?(@.name=="worker")].image}')"
[[ "$worker_spec_image" == "$worker_image" ]]
[[ "$(kubectl -n "$namespace" get pod "$worker_pod" -o jsonpath='{.spec.initContainers[?(@.name=="runtime-preparation")].image}')" == "$worker_image" ]]
[[ "$(kubectl -n "$namespace" get pod "$worker_pod" -o jsonpath='{.status.initContainerStatuses[?(@.name=="runtime-preparation")].state.terminated.exitCode}')" == 0 ]]
for pod in "${initial_broker_pods[@]}"; do
  [[ "$(kubectl -n "$namespace" get pod "$pod" -o jsonpath='{.spec.containers[?(@.name=="credential-broker")].image}')" == "$broker_image" ]]
done
before_authorizations="$(sum_broker_count broker-authorization-count)"
progress mtls-authorized-denial
[[ "$(probe_from_worker "$worker_pod" "$organization" 403)" == "broker_probe_status_403" ]]
after_authorizations="$(sum_broker_count broker-authorization-count)"
[[ "$after_authorizations" -eq $((before_authorizations + 1)) ]]
progress mtls-tenant-substitution-denial
[[ "$(probe_from_worker "$worker_pod" other-org 403)" == "broker_probe_status_403" ]]
[[ "$(sum_broker_count broker-authorization-count)" -eq "$after_authorizations" ]]
progress mtls-role-substitution-denial
cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata:
  name: $role_probe_name
  namespace: $namespace
  labels:
    app.kubernetes.io/name: pqcscan-worker
    app.kubernetes.io/instance: $release
    app.kubernetes.io/part-of: pqcscan
    pqcscan.io/workload-role: role-confusion-probe
spec:
  restartPolicy: Never
  serviceAccountName: $broker_name
  automountServiceAccountToken: false
  runtimeClassName: $runtime_class
  securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: runtime-helper
      image: $holder_image
      imagePullPolicy: IfNotPresent
      command: ["sleep", "600"]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, runAsNonRoot: true, capabilities: {drop: ["ALL"]}}
      resources:
        requests: {cpu: 10m, memory: 16Mi, ephemeral-storage: 8Mi}
        limits: {cpu: 100m, memory: 64Mi, ephemeral-storage: 16Mi}
      volumeMounts: [{name: helper-work, mountPath: /work}, {name: client-identity, mountPath: /run/pqcscan-private/client, readOnly: true}]
  volumes:
    - name: helper-work
      emptyDir: {medium: Memory, sizeLimit: 32Mi}
    - name: client-identity
      csi:
        driver: csi.cert-manager.io
        readOnly: true
        volumeAttributes:
          csi.cert-manager.io/issuer-name: $issuer
          csi.cert-manager.io/issuer-kind: Issuer
          csi.cert-manager.io/issuer-group: cert-manager.io
          csi.cert-manager.io/uri-sans: $broker_uri
          csi.cert-manager.io/key-algorithm: ECDSA
          csi.cert-manager.io/key-size: "384"
          csi.cert-manager.io/key-encoding: PKCS8
          csi.cert-manager.io/key-usages: client auth
          csi.cert-manager.io/duration: 1h
          csi.cert-manager.io/renew-before: 20m
          csi.cert-manager.io/reuse-private-key: "false"
          csi.cert-manager.io/certificate-file: tls.crt
          csi.cert-manager.io/privatekey-file: tls.key
          csi.cert-manager.io/ca-file: ca.crt
          csi.cert-manager.io/fs-group: "65532"
EOF
kubectl -n "$namespace" wait "pod/$role_probe_name" --for=condition=Ready --timeout=120s >/dev/null
kubectl -n "$namespace" cp "$helper" "$role_probe_name:/work/released-worker-pair" -c runtime-helper >/dev/null
kubectl -n "$namespace" exec "$role_probe_name" -c runtime-helper -- chmod 0555 /work/released-worker-pair
broker_role_output="$(kubectl -n "$namespace" exec "$role_probe_name" -c runtime-helper -- /work/released-worker-pair probe-broker \
  --base-url "https://${broker_dns}:8445" --server-name "$broker_dns" \
  --expected-client-spiffe "$broker_uri" --expected-server-spiffe "$broker_uri" \
  --certificate-file /run/pqcscan-private/client/tls.crt --private-key-file /run/pqcscan-private/client/tls.key \
  --ca-file /run/pqcscan-private/client/ca.crt --organization "$organization" --runner worker-001 --expected-status 401)"
[[ "$broker_role_output" == "broker_probe_status_401" ]]
[[ "$(sum_broker_count broker-authorization-count)" -eq "$after_authorizations" ]]
[[ "$(sum_broker_count provider-request-count)" -eq 0 ]]

progress crl-no-remount-update
broker_uids_before="$(kubectl -n "$namespace" get pods -l "app.kubernetes.io/name=pqcscan-credential-broker,app.kubernetes.io/instance=$release" -o json | jq -r '.items | sort_by(.metadata.name) | map(.metadata.uid) | join(",")')"
publish_crl "$rotated_crl"
for _ in {1..30}; do
  if probe_from_worker "$worker_pod" "$organization" 403 >/dev/null 2>&1; then break; fi
  sleep 1
done
[[ "$(probe_from_worker "$worker_pod" "$organization" 403)" == "broker_probe_status_403" ]]
[[ "$(kubectl -n "$namespace" get pods -l "app.kubernetes.io/name=pqcscan-credential-broker,app.kubernetes.io/instance=$release" -o json | jq -r '.items | sort_by(.metadata.name) | map(.metadata.uid) | join(",")')" == "$broker_uids_before" ]]

progress crl-rollback-denial
publish_crl "$initial_crl"
sleep 35
if probe_from_worker "$worker_pod" "$organization" 403 >/dev/null 2>&1; then
  printf 'credential broker accepted a lower CRL generation after the last-known-good bound\n' >&2
  exit 1
fi
publish_crl "$rotated_crl"
recovered=false
for _ in {1..30}; do
  if probe_from_worker "$worker_pod" "$organization" 403 >/dev/null 2>&1; then recovered=true; break; fi
  sleep 1
done
[[ "$recovered" == true ]]
[[ "$(kubectl -n "$namespace" get pods -l "app.kubernetes.io/name=pqcscan-credential-broker,app.kubernetes.io/instance=$release" -o json | jq -r '.items | sort_by(.metadata.name) | map(.metadata.uid) | join(",")')" == "$broker_uids_before" ]]

progress broker-single-restart
old_broker_pod="${initial_broker_pods[0]}"
kubectl -n "$namespace" delete pod "$old_broker_pod" --wait=false >/dev/null
for _ in {1..120}; do
  new_broker_pod="$(broker_pods | grep -Fvx "$old_broker_pod" | grep -Fvx "${initial_broker_pods[1]}" | head -n 1)"
  [[ -n "$new_broker_pod" ]] && break
  sleep 1
done
[[ -n "${new_broker_pod:-}" && "$new_broker_pod" != "$old_broker_pod" ]]
prepare_broker_pod "$new_broker_pod"
kubectl -n "$namespace" rollout status deployment "$broker_name" --timeout=180s >/dev/null
[[ "$(probe_from_worker "$worker_pod" "$organization" 403)" == "broker_probe_status_403" ]]
[[ "$(sum_broker_count provider-request-count)" -eq 0 ]]

progress broker-outage
kubectl -n "$namespace" scale deployment "$broker_name" --replicas=0 >/dev/null
for _ in {1..120}; do [[ "$(broker_pods | wc -l | tr -d ' ')" -eq 0 ]] && break; sleep 1; done
if probe_from_worker "$worker_pod" "$organization" 403 >/dev/null 2>&1; then
  printf 'worker probe unexpectedly crossed a complete broker outage\n' >&2
  exit 1
fi

progress broker-recovery
kubectl -n "$namespace" scale deployment "$broker_name" --replicas=2 >/dev/null
for _ in {1..120}; do [[ "$(broker_pods | wc -l | tr -d ' ')" -eq 2 ]] && break; sleep 1; done
recovered_broker_pods=()
while IFS= read -r pod; do [[ -n "$pod" ]] && recovered_broker_pods+=("$pod"); done < <(broker_pods)
[[ "${#recovered_broker_pods[@]}" -eq 2 ]]
for pod in "${recovered_broker_pods[@]}"; do prepare_broker_pod "$pod"; done
kubectl -n "$namespace" rollout status deployment "$broker_name" --timeout=180s >/dev/null
[[ "$(probe_from_worker "$worker_pod" "$organization" 403)" == "broker_probe_status_403" ]]
[[ "$(sum_broker_count provider-request-count)" -eq 0 ]]

progress worker-restart-and-enrollment
old_worker_pod="$worker_pod"
kubectl -n "$namespace" delete pod "$old_worker_pod" --wait=false >/dev/null
for _ in {1..120}; do
  worker_pod="$(current_worker_pod)"
  [[ "$worker_pod" != "$old_worker_pod" ]] && break
  sleep 1
done
[[ "$worker_pod" != "$old_worker_pod" ]]
start_worker_helper "$worker_pod"
kubectl -n "$namespace" rollout status deployment "$worker_name" --timeout=180s >/dev/null
publish_worker_registry "$worker_pod" 2
progress broker-enrollment-no-remount
broker_uids_before="$(kubectl -n "$namespace" get pods -l "app.kubernetes.io/name=pqcscan-credential-broker,app.kubernetes.io/instance=$release" -o json | jq -r '.items | sort_by(.metadata.name) | map(.metadata.uid) | join(",")')"
recovered=false
for _ in {1..120}; do
  if probe_from_worker "$worker_pod" "$organization" 403 >/dev/null 2>&1; then recovered=true; break; fi
  sleep 1
done
[[ "$recovered" == true ]]
[[ "$(kubectl -n "$namespace" get pods -l "app.kubernetes.io/name=pqcscan-credential-broker,app.kubernetes.io/instance=$release" -o json | jq -r '.items | sort_by(.metadata.name) | map(.metadata.uid) | join(",")')" == "$broker_uids_before" ]]
[[ "$(sum_broker_count provider-request-count)" -eq 0 ]]

progress secret-safety
secret_names="$(kubectl -n "$namespace" get secrets -o name)"
[[ "$secret_names" == "secret/pqcscan-worker-registry" ]]
for pod in "$worker_pod" $(broker_pods); do
  case "$pod" in
    "$worker_pod")
      kubectl -n "$namespace" logs "$pod" -c worker > "$temporary/${pod}-application.log"
      ;;
    *)
      kubectl -n "$namespace" logs "$pod" -c credential-broker > "$temporary/${pod}-application.log"
      ;;
  esac
done
if rg -n 'BEGIN [A-Z ]*PRIVATE KEY|seed_base64|Bearer [A-Za-z0-9._-]+|gh[psuor]_[A-Za-z0-9._-]+|MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY' \
  "$temporary" -g '*-application.log' -g '*-helper.log' >/dev/null; then
  printf 'released pair output contained forbidden credential or private-key material\n' >&2
  exit 1
fi

progress application-cleanup
cleanup_execs
exec_pids=()
kubectl -n "$namespace" delete pod "$role_probe_name" --ignore-not-found --wait=false >/dev/null
kubectl delete -f "$manifest" --ignore-not-found --wait=true --timeout=180s >/dev/null
kubectl -n "$namespace" delete configmap pqcscan-worker-config pqcscan-worker-credential-broker-config \
  pqcscan-worker-credential-broker-public-trust --ignore-not-found >/dev/null
kubectl -n "$namespace" delete secret pqcscan-worker-registry --ignore-not-found >/dev/null
kubectl delete runtimeclass "$runtime_class" --ignore-not-found >/dev/null
for _ in {1..60}; do
  [[ -z "$(kubectl -n "$namespace" get pods -l 'app.kubernetes.io/part-of=pqcscan' -o name 2>/dev/null)" ]] && break
  sleep 1
done
[[ -z "$(kubectl -n "$namespace" get pods -l 'app.kubernetes.io/part-of=pqcscan' -o name 2>/dev/null)" ]]
[[ -z "$(kubectl -n "$namespace" get pvc -o name 2>/dev/null)" ]]
[[ -z "$(kubectl -n "$namespace" get secrets -o name 2>/dev/null)" ]]
for _ in {1..60}; do
  [[ -z "$(kubectl -n "$namespace" get certificaterequests -o name 2>/dev/null)" ]] && break
  sleep 1
done
[[ -z "$(kubectl -n "$namespace" get certificaterequests -o name 2>/dev/null)" ]]

printf 'exact v0.41.0 worker/broker images passed same-image runtime init, node-generated identity, mTLS role/tenant denial, no-remount enrollment/CRL rotation, CRL rollback denial, restart/outage recovery, zero provider calls, secret-safe output, and cleanup locally.\n'
