#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: $0 /path/to/pqc-test-portfolio" >&2
  exit 2
fi

portfolio_root=$1
scanner_bin=${PQCSCAN_BIN:-./bin/pqcscan}
result_root=${PQCSCAN_RESULTS:-test-results/portfolio-acceptance}

scan_and_assert() {
  repo=$1
  expected=$2
  "$scanner_bin" scan --overwrite --output "$result_root/$repo" "$portfolio_root/$repo" >/dev/null
  actual=$(jq -r .readiness_status "$result_root/$repo/report.json")
  if [ "$actual" != "$expected" ]; then
    echo "FAIL $repo: got $actual, expected $expected" >&2
    exit 1
  fi
  echo "PASS $repo: $actual"
}

scan_and_assert repo1-auth-service RED
# Hybrid/PQC co-occurrence does not cancel observed RSA/ECC quantum risk.
scan_and_assert repo2-mixed-crypto RED
scan_and_assert repo3-polyglot-services RED
scan_and_assert repo4-crud-no-crypto GRAY
scan_and_assert repo5-key-canary RED

jq -e '[.findings[].location.file] | index("python-service/app.py") != null' "$result_root/repo3-polyglot-services/report.json" >/dev/null
jq -e '[.findings[].location.file] | index("config/nginx.conf") != null and index("config/openssl.cnf") != null' "$result_root/repo2-mixed-crypto/report.json" >/dev/null
jq -e '[.findings[] | select(.algorithm == "RSA" and .assessment.status == "RED" and .suppressed != true)] | length > 0' "$result_root/repo2-mixed-crypto/report.json" >/dev/null
jq -e '[.findings[] | select(.category == "sensitive-key-material")] | length == 2' "$result_root/repo5-key-canary/report.json" >/dev/null
jq -e '[.findings[] | select(.location.file | endswith(".py")) | .detector] | all(. == "python-tree-sitter-v4")' "$result_root/repo1-auth-service/report.json" >/dev/null
jq -e '[.findings[].evidence] | all(test("Expected:|quantum-vulnerable:|Tokens are signed") | not)' "$result_root/repo1-auth-service/report.json" >/dev/null

"$portfolio_root/repo5-key-canary/check_canary.sh" "$result_root/repo5-key-canary/report.json"
"$portfolio_root/repo5-key-canary/check_canary.sh" "$result_root/repo5-key-canary/report.html"
echo "PASS portfolio acceptance"
