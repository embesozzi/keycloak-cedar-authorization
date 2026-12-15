#!/usr/bin/env bash
# Token exchange checks (phase 0 experiment). Needs a running demo (make up).
# documents-api decides with a Cedar policy, reports-api with a Keycloak client policy, billing-api does
# not opt in. Exits with 1 if any result is not the expected one.
set -euo pipefail
cd "$(dirname "$0")"

KC_URL=${KC_URL:-http://localhost:8082}
REALM=${REALM:-demo}
TOKEN_URL="$KC_URL/realms/$REALM/protocol/openid-connect/token"
PLANNER="spiffe://example.org/ns/agents/sa/planner-agent"

# user_token <username>: a token of alice-app for the user, with the planner and other-agent in aud
user_token() {
  local response
  response=$(curl -s -X POST "$TOKEN_URL" -d grant_type=password -d client_id=alice-app \
    -d client_secret=alice-app-secret -d "username=$1" -d "password=$1")
  jq -er .access_token <<<"$response" 2>/dev/null || { echo "exchange.sh: no token for $1: $response" >&2; return 1; }
}

ALICE=$(user_token alice)
BOB=$(user_token bob)

passed=0
failed=0

# check <allowed|denied> <description> <requester> <secret> <subject token> <audience> <scope>
check() {
  local expected=$1 description=$2 response result
  response=$(curl -s -X POST "$TOKEN_URL" \
    -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
    --data-urlencode "client_id=$3" -d "client_secret=$4" \
    -d "subject_token=$5" -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
    -d "audience=$6" --data-urlencode "scope=$7")
  if jq -e .access_token >/dev/null 2>&1 <<<"$response"; then
    result=allowed
  elif [ "$(jq -r .error <<<"$response" 2>/dev/null)" = access_denied ]; then
    result=denied
  else
    result="error"   # any other failure is a setup problem, never a correct denial
  fi
  if [ "$result" = "$expected" ]; then
    echo "PASS  $description"
    passed=$((passed + 1))
  else
    echo "FAIL  $description: expected $expected, got: $response"
    failed=$((failed + 1))
  fi
}

for audience in reports-api documents-api; do
  if [ "$audience" = reports-api ]; then
    echo "== Run A: reports-api, Keycloak client policy (the planner and no-sa-agent)"
    write=allowed; bob=allowed; nosa=allowed
  else
    echo "== Run B: documents-api, Cedar policy (the planner, for document readers)"
    write=allowed; bob=denied; nosa=denied
  fi
  check allowed "planner exchanges alice's token, documents:read"          "$PLANNER" planner-agent-secret "$ALICE" "$audience" documents:read
  check denied  "other-agent, same request"                                other-agent other-agent-secret  "$ALICE" "$audience" documents:read
  check "$write" "planner exchanges alice's token, documents:write"        "$PLANNER" planner-agent-secret "$ALICE" "$audience" documents:write
  check "$bob"  "planner exchanges bob's token (not a reader)"             "$PLANNER" planner-agent-secret "$BOB"   "$audience" documents:read
  check "$nosa" "no-sa-agent (no service account), documents:read"         no-sa-agent no-sa-agent-secret  "$ALICE" "$audience" documents:read
done

echo "== billing-api, not opted in: default Keycloak behavior"
check allowed "planner exchanges alice's token for billing-api"            "$PLANNER" planner-agent-secret "$ALICE" billing-api documents:read
check allowed "other-agent exchanges alice's token for billing-api"        other-agent other-agent-secret  "$ALICE" billing-api documents:read

echo "== $passed passed, $failed failed"
[ "$failed" -eq 0 ]
