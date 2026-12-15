#!/usr/bin/env bash
# Configures the demo realm: users, an AI agent, two resource servers, their Cedar schemas and policies
# (mounted from tests/policies/), and permissions.
# Runs in the keycloak-bootstrap container of tests/docker-compose.yml, with the image's kcadm.sh.
set -euo pipefail
log() { echo "[$(date '+%H:%M:%S')] $*"; }

KCADM=/opt/keycloak/bin/kcadm.sh
SERVER=${KEYCLOAK_URL:-http://keycloak:8082}
POLICIES=${POLICIES_DIR:-/opt/bootstrap/policies}
REALM=demo
PLANNER="spiffe://example.org/ns/agents/sa/planner-agent"

# create_client <clientId> <secret> prints the client's internal id
create_client() {
  $KCADM create clients -r "$REALM" -i -s "clientId=$1" -s "secret=$2" -s enabled=true \
    -s serviceAccountsEnabled=true -s authorizationServicesEnabled=true
}

# set_schema <client id> <schema file>: stores the schema in the client attribute cedar.schema
set_schema() {
  $KCADM update "clients/$1" -r "$REALM" -s "attributes.\"cedar.schema\"=$(cat "$2")"
}

# create_policy <client id> <policy file>: the Keycloak policy is named after the file
create_policy() {
  $KCADM create "clients/$1/authz/resource-server/policy/cedar" -r "$REALM" \
    -s "name=$(basename "$2" .cedar)" -s "code=$(cat "$2")"
}

# create_document <client id>: the scopes read and write, and the resource document-1 of type Document
create_document() {
  $KCADM create "clients/$1/authz/resource-server/scope" -r "$REALM" -s name=read
  $KCADM create "clients/$1/authz/resource-server/scope" -r "$REALM" -s name=write
  $KCADM create "clients/$1/authz/resource-server/resource" -r "$REALM" \
    -s name=document-1 -s type=Document -s 'scopes=[{"name":"read"},{"name":"write"}]'
}

# create_tool <client id> <tool name>: an MCP tool as a resource of type Tool with the scope call
create_tool() {
  $KCADM create "clients/$1/authz/resource-server/resource" -r "$REALM" \
    -s "name=$2" -s type=Tool -s 'scopes=[{"name":"call"}]'
}

# create_permission <client id> <name> <resources json> <scope> <policies json>
create_permission() {
  $KCADM create "clients/$1/authz/resource-server/permission/scope" -r "$REALM" \
    -s "name=$2" -s decisionStrategy=AFFIRMATIVE \
    -s "resources=$3" -s "scopes=[\"$4\"]" -s "policies=$5"
}

log "Authenticating to $SERVER"
$KCADM config credentials --server "$SERVER" --realm master \
  --user "${KEYCLOAK_USER:-admin}" --password "${KEYCLOAK_PASSWORD:-admin}"

$KCADM update realms/master -s sslRequired=NONE

log "Creating realm $REALM, roles document-reader, document-writer and document-editor, users alice, bob and carol"
$KCADM create realms -s "realm=$REALM" -s enabled=true -s sslRequired=NONE
$KCADM create roles -r "$REALM" -s name=document-reader
$KCADM create roles -r "$REALM" -s name=document-writer
$KCADM create roles -r "$REALM" -s name=document-editor
for user in alice:document-reader bob:document-writer carol:document-editor; do
  name=${user%%:*}; role=${user#*:}
  $KCADM create users -r "$REALM" -s "username=$name" -s "email=$name@example.com" -s emailVerified=true -s enabled=true \
    -s "firstName=${name^}" -s lastName=Demo
  $KCADM set-password -r "$REALM" --username "$name" --new-password "$name"
  $KCADM add-roles -r "$REALM" --uusername "$name" --rolename "$role"
done

log "Creating resource server documents-api"
DOCS=$(create_client documents-api documents-api-secret)
create_document "$DOCS"
set_schema "$DOCS" "$POLICIES/documents-api/schema.cedarschema"
create_policy "$DOCS" "$POLICIES/documents-api/documents.cedar"
create_policy "$DOCS" "$POLICIES/documents-api/planner-agent-read.cedar"
create_policy "$DOCS" "$POLICIES/documents-api/document-write-passkey.cedar"
create_permission "$DOCS" read-document-permission '["document-1"]' read '["documents","planner-agent-read"]'
create_permission "$DOCS" write-document-permission '["document-1"]' write '["documents","document-write-passkey"]'

log "Creating the AI agent $PLANNER (a client with a service account), with the role support-agent"
AGENT=$($KCADM create clients -r "$REALM" -i -s "clientId=$PLANNER" -s secret=planner-agent-secret -s enabled=true -s serviceAccountsEnabled=true)
$KCADM create roles -r "$REALM" -s name=support-agent
AGENT_USER=$($KCADM get "clients/$AGENT/service-account-user" -r "$REALM" --fields id --format csv --noquotes)
$KCADM add-roles -r "$REALM" --uid "$AGENT_USER" --rolename support-agent

log "Creating resource server mcp-server, with the tools get_customer, list_customers and delete_customer"
MCP=$(create_client mcp-server mcp-server-secret)
$KCADM create "clients/$MCP/authz/resource-server/scope" -r "$REALM" -s name=call
create_tool "$MCP" get_customer
create_tool "$MCP" list_customers
create_tool "$MCP" delete_customer
set_schema "$MCP" "$POLICIES/mcp-server/schema.cedarschema"
create_policy "$MCP" "$POLICIES/mcp-server/tools.cedar"
create_permission "$MCP" call-tool-permission '["get_customer","list_customers","delete_customer"]' call '["tools"]'

# Token exchange (phase 0 experiment), checked by tests/e2e/exchange.sh. Needs the executor, registered
# from Keycloak 26.8 on.
EXECUTOR=token-exchange-permission-enforcer
if ! $KCADM get serverinfo --fields "providers(client-policy-executor(providers($EXECUTOR)))" | grep -q "\"$EXECUTOR\""; then
  log "Token exchange: skipped, executor $EXECUTOR not available (needs Keycloak 26.8+)"
  log "Done"
  exit 0
fi

# add_audience <client id> <audience clientId>: tokens of the client include the audience
add_audience() {
  $KCADM create "clients/$1/protocol-mappers/models" -r "$REALM" -s "name=aud-$2" -s protocol=openid-connect \
    -s protocolMapper=oidc-audience-mapper -s "config.\"included.client.audience\"=$2" \
    -s 'config."access.token.claim"=true' -s 'config."introspection.token.claim"=true'
}

# opt_in_exchange <client id> <policies json>: the opt in resource token-exchange, and a resource
# permission on it with the given policies
opt_in_exchange() {
  $KCADM create "clients/$1/authz/resource-server/resource" -r "$REALM" -s name=token-exchange
  $KCADM create "clients/$1/authz/resource-server/permission/resource" -r "$REALM" \
    -s name=token-exchange-permission -s 'resources=["token-exchange"]' -s "policies=$2"
}

log "Token exchange: client scopes documents:read and documents:write"
READ_SCOPE=$($KCADM create client-scopes -r "$REALM" -i -s name=documents:read -s protocol=openid-connect \
  -s 'attributes."include.in.token.scope"=true')
WRITE_SCOPE=$($KCADM create client-scopes -r "$REALM" -i -s name=documents:write -s protocol=openid-connect \
  -s 'attributes."include.in.token.scope"=true')

log "Token exchange: the planner, other-agent and no-sa-agent may exchange tokens for documents-api, reports-api and billing-api"
OTHER=$($KCADM create clients -r "$REALM" -i -s clientId=other-agent -s secret=other-agent-secret -s enabled=true \
  -s serviceAccountsEnabled=true)
# no-sa-agent: a confidential client without a service account (allowed by Keycloak's standard exchange)
NOSA=$($KCADM create clients -r "$REALM" -i -s clientId=no-sa-agent -s secret=no-sa-agent-secret -s enabled=true \
  -s serviceAccountsEnabled=false)
for requester in "$AGENT" "$OTHER" "$NOSA"; do
  $KCADM update "clients/$requester" -r "$REALM" -s 'attributes."standard.token.exchange.enabled"=true'
  $KCADM update "clients/$requester/optional-client-scopes/$READ_SCOPE" -r "$REALM"
  $KCADM update "clients/$requester/optional-client-scopes/$WRITE_SCOPE" -r "$REALM"
  for audience in documents-api reports-api billing-api; do add_audience "$requester" "$audience"; done
done

log "Token exchange: alice-app, whose user tokens include the planner, other-agent and no-sa-agent in aud"
APP=$($KCADM create clients -r "$REALM" -i -s clientId=alice-app -s secret=alice-app-secret -s enabled=true \
  -s standardFlowEnabled=false -s directAccessGrantsEnabled=true)
add_audience "$APP" "$PLANNER"
add_audience "$APP" other-agent
add_audience "$APP" no-sa-agent

log "Token exchange: documents-api opts in with a Cedar policy"
create_policy "$DOCS" "$POLICIES/documents-api/token-exchange.cedar"
opt_in_exchange "$DOCS" '["token-exchange"]'

log "Token exchange: reports-api opts in with a Keycloak client policy (the planner and no-sa-agent)"
REPORTS=$(create_client reports-api reports-api-secret)
$KCADM create "clients/$REPORTS/authz/resource-server/policy/client" -r "$REALM" \
  -s name=allowed-requesters -s "clients=[\"$AGENT\",\"$NOSA\"]"
opt_in_exchange "$REPORTS" '["allowed-requesters"]'

log "Token exchange: billing-api does not opt in"
create_client billing-api billing-api-secret > /dev/null

log "Token exchange: realm client policy, grant type token-exchange, executor $EXECUTOR"
$KCADM update client-policies/profiles -r "$REALM" -f - <<JSON
{ "profiles": [ { "name": "token-exchange-audience-permissions", "description": "Audience permissions decide token exchange",
    "executors": [ { "executor": "$EXECUTOR", "configuration": {} } ] } ] }
JSON
$KCADM update client-policies/policies -r "$REALM" -f - <<'JSON'
{ "policies": [ { "name": "token-exchange-requests", "enabled": true,
    "conditions": [ { "condition": "grant-type",
      "configuration": { "grant_types": ["urn:ietf:params:oauth:grant-type:token-exchange"] } } ],
    "profiles": ["token-exchange-audience-permissions"] } ] }
JSON

log "Done"
