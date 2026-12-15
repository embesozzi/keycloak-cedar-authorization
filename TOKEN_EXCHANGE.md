# Token Exchange with Policies

Let an API decide, at runtime, who may exchange tokens for it: with Keycloak permissions of any policy
type, Cedar included. Requires Keycloak 26.8 or later.

## Why

Keycloak's [standard token exchange](https://www.keycloak.org/securing-apps/token-exchange) decides with
static configuration: the requester has token exchange enabled, the subject token's audience includes the
requester, and audience mappers and roles shape the new token. Nothing looks at the request itself:
**which** agent asks, **for which** user, **with which** scopes.

This extension adds that check. The **audience**, the API the new token is for, owns the rule:

- "Only the planner agent may get `documents-api` tokens."
- "Only for users with the role `document-reader`."
- "Never with the scope `documents:write`."

## How It Works

Example: the planner agent exchanges Alice's token for a `documents-api` token.

1. **The planner** sends a token exchange request to Keycloak with Alice's token and
   `audience=documents-api`.
2. **Keycloak** verifies Alice's token and builds the new token (audiences and scopes), without signing it
   yet.
3. **The executor** `token-exchange-permission-enforcer` looks at every audience of the new token. For
   each one with a resource named `token-exchange` (an audience that **opted in**), it evaluates the
   permissions of that resource:
   - identity: the requester, the planner client;
   - context: the user (Alice), the scopes of the new token, the requested token type.
4. **Keycloak** returns the token if every opted in audience permits; otherwise `403 access_denied`.

Audiences without the `token-exchange` resource are not checked: they behave as in plain Keycloak.

## Setup

### 1. Realm: turn the executor on for token exchange

In **Realm settings > Client policies**:

1. **Profiles**: create a profile (for example `token-exchange-audience-permissions`) and add the executor
   `token-exchange-permission-enforcer`. It has no configuration.
2. **Policies**: create a policy (for example `token-exchange-requests`) with the condition `grant-type` =
   `urn:ietf:params:oauth:grant-type:token-exchange`, and add the profile.

### 2. Audience: opt in and write the rule

On the API client (for example `documents-api`), with **Authorization** enabled:

1. Create a **resource** named `token-exchange`.
2. Create the **policies** that decide: a Cedar policy, or any Keycloak policy type (client, role, time,
   ...).
3. Create a **resource based permission** on the resource `token-exchange` with those policies.

### 3. Requester: as for any standard token exchange

A confidential client with **Standard token exchange** enabled, included in the audience (`aud`) of the
subject token. Nothing else is needed: no service account, no extra roles.

### With kcadm

```bash
# Realm: profile with the executor, and a policy for the token exchange grant
kcadm.sh update client-policies/profiles -r demo -f - <<'JSON'
{ "profiles": [ { "name": "token-exchange-audience-permissions",
    "executors": [ { "executor": "token-exchange-permission-enforcer", "configuration": {} } ] } ] }
JSON
kcadm.sh update client-policies/policies -r demo -f - <<'JSON'
{ "policies": [ { "name": "token-exchange-requests", "enabled": true,
    "conditions": [ { "condition": "grant-type",
      "configuration": { "grant_types": ["urn:ietf:params:oauth:grant-type:token-exchange"] } } ],
    "profiles": ["token-exchange-audience-permissions"] } ] }
JSON

# Audience: the resource, a Cedar policy and the permission
kcadm.sh create clients/$DOCS/authz/resource-server/resource -r demo -s name=token-exchange
kcadm.sh create clients/$DOCS/authz/resource-server/policy/cedar -r demo \
  -s name=token-exchange -s "code=$(cat token-exchange.cedar)"
kcadm.sh create clients/$DOCS/authz/resource-server/permission/resource -r demo \
  -s name=token-exchange-permission -s 'resources=["token-exchange"]' -s 'policies=["token-exchange"]'
```

`client-policies/profiles` and `client-policies/policies` replace the realm's existing lists: merge with
yours in a real realm. The complete demo is in [`tests/bootstrap.sh`](tests/bootstrap.sh).

## Writing Cedar Policies

| Exchange | Cedar |
|----------|-------|
| Requester | `principal`, a `Keycloak::Client` (`clientId`, `enabled`, `roles`) |
| Exchange | `action == Keycloak::Action::"token-exchange"` |
| Audience | `resource`, a `Keycloak::Client` |
| User of the subject token | `context.user`, a `Keycloak::User`; absent for an app's own token |
| Scopes of the new token | `context.scopes`, a `Set<String>` |
| Requested token type | `context.requested_token_type` |

Only the planner agent:

```cedar
@id("planner-may-exchange")
permit (
  principal is Keycloak::Client,
  action == Keycloak::Action::"token-exchange",
  resource is Keycloak::Client
)
when {
  principal.clientId == "planner-agent"
};
```

Only for users who may read documents:

```cedar
@id("planner-exchange-for-readers")
permit (
  principal is Keycloak::Client,
  action == Keycloak::Action::"token-exchange",
  resource is Keycloak::Client
)
when {
  principal.clientId == "planner-agent" &&
  context has user &&                                // Cedar requires the check: an app's own token has no user
  context.user in Keycloak::Role::"document-reader"
};
```

Never with write access, whatever other policy permits:

```cedar
@id("no-write-by-exchange")
forbid (
  principal,
  action == Keycloak::Action::"token-exchange",
  resource
)
when {
  context has scopes && context.scopes.contains("documents:write")
};
```

The audience needs a `cedar.schema`, as any resource server with Cedar policies (see
[Resource Server Schema](README.md#resource-server-schema)).

## Keycloak Policy Types

The executor runs the audience's permissions as Keycloak does for any request, so every policy type works:

- **Client policy**: matches the requester.
- **Role policy**: the requester's roles (the roles of its service account, when it has one).
- **Time policy** and the others: as usual.
- **User policy**: never matches; the requester is a client, not a user.

## Behavior to Know

- **Every opted in audience must permit.** A token for two opted in APIs needs both.
- **Only resource permissions apply.** Scope permissions on `token-exchange` are ignored.
- **The audience's enforcement mode applies.** With `PERMISSIVE` or `DISABLED`, an exchange without a
  matching permission is allowed. Use `ENFORCING`.
- **Exchange and AuthZEN share the audience's Cedar policies.** A `forbid` without a condition on the
  action also blocks exchanges.
- **`context.scopes` includes default scopes**, such as `profile`.
- **The requester's own audience is not checked**: a requester is never asked to permit itself.

## Troubleshooting

A denied exchange returns:

```json
{ "error": "access_denied", "error_description": "Token exchange denied by policy" }
```

Keycloak also records a `TOKEN_EXCHANGE_ERROR` event with `client_policy_error_detail="Token exchange
denied by policy"`. To see which audience denied and which Cedar statements decided, enable debug logs:

```
KC_LOG_LEVEL=info,com.twogenidentity.keycloak.authorization.exchange:debug,com.twogenidentity.keycloak.authorization.cedar:debug
```

On Keycloak 26.7 the executor is not available, and Keycloak logs at startup:

```
Client policy executor 'token-exchange-permission-enforcer' disabled: this Keycloak version has no
TOKEN_EXCHANGE_RESPONSE event (requires Keycloak 26.8 or later). Cedar policies and AuthZEN are not affected.
```

## Try It

`make test-e2e` starts Keycloak with the demo realm and runs [`tests/e2e/exchange.sh`](tests/e2e/exchange.sh):

- `documents-api` decides with a Cedar policy;
- `reports-api` with a Keycloak client policy;
- `billing-api` does not opt in.
