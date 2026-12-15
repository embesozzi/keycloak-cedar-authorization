# Cedar for Token Exchange: Research and Design

Working notes for extending Keycloak Cedar Authorization to decide standard token exchange (V2) requests.
Status: research done, design in progress. Decisions marked **Proposed** still need confirmation.

## 1. Goal

Let Cedar policies decide whether a token exchange may happen: which client may exchange which user's
token, for which audience, with which scopes, and which agent may act for a user.

Today Keycloak's standard token exchange only checks that the requester is in the subject token's `aud`,
plus consent and scope filtering. There is no fine grained rule such as "the planner agent may exchange
alice's token for `documents-api` only with scope `documents:read`".

### 1.1 Why policies: static relationships vs runtime decisions

Everything Keycloak offers for exchange today is static (Verified: code and docs):

| Mechanism | What it expresses | At runtime? |
|---|---|---|
| Audience mapper | "Tokens of client X always include audience Y" | No: a fixed link |
| Client roles and role scope | "Users with role R of Y can get Y in tokens of X" | No: fixed assignments |
| Requester switches (exchange, refresh, consent) | On or off per client | No |
| Client policy conditions (grant type, client roles, scopes) | "Apply this to these clients and grant types" | No time, no user attributes, no request context; executors are fixed checks |

None of these can say "only during business hours", "only if alice logged in with a passkey", "only
`documents:read` when the agent acts for a contractor", or "never more than one hop of delegation". Those are
runtime decisions on context, which is what policies are for. Keycloak runs context aware rules in
Authorization Services policies (time, JavaScript, Cedar), and V2 never calls them during an exchange.

**Why Keycloak does not use them**

- Verified: the only documented reason is that exchange "is conceptually not really an 'admin' permission",
  so it was taken out of FGAP (section 2.3.1). Nothing explains why it was not given a non admin permission;
  #35507, which proposed policies with exchange context, was closed without discussing that.
- Inference, not stated by Keycloak:
  1. Scope of 26.2: make standard exchange fully supported, aligned with RFC 8693, and simple.
  2. Modeling: Authorization Services is organized per resource server; exchange involves two clients, and
     Keycloak would have had to decide how to model that.
  3. Cost: policies on every exchange; fixed checks are cheaper and easier to reason about.

  None of these is a reason against policies, only a reason it was not done yet.
- To get the real answer: ask the maintainers in a GitHub Discussion on `keycloak/keycloak` ("V2 removed
  admin based exchange permissions; was a non admin, policy based permission considered, and why not?").

**The argument for this work:** V2 exchange can only express fixed relationships. Policies add runtime
decisions on context, and Keycloak already has the policy engine but does not call it for exchange.

### 1.2 The concrete path

Every building block already exists in Keycloak or in this project:

| Piece | Exists? | Evidence |
|---|---|---|
| A hook after verification, before signing, that can stop the exchange | Yes (26.8) | `TOKEN_EXCHANGE_RESPONSE` in `StandardTokenExchangeProvider` (Verified: code) |
| Evaluating a permission of a resource server with a chosen identity and **custom context attributes** | Yes: Keycloak itself does it for FGAP v2 | `UserPermissionsV2` builds `new DefaultEvaluationContext(new UserModelIdentity(realm, user), Map.of(...), session)` and evaluates a `ResourcePermission` (Verified: code) |
| A Cedar policy that reads the identity and the context attributes | Yes, built | `CedarPolicyProvider` reads `evaluation.getContext().getIdentity()` and `getAttributes()` (Verified: our code) |
| Service account identity becomes `Keycloak::Client` | Yes, built | `CedarPrincipalResolver` (Verified: our code and e2e tests) |
| Any other policy type (role, client, time) on the same permission | Yes | Standard Authorization Services (Verified: docs) |

What we add (Proposal):

1. **An executor** at `TOKEN_EXCHANGE_RESPONSE` that, for each audience of the new token:
   1. looks for the opt in resource in the audience's Authorization Services; if absent, does nothing;
   2. builds the identity from the requester (its service account, like FGAP v2 does with
      `UserModelIdentity`; not `ClientModelIdentity`, which belongs to FGAP v1, see section 3.5);
   3. puts the exchange facts in the context attributes: user, scopes, requested token type, actor;
   4. evaluates the permission and throws `access_denied` on deny.
2. **`exchange` support in the Cedar provider**: the action and the context fields in the `Keycloak`
   namespace, so a Cedar policy on that permission can use them.

What must be confirmed at runtime first (Untested): the executor evaluation end to end, with a role policy
and a Cedar policy on the opt in permission. The pattern is the one FGAP v2 already runs.

## Overview: One Story, Three Decisions

alice uses an app, and the planner agent works for her. Along one flow, Keycloak makes three
authorization decisions:

```mermaid
sequenceDiagram
    participant A as alice (app)
    participant KC as Keycloak
    participant P as Planner agent
    participant G as Gateway (PEP)
    participant API as documents-api

    A->>KC: 1. Login, scope delegation:client:planner
    Note over KC: Decision 1, DELEGATION<br/>may the planner act for alice?
    KC-->>A: alice's token (may_act: planner)
    A->>P: give the task and alice's token
    P->>KC: 2. Token exchange: alice's token, for documents-api
    Note over KC: Decision 2, EXCHANGE<br/>may the planner get a documents-api token<br/>for alice, with these scopes?
    KC-->>P: new token (aud: documents-api, act: planner)
    P->>G: 3. GET /documents/document-1
    G->>KC: AuthZEN evaluation
    Note over KC: Decision 3, ACCESS<br/>may alice (via the planner) read document-1?
    KC-->>G: decision true / false
    G->>API: forward if true
```

| | 1. Delegation | 2. Exchange | 3. Access (AuthZEN) |
|---|---|---|---|
| **Question** | May X act for the user? | May client A get a token for B or C? | May the subject do this action on this resource? |
| **When** | alice's token is issued | The planner calls the token endpoint | Each API or tool call |
| **Keycloak today** | FGAP v2 `delegate` permission | Only `aud`, consent, scopes: **no permission** | Authorization Services permissions |
| **Cedar hook** | Cedar policy on FGAP v2 `delegate` (untested), or checked again at the exchange | Client policy executor at `TOKEN_EXCHANGE_RESPONSE` (26.8) | Cedar policy type, **done** |
| **Principal** | The actor: `Keycloak::Client` (planner) | The requester: `Keycloak::Client` (planner) | The subject: `Keycloak::User` or `Keycloak::Client` |
| **Action** | `delegate` | `token-exchange` | Your scopes: `read`, `write`, `call` |
| **Resource** | The user: `Keycloak::User` (alice) | The audience: `Keycloak::Client` (`documents-api`) | Your resources: `Documents::Document`, `Mcp::Tool` |
| **Context** | | `user`, `scopes`, `requested_token_type`, `actor` | What the PEP sends: `acr`, `amr`, `scope`, `agent` |
| **Status** | Design | Design (decisions 1 and 2) | Built, tested |

The same rule at three levels, "the planner may only read documents, and only for readers":

```cedar
// 1. Delegation: the planner may act for document readers
permit (principal == Keycloak::Client::"planner", action == Keycloak::Action::"delegate", resource is Keycloak::User)
when { resource in Keycloak::Role::"document-reader" };

// 2. Exchange: the planner may get a documents-api token for a reader, read scope only
permit (principal == Keycloak::Client::"planner", action == Keycloak::Action::"token-exchange", resource == Keycloak::Client::"documents-api")
when { context.user in Keycloak::Role::"document-reader" && ["documents:read"].containsAll(context.scopes) };

// 3. Access (built): document readers may read documents
permit (principal in Keycloak::Role::"document-reader", action == Documents::Action::"read", resource is Documents::Document);
```

- Delegation decides **who** the agent may represent; exchange decides **which APIs and scopes** its
  tokens may have; access decides **each call**.
- Shared by the three: the `Keycloak` namespace (users, clients, roles resolved from Keycloak), the engine,
  validation, caches, fail closed behavior and decision logs.
- 1 and 2 act on Keycloak's own entities, so `delegate` and `token-exchange` belong in the built in `Keycloak`
  namespace. 3 acts on your entities, from each resource server's schema.

| Topic | Status |
|---|---|
| 3. Access with AuthZEN | Built |
| 2. Exchange: hook at `TOKEN_EXCHANGE_RESPONSE`, Keycloak 26.8 | Decided (decision 1) |
| 2. Exchange: requester as principal, audience as resource, user in context | Decided (decision 2) |
| Where the policies for 1 and 2 are stored | Open |
| 1. Delegation: Cedar at issuance (FGAP v2), at the exchange, or both | Open; FGAP v2 needs a runtime test |
| Feature request to Keycloak: a built in executor that evaluates any policy type | Open |

## 2. How Keycloak Decides Token Exchange Today

### 2.1 Two different "V2"

Two unrelated Keycloak features share the version label:

| Name | What it is |
|---|---|
| **FGAP v2** (fine grained admin permissions v2) | Who may *administer* users, clients, groups and roles |
| **Token exchange V2** (standard token exchange) | How a client exchanges one token for another |

Token exchange versions:

| | Legacy (V1) | Standard (V2) |
|---|---|---|
| Feature | `token-exchange:v1` (deprecated) | `token-exchange-standard`, default since 26.2 |
| Authorization | FGAP v1 `token-exchange` permission on the target client | Requester in the subject token's `aud`, consent, client policies |
| FGAP v2 | Not supported, and no plan to add it | Not used, except for delegation |

### 2.2 FGAP v2 and the `admin-permissions` client

1. An admin enables "Admin Permissions" in the realm settings.
2. Keycloak creates a client `admin-permissions` with Authorization Services enabled
   (`realm.getAdminPermissionsClient()`).
3. It is managed from the realm's **Permissions** menu, a view over this client, not from the Clients list.
4. Everything created there is stored in that client's Authorization Services:
   - **resource types**, fixed by Keycloak: Users, Clients, Groups, Roles, Organizations
     (`AdminPermissionsSchema`);
   - **scopes**, fixed per type: `view`, `manage`, `impersonate`, `delegate`, and others;
   - **permissions**, created by the admin: a type, scopes, and optionally specific resources;
   - **policies**, created by the admin: user, role, client, group, and others.
5. On an admin action, Keycloak evaluates these permissions with the Authorization Services engine, the
   same engine that runs Cedar policies.

Example: helpdesk may manage the users of the "sales" group.

1. Permission on type Users, scope `manage`, for the members of "sales", with a policy "role helpdesk".
2. A helpdesk admin opens a sales user in the console.
3. Keycloak calls `UserPermissionsV2.canManage(user)`, which evaluates the permission on `admin-permissions`.
4. Allowed: the admin can edit the user. For a user outside "sales": denied.

**Custom policy types are accepted.** `AdminPermissionsSchema.isSupportedPolicyType` (26.8) rejects only the
`resource` type, so a `cedar` policy can be created on `admin-permissions` and attached to an FGAP v2
permission such as `delegate`. Read in the code, not yet tested at runtime.

### 2.3 Which flow uses which permission

| Flow | Uses FGAP v2? | When |
|---|---|---|
| Standard token exchange V2 (plain exchange) | **No** | Only `aud`, consent, scopes and client policies |
| Delegation (preview, built on token exchange V2) | **Yes**, scope `delegate` on Users | When the **subject's token is issued** with the `delegation:...` scope, not at the exchange |
| Legacy token exchange V1 (deprecated) | No, it uses **FGAP v1** | At the exchange, through a `token-exchange` permission on the target client |

So, with today's Keycloak:

1. A plain exchange (the planner exchanges alice's token for `documents-api`) runs **no permission**.
2. Delegation runs one FGAP v2 permission, `delegate` ("may the planner act for alice?"), before the
   exchange.
3. The only fine grained exchange control Keycloak had was FGAP v1, deprecated together with V1.

This is the gap: plain exchange V2 has no permission model, and Keycloak does not plan one in FGAP v2,
because FGAP is about administration.

### 2.3.1 Why V2 does not use Keycloak's own policies

**A Keycloak policy never runs on its own: it runs only when a permission uses it.** Permissions exist in
two places only:

| Place | Protects | Evaluated by |
|---|---|---|
| **A. Admin permissions** (FGAP, the `admin-permissions` client) | Administration: managing users, clients, roles | Admin Console and Admin API |
| **B. A client's Authorization Services** (for example `documents-api`) | Access to that client's resources (`document-1`, tools) | AuthZEN endpoint, UMA, entitlement API |

**What happened with token exchange**

1. V1: Keycloak needed a permission for "may the planner get a token for `documents-api`?" and put it in
   **A** (FGAP v1 `token-exchange` permission on the target client). (Verified: docs)
2. V2 (26.2): Keycloak decided getting a token is not administration and removed it from **A**. The
   [26.2 upgrading guide](https://docs.redhat.com/en/documentation/red_hat_build_of_keycloak/26.2/html-single/upgrading_guide/index)
   says token exchange "is conceptually not really an 'admin' permission"; the
   [token exchange guide](https://www.keycloak.org/securing-apps/token-exchange) adds there is no plan to
   add exchange permissions to FGAP v2. (Verified: docs)
3. It was not moved to **B**. That would have required defining "a token for `documents-api`" as a resource
   in `documents-api`'s Authorization Services and evaluating it during the exchange. Neither exists.
   (Verified: no such evaluation in `StandardTokenExchangeProvider`, 26.8 source)
4. Result: no permission is evaluated during a plain exchange, so there is nothing to attach a policy to.
   The policies exist and work; no feature calls them for an exchange.
5. V2 relies on standard rules instead (requester in the subject token's `aud`, `audience` can only narrow)
   and leaves extra restrictions to client policies. Richer permissions were proposed in
   [#35507](https://github.com/keycloak/keycloak/issues/35507) (closed after the 26.2 rewrite); the client
   policies follow up [#38315](https://github.com/keycloak/keycloak/issues/38315) is in the backlog.
   (Verified: issues)

Why step 3 was not built is not explained by Keycloak. Likely reading (Inference): the 26.2 goal was a
simple, fully supported RFC 8693 exchange, with extra restrictions deferred to client policies.

**The exception: delegation uses an admin permission**

- Verified (26.8 source): delegation uses FGAP v2, resource type **Users**, scope **`delegate`**
  (`UserPermissionsV2.canDelegate`); in `AdminPermissionsSchema`, `delegate` sits next to `impersonate`.
  It runs when the subject's token is issued (scope `delegation:client:...`), not during the exchange.
- Why it is consistent (Inference): the two questions protect different things.
  - Exchange, "may the planner get a token **for `documents-api`**?", protects a client (the audience);
    Keycloak says this is not administration.
  - Delegation, "may the planner **act as alice**?", protects a user. Acting as a user has always been an
    admin permission on users (`impersonate`); delegation is a lighter form of it.
- So Keycloak uses admin permissions when the question is about a user being acted for, and nothing when it
  is about a client being the audience.

**Consequence for this project: one principle for the three decisions**

| Decision | Keycloak permission exists? | Where policies attach | Cedar |
|---|---|---|---|
| 1. Delegation: may the planner act for alice? | **Yes**: FGAP v2 `delegate` on Users | Any policy on that permission | One possible type (code accepts it, **Untested**) |
| 2. Exchange: may the planner get a token for `documents-api`? | **No** | Nowhere today; our executor adds a permission in `documents-api`'s Authorization Services (opt in) | One possible type (**Proposal**) |
| 3. Access: may alice read `document-1`? | **Yes**: the resource server's permissions | Any policy on that permission | One possible type (**Built**) |

Keycloak permissions decide, the admin chooses the policy type, and Cedar is one of them. Only exchange
needs something new, because it is the only decision without a permission. The feature request follows
from it: V2 rightly removed the admin based exchange permissions, but nothing replaced them; here is a non
admin permission model that uses the policies Keycloak already has.

### 2.4 Standard exchange, step by step (Keycloak 26.8)

Example: the planner agent exchanges alice's token for `documents-api`.

**Keycloak, grant type** (`TokenExchangeGrantType.process`)

1. Authenticates the requester client (the planner).
2. Triggers the client policy event `TOKEN_EXCHANGE_REQUEST` (`TokenExchangeRequestContext`). At this point
   the subject token is a raw string, **not yet verified**.

**Keycloak, provider** (`StandardTokenExchangeProvider`)

3. Verifies the subject token: signature, expiry, session, and that the planner is in its `aud`.
4. Resolves the audiences and scopes of the new token.
5. `validateConsents`: alice has consented to the requested scopes, when consent is required.
6. `responseBuilder...generateAccessToken()`: the new token is built in memory, not signed or sent.
7. `checkRequestedAudiences`: the requested audiences are in the new token.
8. Triggers `TOKEN_EXCHANGE_RESPONSE` (`TokenExchangeResponseContext`, **since 26.8**) with the
   `ClientSessionContext` (verified user, requester client, granted scopes) and the response builder
   (final `aud`). An executor that throws `ClientPolicyException` stops the exchange: Keycloak logs
   `CLIENT_POLICY_ERROR`, returns the error, and removes the client session created by the request.
9. Only if step 8 passes: the token is signed and returned.

### 2.5 Delegation (preview feature `token-exchange-delegation`)

Example: alice lets the planner agent act for her.

**Setup, done once by Keycloak** (`OIDCLoginProtocolFactory.addClientDelegationClientScope`)

1. Keycloak creates a client scope for client delegation, marked as a **parameterized scope**: its name
   is followed by a value, as in `delegation:client:<client id>`.
2. The client scope has the attribute `PARAMETERIZED_SCOPE_TYPE = client-delegation`, which names the
   provider that validates the value. A second client scope, for user delegation, has type `user-delegation`.
3. It always asks for consent, and its mappers write `may_act` (and the audience) into the token.

**When alice gets her token** (`ClientScopeAuthorizationRequestParser.getMatchingClientScope`)

1. alice's app requests the scope `delegation:client:<planner client id>`.
2. Keycloak matches the parameterized client scope and extracts the value: the planner's client id.
3. It reads `PARAMETERIZED_SCOPE_TYPE` (`client-delegation`) and loads that provider,
   `ClientDelegationScopeType`.
4. The provider runs `validateParameterWithUser(alice, scope, "<planner client id>")`:
   1. `resolveUser` finds the planner client: enabled, with a service account.
   2. It builds an FGAP v2 evaluator whose identity is the **planner's service account**.
   3. It calls `canDelegate(alice)`: the **FGAP v2 permission** on Users with scope `delegate`,
      "may the planner act for alice?".
5. Allowed: the scope is kept, alice consents, and her token carries `may_act` for the planner.
6. Denied: `InvalidScopeParameterException`; the parser logs a warning and **drops the scope**. alice still
   gets a token, without `may_act`, so a later exchange by the planner fails.

The FGAP v2 check comes from the client scope's type attribute, not from the text of the scope.

**When the planner exchanges alice's token** (`TokenExchangeDelegationProvider`)

1. The planner sends alice's token as `subject_token` and its own as `actor_token`.
2. Keycloak checks that the actor matches `may_act`; no permission runs here.
3. Step 8 of section 2.4 (`TOKEN_EXCHANGE_RESPONSE`) still runs; the token is issued with an `act` claim.

### 2.6 Extension points

| Point | Version | When | What it sees | Fit for Cedar |
|---|---|---|---|---|
| `TOKEN_EXCHANGE_REQUEST` executor | 26.x | Exchange, before verification | Requester client, raw request parameters | Poor: the subject token is not verified yet |
| `TOKEN_EXCHANGE_RESPONSE` executor | 26.8+ | Exchange, last check before issuing | Verified user, requester, actor, granted scopes, final audiences | Good, for plain and delegated exchange |
| FGAP v2 `delegate` permission | 26.8+, preview | Subject token issuance | The actor (identity) and the delegated user | Possible: the code accepts custom policy types (section 2.2); untested |
| `ParameterizedScopeTypeProvider` SPI | 26.8+ | Subject token issuance | The user, the scope value (the actor), the client session | Possible: a custom type such as `cedar-delegation`; the Admin API only checks that the provider exists; untested |

## 3. Research: Prior Work

### 3.1 Keycloak project

- [#35507 Token exchange permissions](https://github.com/keycloak/keycloak/issues/35507) (2024, milestone
  26.2): proposed richer exchange permissions on Authorization Services (by scope, token type, client type,
  requester side), including token exchange context in the evaluation context. Closed as not planned in
  March 2025 after the V2 rewrite, pointing to client policies.
- [#38315 Client policies for token exchange](https://github.com/keycloak/keycloak/issues/38315): the
  follow up. Restrictions on exchange are to be client policies (restrict audiences, restrict requested
  token type). Open, no milestone, "not big priority".
- [Token exchange guide](https://github.com/keycloak/keycloak/blob/main/docs/guides/securing-apps/token-exchange.adoc):
  FGAP is not needed for standard exchange; FGAP v2 has no token exchange permissions and none are planned;
  delegation permissions require FGAP v2.

### 3.2 Executors at the same hook (examples to follow)

**Keycloak itself: `RejectMayActClaimExecutor`** (the `may-act` executor, 26.8; Verified: source)

- A built in client policy executor that runs on token response events (`AbstractTokenResponseContext`),
  which `TOKEN_EXCHANGE_RESPONSE` is one of.
- Inside the executor it **evaluates an FGAP v2 permission**:
  `AdminPermissions.evaluator(session, realm, realm, admin).users().canDelegate(user)`, and throws
  `ClientPolicyException` on deny.
- So Keycloak's own code already evaluates an Authorization Services permission from an executor at token
  response time. This is the closest precedent for phase 0 Q1.
- `GrantTypeCondition` matches both `TOKEN_EXCHANGE_REQUEST` and `TOKEN_EXCHANGE_RESPONSE` for the
  `token-exchange` grant (Verified: source), so the realm client policy needs only the built in condition.

**[sventorben/keycloak-restrict-client-auth](https://github.com/sventorben/keycloak-restrict-client-auth)**
(MIT, about 450 stars, active; Verified: source on GitHub)

- Executor `restrict-client-auth-enforce` (`EnforceAccessClientPolicyExecutor`) handles
  `TOKEN_EXCHANGE_RESPONSE` since [PR #538](https://github.com/sventorben/keycloak-restrict-client-auth/pull/538)
  (merged October 2026, requires 26.8): it checks the requester and every audience client in
  `Constants.REQUESTED_AUDIENCE_CLIENTS`, for the user of the session, and throws `403 access_denied`.
- It has a **policy based access provider** (`PolicyBasedAccessProvider`), almost the same mechanism as
  this proposal:
  1. **opt in by resource:** a client is restricted only if its own Authorization Services has a resource
     named `Keycloak Client Resource`;
  2. evaluates it with `new ResourcePermission(resource, emptyList(), resourceServer)`,
     `new UserModelIdentity(realm, user)`, `new DefaultEvaluationContext(identity, session)` and
     `authorization.evaluators().from(...).evaluate(new EvaluationDecisionCollector(...))`;
  3. permits only if every result is `PERMIT`; no result means deny.
- **Pitfall it handles:** it wraps the resource server in `EnforcingResourceServer`, which forces the
  `ENFORCING` mode. Otherwise Keycloak permits everything in mode `DISABLED`, and resources without
  permissions in mode `PERMISSIVE`. This project does not force the mode: the audience's configured mode
  applies (decision 3).
- Differences from this proposal: the identity is the **user** (may this user use the client), not the
  requester; no custom context attributes, so no runtime facts such as scopes.

[h3xcat/keycloak-client-access-gate](https://github.com/h3xcat/keycloak-client-access-gate): executor gating
the requester and audience clients, fail closed; fixed rules.

Correction: an earlier version of this section said none of these use policies. restrict-client-auth does,
through Authorization Services; none uses a policy engine such as Cedar or passes exchange context.

### 3.3 Policy engines and token exchange outside Keycloak

- [AWS: Cedar in multi agent AI chains](https://aws.amazon.com/blogs/security/enforce-least-privilege-authorization-in-multi-agent-ai-chains-using-cedar/)
- [OPA/Rego as the decision point for agents](https://tianpan.co/blog/2026/04/25/policy-as-code-agent-permissions-opa-rego)

Both use RFC 8693 exchange to carry the delegation, and evaluate the policy **after** the exchange, at each
tool call. Neither decides whether the exchange itself may happen.

### 3.4 Conclusion

- Keycloak's direction for exchange restrictions is client policies; the known extension uses
  `TOKEN_EXCHANGE_RESPONSE` on 26.8.
- No one decides the exchange itself with a policy engine. A Cedar executor would deliver the fine grained
  rules #35507 asked for, as policies instead of fixed options.
- Cedar in FGAP v2 has no precedent and is limited to delegation.

### 3.5 Precedent: V1 exchange permissions, and their removal in Keycloak 27

**How V1 decided "may client A exchange for client B"** (Verified: `ClientPermissions.canExchangeTo`, FGAP
v1, still shipped in 26.8)

1. When an admin enabled "Permissions" on target client B, Keycloak created a resource
   `client.resource.<B id>`, and a permission
   `token-exchange.permission.client.<B id>`.
2. The admin attached any policy to that permission (usually a client policy naming A).
3. On each exchange, `canExchangeTo(A, B)`:
   1. finds the resource; if missing, the exchange is denied;
   2. finds the permission and its policies;
   3. builds the identity from the requester client itself (`new ClientModelIdentity(session, A, token)`);
   4. builds a `DefaultEvaluationContext` and adds the requester's `client_id` as a context attribute;
   5. evaluates the permission: allow or deny.

| | V1 (Keycloak, deprecated) | This proposal |
|---|---|---|
| Resource representing "tokens for B" | `client.resource.<B id>` | Opt in resource |
| Stored in | The admin resource server (`realm-management`) | **B's own** Authorization Services |
| Policies | Any type | Any type, Cedar included |
| Identity | The requester client (`ClientModelIdentity`) | The requester's service account (`UserModelIdentity`) |
| Context | Requester `client_id` only | Requester, user, scopes, token type, actor |
| Without configuration | Denied | Default V2 behavior (opt in) |

The mechanism (a resource for "tokens for B", a permission on it, any policy, the requester as identity) is
Keycloak's own design. This proposal changes what Keycloak objected to: the permission moves out of the admin
model into B's own Authorization Services, and the context carries the facts needed for runtime decisions.
V1 is used here as precedent only; nothing in the design calls V1 code.

**Removal in Keycloak 27** (Verified:
[Keycloak blog, 19 November 2026](https://www.keycloak.org/2026/11/fgap-v1-removal))

1. FGAP v1 will be removed in Keycloak 27, the next major release (no date given).
2. Token exchange V1 will be removed with it, because it depends on FGAP v1.
3. Replacements: FGAP v2 and standard token exchange V2, default since 26.2; no automatic migration.
4. Keycloak asks for blocking gaps to be reported in
   [#44122](https://github.com/keycloak/keycloak/issues/44122) before the removal. The gaps it lists are
   about group and user administration; none is about exchange permissions.

**Consequences**

- In Keycloak 27 the gap becomes total: the V1 fallback ("only client A may get tokens for B", with any
  policy) disappears, and V2 offers only static mechanisms (section 1.1).
- #44122 is an open feedback window for exactly this input: "removing V1 removes the only policy based
  control over token exchange; V2 has no replacement". A lighter first step than a feature request, and the
  answer shows whether a feature request has a chance.
- Identity: `ClientModelIdentity` is used only by FGAP v1 classes (`ClientPermissions`, `UserPermissions`,
  `IdentityProviderPermissions`; Verified: 26.8 source) and may be removed in 27, so the design does not
  depend on it. `UserModelIdentity` (in `keycloak-server-spi-private`) is used by FGAP v2 and is safe. The
  requester's service account is the identity, matching `CedarPrincipalResolver` (service account to
  `Keycloak::Client`). Requesters without a service account: require one, or write a small identity class
  of our own (open detail).

## 4. Options for Cedar, per Case

Two cases, two questions:

| Case | Question | Example |
|---|---|---|
| **Exchange** | May client A exchange a token for B or C? | May the planner exchange alice's token for `documents-api`, with scope `documents:read`? |
| **Delegation** | May X act for the user? | May the planner act for alice (`may_act`, then `act`)? |

Each case has two moments where Keycloak could ask Cedar:

| Moment | Exchange | Delegation |
|---|---|---|
| Subject token issuance (alice logs in) | Not applicable | Keycloak decides here today (FGAP v2 `delegate`) |
| Exchange (the planner calls the token endpoint) | Keycloak decides only `aud`, consent, scopes | Keycloak checks only `may_act` |

### 4.1 Exchange: "client A may exchange for B or C"

| Option | How | Available | Pros | Cons |
|---|---|---|---|---|
| **E1** Our executor at `TOKEN_EXCHANGE_RESPONSE` | Client policy executor `cedar` evaluates Cedar policies: principal requester, action `token-exchange`, resource each audience | Now (26.8) | Verified facts; Keycloak's direction (client policies); precedent (restrict-client-auth) | Our own executor; policy location to decide |
| **E2** Built in authorization executor (feature request) | Keycloak evaluates Authorization Services permissions of a configured resource server, with the exchange facts in the evaluation context; any policy type | Future | No custom executor; every policy type, Cedar included; benefits all Keycloak users | Depends on Keycloak accepting and shipping it |
| E3 Executor at `TOKEN_EXCHANGE_REQUEST` | Same as E1, earlier | Now | Works before 26.8 | Subject token not verified: rejected |

### 4.2 Delegation: "X may act for the user"

| Option | Moment | How | Available | Pros | Cons |
|---|---|---|---|---|---|
| **D1** Cedar policy on the FGAP v2 `delegate` permission | Issuance | A `cedar` policy on `admin-permissions`, attached to the Users `delegate` permission | Now, untested | Keycloak's own model; replaces the decision, does not add to it; consent and `may_act` unchanged | FGAP is admin authorization; schema for a Keycloak managed resource server; runtime support unverified |
| D2 Custom scope type `cedar-delegation` | Issuance | A `ParameterizedScopeTypeProvider` that asks Cedar instead of FGAP v2, set on the delegation client scope | Now, untested | Direct decision, no FGAP | Replaces Keycloak's provider: must copy its checks (`resolveUser`, pinned identity) and follow its changes; a denial silently drops the scope |
| **D3** Our executor at `TOKEN_EXCHANGE_RESPONSE` (same as E1) | Exchange | Action `delegate` (or `exchange` with `context.actor`), principal the actor | Now (26.8) | One executor and one policy set for both cases; verified facts | Adds to Keycloak's `delegate` check, does not replace it: FGAP v2 must still allow the delegation at issuance |
| D4 Feature request (part of E2) | Exchange | The built in executor also passes the actor | Future | Same as E2 | Same as E2 |

### 4.3 Reading the options together

- One executor at `TOKEN_EXCHANGE_RESPONSE` (E1 + D3) covers both cases at exchange time, with the same
  model: the requester or actor is the principal, the audience is the resource, the user is in the context.
- Delegation has a second, earlier decision (issuance) that only FGAP v2 or a scope type can make. With D3
  alone, FGAP v2 stays the coarse gate ("the planner may act for sales users") and Cedar the fine rule
  ("only for `documents-api`, only with `documents:read`").
- The feature request (E2 + D4) asks Keycloak for the same executor built in, so policies move unchanged.

## 5. Decisions

| # | Decision | Status |
|---|---|---|
| 1 | Cedar decides standard exchange through a client policy executor at `TOKEN_EXCHANGE_RESPONSE`, so it only sees facts Keycloak has verified. This event exists since Keycloak 26.8, which becomes the minimum version as a consequence. Delegation through FGAP v2 is a possible later step, after a test. | **Decided** |
| 2 | The requester is the principal (`Keycloak::Client`), the action is `token-exchange`, the resource is the audience client (`Keycloak::Client`). The subject user goes in the context as `context.user` (`Keycloak::User`, with roles and groups), with `scopes` and `requested_token_type`. Policies read as "this client may exchange this kind of user's token for that audience". | **Decided** |
| 3 | The audience's policy enforcement mode applies to token exchange as configured, like any other permission of that resource server: `ENFORCING` denies without a matching permission, `PERMISSIVE` allows without one, `DISABLED` allows every exchange. The admin decides; the mode is shared with AuthZEN, which must be documented. No `EnforcingResourceServer` wrapper. | **Decided** |

## 6. Draft Design (to be confirmed)

### 6.1 Flow

Example: the planner agent exchanges alice's token for `documents-api` with scope `documents:read`.

**Keycloak**

1. Runs steps 1 to 7 of section 2.4.
2. Finds the client policies whose conditions match (for example grant type `token-exchange`) and calls
   the `cedar` executor with `TokenExchangeResponseContext`.

**Cedar executor**

3. Loads the schema and the policies (location: open question 2).
4. Builds the principal from the requester client: `Keycloak::Client` (the planner), with its roles.
5. Builds one Cedar request per audience client of the new token: resource `Keycloak::Client`
   (`documents-api`), action `token-exchange` (name: open question 3).
6. Builds the context from verified facts only: the subject user (`Keycloak::User` alice), granted scopes,
   requested token type, the client the subject token was issued to, and the actor for delegation.
7. Evaluates with the shared caches. Any deny or error throws `ClientPolicyException` (`access_denied`).

**Keycloak**

8. On exception: returns the error and removes the client session. Otherwise signs and returns the token.

### 6.2 Reused from the AuthZEN provider

- Principal resolution for users and clients, built in `Keycloak` namespace
- Schema parsing and the content hash caches
- Strict validation, fail closed behavior and decision logging

## 7. Phase 0: Runtime Experiment

A small experiment to check, on a real Keycloak, what has so far only been read in code. Nothing is built
for users yet.

### 7.1 Goal

Two yes/no questions:

- **Q1 (exchange):** can a client policy executor, at `TOKEN_EXCHANGE_RESPONSE`, evaluate a permission of
  the audience's Authorization Services with custom context, and stop the exchange on deny, with **both** a
  normal Keycloak policy and a Cedar policy?
- **Q2 (delegation):** does Keycloak accept and run a **Cedar policy on the FGAP v2 `delegate`
  permission**?

Q1 decides whether the exchange design works. Q2 decides whether Cedar can also control delegation through
Keycloak's own model.

### 7.2 What is built (minimal, throwaway quality)

1. **An executor** (about 100 lines, same jar):
   1. reads the requester, the user, the scopes and the audiences from `TokenExchangeResponseContext`;
   2. for each audience, looks for a resource `token-exchange` in its Authorization Services; if missing,
      does nothing;
   3. builds `DefaultEvaluationContext(new UserModelIdentity(realm, <requester service account>),
      {user, scopes, requested_token_type}, session)`;
   4. evaluates the permission on that resource; on deny, throws `ClientPolicyException` (`access_denied`).
2. **Minimal Cedar support:** `Keycloak::Action::"token-exchange"` and the context fields, enough for one policy.
3. **Follow the examples in section 3.2:** the evaluation code of `PolicyBasedAccessProvider`
   (restrict-client-auth), with two changes: the identity is the requester's service account, and the
   `DefaultEvaluationContext` carries the exchange facts. The audience's configured enforcement mode applies
   (decision 3). Take the audiences from the built token (`responseBuilder.getAccessToken().getAudience()`), so both
   explicit `audience` requests and audiences from the requester's configuration are checked.


### 7.3 Test setup (Keycloak 26.8, demo realm)

1. Clients: the planner (confidential, service account, standard token exchange on); `documents-api` (the
   audience); `billing-api` (an audience that does **not** opt in).
2. alice's token contains the planner in `aud` (audience mapper on the app she logs into).
3. Realm client policy: condition grant type `token-exchange`, profile with the executor.
4. In `documents-api`: resource `token-exchange`, and a permission, tested twice:
   - **run A:** with a Keycloak **client policy** "only the planner";
   - **run B:** with a **Cedar policy**: planner, readers only, `documents:read` only.

### 7.4 Test cases and expected results

| # | Exchange | Run A (client policy) | Run B (Cedar) |
|---|---|---|---|
| 1 | planner, alice's token, for `documents-api`, `documents:read` | allowed | allowed |
| 2 | another client, same request | denied | denied |
| 3 | planner, for `documents-api`, `documents:write` | allowed (the policy does not look at scopes) | **denied** (context) |
| 4 | planner, bob's token (not a reader) | allowed | **denied** (context) |
| 5 | planner, for `billing-api` (no opt in) | allowed: default V2 behavior | allowed: default V2 behavior |

Rows 3 and 4 show Cedar deciding at runtime on context with the same setup; row 5 shows the opt in is safe.

**Q2:** in the `admin-permissions` client, attach a Cedar policy to the Users `delegate` permission, request
alice's token with `delegation:client:<planner>`, and check that `may_act` appears when Cedar allows and is
missing when it denies.

### 7.5 What we learn

| Result | Meaning |
|---|---|
| Q1 works in both runs | Design confirmed; phase 1 builds it properly |
| Q1 works with the client policy but not with Cedar | The issue is in our Cedar provider; fixable |
| Q1 fails | The evaluation path behaves differently than the code suggests; stop and rethink before building |
| Q2 works | Cedar can control delegation with no new code |
| Q2 fails | Delegation stays on Keycloak's built in policies; exchange is unaffected |

### 7.6 What phase 0 is not

- Not tested or documented for users, not released; it lives in a branch.
- No configuration options, no performance work, no handling of every edge case.
- Effort (Q1): two to three hours if the code behaves as read. The executor follows existing examples
  (section 3.2), and the setup reuses `tests/bootstrap.sh` (`create_client`, `create_policy`,
  `create_permission`, and the `create_tool` pattern for the opt in resource). New in the script: the realm
  client policy (two `kcadm update` calls with JSON), the planner's standard token exchange switch, an
  audience mapper, a Keycloak client policy for run A, and `billing-api`.
- Effort (Q2): uncertain, because the delegation scope always requires consent, so alice may need an
  interactive browser login.

It also gives something concrete to show the maintainers: "here is a working prototype; does this direction
fit yours?"

## 8. Open Questions

0. The feature request to Keycloak (the ideal track). Proposed: a built in "authorization" client policy
   executor that evaluates the Authorization Services permissions of a configured resource server at
   `TOKEN_EXCHANGE_RESPONSE`, with the exchange facts in the evaluation context and any policy type
   (Cedar included). Our own executor is the "now" track and mirrors it, so policies move unchanged.
1. Whether the AuthZEN part also moves to Keycloak 26.8, so the project has one minimum version.
2. Where the token exchange schema and policies live: realm level, the requester client, or the audience
   client.
3. Action name for delegation (`delegate`), if delegation is added later.
4. Several audiences: all must be allowed, or deny only the disallowed ones.
5. Which facts go in the context, and which token claims are trusted.
6. Executor configuration: options in the client policy (for example which policy set to use).
7. Delegation: confirm at runtime that a Cedar policy works on the FGAP v2 `delegate` permission (the code
   accepts custom policy types, see section 2.2).
8. Tests: unit tests and an e2e exchange case in the demo.

## 9. Design Rules: Mistakes Not to Repeat

### 9.1 The requester is a client: model it as a client (`ClientModelIdentity`), never as a user

**The mistake.** The phase 0 executor evaluated the audience's permissions with the requester's **service
account user** (`UserModelIdentity`) as identity. The requester of a token exchange is a **client**. The
reason given was "`ClientModelIdentity` is FGAP v1 code, removed in Keycloak 27": an assumption that was
never checked.

**The facts (checked in the Keycloak 26.8 jars).** `org.keycloak.authorization.common.ClientModelIdentity`
is what Keycloak's current features use for a client subject: the AuthZEN endpoint (`AuthZenResource`,
`new ClientModelIdentity(session, client)`) and FGAP v2 (`fgap/ClientPermissions`, `fgap/UserPermissions`).
It takes the client UUID as id and the service account's roles when there is one; without a service
account it has no roles and does not fail.

**The impact.**
- Every requester without a service account was always denied on opted in audiences, a requirement that
  Keycloak's standard token exchange does not have (it needs only a confidential client with standard
  token exchange enabled).
- Requesters with a service account decided correctly only by accident: Cedar resolved the service account
  back to its client. The demo agents all have one, so the e2e tests passed and hid the mistake.
- When the limit was found, a new custom `Identity` class (about 30 lines) was proposed instead of checking
  the original assumption.

**The rules.**
1. Model each party as what it is: a client is a `ClientModel` (`ClientModelIdentity`), a user is a
   `UserModel` (`UserModelIdentity`). Never stand in one for the other.
2. Before choosing or rejecting a Keycloak class, check how Keycloak's own current features (AuthZEN, FGAP
   v2) do the same thing, in the jars, and cite where. "It is old code" is a claim to verify, not a reason.
3. When a design produces a limit Keycloak itself does not have, question the design before adding code
   around the limit.
4. Test the cases the demo does not cover by default: here, a requester without a service account.
