package com.twogenidentity.keycloak.authorization.exchange;

import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.OAuth2Constants;
import org.keycloak.OAuthErrorException;
import org.keycloak.authorization.AuthorizationProvider;
import org.keycloak.authorization.common.DefaultEvaluationContext;
import org.keycloak.authorization.common.ClientModelIdentity;
import org.keycloak.authorization.model.Resource;
import org.keycloak.authorization.model.ResourceServer;
import org.keycloak.authorization.permission.ResourcePermission;
import org.keycloak.authorization.policy.evaluation.DecisionPermissionCollector;
import org.keycloak.authorization.store.StoreFactory;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.representations.AccessToken;
import org.keycloak.representations.idm.ClientPolicyExecutorConfigurationRepresentation;
import org.keycloak.representations.idm.authorization.AuthorizationRequest;
import org.keycloak.representations.idm.authorization.Permission;
import org.keycloak.services.clientpolicy.ClientPolicyContext;
import org.keycloak.services.clientpolicy.ClientPolicyEvent;
import org.keycloak.services.clientpolicy.ClientPolicyException;
import org.keycloak.services.clientpolicy.context.TokenExchangeResponseContext;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider;

import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.keycloak.authorization.policy.evaluation.EvaluationContext.CLIENT_ID_ATTRIBUTE;

/**
 * Decides a standard token exchange with the permissions of each audience's Authorization Services.
 *
 * <p>Runs at {@code TOKEN_EXCHANGE_RESPONSE}: Keycloak has verified the subject token, resolved the
 * audiences and scopes and built the new token, but not signed it yet. For every audience client of the
 * new token whose Authorization Services has the opt in resource {@value #RESOURCE}, its permissions are evaluated with the requester as identity and the exchange facts
 * as context attributes; any policy type applies. Audiences without that resource are not checked, so
 * exchanges behave as in plain Keycloak until an audience opts in.
 *
 * <p>The audience's policy enforcement mode applies as configured, as for any other permission of that
 * resource server: {@code ENFORCING} denies without a matching permission, {@code PERMISSIVE} allows
 * without one, {@code DISABLED} allows every exchange.
 */
public class TokenExchangePermissionExecutor implements ClientPolicyExecutorProvider<ClientPolicyExecutorConfigurationRepresentation> {

    private static final Logger logger = Logger.getLogger(TokenExchangePermissionExecutor.class);

    public static final String RESOURCE = "token-exchange";

    /** Context attributes passed to the policies. */
    public static final String ATTR_USER = "user";
    static final String ATTR_SCOPES = "scopes";
    static final String ATTR_REQUESTED_TOKEN_TYPE = "requested_token_type";

    private static final String DENIED = "Token exchange denied by policy";

    private final KeycloakSession session;

    TokenExchangePermissionExecutor(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public String getProviderId() {
        return TokenExchangePermissionExecutorFactory.PROVIDER_ID;
    }

    @Override
    public void executeOnEvent(ClientPolicyContext context) throws ClientPolicyException {
        if (context.getEvent() == ClientPolicyEvent.TOKEN_EXCHANGE_RESPONSE) {
            enforce((TokenExchangeResponseContext) context);
        }
    }

    private void enforce(TokenExchangeResponseContext context) throws ClientPolicyException {
        RealmModel realm = session.getContext().getRealm();
        ClientModel requester = context.getClientSession().getClient();
        UserModel user = context.getClientSession().getUserSession().getUser();
        AccessToken token = context.getAccessTokenResponseBuilder().getAccessToken();

        Map<String, List<String>> attributes = new HashMap<>();
        // Keycloak's client policy type reads the requester from kc.client.id, which Keycloak sets only
        // for token based identities; FGAP v2 adds it the same way (UserPermissionsV2).
        attributes.put(CLIENT_ID_ATTRIBUTE, List.of(requester.getClientId()));
        // An app's own token (client credentials) has a service account, not a person: no user then.
        if (user.getServiceAccountClientLink() == null) {
            attributes.put(ATTR_USER, List.of(user.getId()));
        }
        attributes.put(ATTR_SCOPES, token.getScope() == null ? List.of()
                : Arrays.stream(token.getScope().split(" ")).filter(s -> !s.isBlank()).toList());
        String requestedTokenType = context.getParams().getFirst(OAuth2Constants.REQUESTED_TOKEN_TYPE);
        attributes.put(ATTR_REQUESTED_TOKEN_TYPE,
                List.of(requestedTokenType != null ? requestedTokenType : OAuth2Constants.ACCESS_TOKEN_TYPE));

        String[] audiences = token.getAudience() == null ? new String[0] : token.getAudience();
        for (String clientId : audiences) {
            ClientModel audience = realm.getClientByClientId(clientId);
            if (audience == null || audience.getId().equals(requester.getId())) {
                continue;
            }
            if (!permitted(requester, audience, attributes)) {
                logger.debugf("token exchange denied: requester=%s audience=%s user=%s",
                        requester.getClientId(), clientId, user.getUsername());
                throw new ClientPolicyException(OAuthErrorException.ACCESS_DENIED, DENIED, Response.Status.FORBIDDEN);
            }
        }
    }

    /** True when the audience has not opted in, or when its permissions permit the exchange. */
    private boolean permitted(ClientModel requester, ClientModel audience,
            Map<String, List<String>> attributes) {
        AuthorizationProvider authz = session.getProvider(AuthorizationProvider.class);
        StoreFactory store = authz.getStoreFactory();
        ResourceServer server = store.getResourceServerStore().findByClient(audience);
        if (server == null) {
            return true;
        }
        Resource resource = store.getResourceStore().findByName(server, RESOURCE);
        if (resource == null) {
            return true;
        }

        ResourcePermission permission = new ResourcePermission(resource, List.of(), server);
        // The requester is a client: the same identity Keycloak's AuthZEN endpoint uses for a client subject.
        DefaultEvaluationContext evaluationContext = new DefaultEvaluationContext(
                new ClientModelIdentity(session, requester), attributes, session);

        // The collector keeps only granted permissions: allowed means the token-exchange resource was granted.
        Collection<Permission> granted = authz.evaluators()
                .from(Set.of(permission), server, evaluationContext)
                .evaluate(new DecisionPermissionCollector(authz, server, new AuthorizationRequest()))
                .results();
        boolean allowed = granted != null && !granted.isEmpty();
        logger.debugf("token exchange %s: requester=%s audience=%s",
                allowed ? "permitted" : "denied", requester.getClientId(), audience.getClientId());
        return allowed;
    }
}
