package com.twogenidentity.keycloak.authorization.exchange;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.EnvironmentDependentProviderFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.services.clientpolicy.ClientPolicyEvent;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProviderFactory;

import java.util.Arrays;
import java.util.List;

public class TokenExchangePermissionExecutorFactory
        implements ClientPolicyExecutorProviderFactory, EnvironmentDependentProviderFactory {

    private static final Logger logger = Logger.getLogger(TokenExchangePermissionExecutorFactory.class);

    public static final String PROVIDER_ID = "token-exchange-permission-enforcer";

    /**
     * True from Keycloak 26.8, which has the {@code TOKEN_EXCHANGE_RESPONSE} event. Matched by name, so this
     * class also loads on 26.7; there the executor is not registered and the executor class is never loaded.
     */
    @Override
    public boolean isSupported(Config.Scope config) {
        boolean supported = Arrays.stream(ClientPolicyEvent.values())
                .anyMatch(e -> e.name().equals("TOKEN_EXCHANGE_RESPONSE"));
        if (!supported) {
            logger.warnf("Client policy executor '%s' disabled: this Keycloak version has no TOKEN_EXCHANGE_RESPONSE"
                    + " event (requires Keycloak 26.8 or later). Cedar policies and AuthZEN are not affected.",
                    PROVIDER_ID);
        }
        return supported;
    }

    @Override
    public ClientPolicyExecutorProvider create(KeycloakSession session) {
        return new TokenExchangePermissionExecutor(session);
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getHelpText() {
        return "On token exchange, evaluates the permissions of the resource '" + TokenExchangePermissionExecutor.RESOURCE
                + "' of each audience's Authorization Services, with the requester as identity."
                + " Audiences without that resource are not checked.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return List.of();
    }
}
