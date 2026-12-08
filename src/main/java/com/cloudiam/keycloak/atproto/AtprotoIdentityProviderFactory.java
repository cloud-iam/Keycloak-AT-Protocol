package com.cloudiam.keycloak.atproto;

import org.keycloak.broker.provider.AbstractIdentityProviderFactory;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

import java.util.List;

public class AtprotoIdentityProviderFactory extends AbstractIdentityProviderFactory<AtprotoIdentityProvider> {

    public static final String PROVIDER_ID = "atproto";

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES = ProviderConfigurationBuilder.create()
            .property().name(AtprotoIdentityProviderConfig.CLIENT_NAME).label("Client name")
            .helpText("Name of your service on the user's consent screen. Defaults to the display name.")
            .type(ProviderConfigProperty.STRING_TYPE).add()
            .property().name(AtprotoIdentityProviderConfig.CLIENT_URI).label("Client URI")
            .helpText("Homepage shown on the consent screen. Must be on the same host as Keycloak.")
            .type(ProviderConfigProperty.STRING_TYPE).add()
            .property().name(AtprotoIdentityProviderConfig.LOGO_URI).label("Logo URI")
            .helpText("https:// URL of a logo shown on the consent screen.")
            .type(ProviderConfigProperty.STRING_TYPE).add()
            .property().name(AtprotoIdentityProviderConfig.TOS_URI).label("Terms of service URI")
            .helpText("https:// URL of your terms of service.")
            .type(ProviderConfigProperty.STRING_TYPE).add()
            .property().name(AtprotoIdentityProviderConfig.POLICY_URI).label("Privacy policy URI")
            .helpText("https:// URL of your privacy policy.")
            .type(ProviderConfigProperty.STRING_TYPE).add()
            .build();

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getName() {
        return "AT Protocol";
    }

    @Override
    public AtprotoIdentityProvider create(KeycloakSession session, IdentityProviderModel model) {
        return new AtprotoIdentityProvider(session, new AtprotoIdentityProviderConfig(model));
    }

    @Override
    public IdentityProviderModel createConfig() {
        return new AtprotoIdentityProviderConfig();
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG_PROPERTIES;
    }
}
