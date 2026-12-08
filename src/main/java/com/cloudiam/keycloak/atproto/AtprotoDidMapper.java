package com.cloudiam.keycloak.atproto;

import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAttributeMapperHelper;
import org.keycloak.protocol.oidc.mappers.OIDCIDTokenMapper;
import org.keycloak.protocol.oidc.mappers.UserInfoTokenMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.IDToken;

import java.util.ArrayList;
import java.util.List;

/**
 * Adds {@code atproto_did} / {@code atproto_handle} claims, read from the user's AT Proto identity provider link.
 * <p>
 * The link (not a user attribute) is the source of truth: Keycloak guarantees a DID is linked to at most one user
 * per provider, and unlinking removes the claim immediately. A copied attribute would go stale on unlink.
 */
public class AtprotoDidMapper extends AbstractOIDCProtocolMapper
        implements OIDCAccessTokenMapper, OIDCIDTokenMapper, UserInfoTokenMapper {

    public static final String PROVIDER_ID = "atproto-did-mapper";
    public static final String CLAIM_DID = "atproto_did";
    public static final String CLAIM_HANDLE = "atproto_handle";

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES = new ArrayList<>();

    static {
        OIDCAttributeMapperHelper.addIncludeInTokensConfig(CONFIG_PROPERTIES, AtprotoDidMapper.class);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayCategory() {
        return TOKEN_MAPPER_CATEGORY;
    }

    @Override
    public String getDisplayType() {
        return "AT Protocol DID";
    }

    @Override
    public String getHelpText() {
        return "Adds the DID and handle of the user's linked AT Protocol account as atproto_did / atproto_handle claims.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG_PROPERTIES;
    }

    @Override
    protected void setClaim(IDToken token, ProtocolMapperModel mappingModel, UserSessionModel userSession,
                            KeycloakSession session, ClientSessionContext clientSessionCtx) {
        RealmModel realm = userSession.getRealm();
        session.users().getFederatedIdentitiesStream(realm, userSession.getUser())
                .filter(link -> isAtprotoProvider(session, link))
                .findFirst()
                .ifPresent(link -> {
                    token.getOtherClaims().put(CLAIM_DID, link.getUserId());
                    if (link.getUserName() != null && !link.getUserName().equals(link.getUserId())) {
                        token.getOtherClaims().put(CLAIM_HANDLE, link.getUserName());
                    }
                });
    }

    private static boolean isAtprotoProvider(KeycloakSession session, FederatedIdentityModel link) {
        IdentityProviderModel idp = session.identityProviders().getByAlias(link.getIdentityProvider());
        return idp != null && AtprotoIdentityProviderFactory.PROVIDER_ID.equals(idp.getProviderId());
    }
}
