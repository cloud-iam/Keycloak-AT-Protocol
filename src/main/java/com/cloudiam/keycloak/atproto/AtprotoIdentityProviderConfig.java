package com.cloudiam.keycloak.atproto;

import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.RealmModel;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.List;

/**
 * Configuration of an AT Protocol identity provider: what the user's server shows on its consent screen.
 * All optional.
 */
public class AtprotoIdentityProviderConfig extends IdentityProviderModel {

    static final String CLIENT_NAME = "atprotoClientName";
    static final String CLIENT_URI = "atprotoClientUri";
    static final String LOGO_URI = "atprotoLogoUri";
    static final String TOS_URI = "atprotoTosUri";
    static final String POLICY_URI = "atprotoPolicyUri";

    static final List<String> URI_PROPERTIES = List.of(CLIENT_URI, LOGO_URI, TOS_URI, POLICY_URI);

    public AtprotoIdentityProviderConfig() {
    }

    public AtprotoIdentityProviderConfig(IdentityProviderModel model) {
        super(model);
    }

    /** Name shown to the user on their server: the configured name, else the provider's display name, else the realm. */
    String clientName(RealmModel realm) {
        String name = getConfig().get(CLIENT_NAME);
        if (isBlank(name)) {
            name = getDisplayName();
        }
        if (isBlank(name)) {
            name = realm.getDisplayName();
        }
        return isBlank(name) ? realm.getName() : name;
    }

    String get(String property) {
        String value = getConfig().get(property);
        return isBlank(value) ? null : value.trim();
    }

    @Override
    public void validate(RealmModel realm) {
        super.validate(realm);
        if (Boolean.TRUE.equals(isStoreToken())) {
            // The tokens are DPoP-bound and revoked right after login: storing them would be useless and risky.
            throw new IllegalArgumentException("The AT Protocol identity provider does not support storing tokens");
        }
        for (String property : URI_PROPERTIES) {
            String value = get(property);
            if (value != null && !isHttpsUrl(value)) {
                throw new IllegalArgumentException(property + " must be an https:// URL");
            }
        }
    }

    static boolean isHttpsUrl(String value) {
        try {
            URI uri = new URI(value);
            return "https".equals(uri.getScheme()) && uri.getHost() != null && uri.getRawUserInfo() == null;
        } catch (URISyntaxException e) {
            return false;
        }
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
