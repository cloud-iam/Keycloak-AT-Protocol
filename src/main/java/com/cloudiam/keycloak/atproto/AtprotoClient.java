package com.cloudiam.keycloak.atproto;

import com.cloudiam.keycloak.atproto.AtprotoException.Reason;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.nimbusds.jose.jwk.ECKey;
import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.Urls;
import org.keycloak.util.JsonSerialization;

import java.net.URI;
import java.util.List;
import java.util.Map;

/**
 * How Keycloak identifies itself to AT Protocol authorization servers, decided from Keycloak's public URL:
 * <ul>
 *   <li><b>production</b>, when Keycloak is served over HTTPS on the default port: a confidential client whose
 *       {@code client_id} is the URL of a client metadata document Keycloak serves, authenticating with
 *       {@code private_key_jwt};</li>
 *   <li><b>development</b>, when Keycloak is served on {@code http://127.0.0.1} or {@code http://[::1]}: AT Protocol's
 *       {@code http://localhost} public client, which needs no metadata document but only works on a loopback
 *       address.</li>
 * </ul>
 * Any other URL is refused: AT Protocol OAuth has no client for it.
 */
final class AtprotoClient {

    private static final Logger LOG = Logger.getLogger(AtprotoClient.class);

    static final String METADATA_PATH = "client-metadata.json";

    private final String clientId;
    private final String redirectUri;
    private final boolean production;

    private AtprotoClient(String clientId, String redirectUri, boolean production) {
        this.clientId = clientId;
        this.redirectUri = redirectUri;
        this.production = production;
    }

    /** The client for the current request's realm and identity provider. */
    static AtprotoClient of(KeycloakSession session, String alias) {
        return forEndpoint(URI.create(endpoint(session, alias)));
    }

    /** Keycloak's broker endpoint for the provider, e.g. https://kc.example/realms/demo/broker/atproto/endpoint */
    static String endpoint(KeycloakSession session, String alias) {
        return Urls.identityProviderAuthnResponse(session.getContext().getUri().getBaseUri(), alias,
                session.getContext().getRealm().getName()).toString();
    }

    /** @param endpoint Keycloak's broker endpoint for the provider, which is the OAuth redirect URI */
    static AtprotoClient forEndpoint(URI endpoint) {
        String scheme = endpoint.getScheme();
        String host = endpoint.getHost();
        if ("https".equals(scheme) && (endpoint.getPort() == -1 || endpoint.getPort() == 443)) {
            // The spec forbids a port in client_id, and the default port in redirect URIs
            String base = "https://" + host + endpoint.getRawPath();
            return new AtprotoClient(base + "/" + METADATA_PATH, base, true);
        }
        if ("http".equals(scheme) && ("127.0.0.1".equals(host) || "[::1]".equals(host))) {
            String redirectUri = endpoint.toString();
            return new AtprotoClient(AtprotoOAuthClient.localhostClientId(redirectUri, AtprotoIdentityProvider.SCOPE),
                    redirectUri, false);
        }
        throw new AtprotoException(Reason.MISCONFIGURED, "AT Protocol sign-in needs Keycloak's public URL to be https:// "
                + "on the default port (or http://127.0.0.1 for local development), but it is " + endpoint
                + ". Check Keycloak's hostname settings.");
    }

    boolean production() {
        return production;
    }

    String clientId() {
        return clientId;
    }

    String redirectUri() {
        return redirectUri;
    }

    AtprotoOAuthClient.ClientAuth auth(KeycloakSession session, RealmModel realm, String alias) {
        if (!production) {
            return AtprotoOAuthClient.ClientAuth.publicClient(clientId);
        }
        return new AtprotoOAuthClient.ClientAuth(clientId, AtprotoClientKeys.keys(session, realm, alias).getFirst());
    }

    /** The client metadata document, served at {@link #clientId()} in production. */
    ObjectNode metadata(KeycloakSession session, RealmModel realm, AtprotoIdentityProviderConfig config) {
        ObjectNode metadata = JsonSerialization.mapper.createObjectNode();
        metadata.put("client_id", clientId);
        metadata.put("client_name", config.clientName(realm));
        putOptionalUri(metadata, "client_uri", config.get(AtprotoIdentityProviderConfig.CLIENT_URI), true);
        putOptionalUri(metadata, "logo_uri", config.get(AtprotoIdentityProviderConfig.LOGO_URI), false);
        putOptionalUri(metadata, "tos_uri", config.get(AtprotoIdentityProviderConfig.TOS_URI), false);
        putOptionalUri(metadata, "policy_uri", config.get(AtprotoIdentityProviderConfig.POLICY_URI), false);
        metadata.put("application_type", "web");
        metadata.set("grant_types", strings("authorization_code", "refresh_token"));
        metadata.set("response_types", strings("code"));
        metadata.put("scope", AtprotoIdentityProvider.SCOPE);
        metadata.set("redirect_uris", strings(redirectUri));
        metadata.put("dpop_bound_access_tokens", true);
        metadata.put("token_endpoint_auth_method", "private_key_jwt");
        metadata.put("token_endpoint_auth_signing_alg", "ES256");

        List<ECKey> keys = AtprotoClientKeys.keys(session, realm, config.getAlias());
        ArrayNode jwks = JsonSerialization.mapper.createArrayNode();
        for (ECKey key : keys) {
            Map<String, Object> publicJwk = key.toPublicJWK().toJSONObject();
            jwks.add(JsonSerialization.mapper.valueToTree(publicJwk));
        }
        metadata.putObject("jwks").set("keys", jwks);
        return metadata;
    }

    private void putOptionalUri(ObjectNode metadata, String field, String value, boolean sameHost) {
        if (value == null) {
            return;
        }
        if (sameHost && !URI.create(clientId).getHost().equals(URI.create(value).getHost())) {
            // The spec requires client_uri to share the client_id's hostname; servers reject the metadata otherwise.
            LOG.warnf("Ignoring %s %s: it must be on the same host as %s", field, value, clientId);
            return;
        }
        metadata.put(field, value);
    }

    private static ArrayNode strings(String... values) {
        ArrayNode array = JsonSerialization.mapper.createArrayNode();
        for (String value : values) {
            array.add(value);
        }
        return array;
    }
}
