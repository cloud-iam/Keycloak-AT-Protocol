package com.cloudiam.keycloak.atproto;

import com.cloudiam.keycloak.atproto.AtprotoException.Reason;
import com.fasterxml.jackson.databind.JsonNode;

/**
 * The validated metadata of a user's authorization server.
 *
 * @param revocationEndpoint optional, null when the server has none
 */
record AuthorizationServer(String issuer, String pushedAuthorizationRequestEndpoint, String authorizationEndpoint,
                           String tokenEndpoint, String revocationEndpoint) {

    /**
     * Validates authorization server metadata against what the AT Protocol OAuth spec requires, so a login never
     * starts against a server that would silently skip a protection (PAR, PKCE, DPoP, the {@code iss} parameter).
     *
     * @param issuer       the issuer the metadata was fetched for, already checked to be an HTTPS origin
     * @param confidential whether Keycloak authenticates as a confidential client ({@code private_key_jwt})
     */
    static AuthorizationServer fromMetadata(JsonNode metadata, String issuer, boolean confidential) {
        if (!issuer.equals(metadata.path("issuer").asText())) {
            throw invalid(issuer, "issuer is " + metadata.path("issuer").asText());
        }
        requireTrue(metadata, "require_pushed_authorization_requests", issuer);
        requireTrue(metadata, "authorization_response_iss_parameter_supported", issuer);
        requireTrue(metadata, "client_id_metadata_document_supported", issuer);
        requireContains(metadata, "response_types_supported", "code", issuer);
        requireContains(metadata, "code_challenge_methods_supported", "S256", issuer);
        requireContains(metadata, "dpop_signing_alg_values_supported", "ES256", issuer);
        requireContains(metadata, "scopes_supported", AtprotoIdentityProvider.SCOPE, issuer);
        requireContains(metadata, "grant_types_supported", "authorization_code", issuer);
        if (confidential) {
            requireContains(metadata, "token_endpoint_auth_methods_supported", "private_key_jwt", issuer);
            requireContains(metadata, "token_endpoint_auth_signing_alg_values_supported", "ES256", issuer);
        } else {
            requireContains(metadata, "token_endpoint_auth_methods_supported", "none", issuer);
        }

        String revocation = metadata.path("revocation_endpoint").asText(null);
        return new AuthorizationServer(issuer,
                endpoint(metadata, "pushed_authorization_request_endpoint"),
                endpoint(metadata, "authorization_endpoint"),
                endpoint(metadata, "token_endpoint"),
                revocation == null ? null : AtprotoSyntax.requireHttpsUrl(revocation, "revocation_endpoint"));
    }

    private static String endpoint(JsonNode metadata, String field) {
        return AtprotoSyntax.requireHttpsUrl(metadata.path(field).asText(null), field);
    }

    private static void requireTrue(JsonNode metadata, String field, String issuer) {
        if (!metadata.path(field).asBoolean(false)) {
            throw invalid(issuer, field + " is not true");
        }
    }

    private static void requireContains(JsonNode metadata, String field, String value, String issuer) {
        for (JsonNode item : metadata.path(field)) {
            if (value.equals(item.asText())) {
                return;
            }
        }
        throw invalid(issuer, field + " does not include " + value);
    }

    private static AtprotoException invalid(String issuer, String problem) {
        return new AtprotoException(Reason.UNSUPPORTED_ACCOUNT,
                "Authorization server " + issuer + " is not usable: " + problem);
    }
}
