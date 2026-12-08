package com.cloudiam.keycloak.atproto;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.util.JsonSerialization;

import java.io.IOException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AuthorizationServerTest {

    private static final String ISSUER = "https://bsky.social";

    /** Trimmed copy of https://bsky.social/.well-known/oauth-authorization-server (December 2026). */
    static ObjectNode blueskyMetadata() throws IOException {
        return (ObjectNode) JsonSerialization.mapper.readTree("""
                {
                  "issuer": "https://bsky.social",
                  "scopes_supported": ["atproto", "transition:email", "transition:generic", "transition:chat.bsky"],
                  "response_types_supported": ["code"],
                  "grant_types_supported": ["authorization_code", "refresh_token"],
                  "code_challenge_methods_supported": ["S256"],
                  "authorization_response_iss_parameter_supported": true,
                  "authorization_endpoint": "https://bsky.social/oauth/authorize",
                  "token_endpoint": "https://bsky.social/oauth/token",
                  "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
                  "token_endpoint_auth_signing_alg_values_supported": ["RS256", "ES256", "ES256K"],
                  "revocation_endpoint": "https://bsky.social/oauth/revoke",
                  "pushed_authorization_request_endpoint": "https://bsky.social/oauth/par",
                  "require_pushed_authorization_requests": true,
                  "dpop_signing_alg_values_supported": ["RS256", "ES256", "ES256K"],
                  "client_id_metadata_document_supported": true
                }""");
    }

    @Test
    void shouldAcceptBlueskyMetadata() throws IOException {
        AuthorizationServer as = AuthorizationServer.fromMetadata(blueskyMetadata(), ISSUER, true);

        assertThat(as.issuer()).isEqualTo(ISSUER);
        assertThat(as.pushedAuthorizationRequestEndpoint()).isEqualTo("https://bsky.social/oauth/par");
        assertThat(as.authorizationEndpoint()).isEqualTo("https://bsky.social/oauth/authorize");
        assertThat(as.tokenEndpoint()).isEqualTo("https://bsky.social/oauth/token");
        assertThat(as.revocationEndpoint()).isEqualTo("https://bsky.social/oauth/revoke");
    }

    @Test
    void revocationEndpointShouldBeOptional() throws IOException {
        ObjectNode metadata = blueskyMetadata();
        metadata.remove("revocation_endpoint");

        assertThat(AuthorizationServer.fromMetadata(metadata, ISSUER, true).revocationEndpoint()).isNull();
    }

    @Test
    void shouldRejectAnotherIssuer() throws IOException {
        assertThatThrownBy(() -> AuthorizationServer.fromMetadata(blueskyMetadata(), "https://evil.example.com", true))
                .isInstanceOf(AtprotoException.class)
                .hasMessageContaining("issuer");
    }

    @ParameterizedTest
    @ValueSource(strings = {"require_pushed_authorization_requests", "authorization_response_iss_parameter_supported",
            "client_id_metadata_document_supported"})
    void shouldRequireFlags(String field) throws IOException {
        ObjectNode metadata = blueskyMetadata();
        metadata.put(field, false);

        assertThatThrownBy(() -> AuthorizationServer.fromMetadata(metadata, ISSUER, true))
                .isInstanceOf(AtprotoException.class)
                .hasMessageContaining(field);
    }

    @ParameterizedTest
    @ValueSource(strings = {"response_types_supported", "code_challenge_methods_supported",
            "dpop_signing_alg_values_supported", "scopes_supported", "grant_types_supported",
            "token_endpoint_auth_methods_supported", "token_endpoint_auth_signing_alg_values_supported"})
    void shouldRequireSupportedValues(String field) throws IOException {
        ObjectNode metadata = blueskyMetadata();
        ArrayNode other = metadata.putArray(field);
        other.add("something-else");

        assertThatThrownBy(() -> AuthorizationServer.fromMetadata(metadata, ISSUER, true))
                .isInstanceOf(AtprotoException.class)
                .hasMessageContaining(field);
    }

    @Test
    void publicClientShouldOnlyNeedAuthMethodNone() throws IOException {
        ObjectNode metadata = blueskyMetadata();
        metadata.putArray("token_endpoint_auth_methods_supported").add("none");
        metadata.remove("token_endpoint_auth_signing_alg_values_supported");

        assertThat(AuthorizationServer.fromMetadata(metadata, ISSUER, false).issuer()).isEqualTo(ISSUER);
        assertThatThrownBy(() -> AuthorizationServer.fromMetadata(metadata, ISSUER, true))
                .isInstanceOf(AtprotoException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"pushed_authorization_request_endpoint", "authorization_endpoint", "token_endpoint",
            "revocation_endpoint"})
    void shouldRequireHttpsEndpoints(String field) throws IOException {
        ObjectNode metadata = blueskyMetadata();
        metadata.put(field, "http://169.254.169.254/latest");

        assertThatThrownBy(() -> AuthorizationServer.fromMetadata(metadata, ISSUER, true))
                .isInstanceOf(AtprotoException.class)
                .hasMessageContaining(field);
    }

    @ParameterizedTest
    @ValueSource(strings = {"pushed_authorization_request_endpoint", "authorization_endpoint", "token_endpoint"})
    void shouldRequireEndpoints(String field) throws IOException {
        ObjectNode metadata = blueskyMetadata();
        metadata.remove(field);

        assertThatThrownBy(() -> AuthorizationServer.fromMetadata(metadata, ISSUER, true))
                .isInstanceOf(AtprotoException.class);
    }
}
