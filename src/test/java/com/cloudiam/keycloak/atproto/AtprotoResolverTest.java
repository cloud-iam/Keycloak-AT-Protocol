package com.cloudiam.keycloak.atproto;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.util.JsonSerialization;

import java.io.IOException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * DID document parsing. The network lookups (DNS, plc.directory, well-known endpoints) are covered by the
 * end-to-end test against a real account, not here.
 */
class AtprotoResolverTest {

    private static final String DID = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";

    @Test
    void pdsEndpointShouldReadTheAtprotoPdsService() throws IOException {
        JsonNode doc = json("""
                {"id": "%s", "service": [
                  {"id": "#other", "type": "Something", "serviceEndpoint": "https://other.example"},
                  {"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://pds.example.com/"}
                ]}""".formatted(DID));

        assertThat(AtprotoResolver.pdsEndpoint(doc)).isEqualTo("https://pds.example.com");
    }

    @Test
    void pdsEndpointShouldAcceptAFullyQualifiedServiceId() throws IOException {
        JsonNode doc = json("""
                {"id": "did:web:alice.example.com", "service": [
                  {"id": "did:web:alice.example.com#atproto_pds", "type": "AtprotoPersonalDataServer",
                   "serviceEndpoint": "https://pds.example.com"}
                ]}""");

        assertThat(AtprotoResolver.pdsEndpoint(doc)).isEqualTo("https://pds.example.com");
    }

    @Test
    void pdsEndpointShouldIgnoreAServiceOfAnotherDid() throws IOException {
        JsonNode doc = json("""
                {"id": "%s", "service": [
                  {"id": "did:plc:someoneelse#atproto_pds", "type": "AtprotoPersonalDataServer",
                   "serviceEndpoint": "https://evil.example.com"}
                ]}""".formatted(DID));

        assertThatThrownBy(() -> AtprotoResolver.pdsEndpoint(doc)).isInstanceOf(AtprotoException.class);
    }

    @Test
    void pdsEndpointShouldIgnoreAServiceWithTheWrongType() throws IOException {
        JsonNode doc = json("""
                {"id": "%s", "service": [
                  {"id": "#atproto_pds", "type": "NotAPds", "serviceEndpoint": "https://evil.example.com"}
                ]}""".formatted(DID));

        assertThatThrownBy(() -> AtprotoResolver.pdsEndpoint(doc))
                .isInstanceOf(AtprotoException.class)
                .hasMessageContaining("#atproto_pds");
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://169.254.169.254", "https://pds.example.com/xrpc", "https://user@pds.example.com",
            "file:///etc/passwd", ""})
    void pdsEndpointShouldRejectAnythingButAnHttpsOrigin(String endpoint) throws IOException {
        JsonNode doc = json("""
                {"id": "%s", "service": [
                  {"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "%s"}
                ]}""".formatted(DID, endpoint));

        assertThatThrownBy(() -> AtprotoResolver.pdsEndpoint(doc)).isInstanceOf(AtprotoException.class);
    }

    @Test
    void pdsEndpointShouldFailWithoutServices() throws IOException {
        assertThatThrownBy(() -> AtprotoResolver.pdsEndpoint(json("{\"id\": \"" + DID + "\"}")))
                .isInstanceOf(AtprotoException.class);
    }

    @Test
    void claimedHandleShouldReturnTheFirstValidAtUri() throws IOException {
        JsonNode doc = json("""
                {"id": "%s", "alsoKnownAs": ["https://alice.example", "at://not a handle", "at://Alice.Bsky.Social", "at://old.example.com"]}"""
                .formatted(DID));

        assertThat(AtprotoResolver.claimedHandle(doc)).isEqualTo("alice.bsky.social");
    }

    @Test
    void claimedHandleShouldBeNullWithoutAtUri() throws IOException {
        assertThat(AtprotoResolver.claimedHandle(json("{\"id\": \"" + DID + "\"}"))).isNull();
        assertThat(AtprotoResolver.claimedHandle(json("{\"alsoKnownAs\": [\"https://alice.example\"]}"))).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {"did:key:z6Mk", "did:web:127.0.0.1", "did:web:localhost%3A8080", "alice.bsky.social"})
    void resolveDidDocumentShouldRejectUnsupportedDidsWithoutNetworkCalls(String did) {
        AtprotoHttp noNetwork = new AtprotoHttp(uri -> {
            throw new AssertionError("Unexpected request to " + uri);
        });

        assertThatThrownBy(() -> new AtprotoResolver(noNetwork).resolveDidDocument(did))
                .isInstanceOf(AtprotoException.class)
                .extracting(e -> ((AtprotoException) e).reason()).isEqualTo(AtprotoException.Reason.UNSUPPORTED_ACCOUNT);
    }

    private static JsonNode json(String value) throws IOException {
        return JsonSerialization.mapper.readTree(value);
    }
}
