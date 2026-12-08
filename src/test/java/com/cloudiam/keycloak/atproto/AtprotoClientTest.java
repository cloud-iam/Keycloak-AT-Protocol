package com.cloudiam.keycloak.atproto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AtprotoClientTest {

    @Test
    void httpsShouldBeAProductionClientIdentifiedByItsMetadataUrl() {
        AtprotoClient client = AtprotoClient.forEndpoint(URI.create("https://login.example.com/realms/demo/broker/atproto/endpoint"));

        assertThat(client.production()).isTrue();
        assertThat(client.clientId()).isEqualTo("https://login.example.com/realms/demo/broker/atproto/endpoint/client-metadata.json");
        assertThat(client.redirectUri()).isEqualTo("https://login.example.com/realms/demo/broker/atproto/endpoint");
    }

    @Test
    void explicitDefaultPortShouldBeDropped() {
        AtprotoClient client = AtprotoClient.forEndpoint(URI.create("https://login.example.com:443/auth/realms/demo/broker/atproto/endpoint"));

        assertThat(client.clientId()).isEqualTo("https://login.example.com/auth/realms/demo/broker/atproto/endpoint/client-metadata.json");
        assertThat(client.redirectUri()).isEqualTo("https://login.example.com/auth/realms/demo/broker/atproto/endpoint");
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://127.0.0.1:8080/realms/demo/broker/atproto/endpoint",
            "http://[::1]:8080/realms/demo/broker/atproto/endpoint"})
    void loopbackShouldBeTheDevelopmentClient(String endpoint) {
        AtprotoClient client = AtprotoClient.forEndpoint(URI.create(endpoint));

        assertThat(client.production()).isFalse();
        assertThat(client.clientId()).startsWith("http://localhost?redirect_uri=");
        assertThat(client.redirectUri()).isEqualTo(endpoint);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "https://login.example.com:8443/realms/demo/broker/atproto/endpoint",  // client_id can't have a port
            "http://localhost:8080/realms/demo/broker/atproto/endpoint",           // localhost client needs an IP
            "http://login.example.com/realms/demo/broker/atproto/endpoint"         // plain HTTP in production
    })
    void anyOtherUrlShouldBeRefusedWithAnExplanation(String endpoint) {
        assertThatThrownBy(() -> AtprotoClient.forEndpoint(URI.create(endpoint)))
                .isInstanceOf(AtprotoException.class)
                .hasMessageContaining("hostname")
                .extracting(e -> ((AtprotoException) e).reason()).isEqualTo(AtprotoException.Reason.MISCONFIGURED);
    }
}
