package com.cloudiam.keycloak.atproto;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AtprotoHttpTest {

    @ParameterizedTest
    @ValueSource(strings = {
            "0.0.0.0", "10.1.2.3", "127.0.0.1", "100.64.0.1", "100.127.255.254", "169.254.169.254", "172.16.0.1",
            "172.31.255.255", "192.0.0.8", "192.0.2.1", "192.168.1.1", "198.18.0.1", "198.51.100.1", "203.0.113.1",
            "224.0.0.1", "240.0.0.1", "255.255.255.255",
            "::", "::1", "fe80::1", "fc00::1", "fd12:3456::1", "fec0::1", "ff02::1", "2001:db8::1", "2001:0:4136::1",
            "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::127.0.0.1", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1", "2002:7f00:1::1"
    })
    void shouldRefuseNonPublicAddresses(String ip) throws UnknownHostException {
        assertThat(AtprotoHttp.isPublic(InetAddress.getByName(ip))).as(ip).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"1.1.1.1", "8.8.8.8", "100.63.255.255", "100.128.0.1", "172.15.255.255", "172.32.0.1",
            "192.169.0.1", "2606:4700:4700::1111", "2a00:1450:4007:80c::200e", "64:ff9b::808:808", "2002:808:808::1"})
    void shouldAcceptPublicAddresses(String ip) throws UnknownHostException {
        assertThat(AtprotoHttp.isPublic(InetAddress.getByName(ip))).as(ip).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "[::1]", "0x7f.1", "2130706433", "017700000001", "1.2.3"})
    void shouldDetectIpLiterals(String host) {
        assertThat(AtprotoHttp.isIpLiteral(host)).as(host).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"bsky.social", "1password.com", "0xdead.com", "pds.example.com"})
    void shouldNotMistakeHostnamesForIps(String host) {
        assertThat(AtprotoHttp.isIpLiteral(host)).as(host).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "http://bsky.social/x",               // not HTTPS
            "https://127.0.0.1/x",                // IP literal
            "https://[::1]/x",
            "https://2130706433/x",
            "https://localhost/x",                // resolves to loopback
            "https://user:pass@bsky.social/x",    // credentials
            "file:///etc/passwd",
            "ftp://bsky.social/x"
    })
    void publicHttpsPolicyShouldRefuse(String url) {
        assertThatThrownBy(() -> AtprotoHttp.requirePublicHttps(URI.create(url)))
                .isInstanceOf(AtprotoException.class);
    }

    @Test
    void publicHttpsPolicyShouldRefuseBeforeConnecting() {
        AtprotoHttp http = AtprotoHttp.defaultClient();

        assertThatThrownBy(() -> http.get("https://localhost:1/.well-known/did.json"))
                .isInstanceOf(AtprotoException.class)
                .hasMessageContaining("non-public address");
    }

    @Test
    void shouldCapResponseSize() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        byte[] huge = "x".repeat(AtprotoHttp.MAX_BODY_BYTES + 1).getBytes(StandardCharsets.UTF_8);
        byte[] small = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
        server.createContext("/huge", exchange -> {
            exchange.sendResponseHeaders(200, huge.length);
            exchange.getResponseBody().write(huge);
            exchange.close();
        });
        server.createContext("/small", exchange -> {
            exchange.sendResponseHeaders(200, small.length);
            exchange.getResponseBody().write(small);
            exchange.close();
        });
        server.start();
        try {
            AtprotoHttp http = new AtprotoHttp(uri -> {
            });
            String base = "http://127.0.0.1:" + server.getAddress().getPort();

            assertThat(http.get(base + "/small").body()).isEqualTo("{\"ok\":true}");
            assertThatThrownBy(() -> http.get(base + "/huge"))
                    .isInstanceOf(AtprotoException.class)
                    .hasMessageContaining("too large");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void shouldNotFollowRedirects() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/redirect", exchange -> {
            exchange.getResponseHeaders().add("Location", "http://169.254.169.254/latest/meta-data/");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        server.start();
        try {
            AtprotoHttp http = new AtprotoHttp(uri -> {
            });

            assertThat(http.get("http://127.0.0.1:" + server.getAddress().getPort() + "/redirect").status()).isEqualTo(302);
        } finally {
            server.stop(0);
        }
    }
}
