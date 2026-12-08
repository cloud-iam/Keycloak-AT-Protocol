package com.cloudiam.keycloak.atproto;

import com.cloudiam.keycloak.atproto.AtprotoException.Reason;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AtprotoSyntaxTest {

    // --- handles ---

    @Test
    void normalizeHandleShouldLowercaseTrimAndStripAt() {
        assertThat(AtprotoSyntax.normalizeHandle("  @Alice.Bsky.Social ")).isEqualTo("alice.bsky.social");
    }

    @ParameterizedTest
    @ValueSource(strings = {"alice.com", "alice.bsky.social", "a.b.c.example.org", "xn--ls8h.test", "1password.com"})
    void normalizeHandleShouldAcceptValidHandles(String handle) {
        assertThat(AtprotoSyntax.normalizeHandle(handle)).isEqualTo(handle);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "alice",                    // no dot
            "did:plc:abc123",           // a DID, not a handle
            "-alice.bsky.social",       // label starts with a hyphen
            "alice-.bsky.social",       // label ends with a hyphen
            "alice..bsky.social",       // empty label
            "alice.bsky.social.",       // trailing dot
            "alice.123",                // TLD starts with a digit
            "127.0.0.1",                // IP address
            "alice bsky.social",        // space
            "alice@bsky.social",        // email
            "https://bsky.app/profile/alice.bsky.social",
            "alice.local", "alice.localhost", "metadata.google.internal", "alice.onion", "alice.arpa",
            "alice.example", "alice.invalid", "alice.alt"
    })
    void normalizeHandleShouldRejectInvalidHandles(String input) {
        assertThatThrownBy(() -> AtprotoSyntax.normalizeHandle(input))
                .isInstanceOf(AtprotoException.class)
                .extracting(e -> ((AtprotoException) e).reason()).isEqualTo(Reason.INVALID_HANDLE);
    }

    @Test
    void normalizeHandleShouldRejectNull() {
        assertThatThrownBy(() -> AtprotoSyntax.normalizeHandle(null)).isInstanceOf(AtprotoException.class);
    }

    @Test
    void normalizeHandleShouldEnforceLengthLimits() {
        assertThat(AtprotoSyntax.normalizeHandle("a".repeat(63) + ".com")).isEqualTo("a".repeat(63) + ".com");
        assertThatThrownBy(() -> AtprotoSyntax.normalizeHandle("a".repeat(64) + ".com"))
                .isInstanceOf(AtprotoException.class);
        String longest = ("a".repeat(62) + ".").repeat(4) + "com"; // 255 characters
        assertThatThrownBy(() -> AtprotoSyntax.normalizeHandle(longest)).isInstanceOf(AtprotoException.class);
    }

    // --- DIDs ---

    @ParameterizedTest
    @ValueSource(strings = {"did:plc:ewvi7nxzyoun6zhxrhs64oiz", "did:web:alice.example.com", "did:web:pds.alice.com"})
    void requireDidShouldAcceptSupportedDids(String did) {
        assertThat(AtprotoSyntax.requireDid(did, Reason.UNSUPPORTED_ACCOUNT)).isEqualTo(did);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "did:plc:short",
            "did:plc:EWVI7NXZYOUN6ZHXRHS64OIZ",       // uppercase
            "did:plc:ewvi7nxzyoun6zhxrhs64oi0",       // 0 is not base32
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "did:web:localhost",
            "did:web:localhost%3A8080",
            "did:web:127.0.0.1",
            "did:web:169.254.169.254",
            "did:web:alice.example.com:user:alice",   // path-based did:web
            "did:web:alice.example.com%2Fpath",
            "did:web:internal.corp.local",
            "alice.bsky.social",
            ""
    })
    void requireDidShouldRejectUnsupportedDids(String did) {
        assertThatThrownBy(() -> AtprotoSyntax.requireDid(did, Reason.VERIFICATION_FAILED))
                .isInstanceOf(AtprotoException.class)
                .extracting(e -> ((AtprotoException) e).reason()).isEqualTo(Reason.VERIFICATION_FAILED);
    }

    @Test
    void requireDidShouldRejectNull() {
        assertThatThrownBy(() -> AtprotoSyntax.requireDid(null, Reason.VERIFICATION_FAILED))
                .isInstanceOf(AtprotoException.class);
    }

    // --- URLs ---

    @ParameterizedTest
    @ValueSource(strings = {"https://bsky.social", "https://bsky.social/", "https://pds.example.com:8443"})
    void requireHttpsOriginShouldAcceptOrigins(String url) {
        assertThat(AtprotoSyntax.requireHttpsOrigin(url, "x")).doesNotEndWith("/").startsWith("https://");
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://bsky.social", "https://bsky.social/path", "https://bsky.social?x=1",
            "https://bsky.social#x", "https://user:pass@bsky.social", "bsky.social", "", "https://"})
    void requireHttpsOriginShouldRejectEverythingElse(String url) {
        assertThatThrownBy(() -> AtprotoSyntax.requireHttpsOrigin(url, "x")).isInstanceOf(AtprotoException.class);
    }

    @Test
    void requireHttpsUrlShouldAcceptPathsButNotOtherSchemes() {
        assertThat(AtprotoSyntax.requireHttpsUrl("https://bsky.social/oauth/par", "x")).isEqualTo("https://bsky.social/oauth/par");
        assertThatThrownBy(() -> AtprotoSyntax.requireHttpsUrl("http://bsky.social/oauth/par", "x"))
                .isInstanceOf(AtprotoException.class);
        assertThatThrownBy(() -> AtprotoSyntax.requireHttpsUrl("file:///etc/passwd", "x"))
                .isInstanceOf(AtprotoException.class);
        assertThatThrownBy(() -> AtprotoSyntax.requireHttpsUrl(null, "x")).isInstanceOf(AtprotoException.class);
    }
}
