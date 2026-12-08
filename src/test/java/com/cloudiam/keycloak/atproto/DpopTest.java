package com.cloudiam.keycloak.atproto;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DpopTest {

    private final ECKey key = Dpop.generateKey();

    @Test
    void generateKeyShouldReturnAPrivateP256Key() {
        assertThat(key.getCurve()).isEqualTo(Curve.P_256);
        assertThat(key.isPrivate()).isTrue();
        assertThat(key.getKeyID()).isNotBlank();
        assertThat(Dpop.generateKey().getKeyID()).isNotEqualTo(key.getKeyID());
    }

    @Test
    void keyShouldSurviveASerializationRoundTrip() {
        ECKey parsed = Dpop.parseKey(key.toJSONString());

        assertThat(parsed).isEqualTo(key);
        assertThat(parsed.isPrivate()).isTrue();
    }

    @Test
    void parseKeyShouldRejectGarbage() {
        assertThatThrownBy(() -> Dpop.parseKey("not a jwk"))
                .isInstanceOf(AtprotoException.class)
                .hasMessageContaining("DPoP key");
    }

    @Test
    void proofShouldBeASignedDpopJwtCarryingOnlyThePublicKey() throws Exception {
        SignedJWT jwt = SignedJWT.parse(Dpop.proof(key, "POST", "https://as.example/oauth/par", null, null));

        assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
        assertThat(jwt.getHeader().getType()).isEqualTo(new JOSEObjectType("dpop+jwt"));
        ECKey embedded = (ECKey) jwt.getHeader().getJWK();
        assertThat(embedded.isPrivate()).as("the private key must never leave the client").isFalse();
        assertThat(embedded.toPublicJWK()).isEqualTo(key.toPublicJWK());
        assertThat(jwt.verify(new ECDSAVerifier(embedded))).isTrue();
    }

    @Test
    void proofShouldCarryMethodUrlTimeAndUniqueId() throws Exception {
        SignedJWT jwt = SignedJWT.parse(Dpop.proof(key, "POST", "https://as.example/oauth/token", null, null));
        var claims = jwt.getJWTClaimsSet();

        assertThat(claims.getStringClaim("htm")).isEqualTo("POST");
        assertThat(claims.getStringClaim("htu")).isEqualTo("https://as.example/oauth/token");
        assertThat(claims.getIssueTime().toInstant()).isCloseTo(Instant.now(), within(10));
        assertThat(claims.getJWTID()).isNotBlank();
        assertThat(claims.getClaim("nonce")).isNull();
        assertThat(claims.getClaim("ath")).isNull();

        String otherJti = SignedJWT.parse(Dpop.proof(key, "POST", "https://as.example/oauth/token", null, null))
                .getJWTClaimsSet().getJWTID();
        assertThat(otherJti).isNotEqualTo(claims.getJWTID());
    }

    @Test
    void htuShouldDropQueryAndFragment() throws Exception {
        SignedJWT jwt = SignedJWT.parse(
                Dpop.proof(key, "GET", "https://pds.example:8443/xrpc/app.bsky.actor.getProfile?actor=alice#x", null, null));

        assertThat(jwt.getJWTClaimsSet().getStringClaim("htu"))
                .isEqualTo("https://pds.example:8443/xrpc/app.bsky.actor.getProfile");
    }

    @Test
    void proofShouldCarryTheServerNonce() throws Exception {
        SignedJWT jwt = SignedJWT.parse(Dpop.proof(key, "POST", "https://as.example/oauth/token", "n-123", null));

        assertThat(jwt.getJWTClaimsSet().getStringClaim("nonce")).isEqualTo("n-123");
    }

    @Test
    void proofShouldBindTheAccessTokenHash() throws Exception {
        SignedJWT jwt = SignedJWT.parse(Dpop.proof(key, "GET", "https://pds.example/xrpc/x", null, "an-access-token"));

        assertThat(jwt.getJWTClaimsSet().getStringClaim("ath")).isEqualTo(Dpop.sha256Base64Url("an-access-token"));
    }

    @Test
    void sha256Base64UrlShouldMatchAKnownVector() {
        // SHA-256("abc"), base64url without padding
        assertThat(Dpop.sha256Base64Url("abc")).isEqualTo("ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
    }

    private static org.assertj.core.data.TemporalUnitOffset within(long seconds) {
        return new org.assertj.core.data.TemporalUnitWithinOffset(seconds, ChronoUnit.SECONDS);
    }
}
