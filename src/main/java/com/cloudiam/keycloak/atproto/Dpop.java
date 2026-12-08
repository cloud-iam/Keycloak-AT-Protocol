package com.cloudiam.keycloak.atproto;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;

/**
 * Client-side DPoP (RFC 9449): a per-session ES256 key and the proof JWTs signed with it.
 */
public final class Dpop {

    private Dpop() {
    }

    public static ECKey generateKey() {
        try {
            return new ECKeyGenerator(Curve.P_256).keyID(UUID.randomUUID().toString()).generate();
        } catch (JOSEException e) {
            throw new AtprotoException(AtprotoException.Reason.MISCONFIGURED, "Could not generate DPoP key", e);
        }
    }

    public static ECKey parseKey(String json) {
        try {
            return ECKey.parse(json);
        } catch (ParseException e) {
            throw new AtprotoException(AtprotoException.Reason.VERIFICATION_FAILED, "Invalid stored DPoP key", e);
        }
    }

    /**
     * @param nonce       server-provided nonce, or null on the very first request
     * @param accessToken access token for resource-server requests (adds {@code ath}), or null
     */
    public static String proof(ECKey key, String method, String url, String nonce, String accessToken) {
        URI uri = URI.create(url);
        String htu = uri.getScheme() + "://" + uri.getRawAuthority() + uri.getRawPath();

        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .jwtID(UUID.randomUUID().toString())
                .claim("htm", method)
                .claim("htu", htu)
                .issueTime(new Date());
        if (nonce != null) {
            claims.claim("nonce", nonce);
        }
        if (accessToken != null) {
            claims.claim("ath", sha256Base64Url(accessToken));
        }

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(new JOSEObjectType("dpop+jwt"))
                .jwk(key.toPublicJWK())
                .build();

        try {
            SignedJWT jwt = new SignedJWT(header, claims.build());
            jwt.sign(new ECDSASigner(key));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new AtprotoException(AtprotoException.Reason.MISCONFIGURED, "Could not sign DPoP proof", e);
        }
    }

    static String sha256Base64Url(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
