package com.cloudiam.keycloak.atproto;

import com.cloudiam.keycloak.atproto.AtprotoException.Reason;
import com.fasterxml.jackson.databind.JsonNode;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.jboss.logging.Logger;
import org.keycloak.util.JsonSerialization;

import java.io.IOException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * The OAuth requests an AT Protocol client makes to the user's authorization server: PAR, the authorization code
 * exchange and token revocation, all DPoP-bound with nonce retry, and authenticated with a client assertion when
 * Keycloak runs as a confidential client.
 *
 * @see <a href="https://atproto.com/specs/oauth">AT Protocol OAuth spec</a>
 */
public class AtprotoOAuthClient {

    private static final Logger LOG = Logger.getLogger(AtprotoOAuthClient.class);

    static final String CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    static final Duration CLIENT_ASSERTION_LIFETIME = Duration.ofSeconds(60);

    private static final SecureRandom RANDOM = new SecureRandom();

    private final AtprotoHttp http;

    public AtprotoOAuthClient() {
        this(AtprotoHttp.defaultClient());
    }

    AtprotoOAuthClient(AtprotoHttp http) {
        this.http = http;
    }

    /** Result of a DPoP request: parsed body plus the latest nonce the server handed us. */
    public record DpopResponse(int status, JsonNode body, String dpopNonce) {
    }

    /**
     * How Keycloak authenticates to the authorization server.
     *
     * @param signingKey the client key for {@code private_key_jwt}, or null for a public client
     */
    public record ClientAuth(String clientId, ECKey signingKey) {

        static ClientAuth publicClient(String clientId) {
            return new ClientAuth(clientId, null);
        }

        boolean confidential() {
            return signingKey != null;
        }

        /** {@code client_id}, plus a fresh client assertion for a confidential client. */
        Map<String, String> params(String issuer) {
            Map<String, String> params = new LinkedHashMap<>();
            params.put("client_id", clientId);
            if (confidential()) {
                params.put("client_assertion_type", CLIENT_ASSERTION_TYPE);
                params.put("client_assertion", clientAssertion(issuer));
            }
            return params;
        }

        /** RFC 7523 client assertion, audience = the authorization server's issuer as the AT Protocol spec requires. */
        String clientAssertion(String issuer) {
            Instant now = Instant.now();
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .issuer(clientId)
                    .subject(clientId)
                    .audience(issuer)
                    .jwtID(UUID.randomUUID().toString())
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(now.plus(CLIENT_ASSERTION_LIFETIME)))
                    .build();
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(signingKey.getKeyID()).build();
            try {
                SignedJWT jwt = new SignedJWT(header, claims);
                jwt.sign(new ECDSASigner(signingKey));
                return jwt.serialize();
            } catch (JOSEException e) {
                throw new AtprotoException(Reason.MISCONFIGURED, "Could not sign the client assertion", e);
            }
        }
    }

    /**
     * Development-mode client_id: {@code http://localhost} with redirect_uri and scope declared as query params.
     * No metadata document needs to be hosted; the authorization server derives "virtual" metadata.
     */
    public static String localhostClientId(String redirectUri, String scope) {
        return "http://localhost?redirect_uri=" + AtprotoHttp.encode(redirectUri) + "&scope=" + AtprotoHttp.encode(scope);
    }

    public static String newPkceVerifier() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static String pkceChallenge(String verifier) {
        return Dpop.sha256Base64Url(verifier);
    }

    DpopResponse pushAuthorizationRequest(AuthorizationServer as, ClientAuth client, String redirectUri, String scope,
                                          String state, String pkceVerifier, String loginHint, ECKey dpopKey) {
        Map<String, String> form = client.params(as.issuer());
        form.put("response_type", "code");
        form.put("redirect_uri", redirectUri);
        form.put("scope", scope);
        form.put("state", state);
        form.put("code_challenge", pkceChallenge(pkceVerifier));
        form.put("code_challenge_method", "S256");
        if (loginHint != null) {
            form.put("login_hint", loginHint);
        }
        DpopResponse response = postWithDpop(as.pushedAuthorizationRequestEndpoint(), form, () -> client.params(as.issuer()),
                dpopKey, null);
        if (response.status() != 201 && response.status() != 200) {
            throw new AtprotoException(Reason.SERVER_UNAVAILABLE, "PAR failed: " + response.status() + " " + response.body());
        }
        if (response.body().path("request_uri").asText("").isEmpty()) {
            throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT, "PAR response has no request_uri");
        }
        return response;
    }

    DpopResponse exchangeCode(AuthorizationServer as, ClientAuth client, String redirectUri, String code,
                              String pkceVerifier, ECKey dpopKey, String dpopNonce) {
        Map<String, String> form = client.params(as.issuer());
        form.put("grant_type", "authorization_code");
        form.put("redirect_uri", redirectUri);
        form.put("code", code);
        form.put("code_verifier", pkceVerifier);
        DpopResponse response = postWithDpop(as.tokenEndpoint(), form, () -> client.params(as.issuer()), dpopKey, dpopNonce);
        if (response.status() != 200) {
            throw new AtprotoException(Reason.VERIFICATION_FAILED,
                    "Token request failed: " + response.status() + " " + response.body());
        }
        return response;
    }

    /**
     * Revokes a token (RFC 7009), best effort: failures are logged, never thrown. Used to end the session on the
     * user's server once Keycloak has what it needs (the DID), since nothing will use the tokens afterwards.
     */
    void revoke(AuthorizationServer as, ClientAuth client, String token, ECKey dpopKey, String dpopNonce) {
        if (as.revocationEndpoint() == null || token == null || token.isEmpty()) {
            return;
        }
        try {
            Map<String, String> form = client.params(as.issuer());
            form.put("token", token);
            DpopResponse response = postWithDpop(as.revocationEndpoint(), form, () -> client.params(as.issuer()),
                    dpopKey, dpopNonce);
            if (response.status() == 200) {
                LOG.debugf("Session revoked at %s", as.revocationEndpoint());
            } else {
                LOG.debugf("Token revocation at %s answered %d", as.revocationEndpoint(), response.status());
            }
        } catch (RuntimeException e) {
            LOG.debugf("Token revocation at %s failed: %s", as.revocationEndpoint(), e.getMessage());
        }
    }

    /**
     * POSTs a form with a DPoP proof; if the server demands a (new) nonce, retries once with it. The retry gets a
     * fresh client assertion, since the server may refuse a reused {@code jti}.
     */
    private DpopResponse postWithDpop(String url, Map<String, String> form,
                                      java.util.function.Supplier<Map<String, String>> freshClientParams,
                                      ECKey dpopKey, String nonce) {
        DpopResponse response = postOnce(url, form, dpopKey, nonce);
        if (response.status() == 400 && "use_dpop_nonce".equals(response.body().path("error").asText())
                && response.dpopNonce() != null && !response.dpopNonce().equals(nonce)) {
            Map<String, String> retry = new LinkedHashMap<>(form);
            retry.putAll(freshClientParams.get());
            response = postOnce(url, retry, dpopKey, response.dpopNonce());
        }
        return response;
    }

    private DpopResponse postOnce(String url, Map<String, String> form, ECKey dpopKey, String nonce) {
        AtprotoHttp.Response response = http.postForm(url, form, Map.of("DPoP", Dpop.proof(dpopKey, "POST", url, nonce, null)));
        JsonNode body;
        try {
            body = JsonSerialization.mapper.readTree(response.body().isEmpty() ? "{}" : response.body());
        } catch (IOException e) {
            body = JsonSerialization.mapper.createObjectNode();
        }
        if (body == null) {
            body = JsonSerialization.mapper.createObjectNode();
        }
        String newNonce = response.headers().firstValue("DPoP-Nonce").orElse(nonce);
        return new DpopResponse(response.status(), body, newNonce);
    }
}
