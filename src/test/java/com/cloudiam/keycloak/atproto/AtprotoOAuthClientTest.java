package com.cloudiam.keycloak.atproto;

import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.util.JsonSerialization;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * PAR, token and revocation requests against a fake authorization server running in the test JVM.
 */
class AtprotoOAuthClientTest {

    private static final String CLIENT_ID = AtprotoOAuthClient.localhostClientId(
            "http://127.0.0.1:8080/realms/demo/broker/atproto/endpoint", "atproto");
    private static final AtprotoOAuthClient.ClientAuth PUBLIC = AtprotoOAuthClient.ClientAuth.publicClient(CLIENT_ID);
    private static final String CONFIDENTIAL_ID = "https://kc.example.com/realms/demo/broker/atproto/endpoint/client-metadata.json";
    private static final String ISSUER = "https://as.example.com";

    private HttpServer server;
    private String baseUrl;
    private final Deque<CannedResponse> responses = new ArrayDeque<>();
    private final List<RecordedRequest> requests = new ArrayList<>();
    // The fake server runs on 127.0.0.1 over HTTP: allow it, unlike the production policy
    private final AtprotoOAuthClient client = new AtprotoOAuthClient(new AtprotoHttp(uri -> {
    }));
    private final ECKey clientKey = Dpop.generateKey();
    private final ECKey dpopKey = Dpop.generateKey();

    record CannedResponse(int status, String body, String dpopNonce) {
    }

    record RecordedRequest(String path, Map<String, String> form, String dpop) {
    }

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    private void handle(HttpExchange exchange) throws IOException {
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        requests.add(new RecordedRequest(exchange.getRequestURI().getPath(), parseForm(body),
                exchange.getRequestHeaders().getFirst("DPoP")));
        CannedResponse response = responses.isEmpty() ? new CannedResponse(500, "{}", null) : responses.poll();
        if (response.dpopNonce() != null) {
            exchange.getResponseHeaders().add("DPoP-Nonce", response.dpopNonce());
        }
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        byte[] bytes = response.body().getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(response.status(), bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) {
            exchange.getResponseBody().write(bytes);
        }
        exchange.close();
    }

    // --- static helpers ---

    @Test
    void pkceChallengeShouldBeTheS256OfTheVerifier() {
        // base64url(sha256(verifier)), cross-checked with: printf '%s' <verifier> | openssl dgst -sha256 -binary | base64
        assertThat(AtprotoOAuthClient.pkceChallenge("dBjftJeZ4CVP-mJ92K1bhvB3c7Z1C3kK4fNs8T6m1xU"))
                .isEqualTo("hjq5kSXNku2Rfw9pWRTLyDECDvUfoD-rfaeYgZZKpCw");
    }

    @Test
    void pkceVerifierShouldBe43UrlSafeCharactersAndRandom() {
        String verifier = AtprotoOAuthClient.newPkceVerifier();

        assertThat(verifier).hasSize(43).matches("[A-Za-z0-9_-]+");
        assertThat(AtprotoOAuthClient.newPkceVerifier()).isNotEqualTo(verifier);
    }

    @Test
    void localhostClientIdShouldDeclareRedirectUriAndScope() {
        assertThat(AtprotoOAuthClient.localhostClientId("http://127.0.0.1:8080/realms/demo/broker/atproto/endpoint",
                "atproto transition:generic"))
                .isEqualTo("http://localhost?redirect_uri=http%3A%2F%2F127.0.0.1%3A8080%2Frealms%2Fdemo%2Fbroker"
                        + "%2Fatproto%2Fendpoint&scope=atproto%20transition%3Ageneric");
    }

    // --- PAR ---

    @Test
    void parShouldSendTheAuthorizationRequestWithPkceAndDpop() throws Exception {
        responses.add(new CannedResponse(201, "{\"request_uri\":\"urn:ietf:params:oauth:request_uri:abc\",\"expires_in\":299}", "nonce-1"));
        String verifier = AtprotoOAuthClient.newPkceVerifier();

        AtprotoOAuthClient.DpopResponse response = client.pushAuthorizationRequest(as(), PUBLIC,
                "http://127.0.0.1:8080/cb", "atproto", "state-1", verifier, "alice.bsky.social", dpopKey);

        assertThat(response.body().path("request_uri").asText()).isEqualTo("urn:ietf:params:oauth:request_uri:abc");
        assertThat(response.dpopNonce()).isEqualTo("nonce-1");

        assertThat(requests).hasSize(1);
        RecordedRequest request = requests.getFirst();
        assertThat(request.path()).isEqualTo("/oauth/par");
        assertThat(request.form())
                .containsEntry("client_id", CLIENT_ID)
                .containsEntry("response_type", "code")
                .containsEntry("redirect_uri", "http://127.0.0.1:8080/cb")
                .containsEntry("scope", "atproto")
                .containsEntry("state", "state-1")
                .containsEntry("code_challenge", AtprotoOAuthClient.pkceChallenge(verifier))
                .containsEntry("code_challenge_method", "S256")
                .containsEntry("login_hint", "alice.bsky.social")
                .doesNotContainKeys("code_verifier", "client_assertion", "client_assertion_type");
        assertValidProof(request.dpop(), baseUrl + "/oauth/par", null);
    }

    @Test
    void parShouldOmitLoginHintWhenAbsent() {
        responses.add(new CannedResponse(201, "{\"request_uri\":\"urn:x\"}", null));

        client.pushAuthorizationRequest(as(), PUBLIC, "http://127.0.0.1:8080/cb", "atproto", "s",
                AtprotoOAuthClient.newPkceVerifier(), null, dpopKey);

        assertThat(requests.getFirst().form()).doesNotContainKey("login_hint");
    }

    @Test
    void parShouldRetryOnceWithTheServerNonce() throws Exception {
        responses.add(new CannedResponse(400, "{\"error\":\"use_dpop_nonce\"}", "fresh-nonce"));
        responses.add(new CannedResponse(201, "{\"request_uri\":\"urn:x\"}", "fresh-nonce"));

        AtprotoOAuthClient.DpopResponse response = client.pushAuthorizationRequest(as(), PUBLIC,
                "http://127.0.0.1:8080/cb", "atproto", "s", AtprotoOAuthClient.newPkceVerifier(), null, dpopKey);

        assertThat(response.status()).isEqualTo(201);
        assertThat(requests).hasSize(2);
        assertValidProof(requests.get(0).dpop(), baseUrl + "/oauth/par", null);
        assertValidProof(requests.get(1).dpop(), baseUrl + "/oauth/par", "fresh-nonce");
        assertThat(jti(requests.get(1).dpop())).as("a retried proof must not be replayed").isNotEqualTo(jti(requests.get(0).dpop()));
    }

    @Test
    void parShouldNotLoopWhenTheServerKeepsAskingForANonce() {
        responses.add(new CannedResponse(400, "{\"error\":\"use_dpop_nonce\"}", "n1"));
        responses.add(new CannedResponse(400, "{\"error\":\"use_dpop_nonce\"}", "n2"));
        responses.add(new CannedResponse(201, "{\"request_uri\":\"urn:x\"}", null));

        assertThatThrownBy(() -> client.pushAuthorizationRequest(as(), PUBLIC, "http://127.0.0.1:8080/cb",
                "atproto", "s", AtprotoOAuthClient.newPkceVerifier(), null, dpopKey))
                .isInstanceOf(AtprotoException.class)
                .hasMessageStartingWith("PAR failed: 400");
        assertThat(requests).hasSize(2);
    }

    @Test
    void parShouldFailOnAnErrorResponse() {
        responses.add(new CannedResponse(400, "{\"error\":\"invalid_request\"}", null));

        assertThatThrownBy(() -> client.pushAuthorizationRequest(as(), PUBLIC, "http://127.0.0.1:8080/cb",
                "atproto", "s", AtprotoOAuthClient.newPkceVerifier(), null, dpopKey))
                .isInstanceOf(AtprotoException.class)
                .hasMessageContaining("invalid_request");
        assertThat(requests).hasSize(1);
    }

    @Test
    void parShouldFailWithoutRequestUri() {
        responses.add(new CannedResponse(201, "{}", null));

        assertThatThrownBy(() -> client.pushAuthorizationRequest(as(), PUBLIC, "http://127.0.0.1:8080/cb",
                "atproto", "s", AtprotoOAuthClient.newPkceVerifier(), null, dpopKey))
                .isInstanceOf(AtprotoException.class)
                .hasMessageContaining("request_uri");
    }

    @Test
    void parShouldWrapConnectionFailures() {
        server.stop(0);

        assertThatThrownBy(() -> client.pushAuthorizationRequest(as(), PUBLIC, "http://127.0.0.1:8080/cb",
                "atproto", "s", AtprotoOAuthClient.newPkceVerifier(), null, dpopKey))
                .isInstanceOf(AtprotoException.class)
                .hasMessageContaining("/oauth/par failed");
    }

    // --- confidential client ---

    @Test
    void confidentialClientShouldAuthenticateWithAClientAssertion() throws Exception {
        responses.add(new CannedResponse(201, "{\"request_uri\":\"urn:x\"}", null));

        client.pushAuthorizationRequest(as(), confidential(), "https://kc.example.com/cb", "atproto", "s",
                AtprotoOAuthClient.newPkceVerifier(), null, dpopKey);

        Map<String, String> form = requests.getFirst().form();
        assertThat(form)
                .containsEntry("client_id", CONFIDENTIAL_ID)
                .containsEntry("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        assertValidAssertion(form.get("client_assertion"));
    }

    @Test
    void nonceRetryShouldUseAFreshClientAssertion() throws Exception {
        responses.add(new CannedResponse(400, "{\"error\":\"use_dpop_nonce\"}", "n1"));
        responses.add(new CannedResponse(201, "{\"request_uri\":\"urn:x\"}", "n1"));

        client.pushAuthorizationRequest(as(), confidential(), "https://kc.example.com/cb", "atproto", "s",
                AtprotoOAuthClient.newPkceVerifier(), null, dpopKey);

        String first = requests.get(0).form().get("client_assertion");
        String second = requests.get(1).form().get("client_assertion");
        assertValidAssertion(second);
        assertThat(SignedJWT.parse(second).getJWTClaimsSet().getJWTID())
                .isNotEqualTo(SignedJWT.parse(first).getJWTClaimsSet().getJWTID());
    }

    @Test
    void assertionShouldNotVerifyWithAnotherKey() throws Exception {
        String assertion = confidential().clientAssertion(ISSUER);

        assertThat(SignedJWT.parse(assertion).verify(new ECDSAVerifier(Dpop.generateKey().toECPublicKey()))).isFalse();
    }

    // --- token ---

    @Test
    void exchangeCodeShouldSendTheVerifierAndReuseTheNonce() throws Exception {
        responses.add(new CannedResponse(200, """
                {"access_token":"at","token_type":"DPoP","sub":"did:plc:abc","scope":"atproto","refresh_token":"rt"}""",
                "nonce-2"));

        AtprotoOAuthClient.DpopResponse response = client.exchangeCode(as(), confidential(),
                "https://kc.example.com/cb", "the-code", "the-verifier", dpopKey, "nonce-1");

        assertThat(response.body().path("sub").asText()).isEqualTo("did:plc:abc");
        assertThat(response.dpopNonce()).isEqualTo("nonce-2");
        RecordedRequest request = requests.getFirst();
        assertThat(request.path()).isEqualTo("/oauth/token");
        assertThat(request.form())
                .containsEntry("grant_type", "authorization_code")
                .containsEntry("client_id", CONFIDENTIAL_ID)
                .containsEntry("redirect_uri", "https://kc.example.com/cb")
                .containsEntry("code", "the-code")
                .containsEntry("code_verifier", "the-verifier");
        assertValidAssertion(request.form().get("client_assertion"));
        assertValidProof(request.dpop(), baseUrl + "/oauth/token", "nonce-1");
    }

    @Test
    void exchangeCodeShouldFailOnAnErrorResponse() {
        responses.add(new CannedResponse(400, "{\"error\":\"invalid_grant\"}", null));

        assertThatThrownBy(() -> client.exchangeCode(as(), PUBLIC, "http://127.0.0.1:8080/cb",
                "code", "verifier", dpopKey, null))
                .isInstanceOf(AtprotoException.class)
                .hasMessageStartingWith("Token request failed: 400")
                .hasMessageContaining("invalid_grant");
    }

    @Test
    void exchangeCodeShouldTolerateAnEmptyOrInvalidBody() {
        responses.add(new CannedResponse(502, "", null));
        responses.add(new CannedResponse(502, "<html>Bad gateway</html>", null));

        for (int i = 0; i < 2; i++) {
            assertThatThrownBy(() -> client.exchangeCode(as(), PUBLIC, "http://127.0.0.1:8080/cb",
                    "code", "verifier", dpopKey, null))
                    .isInstanceOf(AtprotoException.class)
                    .hasMessageStartingWith("Token request failed: 502");
        }
    }

    // --- revocation ---

    @Test
    void revokeShouldPostTheTokenWithClientAuthAndDpop() throws Exception {
        responses.add(new CannedResponse(200, "", null));

        client.revoke(as(), confidential(), "the-refresh-token", dpopKey, "nonce-3");

        RecordedRequest request = requests.getFirst();
        assertThat(request.path()).isEqualTo("/oauth/revoke");
        assertThat(request.form()).containsEntry("token", "the-refresh-token").containsEntry("client_id", CONFIDENTIAL_ID);
        assertValidAssertion(request.form().get("client_assertion"));
        assertValidProof(request.dpop(), baseUrl + "/oauth/revoke", "nonce-3");
    }

    @Test
    void revokeShouldNeverThrow() {
        responses.add(new CannedResponse(500, "{}", null));
        client.revoke(as(), PUBLIC, "token", dpopKey, null);

        server.stop(0);
        client.revoke(as(), PUBLIC, "token", dpopKey, null);
    }

    @Test
    void revokeShouldDoNothingWithoutEndpointOrToken() {
        AuthorizationServer noRevocation = new AuthorizationServer(ISSUER, null, null, baseUrl + "/oauth/token", null);

        client.revoke(noRevocation, PUBLIC, "token", dpopKey, null);
        client.revoke(as(), PUBLIC, null, dpopKey, null);

        assertThat(requests).isEmpty();
    }

    // --- helpers ---

    private AuthorizationServer as() {
        return new AuthorizationServer(ISSUER, baseUrl + "/oauth/par", baseUrl + "/oauth/authorize",
                baseUrl + "/oauth/token", baseUrl + "/oauth/revoke");
    }

    private AtprotoOAuthClient.ClientAuth confidential() {
        return new AtprotoOAuthClient.ClientAuth(CONFIDENTIAL_ID, clientKey);
    }

    private void assertValidAssertion(String assertion) throws Exception {
        assertThat(assertion).as("client_assertion").isNotNull();
        SignedJWT jwt = SignedJWT.parse(assertion);
        assertThat(jwt.verify(new ECDSAVerifier(clientKey.toECPublicKey()))).isTrue();
        assertThat(jwt.getHeader().getKeyID()).isEqualTo(clientKey.getKeyID());
        var claims = jwt.getJWTClaimsSet();
        assertThat(claims.getIssuer()).isEqualTo(CONFIDENTIAL_ID);
        assertThat(claims.getSubject()).isEqualTo(CONFIDENTIAL_ID);
        assertThat(claims.getAudience()).containsExactly(ISSUER);
        assertThat(claims.getJWTID()).isNotBlank();
        assertThat(claims.getIssueTime()).isNotNull();
        assertThat(claims.getExpirationTime().getTime() - claims.getIssueTime().getTime()).isBetween(1L, 60_000L);
    }

    private void assertValidProof(String proof, String expectedHtu, String expectedNonce) throws Exception {
        assertThat(proof).as("DPoP header").isNotNull();
        SignedJWT jwt = SignedJWT.parse(proof);
        assertThat(jwt.verify(new ECDSAVerifier(dpopKey.toECPublicKey()))).isTrue();
        assertThat(jwt.getJWTClaimsSet().getStringClaim("htm")).isEqualTo("POST");
        assertThat(jwt.getJWTClaimsSet().getStringClaim("htu")).isEqualTo(expectedHtu);
        assertThat(jwt.getJWTClaimsSet().getStringClaim("nonce")).isEqualTo(expectedNonce);
    }

    private static String jti(String proof) throws Exception {
        return SignedJWT.parse(proof).getJWTClaimsSet().getJWTID();
    }

    private static Map<String, String> parseForm(String body) {
        if (body.isEmpty()) {
            return Map.of();
        }
        return Arrays.stream(body.split("&"))
                .map(pair -> pair.split("=", 2))
                .collect(Collectors.toMap(
                        kv -> URLDecoder.decode(kv[0], StandardCharsets.UTF_8),
                        kv -> kv.length > 1 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : ""));
    }
}
