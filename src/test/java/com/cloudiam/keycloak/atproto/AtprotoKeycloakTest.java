package com.cloudiam.keycloak.atproto;

import dasniko.testcontainers.keycloak.KeycloakContainer;
import io.restassured.RestAssured;
import io.restassured.http.ContentType;
import io.restassured.path.json.JsonPath;
import io.restassured.response.Response;
import org.jacoco.core.tools.ExecDumpClient;
import org.jacoco.core.tools.ExecFileLoader;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.testcontainers.containers.BindMode;
import org.testcontainers.containers.output.Slf4jLogConsumer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.cloudiam.keycloak.atproto.TestConfig.REALM;
import static com.cloudiam.keycloak.atproto.TestConfig.getKeycloakDockerImage;
import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.slf4j.LoggerFactory.getLogger;

/**
 * Runs the extension inside a real Keycloak (Testcontainers).
 * <p>
 * The full login needs a real PDS and authorization server on the internet, so it is not covered here: these tests
 * cover what Keycloak does before the user leaves for their PDS, the error paths, and the DID claim mapper.
 */
@Testcontainers
class AtprotoKeycloakTest {

    private static final Logger LOGGER = getLogger(AtprotoKeycloakTest.class);

    private static final String IDP_ALIAS = "atproto";
    private static final String CLIENT_ID = "test-app";
    private static final String DID = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
    private static final String HANDLE = "alice.example.com";

    @Container
    private static final KeycloakContainer KEYCLOAK_CONTAINER = new KeycloakContainer(getKeycloakDockerImage())
            .withAdminUsername("admin")
            .withAdminPassword("admin")
            .withLogConsumer(new Slf4jLogConsumer(LOGGER).withSeparateOutputStreams())
            .withExposedPorts(8080, 9000, 6300)
            .withStartupTimeout(Duration.ofSeconds(300))
            .withDefaultProviderClasses()
            // target/classes is loaded before shading: Nimbus must be installed next to it
            .withProviderLibsFrom(List.of(new File("target/provider-libs").listFiles()))
            .withRealmImportFile("realm-export.json")
            .withFileSystemBind("target/jacoco-agent", "/jacoco-agent", BindMode.READ_WRITE)
            .withEnv("JAVA_OPTS_APPEND", "-javaagent:/jacoco-agent/org.jacoco.agent-runtime.jar=output=tcpserver,address=*,port=6300,dumponexit=false,destfile=/jacoco-agent/jacoco.exec")
            .withEnv("KC_LOG_LEVEL", "INFO,com.cloudiam:DEBUG");

    @BeforeAll
    static void setUp() {
        RestAssured.baseURI = KEYCLOAK_CONTAINER.getAuthServerUrl();
        LOGGER.info("Keycloak base URL: {}", RestAssured.baseURI);
    }

    @AfterAll
    static void tearDown() throws IOException {
        ExecDumpClient jacocoClient = new ExecDumpClient();
        ExecFileLoader dump = jacocoClient.dump(KEYCLOAK_CONTAINER.getHost(), KEYCLOAK_CONTAINER.getMappedPort(6300));
        dump.save(new File("./target/jacoco-agent/jacoco.exec"), true);
    }

    @AfterEach
    void unlink() {
        given().auth().oauth2(adminToken())
                .delete("/admin/realms/{realm}/users/{id}/federated-identity/{alias}", REALM, aliceId(), IDP_ALIAS);
    }

    // --- installation ---

    @Test
    @DisplayName("Should register the identity provider and the DID mapper")
    void shouldRegisterProviders() {
        JsonPath serverInfo = given().auth().oauth2(adminToken())
                .get("/admin/serverinfo")
                .then().statusCode(200)
                .extract().jsonPath();

        assertThat(serverInfo.getList("identityProviders.id")).contains(AtprotoIdentityProviderFactory.PROVIDER_ID);
        assertThat(serverInfo.getList("protocolMapperTypes.openid-connect.id")).contains(AtprotoDidMapper.PROVIDER_ID);
    }

    @Test
    @DisplayName("Should show the AT Protocol button on the login page")
    void shouldShowLoginButton() {
        String html = given().redirects().follow(true)
                .queryParams(authParams(Map.of()))
                .get("/realms/{realm}/protocol/openid-connect/auth", REALM)
                .then().statusCode(200)
                .extract().asString();

        assertThat(html).contains("Bluesky / AT Protocol").contains("/broker/" + IDP_ALIAS + "/login");
    }

    // --- handle form ---

    @Test
    @DisplayName("Should ask for the handle, in the realm's login theme, before leaving Keycloak")
    void shouldAskForHandle() {
        BrokerLogin login = startBrokerLogin(Map.of());

        assertThat(login.html())
                .contains("Sign in with Bluesky / AT Protocol")
                .contains("name=\"handle\"")
                .contains("Back to other sign-in options")
                .contains("/login-actions/restart");
        assertThat(login.formAction()).endsWith("/realms/" + REALM + "/broker/" + IDP_ALIAS + "/endpoint/handle");
        assertThat(login.state()).isNotBlank();
    }

    @Test
    @DisplayName("Should re-display the form with an error for an invalid handle")
    void shouldRejectInvalidHandle() {
        BrokerLogin login = startBrokerLogin(Map.of());

        String html = submitHandle(login, "not a handle")
                .then().statusCode(400)
                .extract().asString();

        assertThat(html).contains("look like a handle").contains("value=\"not a handle\"")
                .contains("name=\"state\" value=\"" + login.state() + "\"");
    }

    @Test
    @DisplayName("Should escape the typed handle when re-displaying it")
    void shouldEscapeTypedHandle() {
        BrokerLogin login = startBrokerLogin(Map.of());

        String html = submitHandle(login, "\"><script>alert(1)</script>")
                .then().statusCode(400)
                .extract().asString();

        assertThat(html).doesNotContain("<script>alert(1)</script>").contains("&lt;script&gt;");
    }

    @Test
    @DisplayName("Should ask again for an empty handle")
    void shouldRejectEmptyHandle() {
        BrokerLogin login = startBrokerLogin(Map.of());

        String html = submitHandle(login, "  ")
                .then().statusCode(400)
                .extract().asString();

        assertThat(html).contains("look like a handle");
    }

    @Test
    @DisplayName("Should show the form with an error when login_hint is not a handle")
    void shouldRejectInvalidLoginHint() {
        BrokerLogin login = startBrokerLogin(Map.of("login_hint", "not-a-handle"));

        assertThat(login.html()).contains("look like a handle").contains("name=\"handle\"");
    }

    @Test
    @DisplayName("Should refuse to start a login when Keycloak's URL can't work with AT Protocol OAuth, before any request")
    void shouldRefuseUnusableKeycloakUrl() {
        // The test Keycloak is on http://localhost: neither https (production) nor 127.0.0.1 (development)
        BrokerLogin login = startBrokerLogin(Map.of());

        String html = submitHandle(login, "alice.bsky.social")
                .then().statusCode(400)
                .extract().asString();

        assertThat(html).contains("set up correctly");
    }

    @Test
    @DisplayName("Should not serve client metadata outside production")
    void shouldNotServeMetadataOnHttp() {
        given().get("/realms/{realm}/broker/{alias}/endpoint/client-metadata.json", REALM, IDP_ALIAS)
                .then().statusCode(404);
    }

    @Test
    @DisplayName("Should refuse a handle submitted without the browser's login session")
    void shouldRejectHandleWithoutSession() {
        BrokerLogin login = startBrokerLogin(Map.of());

        String html = given().redirects().follow(false)
                .contentType(ContentType.URLENC)
                .formParam("handle", HANDLE)
                .formParam("state", login.state())
                .post(login.formAction())
                .then().extract().asString();

        assertThat(html).doesNotContain("name=\"handle\"").contains("took too long");
    }

    @Test
    @DisplayName("Should refuse a forged state")
    void shouldRejectForgedState() {
        BrokerLogin login = startBrokerLogin(Map.of());

        String html = given().redirects().follow(false)
                .cookies(login.cookies())
                .contentType(ContentType.URLENC)
                .formParam("handle", HANDLE)
                .formParam("state", "forged")
                .post(login.formAction())
                .then().extract().asString();

        assertThat(html).doesNotContain("name=\"handle\"");
    }

    @Test
    @DisplayName("Should refuse a callback without a valid state")
    void shouldRejectCallbackWithoutState() {
        Response response = given().redirects().follow(false)
                .queryParam("code", "x")
                .queryParam("state", "forged")
                .queryParam("iss", "https://evil.example")
                .get("/realms/{realm}/broker/{alias}/endpoint", REALM, IDP_ALIAS);

        assertThat(response.statusCode()).isGreaterThanOrEqualTo(400);
    }

    // --- admin validation ---

    @Test
    @DisplayName("Should refuse to store tokens")
    void shouldRefuseStoreToken() {
        given().auth().oauth2(adminToken())
                .contentType(ContentType.JSON)
                .body(Map.of("alias", "atproto-store", "providerId", "atproto", "enabled", true, "storeToken", true))
                .post("/admin/realms/{realm}/identity-provider/instances", REALM)
                .then().statusCode(400);
    }

    @Test
    @DisplayName("Should refuse non-https consent screen URLs")
    void shouldRefuseInsecureUris() {
        given().auth().oauth2(adminToken())
                .contentType(ContentType.JSON)
                .body(Map.of("alias", "atproto-logo", "providerId", "atproto", "enabled", true,
                        "config", Map.of("atprotoLogoUri", "http://example.com/logo.png")))
                .post("/admin/realms/{realm}/identity-provider/instances", REALM)
                .then().statusCode(400);
    }

    @Test
    @DisplayName("Should not hand out tokens through the broker token endpoint")
    void shouldNotExposeTokens() {
        link(DID, HANDLE);

        given().auth().oauth2(userToken())
                .get("/realms/{realm}/broker/{alias}/token", REALM, IDP_ALIAS)
                .then().statusCode(org.hamcrest.Matchers.greaterThanOrEqualTo(400));
    }

    // --- DID mapper ---

    @Test
    @DisplayName("Should not add AT Protocol claims for a user without a linked account")
    void shouldNotAddClaimsWithoutLink() {
        Map<String, Object> claims = accessTokenClaims();

        assertThat(claims).doesNotContainKeys(AtprotoDidMapper.CLAIM_DID, AtprotoDidMapper.CLAIM_HANDLE);
    }

    @Test
    @DisplayName("Should add the DID and handle of the linked account to tokens")
    void shouldAddClaimsFromLink() {
        link(DID, HANDLE);

        Map<String, Object> claims = accessTokenClaims();

        assertThat(claims)
                .containsEntry(AtprotoDidMapper.CLAIM_DID, DID)
                .containsEntry(AtprotoDidMapper.CLAIM_HANDLE, HANDLE);
    }

    @Test
    @DisplayName("Should add only the DID when the handle could not be verified")
    void shouldOmitUnverifiedHandle() {
        // The provider stores the DID as the username when the handle doesn't resolve back to the DID
        link(DID, DID);

        Map<String, Object> claims = accessTokenClaims();

        assertThat(claims).containsEntry(AtprotoDidMapper.CLAIM_DID, DID).doesNotContainKey(AtprotoDidMapper.CLAIM_HANDLE);
    }

    @Test
    @DisplayName("Should remove the claims as soon as the account is unlinked")
    void shouldRemoveClaimsOnUnlink() {
        link(DID, HANDLE);
        assertThat(accessTokenClaims()).containsKey(AtprotoDidMapper.CLAIM_DID);

        unlink();

        assertThat(accessTokenClaims()).doesNotContainKey(AtprotoDidMapper.CLAIM_DID);
    }

    @Test
    @DisplayName("Should add the claims to the userinfo response")
    void shouldAddClaimsToUserinfo() {
        link(DID, HANDLE);

        JsonPath userinfo = given().auth().oauth2(userToken())
                .get("/realms/{realm}/protocol/openid-connect/userinfo", REALM)
                .then().statusCode(200)
                .extract().jsonPath();

        assertThat(userinfo.getString(AtprotoDidMapper.CLAIM_DID)).isEqualTo(DID);
        assertThat(userinfo.getString(AtprotoDidMapper.CLAIM_HANDLE)).isEqualTo(HANDLE);
    }

    // --- helpers ---

    private record BrokerLogin(String html, String formAction, String state, Map<String, String> cookies) {
    }

    /** Follows the browser from the client's auth request to the extension's handle form, keeping cookies. */
    private static BrokerLogin startBrokerLogin(Map<String, String> extraParams) {
        Map<String, String> params = new HashMap<>(authParams(extraParams));
        params.put("kc_idp_hint", IDP_ALIAS);
        Map<String, String> cookies = new HashMap<>();

        Response response = given().redirects().follow(false)
                .queryParams(params)
                .get("/realms/{realm}/protocol/openid-connect/auth", REALM);
        for (int hops = 0; response.statusCode() / 100 == 3 && hops < 5; hops++) {
            cookies.putAll(response.getCookies());
            response = given().redirects().follow(false).cookies(cookies)
                    .get(URI.create(response.getHeader("Location")));
        }
        cookies.putAll(response.getCookies());
        assertThat(response.statusCode()).as("form, or form with an error").isIn(200, 400);

        String html = response.asString();
        return new BrokerLogin(html, htmlAttribute(html, "id=\"kc-atproto-handle-form\"[^>]*action=\"([^\"]+)\""),
                htmlAttribute(html, "name=\"state\" value=\"([^\"]+)\""), cookies);
    }

    private static Response submitHandle(BrokerLogin login, String handle) {
        return given().redirects().follow(false)
                .cookies(login.cookies())
                .contentType(ContentType.URLENC)
                .formParam("handle", handle)
                .formParam("state", login.state())
                .post(login.formAction());
    }

    private static Map<String, String> authParams(Map<String, String> extra) {
        Map<String, String> params = new HashMap<>(Map.of(
                "client_id", CLIENT_ID,
                "response_type", "code",
                "scope", "openid",
                "redirect_uri", "http://localhost/callback"));
        params.putAll(extra);
        return params;
    }

    private static String htmlAttribute(String html, String regex) {
        Matcher matcher = Pattern.compile(regex).matcher(html);
        assertThat(matcher.find()).as("%s in page:%n%s", regex, html).isTrue();
        return matcher.group(1).replace("&amp;", "&");
    }

    private static void link(String did, String username) {
        given().auth().oauth2(adminToken())
                .contentType(ContentType.JSON)
                .body(Map.of("identityProvider", IDP_ALIAS, "userId", did, "userName", username))
                .post("/admin/realms/{realm}/users/{id}/federated-identity/{alias}", REALM, aliceId(), IDP_ALIAS)
                .then().statusCode(204);
    }

    private static String aliceId() {
        return given().auth().oauth2(adminToken())
                .queryParam("username", "alice")
                .queryParam("exact", true)
                .get("/admin/realms/{realm}/users", REALM)
                .then().statusCode(200)
                .extract().jsonPath().getString("[0].id");
    }

    private static String adminToken() {
        return given().contentType(ContentType.URLENC)
                .formParam("grant_type", "password")
                .formParam("client_id", "admin-cli")
                .formParam("username", "admin")
                .formParam("password", "admin")
                .post("/realms/master/protocol/openid-connect/token")
                .then().statusCode(200)
                .extract().path("access_token");
    }

    private static String userToken() {
        return given().contentType(ContentType.URLENC)
                .formParam("grant_type", "password")
                .formParam("client_id", CLIENT_ID)
                .formParam("scope", "openid")
                .formParam("username", "alice")
                .formParam("password", "alice")
                .post("/realms/{realm}/protocol/openid-connect/token", REALM)
                .then().statusCode(200)
                .extract().path("access_token");
    }

    private static Map<String, Object> accessTokenClaims() {
        String payload = userToken().split("\\.")[1];
        return new JsonPath(new String(Base64.getUrlDecoder().decode(payload), StandardCharsets.UTF_8)).getMap("$");
    }
}
