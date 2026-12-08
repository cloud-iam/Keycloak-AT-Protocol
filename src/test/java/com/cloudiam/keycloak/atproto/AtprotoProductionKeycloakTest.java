package com.cloudiam.keycloak.atproto;

import dasniko.testcontainers.keycloak.KeycloakContainer;
import io.restassured.RestAssured;
import io.restassured.http.ContentType;
import io.restassured.path.json.JsonPath;
import io.restassured.response.Response;
import org.jacoco.core.tools.ExecDumpClient;
import org.jacoco.core.tools.ExecFileLoader;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.slf4j.Logger;
import org.testcontainers.containers.BindMode;
import org.testcontainers.containers.output.Slf4jLogConsumer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.io.File;
import java.io.IOException;
import java.time.Duration;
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
 * Keycloak with a production public URL (https, default port): the extension runs as a confidential client and
 * serves its client metadata document. The tests reach Keycloak on its container port; the public URL only shapes
 * the URLs Keycloak builds.
 */
@Testcontainers
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class AtprotoProductionKeycloakTest {

    private static final Logger LOGGER = getLogger(AtprotoProductionKeycloakTest.class);

    private static final String PUBLIC_URL = "https://login.example.test";
    private static final String IDP_ALIAS = "atproto";
    private static final String ENDPOINT = PUBLIC_URL + "/realms/" + REALM + "/broker/" + IDP_ALIAS + "/endpoint";
    private static final String CLIENT_ID = ENDPOINT + "/client-metadata.json";
    private static final String KEY_NAME = "atproto-" + IDP_ALIAS;

    @Container
    private static final KeycloakContainer KEYCLOAK_CONTAINER = new KeycloakContainer(getKeycloakDockerImage())
            .withAdminUsername("admin")
            .withAdminPassword("admin")
            .withLogConsumer(new Slf4jLogConsumer(LOGGER).withSeparateOutputStreams())
            .withExposedPorts(8080, 9000, 6300)
            .withStartupTimeout(Duration.ofSeconds(300))
            .withDefaultProviderClasses()
            .withProviderLibsFrom(List.of(new File("target/provider-libs").listFiles()))
            .withRealmImportFile("realm-export.json")
            .withEnv("KC_HOSTNAME", PUBLIC_URL)
            .withFileSystemBind("target/jacoco-agent", "/jacoco-agent", BindMode.READ_WRITE)
            .withEnv("JAVA_OPTS_APPEND", "-javaagent:/jacoco-agent/org.jacoco.agent-runtime.jar=output=tcpserver,address=*,port=6300,dumponexit=false,destfile=/jacoco-agent/jacoco.exec")
            .withEnv("KC_LOG_LEVEL", "INFO,com.cloudiam:DEBUG");

    @BeforeAll
    static void setUp() {
        RestAssured.baseURI = KEYCLOAK_CONTAINER.getAuthServerUrl();
    }

    @AfterAll
    static void tearDown() throws IOException {
        ExecDumpClient jacocoClient = new ExecDumpClient();
        ExecFileLoader dump = jacocoClient.dump(KEYCLOAK_CONTAINER.getHost(), KEYCLOAK_CONTAINER.getMappedPort(6300));
        dump.save(new File("./target/jacoco-agent/jacoco.exec"), true);
    }

    @Test
    @Order(0)
    @DisplayName("Should create the client key during the very first login, not only from the metadata endpoint")
    void shouldCreateKeyOnFirstLogin() {
        // Reproduces the first production login on a fresh realm: Keycloak has already used the realm's keys earlier
        // in the request (login session cookie), and must still see the client key the extension creates.
        assertThat(keyComponents()).as("no client key yet").isEmpty();
        Map<String, String> cookies = new HashMap<>();

        Response response = given().redirects().follow(false)
                .queryParam("client_id", "test-app").queryParam("response_type", "code").queryParam("scope", "openid")
                .queryParam("redirect_uri", "http://localhost/callback").queryParam("kc_idp_hint", IDP_ALIAS)
                .get("/realms/{realm}/protocol/openid-connect/auth", REALM);
        for (int hops = 0; response.statusCode() / 100 == 3 && hops < 5; hops++) {
            cookies.putAll(response.getCookies());
            response = given().redirects().follow(false).cookies(cookies).get(local(response.getHeader("Location")));
        }
        cookies.putAll(response.getCookies());
        String html = response.then().statusCode(200).extract().asString();
        Matcher action = Pattern.compile("id=\"kc-atproto-handle-form\"[^>]*action=\"([^\"]+)\"").matcher(html);
        Matcher state = Pattern.compile("name=\"state\" value=\"([^\"]+)\"").matcher(html);
        assertThat(action.find() && state.find()).as("handle form in:%n%s", html).isTrue();

        // A handle that can't resolve: the login stops at resolution, after the local checks (URL, client key)
        String result = given().redirects().follow(false).cookies(cookies)
                .contentType(ContentType.URLENC)
                .formParam("handle", "alice.does-not-exist.test")
                .formParam("state", state.group(1).replace("&amp;", "&"))
                .post(local(action.group(1).replace("&amp;", "&")))
                .then().extract().asString();

        assertThat(result).as("extension log:%n%s", extensionLog())
                .doesNotContain("set up correctly").contains("find this handle");
        assertThat(keyComponents()).hasSize(1);
    }

    private static String extensionLog() {
        return KEYCLOAK_CONTAINER.getLogs().lines()
                .filter(line -> line.contains("com.cloudiam") || line.contains("AT Protocol"))
                .collect(java.util.stream.Collectors.joining(System.lineSeparator()));
    }

    /** Keycloak builds URLs with its public URL; the test reaches it on the container port. */
    private static String local(String url) {
        return url.replace(PUBLIC_URL, KEYCLOAK_CONTAINER.getAuthServerUrl().replaceAll("/$", ""));
    }

    @Test
    @Order(1)
    @DisplayName("Should serve the client metadata document at the client_id URL")
    void shouldServeClientMetadata() {
        Response response = getMetadata();

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.contentType()).startsWith("application/json");
        assertThat(response.header("Cache-Control")).contains("max-age=");
        JsonPath metadata = response.jsonPath();
        assertThat(metadata.getString("client_id")).isEqualTo(CLIENT_ID);
        assertThat(metadata.getList("redirect_uris")).containsExactly(ENDPOINT);
        assertThat(metadata.getString("application_type")).isEqualTo("web");
        assertThat(metadata.getList("grant_types")).contains("authorization_code");
        assertThat(metadata.getList("response_types")).containsExactly("code");
        assertThat(metadata.getString("scope")).isEqualTo("atproto");
        assertThat(metadata.getBoolean("dpop_bound_access_tokens")).isTrue();
        assertThat(metadata.getString("token_endpoint_auth_method")).isEqualTo("private_key_jwt");
        assertThat(metadata.getString("token_endpoint_auth_signing_alg")).isEqualTo("ES256");
        assertThat(metadata.getString("client_name")).isEqualTo("Bluesky / AT Protocol");
        assertThat(metadata.getMap("$")).doesNotContainKey("jwks_uri");
    }

    @Test
    @Order(2)
    @DisplayName("Should publish only the public part of one P-256 key")
    void shouldPublishPublicKey() {
        List<Map<String, Object>> keys = getMetadata().jsonPath().getList("jwks.keys");

        assertThat(keys).hasSize(1);
        Map<String, Object> key = keys.getFirst();
        assertThat(key).containsEntry("kty", "EC").containsEntry("crv", "P-256").containsEntry("alg", "ES256")
                .containsEntry("use", "sig").containsKeys("kid", "x", "y").doesNotContainKey("d");
    }

    @Test
    @Order(3)
    @DisplayName("Should keep the key as a passive realm key, stable across requests")
    void shouldStoreKeyAsPassiveRealmKey() {
        String kid = (String) getMetadata().jsonPath().getList("jwks.keys.kid").getFirst();
        assertThat(getMetadata().jsonPath().getList("jwks.keys.kid")).containsExactly(kid);

        List<Map<String, Object>> components = keyComponents();
        assertThat(components).hasSize(1);
        assertThat(components.getFirst()).containsEntry("providerId", "ecdsa-generated");

        Map<String, Object> realmKey = realmKey(kid);
        assertThat(realmKey).containsEntry("status", "PASSIVE").containsEntry("algorithm", "ES256");

        // Not used to sign the realm's own tokens
        JsonPath active = given().auth().oauth2(adminToken()).get("/admin/realms/{realm}/keys", REALM).jsonPath();
        assertThat(active.getMap("active")).doesNotContainValue(kid);
    }

    @Test
    @Order(4)
    @DisplayName("Should publish every key during a rotation, and stop publishing disabled ones")
    void shouldSupportRotation() {
        String oldKid = (String) getMetadata().jsonPath().getList("jwks.keys.kid").getFirst();

        given().auth().oauth2(adminToken())
                .contentType(ContentType.JSON)
                .body(Map.of("name", KEY_NAME, "providerId", "ecdsa-generated",
                        "providerType", "org.keycloak.keys.KeyProvider", "parentId", realmId(),
                        "config", Map.of("priority", List.of("200"), "active", List.of("false"),
                                "ecdsaEllipticCurveKey", List.of("P-256"))))
                .post("/admin/realms/{realm}/components", REALM)
                .then().statusCode(201);

        List<String> kids = getMetadata().jsonPath().getList("jwks.keys.kid");
        assertThat(kids).hasSize(2).contains(oldKid);
        assertThat(kids.getFirst()).as("highest priority first").isNotEqualTo(oldKid);

        String oldComponent = (String) realmKey(oldKid).get("providerId");
        Map<String, Object> component = given().auth().oauth2(adminToken())
                .get("/admin/realms/{realm}/components/{id}", REALM, oldComponent).jsonPath().getMap("$");
        @SuppressWarnings("unchecked")
        Map<String, Object> config = (Map<String, Object>) component.get("config");
        config.put("enabled", List.of("false"));
        given().auth().oauth2(adminToken()).contentType(ContentType.JSON).body(component)
                .put("/admin/realms/{realm}/components/{id}", REALM, oldComponent)
                .then().statusCode(204);

        assertThat(getMetadata().jsonPath().getList("jwks.keys.kid")).doesNotContain(oldKid).hasSize(1);
    }

    @Test
    @Order(5)
    @DisplayName("Should show the configured consent screen details")
    void shouldPublishConsentScreenDetails() {
        Map<String, Object> idp = given().auth().oauth2(adminToken())
                .get("/admin/realms/{realm}/identity-provider/instances/{alias}", REALM, IDP_ALIAS).jsonPath().getMap("$");
        idp.put("config", Map.of(
                "atprotoClientName", "Acme",
                "atprotoLogoUri", "https://cdn.example.com/logo.png",
                "atprotoTosUri", "https://example.com/tos",
                "atprotoPolicyUri", "https://example.com/privacy",
                "atprotoClientUri", "https://elsewhere.example.com"));
        given().auth().oauth2(adminToken()).contentType(ContentType.JSON).body(idp)
                .put("/admin/realms/{realm}/identity-provider/instances/{alias}", REALM, IDP_ALIAS)
                .then().statusCode(204);

        JsonPath metadata = getMetadata().jsonPath();
        assertThat(metadata.getString("client_name")).isEqualTo("Acme");
        assertThat(metadata.getString("logo_uri")).isEqualTo("https://cdn.example.com/logo.png");
        assertThat(metadata.getString("tos_uri")).isEqualTo("https://example.com/tos");
        assertThat(metadata.getString("policy_uri")).isEqualTo("https://example.com/privacy");
        assertThat(metadata.getMap("$")).as("client_uri must be on Keycloak's host").doesNotContainKey("client_uri");
    }

    private static Response getMetadata() {
        return given().get("/realms/{realm}/broker/{alias}/endpoint/client-metadata.json", REALM, IDP_ALIAS);
    }

    private static List<Map<String, Object>> keyComponents() {
        return given().auth().oauth2(adminToken())
                .queryParam("type", "org.keycloak.keys.KeyProvider")
                .queryParam("name", KEY_NAME)
                .get("/admin/realms/{realm}/components", REALM)
                .then().statusCode(200)
                .extract().jsonPath().getList("$");
    }

    private static Map<String, Object> realmKey(String kid) {
        List<Map<String, Object>> keys = given().auth().oauth2(adminToken())
                .get("/admin/realms/{realm}/keys", REALM).jsonPath().getList("keys");
        return keys.stream().filter(k -> kid.equals(k.get("kid"))).findFirst().orElseThrow();
    }

    private static String realmId() {
        return given().auth().oauth2(adminToken()).get("/admin/realms/{realm}", REALM).jsonPath().getString("id");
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
}
