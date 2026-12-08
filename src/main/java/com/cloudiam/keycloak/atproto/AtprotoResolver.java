package com.cloudiam.keycloak.atproto;

import com.cloudiam.keycloak.atproto.AtprotoException.Reason;
import com.fasterxml.jackson.databind.JsonNode;
import org.jboss.logging.Logger;
import org.keycloak.util.JsonSerialization;

import javax.naming.NameNotFoundException;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.InitialDirContext;
import java.io.IOException;
import java.util.Hashtable;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Identity resolution for AT Protocol: handle → DID → DID document → PDS → authorization server.
 *
 * @see <a href="https://atproto.com/specs/handle">Handle spec</a>
 * @see <a href="https://atproto.com/specs/did">DID spec</a>
 */
public class AtprotoResolver {

    private static final Logger LOG = Logger.getLogger(AtprotoResolver.class);

    private static final String PLC_DIRECTORY = "https://plc.directory/";

    private final AtprotoHttp http;

    public AtprotoResolver() {
        this(AtprotoHttp.defaultClient());
    }

    AtprotoResolver(AtprotoHttp http) {
        this.http = http;
    }

    /** Resolves a normalized handle to a DID: the DNS TXT record first, then the HTTPS well-known endpoint. */
    public String resolveHandle(String handle) {
        Set<String> dnsDids = resolveHandleViaDns(handle);
        if (dnsDids.size() > 1) {
            // The spec: "If multiple valid records with different DIDs are present, resolution should fail."
            throw new AtprotoException(Reason.HANDLE_NOT_FOUND, "Handle " + handle + " has several DIDs in DNS: " + dnsDids);
        }
        String did = dnsDids.isEmpty() ? resolveHandleViaHttps(handle) : dnsDids.iterator().next();
        if (did == null) {
            throw new AtprotoException(Reason.HANDLE_NOT_FOUND, "Could not resolve handle " + handle);
        }
        return did;
    }

    private Set<String> resolveHandleViaDns(String handle) {
        Hashtable<String, String> env = new Hashtable<>();
        env.put("java.naming.factory.initial", "com.sun.jndi.dns.DnsContextFactory");
        env.put("com.sun.jndi.dns.timeout.initial", "2000");
        env.put("com.sun.jndi.dns.timeout.retries", "2");
        Set<String> dids = new LinkedHashSet<>();
        try {
            InitialDirContext ctx = new InitialDirContext(env);
            try {
                Attribute txt = ctx.getAttributes("_atproto." + handle, new String[]{"TXT"}).get("TXT");
                if (txt != null) {
                    NamingEnumeration<?> values = txt.getAll();
                    while (values.hasMore()) {
                        String value = values.next().toString().replace("\"", "").trim();
                        if (value.startsWith("did=")) {
                            String did = value.substring("did=".length());
                            if (isSupportedDid(did)) {
                                dids.add(did);
                            }
                        }
                    }
                }
            } finally {
                ctx.close();
            }
        } catch (NameNotFoundException e) {
            // no record: fall back to HTTPS
        } catch (NamingException e) {
            LOG.debugf("DNS lookup for _atproto.%s failed: %s", handle, e.toString());
        }
        return dids;
    }

    private String resolveHandleViaHttps(String handle) {
        try {
            AtprotoHttp.Response response = http.get("https://" + handle + "/.well-known/atproto-did");
            String body = response.body().trim();
            // Hosts often answer with an HTML page: only accept a bare, valid DID.
            if (response.status() / 100 == 2 && isSupportedDid(body)) {
                return body;
            }
        } catch (AtprotoException e) {
            LOG.debugf("HTTPS handle resolution for %s failed: %s", handle, e.getMessage());
        }
        return null;
    }

    private static boolean isSupportedDid(String value) {
        try {
            AtprotoSyntax.requireDid(value, Reason.HANDLE_NOT_FOUND);
            return true;
        } catch (AtprotoException e) {
            return false;
        }
    }

    /** Fetches a DID document and checks it is the document of that DID. */
    public JsonNode resolveDidDocument(String did) {
        AtprotoSyntax.requireDid(did, Reason.UNSUPPORTED_ACCOUNT);
        String url = did.startsWith("did:plc:")
                ? PLC_DIRECTORY + did
                : AtprotoSyntax.didWebOrigin(did) + "/.well-known/did.json";
        JsonNode doc = getJson(url);
        if (!did.equals(doc.path("id").asText())) {
            throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT, "DID document id does not match " + did);
        }
        return doc;
    }

    /** The PDS of a DID document: its {@code #atproto_pds} service, which must be a plain HTTPS origin. */
    public static String pdsEndpoint(JsonNode didDoc) {
        String did = didDoc.path("id").asText();
        for (JsonNode service : didDoc.path("service")) {
            String id = service.path("id").asText();
            if (("#atproto_pds".equals(id) || (did + "#atproto_pds").equals(id))
                    && "AtprotoPersonalDataServer".equals(service.path("type").asText())) {
                return AtprotoSyntax.requireHttpsOrigin(service.path("serviceEndpoint").asText(null), "PDS endpoint");
            }
        }
        throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT, "DID document of " + did + " has no #atproto_pds service");
    }

    /**
     * The handle claimed by a DID document: its first syntactically valid {@code at://} alias, or null.
     * Must still be verified with {@link #resolveHandle}.
     */
    public static String claimedHandle(JsonNode didDoc) {
        for (JsonNode aka : didDoc.path("alsoKnownAs")) {
            String value = aka.asText();
            if (value.startsWith("at://")) {
                String handle = value.substring("at://".length()).toLowerCase(java.util.Locale.ROOT);
                if (AtprotoSyntax.isValidHandle(handle)) {
                    return handle;
                }
            }
        }
        return null;
    }

    /** Asks a PDS which authorization server protects it. Returns the issuer, an HTTPS origin. */
    public String authorizationServerFor(String pds) {
        JsonNode metadata = getJson(pds + "/.well-known/oauth-protected-resource");
        JsonNode servers = metadata.path("authorization_servers");
        if (!servers.isArray() || servers.size() != 1) {
            throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT,
                    "PDS " + pds + " must declare exactly one authorization server");
        }
        return AtprotoSyntax.requireHttpsOrigin(servers.get(0).asText(null), "authorization server");
    }

    /** Fetches and validates the metadata of an authorization server. */
    AuthorizationServer authorizationServer(String issuer, boolean confidential) {
        return AuthorizationServer.fromMetadata(getJson(issuer + "/.well-known/oauth-authorization-server"),
                issuer, confidential);
    }

    private JsonNode getJson(String url) {
        AtprotoHttp.Response response = http.get(url);
        if (response.status() != 200) {
            throw new AtprotoException(Reason.SERVER_UNAVAILABLE, "GET " + url + " returned " + response.status());
        }
        try {
            JsonNode json = JsonSerialization.mapper.readTree(response.body());
            if (json == null || !json.isObject()) {
                throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT, "Not a JSON object: " + url);
            }
            return json;
        } catch (IOException e) {
            throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT, "Invalid JSON from " + url, e);
        }
    }
}
